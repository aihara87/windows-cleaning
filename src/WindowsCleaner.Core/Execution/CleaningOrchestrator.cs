using System.Diagnostics;
using System.Text;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.Core.Execution;

public interface IProcessRunner
{
    Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
        string fileName,
        string arguments,
        Action<string>? onOutputLine,
        CancellationToken ct);
}

public sealed class SystemProcessRunner : IProcessRunner
{
    public async Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
        string fileName,
        string arguments,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var psi = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = new Process { StartInfo = psi };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Gagal memulai proses '{fileName}'.");
        }

        using var cancelRegistration = ct.Register(() =>
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Process may have exited concurrently.
            }
        });

        var stdOutTask = ReadLinesAsync(process.StandardOutput, onOutputLine, ct);
        var stdErrTask = ReadLinesAsync(process.StandardError, null, ct);

        try
        {
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            string stdOut = await stdOutTask.ConfigureAwait(false);
            string stdErr = await stdErrTask.ConfigureAwait(false);

            return (process.ExitCode, stdOut, stdErr);
        }
        catch
        {
            await ObserveTaskAsync(stdOutTask).ConfigureAwait(false);
            await ObserveTaskAsync(stdErrTask).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task ObserveTaskAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException)
        {
            // Expected when the process is killed or cancelled.
        }
    }

    private static async Task<string> ReadLinesAsync(StreamReader reader, Action<string>? onLine, CancellationToken ct)
    {
        var sb = new StringBuilder();
        while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
        {
            sb.AppendLine(line);
            onLine?.Invoke(line);
        }

        return sb.ToString();
    }
}

/// <summary>
/// Routes selected classification items to the appropriate fail-closed cleaner
/// (direct delete, Recycle Bin, service-guarded delete, or official Windows CLI).
/// </summary>
public sealed class CleaningOrchestrator
{
    private readonly SafeFileCleaner _safeFileCleaner;
    private readonly RecycleBinOp _recycleBinOp;
    private readonly ServiceGuardedCleaner _serviceGuardedCleaner;
    private readonly IProcessRunner _processRunner;
    private readonly UserOverrideStore? _userOverrides;

    public CleaningOrchestrator(
        HardBlocklistGuard blocklist,
        SafeFileCleaner? safeFileCleaner = null,
        RecycleBinOp? recycleBinOp = null,
        ServiceGuardedCleaner? serviceGuardedCleaner = null,
        IProcessRunner? processRunner = null,
        UserOverrideStore? userOverrides = null)
    {
        ArgumentNullException.ThrowIfNull(blocklist);
        _safeFileCleaner = safeFileCleaner ?? new SafeFileCleaner(blocklist);
        _recycleBinOp = recycleBinOp ?? new RecycleBinOp(blocklist);
        _serviceGuardedCleaner = serviceGuardedCleaner ?? new ServiceGuardedCleaner(_safeFileCleaner);
        _processRunner = processRunner ?? new SystemProcessRunner();
        _userOverrides = userOverrides;
    }

    public async Task<ExecutionSummary> ExecuteAsync(
        IEnumerable<ClassificationResult> selectedItems,
        bool isDryRun,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(selectedItems);

        var items = selectedItems.ToList();
        var results = new List<ExecutionItemResult>(items.Count);
        var serviceGuardedItems = new List<ClassificationResult>();
        var officialCliOutput = new StringBuilder();

        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();

            if (item.Zone == SafetyZone.Protected || item.Method == ExecutionMethod.None)
            {
                results.Add(new ExecutionItemResult(
                    item.Path,
                    Succeeded: false,
                    Skipped: true,
                    BytesFreed: 0,
                    Message: "Ditolak karena item berada di zona Terlindungi (Protected) atau tidak memiliki metode pembersihan."));
                continue;
            }

            if (_userOverrides != null &&
                _userOverrides.TryMatch(item.Path, out var overrideZone, out _) &&
                overrideZone == SafetyZone.Protected)
            {
                results.Add(new ExecutionItemResult(
                    item.Path,
                    Succeeded: false,
                    Skipped: true,
                    BytesFreed: 0,
                    Message: "Ditolak karena item ditandai Dilindungi (Jangan Hapus) oleh pengguna."));
                continue;
            }

            switch (item.Method)
            {
                case ExecutionMethod.SafeDirectDelete:
                    progress?.Report($"Menghapus aman: {item.Path}");
                    results.Add(await Task.Run(
                        () => _safeFileCleaner.Delete(item.Path, isDryRun, item.PreserveRootDirectory, ct),
                        ct).ConfigureAwait(false));
                    break;

                case ExecutionMethod.RecycleBin:
                    progress?.Report($"Memindahkan ke Recycle Bin: {item.Path}");
                    results.Add(await Task.Run(
                        () => _recycleBinOp.MoveToRecycleBin(item.Path, isDryRun, item.PreserveRootDirectory),
                        ct).ConfigureAwait(false));
                    break;

                case ExecutionMethod.ServiceGuardedDelete:
                    serviceGuardedItems.Add(item);
                    break;

                case ExecutionMethod.OfficialCli:
                    var cliResult = await ExecuteOfficialCliRuleAsync(item, isDryRun, progress, officialCliOutput, ct).ConfigureAwait(false);
                    results.Add(cliResult);
                    break;

                default:
                    results.Add(new ExecutionItemResult(
                        item.Path,
                        Succeeded: false,
                        Skipped: true,
                        BytesFreed: 0,
                        Message: $"Metode eksekusi tidak dikenali: {item.Method}."));
                    break;
            }
        }

        if (serviceGuardedItems.Count > 0)
        {
            try
            {
                var guardedResults = await _serviceGuardedCleaner
                    .CleanAsync(serviceGuardedItems, isDryRun, progress, ct)
                    .ConfigureAwait(false);
                results.AddRange(guardedResults);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                string reason = $"Pembersihan dengan penjaga layanan gagal ({ex.Message}); item dilewati.";
                progress?.Report(reason);
                foreach (var guardedItem in serviceGuardedItems)
                {
                    results.Add(new ExecutionItemResult(
                        guardedItem.Path,
                        Succeeded: false,
                        Skipped: true,
                        BytesFreed: 0,
                        Message: reason));
                }
            }
        }

        long totalBytesFreed = results.Where(r => r.Succeeded).Sum(r => r.BytesFreed);
        string? cliLog = officialCliOutput.Length > 0 ? officialCliOutput.ToString().TrimEnd() : null;

        return new ExecutionSummary(
            TimestampUtc: DateTime.UtcNow,
            IsDryRun: isDryRun,
            TotalBytesFreed: totalBytesFreed,
            Results: results,
            OfficialCliOutput: cliLog);
    }

    private async Task<ExecutionItemResult> ExecuteOfficialCliRuleAsync(
        ClassificationResult item,
        bool isDryRun,
        IProgress<string>? progress,
        StringBuilder cliOutput,
        CancellationToken ct)
    {
        if (string.Equals(item.CategoryId, "recycle_bin", StringComparison.OrdinalIgnoreCase))
        {
            progress?.Report("Mengosongkan Recycle Bin Windows...");
            return await Task.Run(() => _recycleBinOp.EmptyRecycleBin(isDryRun), ct).ConfigureAwait(false);
        }

        if (string.Equals(item.CategoryId, "delivery_optimization", StringComparison.OrdinalIgnoreCase))
        {
            const string psArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Delete-DeliveryOptimizationCache -Force -ErrorAction Stop\"";

            if (isDryRun)
            {
                return new ExecutionItemResult(
                    "Delivery Optimization",
                    Succeeded: true,
                    Skipped: false,
                    BytesFreed: 0,
                    Message: "[Simulasi] Akan menjalankan PowerShell Delete-DeliveryOptimizationCache -Force -ErrorAction Stop.");
            }

            progress?.Report("Membersihkan cache Delivery Optimization melalui PowerShell...");
            var (exitCode, stdOut, stdErr) = await _processRunner
                .RunAsync("powershell.exe", psArgs, line => progress?.Report(line), ct)
                .ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(stdOut))
            {
                cliOutput.AppendLine(stdOut.TrimEnd());
            }

            if (!string.IsNullOrWhiteSpace(stdErr))
            {
                cliOutput.AppendLine(stdErr.TrimEnd());
            }

            return exitCode == 0
                ? new ExecutionItemResult("Delivery Optimization", true, false, 0, "Cache Delivery Optimization berhasil dibersihkan.")
                : new ExecutionItemResult("Delivery Optimization", false, false, 0, $"Perintah Delete-DeliveryOptimizationCache gagal (kode {exitCode}).");
        }

        return new ExecutionItemResult(
            string.IsNullOrWhiteSpace(item.Path) ? item.CategoryId : item.Path,
            Succeeded: false,
            Skipped: true,
            BytesFreed: 0,
            Message: $"Perintah resmi untuk kategori '{item.CategoryId}' tidak dikenali.");
    }
}
