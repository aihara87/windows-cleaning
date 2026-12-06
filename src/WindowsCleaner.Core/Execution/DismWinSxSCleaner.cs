using System.Text.RegularExpressions;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.Core.Execution;

public record WinSxSStatus(string ActualSize, bool CleanupRecommended, string RawSummary);

/// <summary>
/// Safe wrapper around dism.exe for analyzing and cleaning the Windows Component Store (WinSxS).
/// Only appends /ResetBase when explicitly opted in by the user.
/// </summary>
public sealed class DismWinSxSCleaner
{
    private const string AnalyzeArgs = "/Online /Cleanup-Image /AnalyzeComponentStore";
    private const string DefaultCleanupArgs = "/Online /Cleanup-Image /StartComponentCleanup";
    private const string ResetBaseCleanupArgs = "/Online /Cleanup-Image /StartComponentCleanup /ResetBase";

    private static readonly Regex ActualSizeRegex = new(
        @"Actual Size of Component Store\s*:\s*(.+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex RecommendedRegex = new(
        @"Component Store Cleanup Recommended\s*:\s*(Yes|No)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private readonly IProcessRunner _processRunner;

    public DismWinSxSCleaner(IProcessRunner? processRunner = null)
    {
        _processRunner = processRunner ?? new SystemProcessRunner();
    }

    public async Task<WinSxSStatus> AnalyzeAsync(CancellationToken ct = default)
    {
        var (exitCode, stdOut, stdErr) = await _processRunner
            .RunAsync("dism.exe", AnalyzeArgs, null, ct)
            .ConfigureAwait(false);

        string raw = string.IsNullOrWhiteSpace(stdOut) ? stdErr.Trim() : stdOut.Trim();

        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
        {
            return new WinSxSStatus("Tidak diketahui", CleanupRecommended: false, RawSummary: raw);
        }

        var sizeMatch = ActualSizeRegex.Match(stdOut);
        var recMatch = RecommendedRegex.Match(stdOut);

        string actualSize = sizeMatch.Success ? sizeMatch.Groups[1].Value.Trim() : "Tidak diketahui";

        // Fail closed: CleanupRecommended is true only when explicitly parsed as "Yes".
        bool cleanupRecommended = recMatch.Success &&
                                  recMatch.Groups[1].Value.Equals("Yes", StringComparison.OrdinalIgnoreCase);

        return new WinSxSStatus(actualSize, cleanupRecommended, raw);
    }

    public async Task<ExecutionItemResult> RunCleanupAsync(
        bool resetBase,
        bool dryRun,
        Action<string>? onLog = null,
        CancellationToken ct = default)
    {
        string args = resetBase ? ResetBaseCleanupArgs : DefaultCleanupArgs;

        if (dryRun)
        {
            string simLine = $"[Simulasi] dism.exe {args}";
            onLog?.Invoke(simLine);
            return new ExecutionItemResult(
                "WinSxS",
                Succeeded: true,
                Skipped: false,
                BytesFreed: 0,
                Message: $"[Simulasi] Akan menjalankan dism.exe {args}.");
        }

        var (exitCode, stdOut, stdErr) = await _processRunner
            .RunAsync("dism.exe", args, onLog, ct)
            .ConfigureAwait(false);

        if (exitCode == 0)
        {
            string msg = resetBase
                ? "Pembersihan WinSxS selesai (dengan /ResetBase)."
                : "Pembersihan WinSxS selesai (StartComponentCleanup).";
            return new ExecutionItemResult("WinSxS", Succeeded: true, Skipped: false, BytesFreed: 0, Message: msg);
        }

        string detail = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
        return new ExecutionItemResult(
            "WinSxS",
            Succeeded: false,
            Skipped: false,
            BytesFreed: 0,
            Message: string.IsNullOrWhiteSpace(detail)
                ? $"DISM gagal dengan kode {exitCode}."
                : $"DISM gagal dengan kode {exitCode}: {detail}");
    }
}
