using System.ServiceProcess;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.Core.Execution;

/// <summary>
/// Minimal abstraction over Windows ServiceController to allow deterministic testing
/// of service stop/restart guarantees without touching live system services.
/// </summary>
public interface IServiceControllerAdapter
{
    bool Exists(string serviceName);
    ServiceControllerStatus GetStatus(string serviceName);
    void Stop(string serviceName, TimeSpan timeout);
    void Start(string serviceName, TimeSpan timeout);
}

public sealed class WindowsServiceControllerAdapter : IServiceControllerAdapter
{
    public bool Exists(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            _ = sc.Status;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public ServiceControllerStatus GetStatus(string serviceName)
    {
        using var sc = new ServiceController(serviceName);
        return sc.Status;
    }

    public void Stop(string serviceName, TimeSpan timeout)
    {
        using var sc = new ServiceController(serviceName);
        if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
        {
            sc.Stop();
        }

        sc.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
    }

    public void Start(string serviceName, TimeSpan timeout)
    {
        using var sc = new ServiceController(serviceName);
        if (sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
        {
            sc.Start();
        }

        sc.WaitForStatus(ServiceControllerStatus.Running, timeout);
    }
}

/// <summary>
/// Stops Windows Update services (bits, wuauserv) before cleaning guarded caches
/// and guarantees restarting every stopped service inside a finally block.
/// </summary>
public sealed class ServiceGuardedCleaner
{
    public static readonly IReadOnlyList<string> DefaultServiceNames = new[] { "bits", "wuauserv" };

    private readonly SafeFileCleaner _safeFileCleaner;
    private readonly IServiceControllerAdapter _serviceAdapter;
    private readonly IReadOnlyList<string> _serviceNames;
    private readonly TimeSpan _serviceTimeout;
    private readonly Func<ClassificationResult, bool, ExecutionItemResult>? _deleteAction;

    public ServiceGuardedCleaner(
        SafeFileCleaner safeFileCleaner,
        IServiceControllerAdapter? serviceAdapter = null,
        IReadOnlyList<string>? serviceNames = null,
        TimeSpan? serviceTimeout = null,
        Func<ClassificationResult, bool, ExecutionItemResult>? deleteAction = null)
    {
        _safeFileCleaner = safeFileCleaner ?? throw new ArgumentNullException(nameof(safeFileCleaner));
        _serviceAdapter = serviceAdapter ?? new WindowsServiceControllerAdapter();
        _serviceNames = serviceNames is { Count: > 0 } ? serviceNames : DefaultServiceNames;
        _serviceTimeout = serviceTimeout ?? TimeSpan.FromSeconds(30);
        _deleteAction = deleteAction;
    }

    public Task<IReadOnlyList<ExecutionItemResult>> CleanAsync(
        IEnumerable<ClassificationResult> items,
        bool isDryRun,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        return Task.Run(() => CleanInternal(items.ToList(), isDryRun, progress, ct), ct);
    }

    private IReadOnlyList<ExecutionItemResult> CleanInternal(
        List<ClassificationResult> items,
        bool isDryRun,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        var results = new List<ExecutionItemResult>(items.Count);
        var eligibleItems = new List<ClassificationResult>();

        // Re-verify HardBlocklistGuard and ReparseGuard before touching services or disk.
        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();

            if (item.Zone == SafetyZone.Protected)
            {
                results.Add(new ExecutionItemResult(item.Path, false, true, 0, "Ditolak karena berada di zona Terlindungi (Protected)."));
                continue;
            }

            if (!_safeFileCleaner.TryPreflightCheck(item.Path, out _, out string rejectReason))
            {
                results.Add(new ExecutionItemResult(item.Path, false, true, 0, rejectReason));
                continue;
            }

            eligibleItems.Add(item);
        }

        if (eligibleItems.Count == 0)
        {
            return results;
        }

        if (isDryRun)
        {
            foreach (var item in eligibleItems)
            {
                ct.ThrowIfCancellationRequested();
                results.Add(ExecuteDelete(item, isDryRun: true, ct));
            }

            return results;
        }

        var stoppedServices = new List<string>();
        try
        {
            try
            {
                foreach (string serviceName in _serviceNames)
                {
                    ct.ThrowIfCancellationRequested();

                    if (!_serviceAdapter.Exists(serviceName))
                    {
                        continue;
                    }

                    var status = _serviceAdapter.GetStatus(serviceName);
                    if (status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending)
                    {
                        progress?.Report($"Menghentikan sementara layanan {serviceName}...");
                        // Record before Stop so finally still restarts it if WaitForStatus times out.
                        stoppedServices.Add(serviceName);
                        _serviceAdapter.Stop(serviceName, _serviceTimeout);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                string reason = $"Gagal menghentikan layanan Windows Update ({ex.Message}); pembersihan dilewati.";
                progress?.Report(reason);
                foreach (var item in eligibleItems)
                {
                    results.Add(new ExecutionItemResult(item.Path, Succeeded: false, Skipped: true, BytesFreed: 0, Message: reason));
                }

                return results;
            }

            foreach (var item in eligibleItems)
            {
                ct.ThrowIfCancellationRequested();
                progress?.Report($"Membersihkan (dengan penjaga layanan): {item.Path}");
                results.Add(ExecuteDelete(item, isDryRun: false, ct));
            }
        }
        finally
        {
            // Always restart stopped services in reverse order, even on exception or cancellation.
            for (int i = stoppedServices.Count - 1; i >= 0; i--)
            {
                string serviceName = stoppedServices[i];
                try
                {
                    progress?.Report($"Memulai ulang layanan {serviceName}...");
                    _serviceAdapter.Start(serviceName, _serviceTimeout);
                }
                catch (Exception ex)
                {
                    progress?.Report($"Peringatan: gagal memulai ulang layanan {serviceName}: {ex.Message}");
                }
            }
        }

        return results;
    }

    private ExecutionItemResult ExecuteDelete(ClassificationResult item, bool isDryRun, CancellationToken ct) =>
        _deleteAction != null
            ? _deleteAction(item, isDryRun)
            : _safeFileCleaner.Delete(item.Path, isDryRun, item.PreserveRootDirectory, ct);
}
