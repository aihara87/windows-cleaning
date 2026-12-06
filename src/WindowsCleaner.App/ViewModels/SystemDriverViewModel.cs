using System.Collections.ObjectModel;
using System.Text;
using WindowsCleaner.App.Helpers;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.App.ViewModels;

public sealed class DriverPackageItemViewModel : ObservableObject
{
    private readonly Action _selectionChanged;
    private bool _isSelected;

    public DriverPackageItemViewModel(DriverPackageInfo info, Action selectionChanged)
    {
        Info = info ?? throw new ArgumentNullException(nameof(info));
        _selectionChanged = selectionChanged ?? throw new ArgumentNullException(nameof(selectionChanged));
    }

    public DriverPackageInfo Info { get; }
    public string PublishedName => Info.PublishedName;
    public string OriginalName => Info.OriginalName;
    public string Provider => Info.Provider;
    public string Version => Info.Version;
    public string Date => Info.Date;
    public string CommandPreview => $"pnputil.exe /delete-driver {PublishedName}";

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (SetProperty(ref _isSelected, value))
            {
                _selectionChanged();
            }
        }
    }
}

public sealed class EventLogItemViewModel : ObservableObject
{
    private readonly Action _selectionChanged;
    private bool _isSelected;

    public EventLogItemViewModel(EventLogChannelInfo info, Action selectionChanged)
    {
        Info = info ?? throw new ArgumentNullException(nameof(info));
        _selectionChanged = selectionChanged ?? throw new ArgumentNullException(nameof(selectionChanged));
    }

    public EventLogChannelInfo Info { get; }
    public string ChannelName => Info.ChannelName;
    public long FileSizeBytes => Info.FileSizeBytes;
    public string SizeText => ByteSizeFormatter.Format(Info.FileSizeBytes);
    public string CommandPreview => $"wevtutil.exe cl \"{ChannelName}\"";

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (SetProperty(ref _isSelected, value))
            {
                _selectionChanged();
            }
        }
    }
}

public sealed class SystemDriverViewModel : ObservableObject, IDisposable
{
    private enum PendingSystemAction
    {
        None,
        DeleteDrivers,
        CleanWinSxS,
        ClearEventLogs
    }

    private readonly IElevationService _elevationService;
    private readonly PnpUtilDriverCleaner _driverCleaner;
    private readonly DismWinSxSCleaner _dismCleaner;
    private readonly WevtUtilCleaner _wevtCleaner;
    private readonly JsonAuditLogger _auditLogger;
    private readonly Action<ExecutionSummary, string?>? _afterActionCallback;

    private CancellationTokenSource? _operationCts;
    private PendingSystemAction _pendingAction = PendingSystemAction.None;
    private bool _hasAnalyzed;
    private bool _isBusy;
    private string _busyMessage = string.Empty;
    private string _errorMessage = string.Empty;
    private string _winSxSActualSize = "Belum dianalisis";
    private string _winSxSRecommendationText = "Jalankan analisis untuk memeriksa WinSxS.";
    private string _winSxSRawSummary = string.Empty;
    private bool _includeResetBase;
    private string _executionOutputLog = string.Empty;
    private bool _isConfirmDialogOpen;
    private string _confirmDialogTitle = string.Empty;
    private string _confirmDialogBody = string.Empty;
    private string _confirmDialogCommandPreview = string.Empty;

    public SystemDriverViewModel(
        IElevationService elevationService,
        PnpUtilDriverCleaner driverCleaner,
        DismWinSxSCleaner dismCleaner,
        WevtUtilCleaner wevtCleaner,
        JsonAuditLogger auditLogger,
        Action<ExecutionSummary, string?>? afterActionCallback = null)
    {
        _elevationService = elevationService ?? throw new ArgumentNullException(nameof(elevationService));
        _driverCleaner = driverCleaner ?? throw new ArgumentNullException(nameof(driverCleaner));
        _dismCleaner = dismCleaner ?? throw new ArgumentNullException(nameof(dismCleaner));
        _wevtCleaner = wevtCleaner ?? throw new ArgumentNullException(nameof(wevtCleaner));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _afterActionCallback = afterActionCallback;

        SupersededDrivers = new ObservableCollection<DriverPackageItemViewModel>();
        EventLogs = new ObservableCollection<EventLogItemViewModel>();

        AnalyzeCommand = new AsyncRelayCommand(AnalyzeAllAsync, () => !IsBusy);
        CancelOperationCommand = new RelayCommand(CancelOperation, () => IsBusy);
        ElevateAdminCommand = new RelayCommand(ExecuteElevateAdmin, () => !IsElevated);

        SimulateDriversCommand = new AsyncRelayCommand(() => RunDriversAsync(dryRun: true), CanRunDriverAction);
        DeleteDriversCommand = new RelayCommand(PromptDeleteDrivers, () => IsElevated && CanRunDriverAction());

        SimulateWinSxSCommand = new AsyncRelayCommand(() => RunWinSxSAsync(dryRun: true), () => !IsBusy);
        CleanWinSxSCommand = new RelayCommand(PromptCleanWinSxS, () => IsElevated && !IsBusy);

        SimulateEventLogsCommand = new AsyncRelayCommand(() => RunEventLogsAsync(dryRun: true), CanRunEventLogAction);
        ClearEventLogsCommand = new RelayCommand(PromptClearEventLogs, () => IsElevated && CanRunEventLogAction());

        ConfirmActionCommand = new AsyncRelayCommand(ExecuteConfirmedActionAsync, () => !IsBusy);
        CancelDialogCommand = new RelayCommand(CloseConfirmDialog);
    }

    public ObservableCollection<DriverPackageItemViewModel> SupersededDrivers { get; }
    public ObservableCollection<EventLogItemViewModel> EventLogs { get; }

    public AsyncRelayCommand AnalyzeCommand { get; }
    public RelayCommand CancelOperationCommand { get; }
    public RelayCommand ElevateAdminCommand { get; }
    public AsyncRelayCommand SimulateDriversCommand { get; }
    public RelayCommand DeleteDriversCommand { get; }
    public AsyncRelayCommand SimulateWinSxSCommand { get; }
    public RelayCommand CleanWinSxSCommand { get; }
    public AsyncRelayCommand SimulateEventLogsCommand { get; }
    public RelayCommand ClearEventLogsCommand { get; }
    public AsyncRelayCommand ConfirmActionCommand { get; }
    public RelayCommand CancelDialogCommand { get; }

    public bool IsElevated => _elevationService.IsElevated;
    public bool ShowAdminBanner => !IsElevated;

    public bool HasAnalyzed
    {
        get => _hasAnalyzed;
        private set
        {
            if (SetProperty(ref _hasAnalyzed, value))
            {
                OnPropertyChanged(nameof(IsEmptyState));
                OnPropertyChanged(nameof(ShowAnalysisContent));
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(IsEmptyState));
                OnPropertyChanged(nameof(ShowAnalysisContent));
                RefreshCommandStates();
            }
        }
    }

    public bool IsEmptyState => !HasAnalyzed && !IsBusy && !HasError;
    public bool ShowAnalysisContent => HasAnalyzed && !IsBusy;

    public string BusyMessage
    {
        get => _busyMessage;
        private set => SetProperty(ref _busyMessage, value);
    }

    public string ErrorMessage
    {
        get => _errorMessage;
        private set
        {
            if (SetProperty(ref _errorMessage, value))
            {
                OnPropertyChanged(nameof(HasError));
                OnPropertyChanged(nameof(IsEmptyState));
            }
        }
    }

    public bool HasError => !string.IsNullOrWhiteSpace(_errorMessage);

    public bool HasSupersededDrivers => SupersededDrivers.Count > 0;
    public bool HasEventLogs => EventLogs.Count > 0;

    public string DriverCommandPreview
    {
        get
        {
            var first = SupersededDrivers.FirstOrDefault(d => d.IsSelected) ?? SupersededDrivers.FirstOrDefault();
            return first != null
                ? first.CommandPreview
                : "pnputil.exe /delete-driver <oemXX.inf> (tanpa /force)";
        }
    }

    public string WinSxSActualSize
    {
        get => _winSxSActualSize;
        private set => SetProperty(ref _winSxSActualSize, value);
    }

    public string WinSxSRecommendationText
    {
        get => _winSxSRecommendationText;
        private set => SetProperty(ref _winSxSRecommendationText, value);
    }

    public string WinSxSRawSummary
    {
        get => _winSxSRawSummary;
        private set => SetProperty(ref _winSxSRawSummary, value);
    }

    public bool IncludeResetBase
    {
        get => _includeResetBase;
        set
        {
            if (SetProperty(ref _includeResetBase, value))
            {
                OnPropertyChanged(nameof(DismCommandPreview));
            }
        }
    }

    public string DismCommandPreview => IncludeResetBase
        ? "dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase"
        : "dism.exe /Online /Cleanup-Image /StartComponentCleanup";

    public string EventLogCommandPreview
    {
        get
        {
            var first = EventLogs.FirstOrDefault(l => l.IsSelected) ?? EventLogs.FirstOrDefault();
            return first != null
                ? first.CommandPreview
                : "wevtutil.exe cl \"<Channel>\" (Security selalu dikecualikan)";
        }
    }

    public string ExecutionOutputLog
    {
        get => _executionOutputLog;
        private set
        {
            if (SetProperty(ref _executionOutputLog, value))
            {
                OnPropertyChanged(nameof(HasExecutionOutputLog));
            }
        }
    }

    public bool HasExecutionOutputLog => !string.IsNullOrWhiteSpace(_executionOutputLog);

    public bool IsConfirmDialogOpen
    {
        get => _isConfirmDialogOpen;
        private set => SetProperty(ref _isConfirmDialogOpen, value);
    }

    public string ConfirmDialogTitle
    {
        get => _confirmDialogTitle;
        private set => SetProperty(ref _confirmDialogTitle, value);
    }

    public string ConfirmDialogBody
    {
        get => _confirmDialogBody;
        private set => SetProperty(ref _confirmDialogBody, value);
    }

    public string ConfirmDialogCommandPreview
    {
        get => _confirmDialogCommandPreview;
        private set => SetProperty(ref _confirmDialogCommandPreview, value);
    }

    public bool HandleEscape()
    {
        if (IsConfirmDialogOpen)
        {
            CloseConfirmDialog();
            return true;
        }

        return false;
    }

    public async Task AnalyzeAllAsync()
    {
        ErrorMessage = string.Empty;
        IsBusy = true;
        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        var ct = _operationCts.Token;

        try
        {
            BusyMessage = "Memeriksa DriverStore duplikat via pnputil.exe dan WMI...";
            var drivers = await _driverCleaner.GetSupersededDriversAsync(ct);

            SupersededDrivers.Clear();
            foreach (var d in drivers)
            {
                SupersededDrivers.Add(new DriverPackageItemViewModel(d, OnSelectionChanged));
            }

            OnPropertyChanged(nameof(HasSupersededDrivers));
            OnPropertyChanged(nameof(DriverCommandPreview));

            if (IsElevated)
            {
                BusyMessage = "Menganalisis WinSxS Component Store via dism.exe...";
                var winSxS = await _dismCleaner.AnalyzeAsync(ct);
                WinSxSActualSize = winSxS.ActualSize;
                WinSxSRecommendationText = winSxS.CleanupRecommended
                    ? "Pembersihan komponen WinSxS direkomendasikan oleh Windows."
                    : "Pembersihan WinSxS tidak diwajibkan saat ini.";
                WinSxSRawSummary = winSxS.RawSummary;
            }
            else
            {
                WinSxSActualSize = "Perlu hak Administrator";
                WinSxSRecommendationText = "Analisis DISM memerlukan hak Administrator. Mulai ulang sebagai Administrator untuk membaca ukuran WinSxS.";
                WinSxSRawSummary = string.Empty;
            }

            BusyMessage = "Memeriksa ukuran Windows Event Logs >= 1 MB (mengecualikan Security)...";
            var logs = await _wevtCleaner.GetLargeNonSecurityLogsAsync(WevtUtilCleaner.DefaultMinBytes, ct);

            EventLogs.Clear();
            foreach (var log in logs)
            {
                EventLogs.Add(new EventLogItemViewModel(log, OnSelectionChanged));
            }

            OnPropertyChanged(nameof(HasEventLogs));
            OnPropertyChanged(nameof(EventLogCommandPreview));

            HasAnalyzed = true;
        }
        catch (OperationCanceledException)
        {
            ErrorMessage = "Analisis Sistem dan Driver dibatalkan oleh pengguna.";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Analisis Sistem dan Driver gagal: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            BusyMessage = string.Empty;
            RefreshCommandStates();
        }
    }

    private bool CanRunDriverAction() => !IsBusy && SupersededDrivers.Any(d => d.IsSelected);

    private bool CanRunEventLogAction() => !IsBusy && EventLogs.Any(l => l.IsSelected);

    private void PromptDeleteDrivers()
    {
        var selected = SupersededDrivers.Where(d => d.IsSelected).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        _pendingAction = PendingSystemAction.DeleteDrivers;
        ConfirmDialogTitle = "Konfirmasi Hapus Paket Driver Lama";
        ConfirmDialogBody =
            $"Anda akan menghapus {selected.Count} paket driver lama yang sudah digantikan versi aktif lebih baru. Perintah dijalankan tanpa /force sehingga Windows akan menolak penghapusan jika driver ternyata masih dipakai.";
        ConfirmDialogCommandPreview = string.Join(Environment.NewLine, selected.Select(d => d.CommandPreview));
        IsConfirmDialogOpen = true;
    }

    private void PromptCleanWinSxS()
    {
        _pendingAction = PendingSystemAction.CleanWinSxS;
        ConfirmDialogTitle = "Konfirmasi Pembersihan WinSxS";
        ConfirmDialogBody = IncludeResetBase
            ? "Pembersihan WinSxS dengan /ResetBase akan menghapus kemampuan mencopot (uninstall) pembaruan Windows yang sudah terpasang. Proses dapat memakan waktu beberapa menit."
            : "Pembersihan WinSxS standar (StartComponentCleanup) akan membersihkan versi komponen lama secara aman. Proses dapat memakan waktu beberapa menit.";
        ConfirmDialogCommandPreview = DismCommandPreview;
        IsConfirmDialogOpen = true;
    }

    private void PromptClearEventLogs()
    {
        var selected = EventLogs.Where(l => l.IsSelected).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        _pendingAction = PendingSystemAction.ClearEventLogs;
        ConfirmDialogTitle = "Konfirmasi Pembersihan Event Log";
        ConfirmDialogBody =
            $"Anda akan mengosongkan {selected.Count} channel Event Log non-keamanan. Channel Security selalu dilindungi dan tidak pernah disentuh.";
        ConfirmDialogCommandPreview = string.Join(Environment.NewLine, selected.Select(l => l.CommandPreview));
        IsConfirmDialogOpen = true;
    }

    private async Task ExecuteConfirmedActionAsync()
    {
        var action = _pendingAction;
        CloseConfirmDialog();

        switch (action)
        {
            case PendingSystemAction.DeleteDrivers:
                await RunDriversAsync(dryRun: false);
                break;
            case PendingSystemAction.CleanWinSxS:
                await RunWinSxSAsync(dryRun: false);
                break;
            case PendingSystemAction.ClearEventLogs:
                await RunEventLogsAsync(dryRun: false);
                break;
        }
    }

    private async Task RunDriversAsync(bool dryRun)
    {
        var selected = SupersededDrivers.Where(d => d.IsSelected).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        ErrorMessage = string.Empty;
        IsBusy = true;
        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        var ct = _operationCts.Token;

        var results = new List<ExecutionItemResult>();
        var logBuilder = new StringBuilder();

        try
        {
            foreach (var driver in selected)
            {
                BusyMessage = dryRun
                    ? $"Simulasi hapus driver {driver.PublishedName}..."
                    : $"Menghapus paket driver {driver.PublishedName}...";

                var res = await _driverCleaner.DeleteDriverAsync(driver.PublishedName, dryRun, ct);
                results.Add(res);
                logBuilder.AppendLine($"{res.Path}: {res.Message}");
            }

            ExecutionOutputLog = logBuilder.ToString().TrimEnd();

            if (!dryRun)
            {
                foreach (var succeededName in results.Where(r => r.Succeeded).Select(r => r.Path).ToHashSet(StringComparer.OrdinalIgnoreCase))
                {
                    var match = SupersededDrivers.FirstOrDefault(d => string.Equals(d.PublishedName, succeededName, StringComparison.OrdinalIgnoreCase));
                    if (match != null)
                    {
                        SupersededDrivers.Remove(match);
                    }
                }

                OnPropertyChanged(nameof(HasSupersededDrivers));
                OnPropertyChanged(nameof(DriverCommandPreview));
            }

            await WriteAuditSummaryAsync(dryRun, results, logBuilder.ToString());
        }
        catch (OperationCanceledException)
        {
            ErrorMessage = "Operasi penghapusan driver dibatalkan oleh pengguna.";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Operasi driver gagal: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            BusyMessage = string.Empty;
            RefreshCommandStates();
        }
    }

    private async Task RunWinSxSAsync(bool dryRun)
    {
        ErrorMessage = string.Empty;
        ExecutionOutputLog = string.Empty;
        IsBusy = true;
        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        var ct = _operationCts.Token;

        var logLock = new object();
        var logBuilder = new StringBuilder();
        bool runFinished = false;
        var lineProgress = new Progress<string>(snapshot =>
        {
            if (!runFinished)
            {
                ExecutionOutputLog = snapshot;
            }
        });

        try
        {
            BusyMessage = dryRun
                ? "Menjalankan simulasi perintah DISM..."
                : "Menjalankan DISM WinSxS Component Cleanup...";

            var res = await _dismCleaner.RunCleanupAsync(
                IncludeResetBase,
                dryRun,
                line =>
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        return;
                    }

                    string snapshot;
                    lock (logLock)
                    {
                        logBuilder.AppendLine(line);
                        snapshot = logBuilder.ToString().TrimEnd();
                    }

                    ((IProgress<string>)lineProgress).Report(snapshot);
                },
                ct);

            runFinished = true;
            string finalLog;
            lock (logLock)
            {
                logBuilder.AppendLine(res.Message);
                finalLog = logBuilder.ToString().TrimEnd();
            }

            ExecutionOutputLog = finalLog;
            await WriteAuditSummaryAsync(dryRun, new[] { res }, finalLog);
        }
        catch (OperationCanceledException)
        {
            runFinished = true;
            ErrorMessage = "Operasi DISM dibatalkan oleh pengguna.";
        }
        catch (Exception ex)
        {
            runFinished = true;
            ErrorMessage = $"Operasi DISM gagal: {ex.Message}";
        }
        finally
        {
            runFinished = true;
            IsBusy = false;
            BusyMessage = string.Empty;
            RefreshCommandStates();
        }
    }

    private async Task RunEventLogsAsync(bool dryRun)
    {
        var selected = EventLogs.Where(l => l.IsSelected).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        ErrorMessage = string.Empty;
        IsBusy = true;
        _operationCts?.Dispose();
        _operationCts = new CancellationTokenSource();
        var ct = _operationCts.Token;

        var results = new List<ExecutionItemResult>();
        var logBuilder = new StringBuilder();

        try
        {
            foreach (var log in selected)
            {
                BusyMessage = dryRun
                    ? $"Simulasi pembersihan Event Log {log.ChannelName}..."
                    : $"Membersihkan Event Log {log.ChannelName}...";

                var res = await _wevtCleaner.ClearChannelAsync(log.ChannelName, dryRun, ct);
                results.Add(res);
                logBuilder.AppendLine($"{res.Path}: {res.Message}");
            }

            ExecutionOutputLog = logBuilder.ToString().TrimEnd();

            if (!dryRun)
            {
                foreach (var succeededChannel in results.Where(r => r.Succeeded).Select(r => r.Path).ToHashSet(StringComparer.OrdinalIgnoreCase))
                {
                    var match = EventLogs.FirstOrDefault(l => string.Equals(l.ChannelName, succeededChannel, StringComparison.OrdinalIgnoreCase));
                    if (match != null)
                    {
                        EventLogs.Remove(match);
                    }
                }

                OnPropertyChanged(nameof(HasEventLogs));
                OnPropertyChanged(nameof(EventLogCommandPreview));
            }

            await WriteAuditSummaryAsync(dryRun, results, logBuilder.ToString());
        }
        catch (OperationCanceledException)
        {
            ErrorMessage = "Operasi pembersihan Event Log dibatalkan oleh pengguna.";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Operasi Event Log gagal: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            BusyMessage = string.Empty;
            RefreshCommandStates();
        }
    }

    private async Task WriteAuditSummaryAsync(bool isDryRun, IReadOnlyList<ExecutionItemResult> results, string cliOutput)
    {
        var summary = new ExecutionSummary(
            TimestampUtc: DateTime.UtcNow,
            IsDryRun: isDryRun,
            TotalBytesFreed: results.Where(r => r.Succeeded).Sum(r => r.BytesFreed),
            Results: results,
            OfficialCliOutput: string.IsNullOrWhiteSpace(cliOutput) ? null : cliOutput.TrimEnd());

        string auditPath = await _auditLogger.WriteAsync(summary);
        _afterActionCallback?.Invoke(summary, auditPath);
    }

    public void Dispose()
    {
        _operationCts?.Cancel();
        _operationCts?.Dispose();
        _operationCts = null;
    }

    private void OnSelectionChanged()
    {
        OnPropertyChanged(nameof(DriverCommandPreview));
        OnPropertyChanged(nameof(EventLogCommandPreview));
        RefreshCommandStates();
    }

    private void CancelOperation() => _operationCts?.Cancel();

    private void CloseConfirmDialog()
    {
        _pendingAction = PendingSystemAction.None;
        IsConfirmDialogOpen = false;
    }

    private void ExecuteElevateAdmin()
    {
        if (!_elevationService.TryRestartAsAdministrator(out string? err) && !string.IsNullOrWhiteSpace(err))
        {
            ErrorMessage = err;
        }
    }

    private void RefreshCommandStates()
    {
        AnalyzeCommand.RaiseCanExecuteChanged();
        CancelOperationCommand.RaiseCanExecuteChanged();
        ElevateAdminCommand.RaiseCanExecuteChanged();
        SimulateDriversCommand.RaiseCanExecuteChanged();
        DeleteDriversCommand.RaiseCanExecuteChanged();
        SimulateWinSxSCommand.RaiseCanExecuteChanged();
        CleanWinSxSCommand.RaiseCanExecuteChanged();
        SimulateEventLogsCommand.RaiseCanExecuteChanged();
        ClearEventLogsCommand.RaiseCanExecuteChanged();
        ConfirmActionCommand.RaiseCanExecuteChanged();
    }
}
