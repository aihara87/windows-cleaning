using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Helpers;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.App.ViewModels;

public enum NavPage
{
    Ringkasan,
    Pembersihan,
    SistemDriver,
    DeteksiAi,
    Dilindungi,
    RiwayatLog,
    Pengaturan
}

public sealed class NavigationItem : ObservableObject
{
    private string _title;
    private string _tooltip;
    private bool _isSelected;
    private string _badgeText = string.Empty;

    public NavigationItem(NavPage page, string title, string tooltip, string iconData)
    {
        Page = page;
        _title = title;
        _tooltip = tooltip;
        IconData = iconData;
    }

    public NavPage Page { get; }
    public string IconData { get; }

    public string Title
    {
        get => _title;
        set => SetProperty(ref _title, value);
    }

    public string Tooltip
    {
        get => _tooltip;
        set => SetProperty(ref _tooltip, value);
    }

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }

    public string BadgeText
    {
        get => _badgeText;
        set
        {
            if (SetProperty(ref _badgeText, value))
            {
                OnPropertyChanged(nameof(HasBadge));
            }
        }
    }

    public bool HasBadge => !string.IsNullOrWhiteSpace(_badgeText);
}

public sealed record AiScanEntry(FolderCandidate Candidate, ClassificationResult Classification);

public sealed class MainViewModel : ObservableObject, IDisposable
{
    private const long MinGrayZoneFolderBytes = 1L * 1024L * 1024L;

    private readonly Func<IReadOnlyList<string>> _grayZoneRootsProvider;
    private readonly Func<IReadOnlyList<string>>? _additionalDriveRootsProvider;
    private readonly LocalizationService _localization;
    private CancellationTokenSource? _scanCts;
    private bool _isSidebarCollapsed;
    private bool _isScanning;
    private string _currentScanPath = string.Empty;
    private int _filesScanned;
    private long _bytesScanned;
    private string _statusMessage = "Siap memindai drive sistem.";
    private NavPage _selectedPage = NavPage.Ringkasan;
    private object _currentViewModel;

    public MainViewModel(
        IElevationService elevationService,
        ThemeService themeService,
        AppSettingsStore settingsStore,
        HardBlocklistGuard blocklist,
        UserOverrideStore userOverrides,
        KnownRuleEngine knownRules,
        OnnxFolderClassifier onnxClassifier,
        HybridClassifier hybridClassifier,
        ParallelFileScanner scanner,
        NtfsHardlinkTracker hardlinkTracker,
        ProcessDetector processDetector,
        CleaningOrchestrator orchestrator,
        PnpUtilDriverCleaner driverCleaner,
        DismWinSxSCleaner dismCleaner,
        WevtUtilCleaner wevtCleaner,
        JsonAuditLogger auditLogger,
        Func<IReadOnlyList<string>>? grayZoneRootsProvider = null,
        Func<IReadOnlyList<string>>? additionalDriveRootsProvider = null,
        LocalizationService? localizationService = null)
    {
        ElevationService = elevationService ?? throw new ArgumentNullException(nameof(elevationService));
        ThemeService = themeService ?? throw new ArgumentNullException(nameof(themeService));
        SettingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        Blocklist = blocklist ?? throw new ArgumentNullException(nameof(blocklist));
        UserOverrides = userOverrides ?? throw new ArgumentNullException(nameof(userOverrides));
        KnownRules = knownRules ?? throw new ArgumentNullException(nameof(knownRules));
        OnnxClassifier = onnxClassifier ?? throw new ArgumentNullException(nameof(onnxClassifier));
        HybridClassifier = hybridClassifier ?? throw new ArgumentNullException(nameof(hybridClassifier));
        Scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        HardlinkTracker = hardlinkTracker ?? throw new ArgumentNullException(nameof(hardlinkTracker));
        ProcessDetector = processDetector ?? throw new ArgumentNullException(nameof(processDetector));
        Orchestrator = orchestrator ?? throw new ArgumentNullException(nameof(orchestrator));
        DriverCleaner = driverCleaner ?? throw new ArgumentNullException(nameof(driverCleaner));
        DismCleaner = dismCleaner ?? throw new ArgumentNullException(nameof(dismCleaner));
        WevtCleaner = wevtCleaner ?? throw new ArgumentNullException(nameof(wevtCleaner));
        AuditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _grayZoneRootsProvider = grayZoneRootsProvider ?? GetSafeGrayZoneRoots;
        _additionalDriveRootsProvider = additionalDriveRootsProvider;
        _localization = localizationService ?? LocalizationService.Current;
        _statusMessage = _localization.Get("Str_Main_ReadyStatus", "Siap memindai drive sistem.");

        Settings = SettingsStore.Load();
        LatestAiResults = Array.Empty<AiScanEntry>();

        OverviewViewModel = new OverviewViewModel(
            ElevationService,
            StartScanFromCommand,
            CancelScan,
            () => NavigateTo(NavPage.Pembersihan),
            _localization);

        CleaningViewModel = new CleaningViewModel(
            ElevationService,
            Orchestrator,
            AuditLogger,
            StartScanFromCommand,
            CancelScan,
            OnAfterCleaningExecuted);

        SystemDriverViewModel = new SystemDriverViewModel(
            ElevationService,
            DriverCleaner,
            DismCleaner,
            WevtCleaner,
            AuditLogger,
            OnAfterSystemActionExecuted);

        CleaningViewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(CleaningViewModel.IsAnyDialogOpen))
            {
                OnPropertyChanged(nameof(IsAnyModalOpen));
            }
        };

        SystemDriverViewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(SystemDriverViewModel.IsConfirmDialogOpen))
            {
                OnPropertyChanged(nameof(IsAnyModalOpen));
            }
        };

        ProtectedViewModel = new ProtectedViewModel(
            Blocklist,
            UserOverrides,
            OnProtectedOverrideRemoved);

        AiDetectionViewModel = new AiDetectionViewModel(
            OnnxClassifier,
            UserOverrides,
            StartScanFromCommand,
            CancelScan,
            OnAiReviewCountChanged,
            OnAiOverrideSaved);

        AuditLogViewModel = new AuditLogViewModel(
            AuditLogger,
            openCleaningAction: () => NavigateTo(NavPage.Pembersihan));

        SettingsViewModel = new SettingsViewModel(
            ThemeService,
            SettingsStore,
            OnnxClassifier,
            onSettingsChanged: OnSettingsChanged,
            localizationService: _localization);

        OverviewViewModel.UpdateStaticMetadata(ProtectedViewModel.TotalProtectedCount, OnnxClassifier.StatusMessage);

        NavigationItems = new ObservableCollection<NavigationItem>
        {
            new(NavPage.Ringkasan, _localization.Get("Str_Nav_Overview", "Ringkasan"), _localization.Get("Str_NavTooltip_Overview"), "M3,11 L10,4 L17,11 L17,18 L12,18 L12,13 L8,13 L8,18 L3,18 Z"),
            new(NavPage.Pembersihan, _localization.Get("Str_Nav_Cleaning", "Pembersihan"), _localization.Get("Str_NavTooltip_Cleaning"), "M4,15 L16,15 L15,19 L5,19 Z M9,3 L11,3 L11,10 L15,10 L16,13 L4,13 L5,10 L9,10 Z"),
            new(NavPage.SistemDriver, _localization.Get("Str_Nav_SystemDriver", "Sistem & Driver"), _localization.Get("Str_NavTooltip_SystemDriver"), "M3,4 L17,4 L17,14 L3,14 Z M7,17 L13,17 M10,14 L10,17"),
            new(NavPage.DeteksiAi, _localization.Get("Str_Nav_AiDetection", "Deteksi AI"), _localization.Get("Str_NavTooltip_AiDetection"), "M10,2 L17,6 L17,14 L10,18 L3,14 L3,6 Z M10,7 L10,13 M7,10 L13,10"),
            new(NavPage.Dilindungi, _localization.Get("Str_Nav_Protected", "Dilindungi"), _localization.Get("Str_NavTooltip_Protected"), "M10,2 L17,5 L17,10 C17,14.5 14,17.5 10,19 C6,17.5 3,14.5 3,10 L3,5 Z"),
            new(NavPage.RiwayatLog, _localization.Get("Str_Nav_AuditLog", "Riwayat Log"), _localization.Get("Str_NavTooltip_AuditLog"), "M4,3 L14,3 L17,6 L17,18 L4,18 Z M7,9 L14,9 M7,13 L14,13"),
            new(NavPage.Pengaturan, _localization.Get("Str_Nav_Settings", "Pengaturan"), _localization.Get("Str_NavTooltip_Settings"), "M10,6 A4,4 0 1,1 9.99,6 Z M10,2 L10,4 M10,16 L10,18 M2,10 L4,10 M16,10 L18,10")
        };

        _localization.LanguageChanged += OnLanguageChanged;

        SelectNavigationCommand = new RelayCommand(param =>
        {
            if (param is NavPage page)
            {
                NavigateTo(page);
            }
            else if (param is NavigationItem navItem)
            {
                NavigateTo(navItem.Page);
            }
        });

        ToggleSidebarCommand = new RelayCommand(() => IsSidebarCollapsed = !IsSidebarCollapsed);
        StartFullScanCommand = new AsyncRelayCommand(RunFullScanAsync, () => !IsScanning);
        CancelScanCommand = new RelayCommand(CancelScan, () => IsScanning);
        ElevateAdminCommand = new RelayCommand(ExecuteElevateAdmin, () => !IsElevated);

        _currentViewModel = OverviewViewModel;
        UpdateNavigationSelection();
    }

    public IElevationService ElevationService { get; }
    public ThemeService ThemeService { get; }
    public AppSettingsStore SettingsStore { get; }
    public HardBlocklistGuard Blocklist { get; }
    public UserOverrideStore UserOverrides { get; }
    public KnownRuleEngine KnownRules { get; }
    public OnnxFolderClassifier OnnxClassifier { get; }
    public HybridClassifier HybridClassifier { get; }
    public ParallelFileScanner Scanner { get; }
    public NtfsHardlinkTracker HardlinkTracker { get; }
    public ProcessDetector ProcessDetector { get; }
    public CleaningOrchestrator Orchestrator { get; }
    public PnpUtilDriverCleaner DriverCleaner { get; }
    public DismWinSxSCleaner DismCleaner { get; }
    public WevtUtilCleaner WevtCleaner { get; }
    public JsonAuditLogger AuditLogger { get; }

    public AppSettings Settings { get; private set; }
    public IReadOnlyList<AiScanEntry> LatestAiResults { get; private set; }

    public OverviewViewModel OverviewViewModel { get; }
    public CleaningViewModel CleaningViewModel { get; }
    public SystemDriverViewModel SystemDriverViewModel { get; }
    public AiDetectionViewModel AiDetectionViewModel { get; }
    public ProtectedViewModel ProtectedViewModel { get; }
    public AuditLogViewModel AuditLogViewModel { get; }
    public SettingsViewModel SettingsViewModel { get; }

    public ObservableCollection<NavigationItem> NavigationItems { get; }

    public RelayCommand SelectNavigationCommand { get; }
    public RelayCommand ToggleSidebarCommand { get; }
    public AsyncRelayCommand StartFullScanCommand { get; }
    public RelayCommand CancelScanCommand { get; }
    public RelayCommand ElevateAdminCommand { get; }

    public event EventHandler<IReadOnlyList<AiScanEntry>>? AiScanCompleted;
    public event EventHandler<ExecutionSummary>? CleaningExecuted;

    public bool IsElevated => ElevationService.IsElevated;
    public string ElevationStatusText => IsElevated
        ? _localization.Get("Str_Common_ModeAdmin", "Administrator")
        : _localization.Get("Str_Common_ModeStandard", "Mode Standar");
    public bool IsAnyModalOpen => CleaningViewModel.IsAnyDialogOpen || SystemDriverViewModel.IsConfirmDialogOpen;

    public bool IsSidebarCollapsed
    {
        get => _isSidebarCollapsed;
        set
        {
            if (SetProperty(ref _isSidebarCollapsed, value))
            {
                OnPropertyChanged(nameof(SidebarWidth));
                OnPropertyChanged(nameof(ToggleSidebarTooltip));
            }
        }
    }

    public double SidebarWidth => IsSidebarCollapsed ? 64.0 : 224.0;

    public string ToggleSidebarTooltip => IsSidebarCollapsed
        ? _localization.Get("Str_Nav_ExpandSidebar", "Perluas navigasi sidebar")
        : _localization.Get("Str_Nav_CollapseSidebar", "Perkecil navigasi sidebar");

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                StartFullScanCommand.RaiseCanExecuteChanged();
                CancelScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string CurrentScanPath
    {
        get => _currentScanPath;
        private set => SetProperty(ref _currentScanPath, value);
    }

    public int FilesScanned
    {
        get => _filesScanned;
        private set => SetProperty(ref _filesScanned, value);
    }

    public long BytesScanned
    {
        get => _bytesScanned;
        private set => SetProperty(ref _bytesScanned, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public NavPage SelectedPage
    {
        get => _selectedPage;
        private set => SetProperty(ref _selectedPage, value);
    }

    public object CurrentViewModel
    {
        get => _currentViewModel;
        private set => SetProperty(ref _currentViewModel, value);
    }

    public void NavigateTo(NavPage page)
    {
        if (page == NavPage.RiwayatLog)
        {
            AuditLogViewModel.Refresh();
        }
        else if (page == NavPage.Dilindungi)
        {
            ProtectedViewModel.Refresh();
        }

        SelectedPage = page;
        CurrentViewModel = ResolveViewModel(page);
        UpdateNavigationSelection();
    }

    public bool HandleEscape()
    {
        if (CurrentViewModel is CleaningViewModel cleaning && cleaning.HandleEscape())
        {
            return true;
        }

        if (CurrentViewModel is SystemDriverViewModel sys && sys.HandleEscape())
        {
            return true;
        }

        return false;
    }

    public void ReloadSettings()
    {
        Settings = SettingsStore.Load();
        ThemeService.ApplyTheme(Settings.Theme);
        _localization.ApplyLanguage(Settings.Language);
    }

    public async Task RunFullScanAsync()
    {
        if (IsScanning)
        {
            return;
        }

        var additionalDriveRoots = _additionalDriveRootsProvider != null
            ? _additionalDriveRootsProvider()
            : OverviewViewModel.GetSelectedAdditionalDriveRoots();
        bool scanSystemDrive = OverviewViewModel.Drives.Count == 0 || OverviewViewModel.IsSystemDriveSelected;

        if (!scanSystemDrive && additionalDriveRoots.Count == 0)
        {
            string noDriveMsg = _localization.Get("Str_Main_SelectDriveError", "Pilih minimal satu drive di halaman Ringkasan sebelum memulai pemindaian.");
            StatusMessage = noDriveMsg;
            OverviewViewModel.SetError(noDriveMsg);
            return;
        }

        IsScanning = true;
        StatusMessage = _localization.Format("Str_Main_ScanningStatusFmt", OverviewViewModel.SelectedDrivesLabel);
        string startingMsg = _localization.Get("Str_Main_StartingScan", "Memulai pemindaian...");
        OverviewViewModel.SetScanningState(true, startingMsg);
        CleaningViewModel.SetScanningState(true, startingMsg);
        AiDetectionViewModel.SetScanningState(true, startingMsg);

        _scanCts?.Dispose();
        var scanCts = new CancellationTokenSource();
        _scanCts = scanCts;
        var ct = scanCts.Token;

        var progress = new Progress<ScanProgress>(p =>
        {
            if (!IsScanning || !ReferenceEquals(_scanCts, scanCts) || scanCts.IsCancellationRequested)
            {
                return;
            }

            CurrentScanPath = string.IsNullOrWhiteSpace(p.CurrentPath) ? CurrentScanPath : p.CurrentPath;
            FilesScanned = p.FilesScanned;
            BytesScanned = p.BytesScanned;
            OverviewViewModel.SetScanningState(true, CurrentScanPath, p.FilesScanned, p.BytesScanned);
            CleaningViewModel.SetScanningState(true, CurrentScanPath, p.FilesScanned, p.BytesScanned);
            AiDetectionViewModel.SetScanningState(true, CurrentScanPath);
        });

        try
        {
            Settings = SettingsStore.Load();

            IReadOnlyList<CategoryGroup> groups = Array.Empty<CategoryGroup>();
            Dictionary<string, string> processWarnings = new(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, IReadOnlyList<SubfolderBreakdownItem>> subfolderBreakdowns = new(StringComparer.OrdinalIgnoreCase);
            var aiEntries = new List<AiScanEntry>();
            var seenAiPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (scanSystemDrive)
            {
                groups = await KnownRules.EvaluateAsync(
                    Scanner,
                    Blocklist,
                    HardlinkTracker,
                    IsElevated,
                    Settings.TempMinAgeHours,
                    progress,
                    ct);

                processWarnings = await Task.Run(() => BuildRunningProcessWarnings(), ct);
                subfolderBreakdowns = await Task.Run(
                    () => BuildSubfolderBreakdowns(groups, HardlinkTracker, progress, ct),
                    ct);

                var grayRoots = _grayZoneRootsProvider();
                var grayCandidates = await Scanner.ScanGrayZoneFoldersAsync(
                    grayRoots,
                    Blocklist,
                    MinGrayZoneFolderBytes,
                    progress,
                    ct);

                var systemAiEntries = await Task.Run(() =>
                {
                    var list = new List<AiScanEntry>();
                    foreach (var candidate in grayCandidates)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (KnownRules.IsCoveredByKnownRule(candidate.Path))
                        {
                            continue;
                        }

                        var classification = HybridClassifier.ClassifyFolder(candidate);
                        list.Add(new AiScanEntry(candidate, classification));
                    }

                    return list;
                }, ct);

                foreach (var entry in systemAiEntries)
                {
                    if (seenAiPaths.Add(entry.Candidate.Path))
                    {
                        aiEntries.Add(entry);
                    }
                }
            }

            var additionalDriveEntries = new List<AiScanEntry>();
            if (additionalDriveRoots.Count > 0)
            {
                var additionalCandidates = await Scanner.ScanAdditionalDriveCacheFoldersAsync(
                    additionalDriveRoots,
                    Blocklist,
                    MinGrayZoneFolderBytes,
                    progress,
                    ct);

                additionalDriveEntries = await Task.Run(() =>
                {
                    var list = new List<AiScanEntry>();
                    foreach (var candidate in additionalCandidates)
                    {
                        ct.ThrowIfCancellationRequested();
                        var classification = HybridClassifier.ClassifyFolder(candidate);

                        // Fail-safe cap: non-system drive candidates are never auto-promoted to Safe unless explicitly overridden by the user.
                        if (classification.Zone == SafetyZone.Safe &&
                            classification.Source != ClassificationSource.UserOverride)
                        {
                            classification = classification with
                            {
                                Zone = SafetyZone.Confirm,
                                Method = ExecutionMethod.RecycleBin,
                                RequiresAdmin = false,
                                PreserveRootDirectory = true,
                                Reason = $"{classification.Reason} (Drive non-sistem selalu memerlukan persetujuan manual dan Recycle Bin.)"
                            };
                        }

                        list.Add(new AiScanEntry(candidate, classification));
                    }

                    return list;
                }, ct);

                foreach (var entry in additionalDriveEntries)
                {
                    if (seenAiPaths.Add(entry.Candidate.Path))
                    {
                        aiEntries.Add(entry);
                    }
                }
            }

            var allGroups = new List<CategoryGroup>(groups);
            AppendGrayZoneSafeGroups(allGroups, subfolderBreakdowns, aiEntries, IsElevated);
            AppendAdditionalDriveConfirmGroups(allGroups, subfolderBreakdowns, additionalDriveEntries, IsElevated);

            LatestAiResults = aiEntries;
            AiDetectionViewModel.LoadEntries(LatestAiResults);
            AiScanCompleted?.Invoke(this, LatestAiResults);

            CleaningViewModel.LoadScanResults(allGroups, subfolderBreakdowns, processWarnings);
            int pendingAiCount = AiDetectionViewModel.Items.Count;
            OverviewViewModel.UpdateScanSummary(allGroups, pendingAiCount, DateTime.Now);

            UpdateNavigationBadge(NavPage.Pembersihan, ByteSizeFormatter.Format(CleaningViewModel.TotalFoundBytes));
            UpdateNavigationBadge(NavPage.DeteksiAi, pendingAiCount > 0 ? pendingAiCount.ToString() : string.Empty);

            StatusMessage = _localization.Format("Str_Main_ScanDoneFmt", CleaningViewModel.TotalFoundText);
            NavigateTo(NavPage.Pembersihan);
        }
        catch (OperationCanceledException)
        {
            string cancelledMsg = _localization.Get("Str_Main_ScanCancelled", "Pemindaian dibatalkan oleh pengguna.");
            StatusMessage = cancelledMsg;
            OverviewViewModel.SetError(cancelledMsg);
            CleaningViewModel.SetError(cancelledMsg);
            AiDetectionViewModel.SetError(cancelledMsg);
        }
        catch (Exception ex)
        {
            string errMsg = _localization.Format("Str_Main_ScanFailedFmt", ex.Message);
            StatusMessage = errMsg;
            OverviewViewModel.SetError(errMsg);
            CleaningViewModel.SetError(errMsg);
            AiDetectionViewModel.SetError(errMsg);
        }
        finally
        {
            IsScanning = false;
        }
    }

    public void CancelScan()
    {
        _scanCts?.Cancel();
    }

    public void Dispose()
    {
        _localization.LanguageChanged -= OnLanguageChanged;
        _scanCts?.Cancel();
        _scanCts?.Dispose();
        _scanCts = null;
        CleaningViewModel.Dispose();
        SystemDriverViewModel.Dispose();
        OnnxClassifier.Dispose();
    }

    private void OnLanguageChanged(object? sender, string languageCode)
    {
        foreach (var item in NavigationItems)
        {
            (item.Title, item.Tooltip) = item.Page switch
            {
                NavPage.Ringkasan => (_localization.Get("Str_Nav_Overview", "Ringkasan"), _localization.Get("Str_NavTooltip_Overview")),
                NavPage.Pembersihan => (_localization.Get("Str_Nav_Cleaning", "Pembersihan"), _localization.Get("Str_NavTooltip_Cleaning")),
                NavPage.SistemDriver => (_localization.Get("Str_Nav_SystemDriver", "Sistem & Driver"), _localization.Get("Str_NavTooltip_SystemDriver")),
                NavPage.DeteksiAi => (_localization.Get("Str_Nav_AiDetection", "Deteksi AI"), _localization.Get("Str_NavTooltip_AiDetection")),
                NavPage.Dilindungi => (_localization.Get("Str_Nav_Protected", "Dilindungi"), _localization.Get("Str_NavTooltip_Protected")),
                NavPage.RiwayatLog => (_localization.Get("Str_Nav_AuditLog", "Riwayat Log"), _localization.Get("Str_NavTooltip_AuditLog")),
                NavPage.Pengaturan => (_localization.Get("Str_Nav_Settings", "Pengaturan"), _localization.Get("Str_NavTooltip_Settings")),
                _ => (item.Title, item.Tooltip)
            };
        }

        OnPropertyChanged(nameof(ElevationStatusText));
        OnPropertyChanged(nameof(ToggleSidebarTooltip));
        if (!IsScanning &&
            (string.Equals(StatusMessage, "Siap memindai drive sistem.", StringComparison.Ordinal) ||
             string.Equals(StatusMessage, "Ready to scan system drive.", StringComparison.Ordinal)))
        {
            StatusMessage = _localization.Get("Str_Main_ReadyStatus", "Siap memindai drive sistem.");
        }
        CleaningViewModel.RefreshLocalizedLabels();
        AuditLogViewModel.Refresh();
        ProtectedViewModel.Refresh();
    }

    private void StartScanFromCommand()
    {
        if (StartFullScanCommand.CanExecute(null))
        {
            StartFullScanCommand.Execute(null);
        }
    }

    private void OnAfterCleaningExecuted(ExecutionSummary summary, string? auditPath)
    {
        if (!summary.IsDryRun)
        {
            var remainingGroups = CleaningViewModel.GetCurrentCategoryGroups();
            OverviewViewModel.UpdateScanSummary(remainingGroups, AiDetectionViewModel.Items.Count, DateTime.Now);
            UpdateNavigationBadge(NavPage.Pembersihan, ByteSizeFormatter.Format(CleaningViewModel.TotalFoundBytes));
        }
        else
        {
            OverviewViewModel.RefreshDrives();
        }

        AuditLogViewModel.Refresh();
        CleaningExecuted?.Invoke(this, summary);
        StatusMessage = summary.IsDryRun
            ? $"Simulasi selesai. Perkiraan ruang bebas: {ByteSizeFormatter.Format(summary.TotalBytesFreed)}."
            : $"Pembersihan selesai. Ruang dibebaskan: {ByteSizeFormatter.Format(summary.TotalBytesFreed)}.";
    }

    private void OnAfterSystemActionExecuted(ExecutionSummary summary, string? auditPath)
    {
        OverviewViewModel.RefreshDrives();
        AuditLogViewModel.Refresh();
        CleaningExecuted?.Invoke(this, summary);
        StatusMessage = summary.IsDryRun
            ? "Simulasi pembersihan sistem selesai."
            : "Operasi pembersihan sistem selesai.";
    }

    private void OnAiReviewCountChanged(int remainingCount)
    {
        OverviewViewModel.UpdateAiDetectedCount(remainingCount);
        UpdateNavigationBadge(NavPage.DeteksiAi, remainingCount > 0 ? remainingCount.ToString() : string.Empty);
    }

    private void OnAiOverrideSaved()
    {
        if (CleaningViewModel.PruneStaleOverrideItems(UserOverrides))
        {
            SyncCleaningSummaryAfterOverrideChange();
        }

        ProtectedViewModel.Refresh();
        OverviewViewModel.UpdateStaticMetadata(ProtectedViewModel.TotalProtectedCount, OnnxClassifier.StatusMessage);
        if (!string.IsNullOrWhiteSpace(AiDetectionViewModel.FeedbackMessage))
        {
            StatusMessage = AiDetectionViewModel.FeedbackMessage;
        }
    }

    private void OnProtectedOverrideRemoved()
    {
        if (CleaningViewModel.PruneStaleOverrideItems(UserOverrides))
        {
            SyncCleaningSummaryAfterOverrideChange();
        }

        OverviewViewModel.UpdateStaticMetadata(ProtectedViewModel.TotalProtectedCount, OnnxClassifier.StatusMessage);
        if (!string.IsNullOrWhiteSpace(ProtectedViewModel.StatusMessage))
        {
            StatusMessage = ProtectedViewModel.StatusMessage;
        }
    }

    private void SyncCleaningSummaryAfterOverrideChange()
    {
        var remainingGroups = CleaningViewModel.GetCurrentCategoryGroups();
        OverviewViewModel.UpdateScanSummary(remainingGroups, AiDetectionViewModel.Items.Count, DateTime.Now);
        UpdateNavigationBadge(
            NavPage.Pembersihan,
            CleaningViewModel.TotalFoundBytes > 0
                ? ByteSizeFormatter.Format(CleaningViewModel.TotalFoundBytes)
                : string.Empty);
    }

    private void OnSettingsChanged()
    {
        Settings = SettingsStore.Load();
        if (!string.IsNullOrWhiteSpace(SettingsViewModel.StatusMessage))
        {
            StatusMessage = SettingsViewModel.StatusMessage;
        }
    }

    private void ExecuteElevateAdmin()
    {
        if (!ElevationService.TryRestartAsAdministrator(out string? err) && !string.IsNullOrWhiteSpace(err))
        {
            StatusMessage = err;
        }
    }

    private Dictionary<string, string> BuildRunningProcessWarnings()
    {
        var warnings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in KnownRules.Rules)
        {
            if (rule.RelatedProcesses.Count == 0)
            {
                continue;
            }

            var running = ProcessDetector.GetRunningProcesses(rule.RelatedProcesses);
            if (running.Count > 0)
            {
                warnings[rule.Id] =
                    $"Aplikasi terkait sedang berjalan ({string.Join(", ", running)}). Tutup aplikasi tersebut agar seluruh cache dapat dibersihkan.";
            }
        }

        return warnings;
    }

    private static Dictionary<string, IReadOnlyList<SubfolderBreakdownItem>> BuildSubfolderBreakdowns(
        IReadOnlyList<CategoryGroup> groups,
        NtfsHardlinkTracker hardlinkTracker,
        IProgress<ScanProgress>? progress,
        CancellationToken ct)
    {
        const int progressInterval = 64;
        var map = new Dictionary<string, IReadOnlyList<SubfolderBreakdownItem>>(StringComparer.OrdinalIgnoreCase);
        int inspectedCount = 0;
        long inspectedBytes = 0;

        foreach (var group in groups)
        {
            ct.ThrowIfCancellationRequested();
            if (group.Items.Count == 0)
            {
                continue;
            }

            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var folderFileCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var folderUniqueBytes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            var byFileId = new Dictionary<(uint VolumeSerial, ulong FileIndex), (int UniqueLinks, int LinkCount, long LogicalBytes, string FirstFolder)>();

            foreach (var item in group.Items)
            {
                ct.ThrowIfCancellationRequested();
                if (!seenPaths.Add(item.Path))
                {
                    continue;
                }

                string dir = Path.GetDirectoryName(item.Path) ?? item.Path;
                folderFileCounts[dir] = folderFileCounts.GetValueOrDefault(dir) + 1;

                long length = TryGetFileLength(item.Path);
                inspectedCount++;
                inspectedBytes += length;
                if (progress != null && (inspectedCount == 1 || inspectedCount % progressInterval == 0))
                {
                    progress.Report(new ScanProgress($"Menghitung rincian folder: {dir}", inspectedCount, inspectedBytes));
                }

                if (length <= 0)
                {
                    continue;
                }

                if (hardlinkTracker.TryGetIdentity(item.Path, out var identity) &&
                    (identity.VolumeSerial != 0 || identity.FileIndex != 0))
                {
                    var key = (identity.VolumeSerial, identity.FileIndex);
                    if (byFileId.TryGetValue(key, out var existing))
                    {
                        byFileId[key] = (
                            existing.UniqueLinks + 1,
                            Math.Max(existing.LinkCount, identity.LinkCount),
                            Math.Max(existing.LogicalBytes, length),
                            existing.FirstFolder);
                    }
                    else
                    {
                        byFileId[key] = (1, identity.LinkCount, length, dir);
                    }
                }
            }

            // Credit a hardlinked file's logical size once when every NTFS link is inside this category's deletion set.
            foreach (var entry in byFileId.Values)
            {
                if (entry.LinkCount > 0 && entry.UniqueLinks >= entry.LinkCount)
                {
                    folderUniqueBytes[entry.FirstFolder] =
                        folderUniqueBytes.GetValueOrDefault(entry.FirstFolder) + entry.LogicalBytes;
                }
            }

            var ordered = folderFileCounts
                .Select(kv =>
                {
                    long bytes = folderUniqueBytes.GetValueOrDefault(kv.Key);
                    return new SubfolderBreakdownItem(
                        kv.Key,
                        kv.Value,
                        bytes,
                        ByteSizeFormatter.Format(bytes),
                        $"{kv.Value} berkas");
                })
                .OrderByDescending(x => x.UniqueBytes)
                .ThenByDescending(x => x.FileCount)
                .ThenBy(x => x.FolderPath, StringComparer.OrdinalIgnoreCase)
                .Take(50)
                .ToList();

            map[group.CategoryId] = ordered;
        }

        return map;
    }

    private static long TryGetFileLength(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? info.Length : 0;
        }
        catch
        {
            return 0;
        }
    }

    private static void AppendGrayZoneSafeGroups(
        List<CategoryGroup> groups,
        Dictionary<string, IReadOnlyList<SubfolderBreakdownItem>> subfolderBreakdowns,
        IReadOnlyList<AiScanEntry> aiEntries,
        bool isElevated)
    {
        AddFolderSafeGroup(
            groups,
            subfolderBreakdowns,
            aiEntries.Where(e => e.Classification.Source == ClassificationSource.UserOverride && e.Classification.Zone == SafetyZone.Safe).ToList(),
            categoryId: "user_override_safe",
            name: "Folder Aman Pilihan Pengguna",
            riskNote: "Folder yang ditandai Aman Permanen oleh pengguna. Hanya isi folder yang dipindahkan ke Recycle Bin; folder induk tetap dipertahankan.",
            isElevated: isElevated);

        AddFolderSafeGroup(
            groups,
            subfolderBreakdowns,
            aiEntries.Where(e => e.Classification.Source == ClassificationSource.OnnxModel && e.Classification.Zone == SafetyZone.Safe).ToList(),
            categoryId: "ai_detected_safe",
            name: "Folder Aman Deteksi AI",
            riskNote: "Folder cache yang terdeteksi Aman oleh model AI lokal. Hanya isi folder yang dipindahkan ke Recycle Bin; folder induk tetap dipertahankan.",
            isElevated: isElevated);
    }

    private static void AddFolderSafeGroup(
        List<CategoryGroup> groups,
        Dictionary<string, IReadOnlyList<SubfolderBreakdownItem>> subfolderBreakdowns,
        IReadOnlyList<AiScanEntry> entries,
        string categoryId,
        string name,
        string riskNote,
        bool isElevated)
    {
        if (entries.Count == 0)
        {
            return;
        }

        var ordered = entries
            .OrderByDescending(e => e.Candidate.TotalBytes)
            .ThenByDescending(e => e.Candidate.FileCount)
            .ThenBy(e => e.Candidate.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var items = ordered
            .Select(e => e.Classification with
            {
                Method = ExecutionMethod.RecycleBin,
                RequiresAdmin = false,
                PreserveRootDirectory = true
            })
            .ToList();

        long totalBytes = ordered.Sum(e => Math.Max(0, e.Candidate.TotalBytes));
        groups.Add(CategoryGroup.Create(
            categoryId: categoryId,
            name: name,
            zone: SafetyZone.Safe,
            method: ExecutionMethod.RecycleBin,
            requiresAdmin: false,
            riskNote: riskNote,
            items: items,
            totalReclaimableBytes: totalBytes,
            isElevated: isElevated));

        subfolderBreakdowns[categoryId] = ordered
            .Select(e => new SubfolderBreakdownItem(
                e.Candidate.Path,
                e.Candidate.FileCount,
                e.Candidate.TotalBytes,
                ByteSizeFormatter.Format(e.Candidate.TotalBytes),
                $"{e.Candidate.FileCount.ToString("N0", CultureInfo.InvariantCulture)} berkas"))
            .ToList();
    }

    private static void AppendAdditionalDriveConfirmGroups(
        List<CategoryGroup> groups,
        Dictionary<string, IReadOnlyList<SubfolderBreakdownItem>> subfolderBreakdowns,
        IReadOnlyList<AiScanEntry> additionalEntries,
        bool isElevated)
    {
        if (additionalEntries.Count == 0)
        {
            return;
        }

        // Only surface clean non-system cache/temp folders (no executables, credentials, or project markers) in Confirm zone.
        var confirmCandidates = additionalEntries
            .Where(e =>
                e.Classification.Zone == SafetyZone.Confirm &&
                (e.Classification.Source == ClassificationSource.UserOverride ||
                 (!e.Candidate.HasExecutable &&
                  !e.Candidate.HasCredentialOrConfig &&
                  !e.Candidate.HasProjectMarker)))
            .GroupBy(
                e => (Path.GetPathRoot(e.Candidate.Path) ?? "Lainnya").TrimEnd('\\'),
                StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase);

        foreach (var driveGroup in confirmCandidates)
        {
            var ordered = driveGroup
                .OrderByDescending(e => e.Candidate.TotalBytes)
                .ThenByDescending(e => e.Candidate.FileCount)
                .ThenBy(e => e.Candidate.Path, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (ordered.Count == 0)
            {
                continue;
            }

            string driveLabel = string.IsNullOrWhiteSpace(driveGroup.Key) ? "Lainnya" : driveGroup.Key;
            string driveIdToken = new string(driveLabel.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
            if (string.IsNullOrEmpty(driveIdToken))
            {
                driveIdToken = "other";
            }

            string categoryId = $"additional_drive_{driveIdToken}_cache";
            var items = ordered
                .Select(e => e.Classification with
                {
                    Zone = SafetyZone.Confirm,
                    Method = ExecutionMethod.RecycleBin,
                    RequiresAdmin = false,
                    PreserveRootDirectory = true
                })
                .ToList();

            long totalBytes = ordered.Sum(e => Math.Max(0, e.Candidate.TotalBytes));
            groups.Add(CategoryGroup.Create(
                categoryId: categoryId,
                name: $"Cache & Temp di Drive {driveLabel}",
                zone: SafetyZone.Confirm,
                method: ExecutionMethod.RecycleBin,
                requiresAdmin: false,
                riskNote: $"Folder cache dan file sementara terdeteksi di Drive {driveLabel}. Tidak dicentang otomatis; jika dipilih, hanya isi folder yang dipindahkan ke Recycle Bin tanpa menghapus folder induk.",
                items: items,
                totalReclaimableBytes: totalBytes,
                isElevated: isElevated));

            subfolderBreakdowns[categoryId] = ordered
                .Select(e => new SubfolderBreakdownItem(
                    e.Candidate.Path,
                    e.Candidate.FileCount,
                    e.Candidate.TotalBytes,
                    ByteSizeFormatter.Format(e.Candidate.TotalBytes),
                    $"{e.Candidate.FileCount.ToString("N0", CultureInfo.InvariantCulture)} berkas"))
                .ToList();
        }
    }

    private static IReadOnlyList<string> GetSafeGrayZoneRoots()
    {
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var candidates = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            string.IsNullOrWhiteSpace(userProfile) ? string.Empty : Path.Combine(userProfile, "AppData", "LocalLow"),
            string.IsNullOrWhiteSpace(userProfile) ? string.Empty : Path.Combine(userProfile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        };

        return candidates
            .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private object ResolveViewModel(NavPage page) => page switch
    {
        NavPage.Ringkasan => OverviewViewModel,
        NavPage.Pembersihan => CleaningViewModel,
        NavPage.SistemDriver => SystemDriverViewModel,
        NavPage.DeteksiAi => AiDetectionViewModel,
        NavPage.Dilindungi => ProtectedViewModel,
        NavPage.RiwayatLog => AuditLogViewModel,
        NavPage.Pengaturan => SettingsViewModel,
        _ => OverviewViewModel
    };

    private void UpdateNavigationSelection()
    {
        foreach (var item in NavigationItems)
        {
            item.IsSelected = item.Page == SelectedPage;
        }
    }

    private void UpdateNavigationBadge(NavPage page, string badge)
    {
        var item = NavigationItems.FirstOrDefault(n => n.Page == page);
        if (item != null)
        {
            item.BadgeText = badge;
        }
    }
}
