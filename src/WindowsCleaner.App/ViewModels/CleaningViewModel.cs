using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Helpers;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.App.ViewModels;

public sealed record SubfolderBreakdownItem(
    string FolderPath,
    int FileCount,
    long UniqueBytes,
    string SizeText,
    string FileCountText);

public sealed class CategoryGroupViewModel : ObservableObject
{
    private readonly Action _selectionChangedCallback;
    private bool _isSelected;
    private bool _isExpanded;

    public CategoryGroupViewModel(
        CategoryGroup group,
        bool isElevated,
        Action selectionChangedCallback,
        IReadOnlyList<SubfolderBreakdownItem>? subfolders = null,
        string? runningProcessWarning = null)
    {
        Group = group ?? throw new ArgumentNullException(nameof(group));
        _selectionChangedCallback = selectionChangedCallback ?? throw new ArgumentNullException(nameof(selectionChangedCallback));

        RequiresElevationToSelect = group.RequiresAdmin && !isElevated;
        HasActionableItems = group.TotalReclaimableBytes > 0 ||
                             group.Items.Count > 0 ||
                             group.Method == ExecutionMethod.OfficialCli;

        // Safe user categories are pre-checked; admin Safe categories are pre-checked only when elevated.
        // Confirm categories always start unchecked.
        _isSelected = group.Zone == SafetyZone.Safe &&
                      !RequiresElevationToSelect &&
                      HasActionableItems;

        RunningProcessWarning = runningProcessWarning ?? string.Empty;
        Subfolders = new ObservableCollection<SubfolderBreakdownItem>(
            subfolders ?? BuildSubfoldersFromPaths(group));

        ToggleExpandCommand = new RelayCommand(() => IsExpanded = !IsExpanded);
    }

    public CategoryGroup Group { get; }
    public string CategoryId => Group.CategoryId;
    public string Name => Group.Name;
    public SafetyZone Zone => Group.Zone;
    public ExecutionMethod Method => Group.Method;
    public bool RequiresAdmin => Group.RequiresAdmin;
    public bool RequiresElevationToSelect { get; }
    public bool HasActionableItems { get; }
    public bool CanSelect => !RequiresElevationToSelect && HasActionableItems;
    public string RiskNote => Group.RiskNote;
    public long TotalReclaimableBytes => Group.TotalReclaimableBytes;
    public string SizeText => ByteSizeFormatter.Format(Group.TotalReclaimableBytes);
    public int ItemCount => Group.Items.Count;

    public string ItemCountText => Group.Method == ExecutionMethod.OfficialCli && Group.Items.Count == 0
        ? LocalizationService.Current.Get("Str_Cleaning_MethodOfficialCli", "Perintah resmi Windows")
        : Group.Items.Count > 0 && Group.Items.All(i => i.PreserveRootDirectory)
            ? LocalizationService.Current.Format("Str_Common_FoldersUnit", Group.Items.Count.ToString("N0", CultureInfo.InvariantCulture))
            : LocalizationService.Current.Format("Str_Common_FilesUnit", Group.Items.Count.ToString("N0", CultureInfo.InvariantCulture));

    public string ZoneLabel => Zone == SafetyZone.Safe
        ? LocalizationService.Current.Get("Str_Common_ZoneSafe", "AMAN")
        : LocalizationService.Current.Get("Str_Common_ZoneConfirm", "PERSETUJUAN");

    public string MethodLabel => Method switch
    {
        ExecutionMethod.SafeDirectDelete => LocalizationService.Current.Get("Str_Cleaning_MethodDirect", "Hapus Langsung Aman"),
        ExecutionMethod.RecycleBin => LocalizationService.Current.Get("Str_Cleaning_MethodRecycleBin", "Recycle Bin"),
        ExecutionMethod.ServiceGuardedDelete => LocalizationService.Current.Get("Str_Cleaning_MethodServiceGuarded", "Pembersihan Terjaga Layanan"),
        ExecutionMethod.OfficialCli => LocalizationService.Current.Get("Str_Cleaning_MethodOfficialCli", "Perintah Resmi Windows"),
        _ => LocalizationService.Current.Get("Str_Common_ZoneProtected", "Dilindungi")
    };

    public string LockStatusText => RequiresElevationToSelect
        ? LocalizationService.Current.Get("Str_Common_AdminRequiredBadge", "PERLU ADMIN")
        : string.Empty;

    public string RunningProcessWarning { get; }
    public bool HasRunningProcessWarning => !string.IsNullOrWhiteSpace(RunningProcessWarning);
    public bool HasSubfolders => Subfolders.Count > 0;
    public string EmptyCategoryMessage => LocalizationService.Current.Get("Str_Cleaning_EmptyCategory", "Tidak ada item ditemukan di kategori ini.");

    public ObservableCollection<SubfolderBreakdownItem> Subfolders { get; }
    public RelayCommand ToggleExpandCommand { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (!CanSelect && value)
            {
                return;
            }

            if (SetProperty(ref _isSelected, value))
            {
                _selectionChangedCallback();
            }
        }
    }

    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (SetProperty(ref _isExpanded, value))
            {
                OnPropertyChanged(nameof(ExpandToggleText));
                OnPropertyChanged(nameof(ExpandAutomationName));
            }
        }
    }

    public string ExpandToggleText => IsExpanded ? "v" : ">";

    public string ExpandAutomationName => IsExpanded
        ? $"Tutup rincian folder untuk {Name}"
        : $"Buka rincian folder untuk {Name}";

    private static IReadOnlyList<SubfolderBreakdownItem> BuildSubfoldersFromPaths(CategoryGroup group)
    {
        if (group.Items.Count == 0)
        {
            if (group.Method == ExecutionMethod.OfficialCli)
            {
                string targetLabel = string.Equals(group.CategoryId, "recycle_bin", StringComparison.OrdinalIgnoreCase)
                    ? "API Resmi: SHEmptyRecycleBinW (Recycle Bin Windows)"
                    : "Perintah Resmi: powershell.exe Delete-DeliveryOptimizationCache -Force -ErrorAction Stop";

                return new[]
                {
                    new SubfolderBreakdownItem(
                        targetLabel,
                        0,
                        group.TotalReclaimableBytes,
                        ByteSizeFormatter.Format(group.TotalReclaimableBytes),
                        "Eksekusi resmi")
                };
            }

            return Array.Empty<SubfolderBreakdownItem>();
        }

        var grouped = group.Items
            .GroupBy(i => Path.GetDirectoryName(i.Path) ?? i.Path, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Take(50)
            .Select(g =>
            {
                int count = g.Count();
                string sizeDisplay = group.Items.Count == count
                    ? ByteSizeFormatter.Format(group.TotalReclaimableBytes)
                    : $"{count.ToString("N0", CultureInfo.InvariantCulture)} berkas";

                return new SubfolderBreakdownItem(
                    g.Key,
                    count,
                    group.Items.Count == count ? group.TotalReclaimableBytes : 0,
                    sizeDisplay,
                    $"{count.ToString("N0", CultureInfo.InvariantCulture)} berkas");
            })
            .ToList();

        return grouped;
    }
}

public sealed class CleaningViewModel : ObservableObject, IDisposable
{
    private readonly bool _isElevated;
    private readonly IElevationService? _elevationService;
    private readonly CleaningOrchestrator? _orchestrator;
    private readonly JsonAuditLogger? _auditLogger;
    private readonly Action? _startScanAction;
    private readonly Action? _cancelScanAction;
    private readonly Action<ExecutionSummary, string?>? _afterCleanCallback;

    private CancellationTokenSource? _cleanCts;
    private bool _hasScanned;
    private bool _isScanning;
    private bool _isCleaning;
    private string _currentScanPath = string.Empty;
    private int _filesScanned;
    private long _bytesScanned;
    private string _cleanProgressText = string.Empty;
    private string _errorMessage = string.Empty;
    private long _totalFoundBytes;
    private long _selectedBytes;
    private long _lockedAdminBytes;
    private int _selectedCategoryCount;
    private bool _hasSelectedOfficialCli;
    private bool _isConfirmDialogOpen;
    private bool _isResultDialogOpen;
    private string _confirmDialogBody = string.Empty;
    private string _confirmDialogWarning = string.Empty;
    private string _resultHeadline = string.Empty;
    private string _resultStatsText = string.Empty;
    private string _resultAuditLogPath = string.Empty;

    // Convenience constructor for unit tests and design-time initialization.
    public CleaningViewModel(bool isElevated)
        : this(isElevated, null, null, null, null, null, null)
    {
    }

    public CleaningViewModel(
        IElevationService elevationService,
        CleaningOrchestrator orchestrator,
        JsonAuditLogger auditLogger,
        Action startScanAction,
        Action cancelScanAction,
        Action<ExecutionSummary, string?>? afterCleanCallback = null)
        : this(
            elevationService?.IsElevated ?? false,
            elevationService,
            orchestrator,
            auditLogger,
            startScanAction,
            cancelScanAction,
            afterCleanCallback)
    {
    }

    private CleaningViewModel(
        bool isElevated,
        IElevationService? elevationService,
        CleaningOrchestrator? orchestrator,
        JsonAuditLogger? auditLogger,
        Action? startScanAction,
        Action? cancelScanAction,
        Action<ExecutionSummary, string?>? afterCleanCallback)
    {
        _isElevated = isElevated;
        _elevationService = elevationService;
        _orchestrator = orchestrator;
        _auditLogger = auditLogger;
        _startScanAction = startScanAction;
        _cancelScanAction = cancelScanAction;
        _afterCleanCallback = afterCleanCallback;

        SafeGroups = new ObservableCollection<CategoryGroupViewModel>();
        ConfirmGroups = new ObservableCollection<CategoryGroupViewModel>();
        LastExecutionItems = new ObservableCollection<ExecutionItemResult>();

        StartScanCommand = new RelayCommand(() => _startScanAction?.Invoke(), () => !IsScanning && !IsCleaning);
        CancelScanCommand = new RelayCommand(() => _cancelScanAction?.Invoke(), () => IsScanning);
        CancelCleanCommand = new RelayCommand(CancelCleaning, () => IsCleaning);
        SimulateCommand = new AsyncRelayCommand(() => RunExecutionAsync(isDryRun: true), () => CanClean);
        CleanCommand = new RelayCommand(OpenConfirmDialog, () => CanClean);
        ConfirmExecuteCleanCommand = new AsyncRelayCommand(ExecuteConfirmedCleanAsync, () => CanClean);
        CloseDialogsCommand = new RelayCommand(CloseDialogs);
        ElevateAdminCommand = new RelayCommand(ExecuteElevateAdmin, () => !IsElevated);
    }

    public ObservableCollection<CategoryGroupViewModel> SafeGroups { get; }
    public ObservableCollection<CategoryGroupViewModel> ConfirmGroups { get; }
    public ObservableCollection<ExecutionItemResult> LastExecutionItems { get; }

    public RelayCommand StartScanCommand { get; }
    public RelayCommand CancelScanCommand { get; }
    public RelayCommand CancelCleanCommand { get; }
    public AsyncRelayCommand SimulateCommand { get; }
    public RelayCommand CleanCommand { get; }
    public AsyncRelayCommand ConfirmExecuteCleanCommand { get; }
    public RelayCommand CloseDialogsCommand { get; }
    public RelayCommand ElevateAdminCommand { get; }

    public bool IsElevated => _isElevated;

    public bool HasScanned
    {
        get => _hasScanned;
        private set
        {
            if (SetProperty(ref _hasScanned, value))
            {
                OnPropertyChanged(nameof(IsEmptyState));
                OnPropertyChanged(nameof(ShowResultsContent));
            }
        }
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                OnPropertyChanged(nameof(IsEmptyState));
                OnPropertyChanged(nameof(ShowResultsContent));
                OnPropertyChanged(nameof(CanClean));
                RefreshCommandStates();
            }
        }
    }

    public bool IsCleaning
    {
        get => _isCleaning;
        private set
        {
            if (SetProperty(ref _isCleaning, value))
            {
                OnPropertyChanged(nameof(CanClean));
                RefreshCommandStates();
            }
        }
    }

    public bool IsEmptyState => !HasScanned && !IsScanning && !HasError;
    public bool ShowResultsContent => HasScanned && !IsScanning;

    public string CurrentScanPath
    {
        get => _currentScanPath;
        private set => SetProperty(ref _currentScanPath, value);
    }

    public int FilesScanned
    {
        get => _filesScanned;
        private set
        {
            if (SetProperty(ref _filesScanned, value))
            {
                OnPropertyChanged(nameof(ScanProgressSummary));
            }
        }
    }

    public long BytesScanned
    {
        get => _bytesScanned;
        private set
        {
            if (SetProperty(ref _bytesScanned, value))
            {
                OnPropertyChanged(nameof(ScanProgressSummary));
            }
        }
    }

    public string ScanProgressSummary =>
        LocalizationService.Current.Format(
            "Str_Overview_ScanProgressFmt",
            FilesScanned.ToString("N0", CultureInfo.InvariantCulture),
            ByteSizeFormatter.Format(BytesScanned));

    public string CleanProgressText
    {
        get => _cleanProgressText;
        private set => SetProperty(ref _cleanProgressText, value);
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

    public long TotalFoundBytes
    {
        get => _totalFoundBytes;
        private set
        {
            if (SetProperty(ref _totalFoundBytes, value))
            {
                OnPropertyChanged(nameof(TotalFoundText));
            }
        }
    }

    public string TotalFoundText => ByteSizeFormatter.Format(TotalFoundBytes);

    public long SelectedBytes
    {
        get => _selectedBytes;
        private set
        {
            if (SetProperty(ref _selectedBytes, value))
            {
                OnPropertyChanged(nameof(SelectedBytesText));
                OnPropertyChanged(nameof(CleanButtonText));
                OnPropertyChanged(nameof(CanClean));
                RefreshCommandStates();
            }
        }
    }

    public string SelectedBytesText => ByteSizeFormatter.Format(SelectedBytes);

    public string CleanButtonText => SelectedBytes > 0
        ? LocalizationService.Current.Format("Str_Cleaning_CleanButtonFmt", SelectedBytesText)
        : LocalizationService.Current.Get("Str_Cleaning_CleanButtonEmpty", "Bersihkan (0 B)");

    public long LockedAdminBytes
    {
        get => _lockedAdminBytes;
        private set
        {
            if (SetProperty(ref _lockedAdminBytes, value))
            {
                OnPropertyChanged(nameof(LockedAdminBytesText));
                OnPropertyChanged(nameof(AdminBannerMessage));
            }
        }
    }

    public string LockedAdminBytesText => ByteSizeFormatter.Format(LockedAdminBytes);

    public bool HasLockedAdminGroups => !IsElevated && SafeGroups.Any(g => g.RequiresElevationToSelect);

    public string AdminBannerMessage => LockedAdminBytes > 0
        ? $"Kategori sistem senilai {LockedAdminBytesText} dikunci karena aplikasi berjalan di mode pengguna standar. Mulai ulang sebagai Administrator untuk membukanya."
        : "Beberapa kategori pembersihan sistem memerlukan hak Administrator agar dapat dipilih.";

    public int SelectedCategoryCount
    {
        get => _selectedCategoryCount;
        private set
        {
            if (SetProperty(ref _selectedCategoryCount, value))
            {
                OnPropertyChanged(nameof(CanClean));
                RefreshCommandStates();
            }
        }
    }

    public bool CanClean =>
        !IsScanning &&
        !IsCleaning &&
        SelectedCategoryCount > 0 &&
        (SelectedBytes > 0 || _hasSelectedOfficialCli);

    public bool IsConfirmDialogOpen
    {
        get => _isConfirmDialogOpen;
        private set
        {
            if (SetProperty(ref _isConfirmDialogOpen, value))
            {
                OnPropertyChanged(nameof(IsAnyDialogOpen));
            }
        }
    }

    public bool IsResultDialogOpen
    {
        get => _isResultDialogOpen;
        private set
        {
            if (SetProperty(ref _isResultDialogOpen, value))
            {
                OnPropertyChanged(nameof(IsAnyDialogOpen));
            }
        }
    }

    public bool IsAnyDialogOpen => IsConfirmDialogOpen || IsResultDialogOpen;

    public string ConfirmDialogBody
    {
        get => _confirmDialogBody;
        private set => SetProperty(ref _confirmDialogBody, value);
    }

    public string ConfirmDialogWarning
    {
        get => _confirmDialogWarning;
        private set
        {
            if (SetProperty(ref _confirmDialogWarning, value))
            {
                OnPropertyChanged(nameof(HasConfirmDialogWarning));
            }
        }
    }

    public bool HasConfirmDialogWarning => !string.IsNullOrWhiteSpace(_confirmDialogWarning);

    public string ResultHeadline
    {
        get => _resultHeadline;
        private set => SetProperty(ref _resultHeadline, value);
    }

    public string ResultStatsText
    {
        get => _resultStatsText;
        private set => SetProperty(ref _resultStatsText, value);
    }

    public string ResultAuditLogPath
    {
        get => _resultAuditLogPath;
        private set => SetProperty(ref _resultAuditLogPath, value);
    }

    public bool HandleEscape()
    {
        if (IsConfirmDialogOpen || IsResultDialogOpen)
        {
            CloseDialogs();
            return true;
        }

        return false;
    }

    public void SetScanningState(bool isScanning, string currentPath = "", int filesScanned = 0, long bytesScanned = 0)
    {
        IsScanning = isScanning;
        CurrentScanPath = currentPath;
        FilesScanned = filesScanned;
        BytesScanned = bytesScanned;
        if (isScanning)
        {
            ErrorMessage = string.Empty;
            CloseDialogs();
        }
    }

    public void SetError(string message)
    {
        IsScanning = false;
        ErrorMessage = message;
    }

    public void LoadScanResults(
        IReadOnlyList<CategoryGroup> groups,
        IReadOnlyDictionary<string, IReadOnlyList<SubfolderBreakdownItem>>? subfolderBreakdowns = null,
        IReadOnlyDictionary<string, string>? runningProcessWarnings = null)
    {
        ArgumentNullException.ThrowIfNull(groups);

        SafeGroups.Clear();
        ConfirmGroups.Clear();

        foreach (var group in groups)
        {
            if (group.Zone == SafetyZone.Protected)
            {
                continue;
            }

            IReadOnlyList<SubfolderBreakdownItem>? breakdown = null;
            subfolderBreakdowns?.TryGetValue(group.CategoryId, out breakdown);

            string? processWarning = null;
            runningProcessWarnings?.TryGetValue(group.CategoryId, out processWarning);

            var itemVm = new CategoryGroupViewModel(
                group,
                IsElevated,
                RecalculateTotals,
                breakdown,
                processWarning);

            if (group.Zone == SafetyZone.Safe)
            {
                SafeGroups.Add(itemVm);
            }
            else if (group.Zone == SafetyZone.Confirm)
            {
                ConfirmGroups.Add(itemVm);
            }
        }

        HasScanned = true;
        IsScanning = false;
        ErrorMessage = string.Empty;
        RecalculateTotals();
    }

    private void RecalculateTotals()
    {
        long totalFound = 0;
        long selected = 0;
        long lockedAdmin = 0;
        int selectedCount = 0;
        bool hasSelectedOfficialCli = false;

        foreach (var g in SafeGroups.Concat(ConfirmGroups))
        {
            totalFound += g.TotalReclaimableBytes;

            if (g.RequiresElevationToSelect)
            {
                lockedAdmin += g.TotalReclaimableBytes;
            }

            if (g.IsSelected)
            {
                selected += g.TotalReclaimableBytes;
                selectedCount++;
                if (g.Method == ExecutionMethod.OfficialCli)
                {
                    hasSelectedOfficialCli = true;
                }
            }
        }

        _hasSelectedOfficialCli = hasSelectedOfficialCli;
        TotalFoundBytes = totalFound;
        SelectedBytes = selected;
        LockedAdminBytes = lockedAdmin;
        SelectedCategoryCount = selectedCount;

        OnPropertyChanged(nameof(HasLockedAdminGroups));
        OnPropertyChanged(nameof(AdminBannerMessage));
        OnPropertyChanged(nameof(CanClean));
        RefreshCommandStates();
    }

    private void OpenConfirmDialog()
    {
        var selectedGroups = GetSelectedGroups();
        if (selectedGroups.Count == 0)
        {
            return;
        }

        int totalItems = selectedGroups.Sum(g => Math.Max(g.ItemCount, g.Method == ExecutionMethod.OfficialCli ? 1 : 0));
        ConfirmDialogBody =
            $"Anda akan membersihkan {selectedGroups.Count} kategori ({totalItems.ToString("N0", CultureInfo.InvariantCulture)} item, perkiraan {SelectedBytesText}). File yang sedang dipakai aplikasi akan dilewati secara otomatis.";

        var warnings = new List<string>();
        if (selectedGroups.Any(g => string.Equals(g.CategoryId, "recycle_bin", StringComparison.OrdinalIgnoreCase)))
        {
            warnings.Add("Recycle Bin akan dikosongkan secara permanen dan tidak dapat dipulihkan.");
        }

        if (selectedGroups.Any(g => g.Zone == SafetyZone.Confirm && !string.Equals(g.CategoryId, "recycle_bin", StringComparison.OrdinalIgnoreCase)))
        {
            warnings.Add("Item Zona Perlu Persetujuan akan dikirim ke Recycle Bin agar masih dapat dipulihkan.");
        }

        var activeProcessNotes = selectedGroups
            .Where(g => g.HasRunningProcessWarning)
            .Select(g => g.RunningProcessWarning)
            .Distinct()
            .ToList();
        warnings.AddRange(activeProcessNotes);

        ConfirmDialogWarning = string.Join(" ", warnings);
        IsConfirmDialogOpen = true;
    }

    private async Task ExecuteConfirmedCleanAsync()
    {
        IsConfirmDialogOpen = false;
        await RunExecutionAsync(isDryRun: false);
    }

    public IReadOnlyList<CategoryGroup> GetCurrentCategoryGroups() =>
        SafeGroups.Concat(ConfirmGroups).Select(g => g.Group).ToList();

    public void ApplyExecutionSummary(ExecutionSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);
        if (summary.IsDryRun)
        {
            return;
        }

        var succeededResults = summary.Results.Where(r => r.Succeeded).ToList();
        if (succeededResults.Count == 0)
        {
            return;
        }

        var succeededPaths = new HashSet<string>(
            succeededResults.Select(r => r.Path),
            StringComparer.OrdinalIgnoreCase);

        var freedByPath = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in succeededResults)
        {
            freedByPath[r.Path] = freedByPath.GetValueOrDefault(r.Path) + Math.Max(0, r.BytesFreed);
        }

        PruneGroupCollection(SafeGroups, succeededPaths, freedByPath);
        PruneGroupCollection(ConfirmGroups, succeededPaths, freedByPath);
        RecalculateTotals();
    }

    private void PruneGroupCollection(
        ObservableCollection<CategoryGroupViewModel> collection,
        HashSet<string> succeededPaths,
        Dictionary<string, long> freedByPath)
    {
        for (int i = collection.Count - 1; i >= 0; i--)
        {
            var groupVm = collection[i];
            var group = groupVm.Group;

            if (group.Items.Count == 0 && group.Method == ExecutionMethod.OfficialCli)
            {
                bool matchedOfficial =
                    succeededPaths.Contains(group.CategoryId) ||
                    (string.Equals(group.CategoryId, "recycle_bin", StringComparison.OrdinalIgnoreCase) &&
                     succeededPaths.Any(p => p.Contains("Recycle Bin", StringComparison.OrdinalIgnoreCase))) ||
                    (string.Equals(group.CategoryId, "delivery_optimization", StringComparison.OrdinalIgnoreCase) &&
                     succeededPaths.Any(p => p.Contains("Delivery Optimization", StringComparison.OrdinalIgnoreCase)));

                if (matchedOfficial)
                {
                    collection.RemoveAt(i);
                }

                continue;
            }

            if (group.Items.Count == 0)
            {
                continue;
            }

            var remainingItems = new List<ClassificationResult>(group.Items.Count);
            long freedInGroup = 0;
            bool anyRemoved = false;

            foreach (var item in group.Items)
            {
                if (succeededPaths.Contains(item.Path))
                {
                    anyRemoved = true;
                    freedInGroup += freedByPath.GetValueOrDefault(item.Path);
                }
                else
                {
                    remainingItems.Add(item);
                }
            }

            if (!anyRemoved)
            {
                continue;
            }

            if (remainingItems.Count == 0)
            {
                collection.RemoveAt(i);
                continue;
            }

            long remainingBytes = Math.Max(0, group.TotalReclaimableBytes - freedInGroup);
            var updatedGroup = CategoryGroup.Create(
                group.CategoryId,
                group.Name,
                group.Zone,
                group.Method,
                group.RequiresAdmin,
                group.RiskNote,
                remainingItems,
                remainingBytes,
                IsElevated);

            bool wasSelected = groupVm.IsSelected;
            bool wasExpanded = groupVm.IsExpanded;
            var remainingPaths = remainingItems.Select(r => r.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var retainedSubfolders = groupVm.Subfolders
                .Where(s => remainingPaths.Contains(s.FolderPath))
                .ToList();
            var replacement = new CategoryGroupViewModel(
                updatedGroup,
                IsElevated,
                RecalculateTotals,
                subfolders: retainedSubfolders.Count > 0 ? retainedSubfolders : null,
                runningProcessWarning: groupVm.RunningProcessWarning);
            if (replacement.CanSelect)
            {
                replacement.IsSelected = wasSelected;
            }

            replacement.IsExpanded = wasExpanded;
            collection[i] = replacement;
        }
    }

    public bool PruneStaleOverrideItems(UserOverrideStore userOverrides)
    {
        ArgumentNullException.ThrowIfNull(userOverrides);

        bool changed = PruneOverrideItemsInCollection(SafeGroups, userOverrides);
        changed |= PruneOverrideItemsInCollection(ConfirmGroups, userOverrides);

        if (changed)
        {
            RecalculateTotals();
        }

        return changed;
    }

    private bool PruneOverrideItemsInCollection(
        ObservableCollection<CategoryGroupViewModel> collection,
        UserOverrideStore userOverrides)
    {
        bool anyGroupChanged = false;

        for (int i = collection.Count - 1; i >= 0; i--)
        {
            var groupVm = collection[i];
            var group = groupVm.Group;
            if (group.Items.Count == 0)
            {
                continue;
            }

            bool isUserOverrideSafeGroup = string.Equals(
                group.CategoryId,
                "user_override_safe",
                StringComparison.OrdinalIgnoreCase);

            var subfolderBytes = groupVm.Subfolders
                .GroupBy(s => s.FolderPath, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Sum(x => x.UniqueBytes), StringComparer.OrdinalIgnoreCase);

            var remainingItems = new List<ClassificationResult>(group.Items.Count);
            long removedBytes = 0;
            bool anyRemoved = false;

            foreach (var item in group.Items)
            {
                bool matchedOverride = userOverrides.TryMatch(item.Path, out var overrideZone, out _);
                bool shouldPrune =
                    (matchedOverride && overrideZone == SafetyZone.Protected) ||
                    (isUserOverrideSafeGroup && (!matchedOverride || overrideZone != SafetyZone.Safe));

                if (shouldPrune)
                {
                    anyRemoved = true;
                    removedBytes += subfolderBytes.GetValueOrDefault(item.Path);
                }
                else
                {
                    remainingItems.Add(item);
                }
            }

            if (!anyRemoved)
            {
                continue;
            }

            anyGroupChanged = true;

            if (remainingItems.Count == 0)
            {
                collection.RemoveAt(i);
                continue;
            }

            long remainingBytes = Math.Max(0, group.TotalReclaimableBytes - removedBytes);
            var updatedGroup = CategoryGroup.Create(
                group.CategoryId,
                group.Name,
                group.Zone,
                group.Method,
                group.RequiresAdmin,
                group.RiskNote,
                remainingItems,
                remainingBytes,
                IsElevated);

            bool wasSelected = groupVm.IsSelected;
            bool wasExpanded = groupVm.IsExpanded;
            var remainingPaths = remainingItems.Select(r => r.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var retainedSubfolders = groupVm.Subfolders
                .Where(s => remainingPaths.Contains(s.FolderPath))
                .ToList();
            var replacement = new CategoryGroupViewModel(
                updatedGroup,
                IsElevated,
                RecalculateTotals,
                subfolders: retainedSubfolders.Count > 0 ? retainedSubfolders : null,
                runningProcessWarning: groupVm.RunningProcessWarning);
            if (replacement.CanSelect)
            {
                replacement.IsSelected = wasSelected;
            }

            replacement.IsExpanded = wasExpanded;
            collection[i] = replacement;
        }

        return anyGroupChanged;
    }

    private async Task RunExecutionAsync(bool isDryRun)
    {
        if (_orchestrator == null)
        {
            return;
        }

        var itemsToProcess = CollectSelectedClassificationItems();
        if (itemsToProcess.Count == 0)
        {
            return;
        }

        ErrorMessage = string.Empty;
        IsCleaning = true;
        CleanProgressText = isDryRun
            ? "Menjalankan simulasi (Dry-Run) tanpa menghapus berkas..."
            : "Membersihkan item terpilih secara aman...";

        _cleanCts?.Dispose();
        _cleanCts = new CancellationTokenSource();
        var progress = new Progress<string>(msg => CleanProgressText = msg);

        try
        {
            var summary = await _orchestrator.ExecuteAsync(itemsToProcess, isDryRun, progress, _cleanCts.Token);
            string? auditPath = null;
            if (_auditLogger != null)
            {
                auditPath = await _auditLogger.WriteAsync(summary);
            }

            if (!summary.IsDryRun)
            {
                ApplyExecutionSummary(summary);
            }

            PopulateExecutionResult(summary, auditPath);
            _afterCleanCallback?.Invoke(summary, auditPath);
        }
        catch (OperationCanceledException)
        {
            ErrorMessage = isDryRun
                ? "Simulasi dibatalkan oleh pengguna."
                : "Pembersihan dibatalkan oleh pengguna. Item yang belum diproses tidak tersentuh.";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Terjadi kesalahan saat eksekusi pembersihan: {ex.Message}";
        }
        finally
        {
            IsCleaning = false;
            CleanProgressText = string.Empty;
        }
    }

    private void PopulateExecutionResult(ExecutionSummary summary, string? auditPath)
    {
        int succeeded = summary.Results.Count(r => r.Succeeded);
        int skipped = summary.Results.Count(r => r.Skipped);
        int failed = summary.Results.Count(r => !r.Succeeded && !r.Skipped);

        ResultHeadline = summary.IsDryRun
            ? "Hasil Simulasi (Dry-Run)"
            : "Pembersihan Selesai";

        string spaceLabel = summary.IsDryRun ? "Perkiraan ruang dibebaskan" : "Ruang nyata dibebaskan";
        ResultStatsText =
            $"{spaceLabel}: {ByteSizeFormatter.Format(summary.TotalBytesFreed)} | Berhasil: {succeeded} | Dilewati: {skipped} | Gagal: {failed}";
        ResultAuditLogPath = string.IsNullOrWhiteSpace(auditPath)
            ? "Log audit belum tersimpan."
            : auditPath;

        LastExecutionItems.Clear();
        foreach (var item in summary.Results.Take(100))
        {
            LastExecutionItems.Add(item);
        }

        IsResultDialogOpen = true;
    }

    private List<CategoryGroupViewModel> GetSelectedGroups() =>
        SafeGroups.Concat(ConfirmGroups).Where(g => g.IsSelected).ToList();

    private List<ClassificationResult> CollectSelectedClassificationItems()
    {
        var items = new List<ClassificationResult>();
        foreach (var groupVm in GetSelectedGroups())
        {
            if (groupVm.Group.Items.Count > 0)
            {
                items.AddRange(groupVm.Group.Items);
            }
            else if (groupVm.Method == ExecutionMethod.OfficialCli)
            {
                items.Add(new ClassificationResult(
                    Path: groupVm.CategoryId,
                    Zone: groupVm.Zone,
                    Method: ExecutionMethod.OfficialCli,
                    Source: ClassificationSource.KnownRule,
                    CategoryId: groupVm.CategoryId,
                    CategoryName: groupVm.Name,
                    Reason: groupVm.RiskNote,
                    Confidence: null,
                    RequiresAdmin: groupVm.RequiresAdmin,
                    PreserveRootDirectory: false,
                    TopFeatures: Array.Empty<string>()));
            }
        }

        return items;
    }

    private void CancelCleaning()
    {
        _cleanCts?.Cancel();
    }

    public void Dispose()
    {
        _cleanCts?.Cancel();
        _cleanCts?.Dispose();
        _cleanCts = null;
    }

    public void RefreshLocalizedLabels()
    {
        OnPropertyChanged(nameof(ScanProgressSummary));
        OnPropertyChanged(nameof(CleanButtonText));
    }

    private void CloseDialogs()
    {
        IsConfirmDialogOpen = false;
        IsResultDialogOpen = false;
    }

    private void ExecuteElevateAdmin()
    {
        if (_elevationService != null &&
            !_elevationService.TryRestartAsAdministrator(out string? err) &&
            !string.IsNullOrWhiteSpace(err))
        {
            ErrorMessage = err;
        }
    }

    private void RefreshCommandStates()
    {
        StartScanCommand.RaiseCanExecuteChanged();
        CancelScanCommand.RaiseCanExecuteChanged();
        CancelCleanCommand.RaiseCanExecuteChanged();
        SimulateCommand.RaiseCanExecuteChanged();
        CleanCommand.RaiseCanExecuteChanged();
        ConfirmExecuteCleanCommand.RaiseCanExecuteChanged();
        ElevateAdminCommand.RaiseCanExecuteChanged();
    }
}
