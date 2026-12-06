using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Helpers;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.App.ViewModels;

public sealed class DriveSummaryItem : ObservableObject
{
    private readonly Action? _onSelectionChanged;
    private bool _isSelectedForScan;

    public DriveSummaryItem(
        string driveName,
        string rootPath,
        string displayName,
        long totalBytes,
        long freeBytes,
        long usedBytes,
        double usedPercent,
        string usedText,
        string freeText,
        string totalText,
        string usageLabel,
        bool isSystemDrive,
        bool isSelectedForScan,
        Action? onSelectionChanged = null)
    {
        DriveName = driveName;
        RootPath = rootPath;
        DisplayName = displayName;
        TotalBytes = totalBytes;
        FreeBytes = freeBytes;
        UsedBytes = usedBytes;
        UsedPercent = usedPercent;
        UsedText = usedText;
        FreeText = freeText;
        TotalText = totalText;
        UsageLabel = usageLabel;
        IsSystemDrive = isSystemDrive;
        _isSelectedForScan = isSelectedForScan;
        _onSelectionChanged = onSelectionChanged;
    }

    public string DriveName { get; }
    public string RootPath { get; }
    public string DisplayName { get; }
    public long TotalBytes { get; }
    public long FreeBytes { get; }
    public long UsedBytes { get; }
    public double UsedPercent { get; }
    public string UsedText { get; }
    public string FreeText { get; }
    public string TotalText { get; }
    public string UsageLabel { get; }
    public bool IsSystemDrive { get; }

    public string SelectionAutomationName =>
        LocalizationService.Current.Format("Str_Overview_IncludeDriveFmt", DisplayName);

    public bool IsSelectedForScan
    {
        get => _isSelectedForScan;
        set
        {
            if (SetProperty(ref _isSelectedForScan, value))
            {
                _onSelectionChanged?.Invoke();
            }
        }
    }
}

public sealed class OverviewViewModel : ObservableObject
{
    private readonly IElevationService _elevationService;
    private readonly Action _startScanAction;
    private readonly Action _cancelScanAction;
    private readonly Action _openCleaningAction;
    private readonly LocalizationService _localization;

    private bool _hasScanned;
    private bool _isScanning;
    private string _currentScanPath = string.Empty;
    private int _filesScanned;
    private long _bytesScanned;
    private DateTime? _lastScanLocalTime;
    private string _lastScanTimeText;
    private long _safeZoneBytes;
    private int _safeZoneItemCount;
    private long _confirmZoneBytes;
    private int _confirmZoneItemCount;
    private int _protectedRuleCount;
    private int _aiDetectedCount;
    private string _onnxModelStatus;
    private string _errorMessage = string.Empty;

    public OverviewViewModel(
        IElevationService elevationService,
        Action startScanAction,
        Action cancelScanAction,
        Action openCleaningAction,
        LocalizationService? localizationService = null)
    {
        _elevationService = elevationService ?? throw new ArgumentNullException(nameof(elevationService));
        _startScanAction = startScanAction ?? throw new ArgumentNullException(nameof(startScanAction));
        _cancelScanAction = cancelScanAction ?? throw new ArgumentNullException(nameof(cancelScanAction));
        _openCleaningAction = openCleaningAction ?? throw new ArgumentNullException(nameof(openCleaningAction));
        _localization = localizationService ?? LocalizationService.Current;
        _lastScanTimeText = _localization.Get("Str_Overview_NeverScanned", "Belum pernah dipindai");
        _onnxModelStatus = _localization.Get("Str_Overview_ModelNotActive", "Model AI lokal belum aktif");

        Drives = new ObservableCollection<DriveSummaryItem>();
        StartScanCommand = new RelayCommand(_startScanAction, () => !IsScanning && HasSelectedDrive);
        CancelScanCommand = new RelayCommand(_cancelScanAction, () => IsScanning);
        OpenCleaningCommand = new RelayCommand(_openCleaningAction, () => HasScanned && !IsScanning);
        RefreshDrivesCommand = new RelayCommand(RefreshDrives);
        ElevateAdminCommand = new RelayCommand(ExecuteElevateAdmin, () => !IsElevated);

        _localization.LanguageChanged += OnLanguageChanged;
        RefreshDrives();
    }

    public ObservableCollection<DriveSummaryItem> Drives { get; }

    public RelayCommand StartScanCommand { get; }
    public RelayCommand CancelScanCommand { get; }
    public RelayCommand OpenCleaningCommand { get; }
    public RelayCommand RefreshDrivesCommand { get; }
    public RelayCommand ElevateAdminCommand { get; }

    public bool HasSelectedDrive => Drives.Count == 0 || Drives.Any(d => d.IsSelectedForScan);

    public bool IsSystemDriveSelected => Drives.Any(d => d.IsSelectedForScan && d.IsSystemDrive);

    public string SelectedDrivesLabel
    {
        get
        {
            var selected = Drives.Where(d => d.IsSelectedForScan).Select(d => d.DriveName).ToList();
            if (selected.Count == 0)
            {
                return Drives.Count == 0
                    ? _localization.Get("Str_Overview_SystemDriveFallbackLabel", "Drive Sistem")
                    : _localization.Get("Str_Overview_NoDriveSelected", "Belum ada drive dipilih");
            }

            return $"Drive {string.Join(", ", selected)}";
        }
    }

    public string ScanButtonText => HasSelectedDrive
        ? _localization.Format("Str_Overview_ScanSelectedFmt", SelectedDrivesLabel)
        : _localization.Get("Str_Overview_SelectDriveFirst", "Pilih Drive Dahulu");

    public string StartScanButtonText => HasSelectedDrive
        ? _localization.Format("Str_Overview_StartScanSelectedFmt", SelectedDrivesLabel)
        : _localization.Get("Str_Overview_SelectDriveFirst", "Pilih Drive Dahulu");

    public string ScanningHeaderText => _localization.Format("Str_Overview_ScanningHeaderFmt", SelectedDrivesLabel);

    public IReadOnlyList<string> GetSelectedAdditionalDriveRoots() =>
        Drives
            .Where(d => d.IsSelectedForScan && !d.IsSystemDrive && !string.IsNullOrWhiteSpace(d.RootPath))
            .Select(d => d.RootPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public bool IsElevated => _elevationService.IsElevated;

    public string ElevationBadgeText => IsElevated
        ? _localization.Get("Str_Common_ModeAdminLabel", "Mode Administrator")
        : _localization.Get("Str_Common_ModeStandardLabel", "Mode Pengguna Standar");

    public bool HasScanned
    {
        get => _hasScanned;
        private set
        {
            if (SetProperty(ref _hasScanned, value))
            {
                OnPropertyChanged(nameof(IsEmptyState));
                OpenCleaningCommand.RaiseCanExecuteChanged();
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
                StartScanCommand.RaiseCanExecuteChanged();
                CancelScanCommand.RaiseCanExecuteChanged();
                OpenCleaningCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsEmptyState => !HasScanned && !IsScanning && !HasError;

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
        _localization.Format(
            "Str_Overview_ScanProgressFmt",
            FilesScanned.ToString("N0", CultureInfo.InvariantCulture),
            ByteSizeFormatter.Format(BytesScanned));

    public string LastScanTimeText
    {
        get => _lastScanTimeText;
        private set => SetProperty(ref _lastScanTimeText, value);
    }

    public string SafeZoneBytesText => ByteSizeFormatter.Format(_safeZoneBytes);
    public string SafeZoneDetailText => HasScanned
        ? _localization.Format("Str_Overview_SafeDetailFmt", _safeZoneItemCount.ToString("N0", CultureInfo.InvariantCulture))
        : _localization.Get("Str_Overview_NoScanData", "Belum ada data pemindaian");

    public string ConfirmZoneBytesText => ByteSizeFormatter.Format(_confirmZoneBytes);
    public string ConfirmZoneDetailText => HasScanned
        ? _localization.Format("Str_Overview_ConfirmDetailFmt", _confirmZoneItemCount.ToString("N0", CultureInfo.InvariantCulture))
        : _localization.Get("Str_Overview_NoScanData", "Belum ada data pemindaian");

    public string ProtectedCountText => _localization.Format("Str_Common_PathsUnit", _protectedRuleCount.ToString("N0", CultureInfo.InvariantCulture));
    public string ProtectedDetailText => _localization.Get("Str_Overview_ProtectedDetail", "Dikunci permanen oleh Hard Blocklist dan pengecualian pengguna");

    public string AiDetectedText => _localization.Format("Str_Common_FoldersUnit", _aiDetectedCount.ToString("N0", CultureInfo.InvariantCulture));

    public string OnnxModelStatus
    {
        get => _onnxModelStatus;
        private set => SetProperty(ref _onnxModelStatus, value);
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

    public void UpdateStaticMetadata(int protectedRuleCount, string onnxModelStatus)
    {
        _protectedRuleCount = Math.Max(0, protectedRuleCount);
        OnPropertyChanged(nameof(ProtectedCountText));
        OnnxModelStatus = string.IsNullOrWhiteSpace(onnxModelStatus)
            ? "Model AI lokal belum aktif"
            : onnxModelStatus;
    }

    public void UpdateAiDetectedCount(int aiDetectedCount)
    {
        _aiDetectedCount = Math.Max(0, aiDetectedCount);
        OnPropertyChanged(nameof(AiDetectedText));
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
        }
    }

    public void SetError(string message)
    {
        IsScanning = false;
        ErrorMessage = message;
    }

    public void UpdateScanSummary(
        IReadOnlyList<CategoryGroup> groups,
        int aiDetectedCount,
        DateTime completedLocalTime)
    {
        long safeBytes = 0;
        int safeItems = 0;
        long confirmBytes = 0;
        int confirmItems = 0;

        foreach (var group in groups)
        {
            if (group.Zone == SafetyZone.Safe)
            {
                safeBytes += group.TotalReclaimableBytes;
                safeItems += group.Items.Count;
            }
            else if (group.Zone == SafetyZone.Confirm)
            {
                confirmBytes += group.TotalReclaimableBytes;
                confirmItems += group.Items.Count;
            }
        }

        _safeZoneBytes = safeBytes;
        _safeZoneItemCount = safeItems;
        _confirmZoneBytes = confirmBytes;
        _confirmZoneItemCount = confirmItems;
        _aiDetectedCount = Math.Max(0, aiDetectedCount);

        HasScanned = true;
        IsScanning = false;
        ErrorMessage = string.Empty;
        _lastScanLocalTime = completedLocalTime;
        LastScanTimeText = _localization.Format(
            "Str_Overview_LastScanFmt",
            completedLocalTime.ToString("dd MMM yyyy HH:mm:ss", CultureInfo.InvariantCulture));

        OnPropertyChanged(nameof(SafeZoneBytesText));
        OnPropertyChanged(nameof(SafeZoneDetailText));
        OnPropertyChanged(nameof(ConfirmZoneBytesText));
        OnPropertyChanged(nameof(ConfirmZoneDetailText));
        OnPropertyChanged(nameof(AiDetectedText));

        RefreshDrives();
    }

    public void RefreshDrives()
    {
        var previousSelections = Drives.ToDictionary(
            d => d.DriveName,
            d => d.IsSelectedForScan,
            StringComparer.OrdinalIgnoreCase);

        Drives.Clear();
        string systemRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";

        try
        {
            var fixedDrives = DriveInfo.GetDrives()
                .Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
                .OrderByDescending(d => string.Equals(d.Name, systemRoot, StringComparison.OrdinalIgnoreCase))
                .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase);

            foreach (var drive in fixedDrives)
            {
                long total = Math.Max(0, drive.TotalSize);
                long free = Math.Max(0, drive.AvailableFreeSpace);
                long used = Math.Max(0, total - free);
                double usedPercent = total > 0 ? Math.Round((double)used / total * 100.0, 1) : 0.0;
                bool isSystem = string.Equals(drive.Name, systemRoot, StringComparison.OrdinalIgnoreCase);
                string driveName = drive.Name.TrimEnd('\\');
                bool isSelected = previousSelections.TryGetValue(driveName, out bool prev)
                    ? prev
                    : isSystem;

                string label = string.IsNullOrWhiteSpace(drive.VolumeLabel)
                    ? (isSystem
                        ? _localization.Get("Str_Overview_SystemDriveFallbackLabel", "Drive Sistem")
                        : _localization.Get("Str_Overview_LocalDiskFallbackLabel", "Disk Lokal"))
                    : drive.VolumeLabel;

                Drives.Add(new DriveSummaryItem(
                    driveName: driveName,
                    rootPath: drive.Name,
                    displayName: $"{driveName} ({label})",
                    totalBytes: total,
                    freeBytes: free,
                    usedBytes: used,
                    usedPercent: usedPercent,
                    usedText: ByteSizeFormatter.Format(used),
                    freeText: ByteSizeFormatter.Format(free),
                    totalText: ByteSizeFormatter.Format(total),
                    usageLabel: _localization.Format(
                        "Str_Overview_DriveUsageFmt",
                        usedPercent.ToString("0.0", CultureInfo.InvariantCulture),
                        ByteSizeFormatter.Format(free),
                        ByteSizeFormatter.Format(total)),
                    isSystemDrive: isSystem,
                    isSelectedForScan: isSelected,
                    onSelectionChanged: NotifyDriveSelectionChanged));
            }
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Gagal membaca informasi kapasitas drive: {ex.Message}";
        }

        NotifyDriveSelectionChanged();
    }

    private void NotifyDriveSelectionChanged()
    {
        OnPropertyChanged(nameof(HasSelectedDrive));
        OnPropertyChanged(nameof(IsSystemDriveSelected));
        OnPropertyChanged(nameof(SelectedDrivesLabel));
        OnPropertyChanged(nameof(ScanButtonText));
        OnPropertyChanged(nameof(StartScanButtonText));
        OnPropertyChanged(nameof(ScanningHeaderText));
        StartScanCommand.RaiseCanExecuteChanged();
    }

    private void OnLanguageChanged(object? sender, string languageCode)
    {
        LastScanTimeText = _lastScanLocalTime.HasValue
            ? _localization.Format(
                "Str_Overview_LastScanFmt",
                _lastScanLocalTime.Value.ToString("dd MMM yyyy HH:mm:ss", CultureInfo.InvariantCulture))
            : _localization.Get("Str_Overview_NeverScanned", "Belum pernah dipindai");

        OnPropertyChanged(nameof(ElevationBadgeText));
        OnPropertyChanged(nameof(ScanProgressSummary));
        OnPropertyChanged(nameof(SafeZoneDetailText));
        OnPropertyChanged(nameof(ConfirmZoneDetailText));
        OnPropertyChanged(nameof(ProtectedCountText));
        OnPropertyChanged(nameof(ProtectedDetailText));
        OnPropertyChanged(nameof(AiDetectedText));
        RefreshDrives();
    }

    private void ExecuteElevateAdmin()
    {
        if (!_elevationService.TryRestartAsAdministrator(out string? err) && !string.IsNullOrWhiteSpace(err))
        {
            ErrorMessage = err;
        }
    }
}
