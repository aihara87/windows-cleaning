using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Helpers;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.App.ViewModels;

public sealed class AiDetectionItemViewModel : ObservableObject
{
    public AiDetectionItemViewModel(AiScanEntry entry)
    {
        Entry = entry ?? throw new ArgumentNullException(nameof(entry));
        var candidate = entry.Candidate;
        var classification = entry.Classification;

        Path = candidate.Path;
        Zone = classification.Zone;
        CategoryName = classification.CategoryName;
        Reason = classification.Reason;
        TotalBytes = candidate.TotalBytes;
        SizeText = ByteSizeFormatter.Format(candidate.TotalBytes);
        FileCountText = LocalizationService.Current.Format(
            "Str_Common_FilesUnit",
            candidate.FileCount.ToString("N0", CultureInfo.InvariantCulture));
        LastModifiedText = candidate.LatestWriteUtc.ToLocalTime().ToString("dd MMM yyyy", CultureInfo.InvariantCulture);

        ConfidenceText = classification.Confidence.HasValue
            ? $"{(classification.Confidence.Value * 100.0).ToString("0.0", CultureInfo.InvariantCulture)}%"
            : "Fallback";

        ZoneBadgeText = Zone switch
        {
            SafetyZone.Safe => LocalizationService.Current.Get("Str_Common_ZoneSafe", "AMAN"),
            SafetyZone.Protected => LocalizationService.Current.Get("Str_Common_ZoneProtected", "DILARANG"),
            _ => LocalizationService.Current.Get("Str_Common_ZoneConfirmFull", "PERLU PERSETUJUAN")
        };

        var reasons = classification.TopFeatures?
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Take(3)
            .ToList() ?? new List<string>();

        if (reasons.Count == 0 && !string.IsNullOrWhiteSpace(classification.Reason))
        {
            reasons.Add(classification.Reason);
        }

        TopReasons = reasons;
    }

    public AiScanEntry Entry { get; }
    public string Path { get; }
    public SafetyZone Zone { get; }
    public string CategoryName { get; }
    public string Reason { get; }
    public long TotalBytes { get; }
    public string SizeText { get; }
    public string FileCountText { get; }
    public string LastModifiedText { get; }
    public string ConfidenceText { get; }
    public string ZoneBadgeText { get; }
    public IReadOnlyList<string> TopReasons { get; }

    public bool IsSafeZone => Zone == SafetyZone.Safe;
    public bool IsConfirmZone => Zone == SafetyZone.Confirm;
    public bool IsProtectedZone => Zone == SafetyZone.Protected;
}

public sealed class AiDetectionViewModel : ObservableObject
{
    private readonly OnnxFolderClassifier _onnxClassifier;
    private readonly UserOverrideStore _userOverrides;
    private readonly Action? _startScanAction;
    private readonly Action? _cancelScanAction;
    private readonly Action<int>? _onReviewCountChanged;
    private readonly Action? _onOverrideChanged;

    private bool _hasScanned;
    private bool _isScanning;
    private string _currentScanPath = string.Empty;
    private string _errorMessage = string.Empty;
    private string _feedbackMessage = string.Empty;

    public AiDetectionViewModel(
        OnnxFolderClassifier onnxClassifier,
        UserOverrideStore userOverrides,
        Action? startScanAction = null,
        Action? cancelScanAction = null,
        Action<int>? onReviewCountChanged = null,
        Action? onOverrideChanged = null)
    {
        _onnxClassifier = onnxClassifier ?? throw new ArgumentNullException(nameof(onnxClassifier));
        _userOverrides = userOverrides ?? throw new ArgumentNullException(nameof(userOverrides));
        _startScanAction = startScanAction;
        _cancelScanAction = cancelScanAction;
        _onReviewCountChanged = onReviewCountChanged;
        _onOverrideChanged = onOverrideChanged;

        Items = new ObservableCollection<AiDetectionItemViewModel>();

        StartScanCommand = new RelayCommand(() => _startScanAction?.Invoke(), () => _startScanAction != null && !IsScanning);
        CancelScanCommand = new RelayCommand(() => _cancelScanAction?.Invoke(), () => _cancelScanAction != null && IsScanning);
        MarkSafeCommand = new RelayCommand(
            param => ApplyOverride(param as AiDetectionItemViewModel, SafetyZone.Safe),
            param => param is AiDetectionItemViewModel);
        MarkProtectedCommand = new RelayCommand(
            param => ApplyOverride(param as AiDetectionItemViewModel, SafetyZone.Protected),
            param => param is AiDetectionItemViewModel);
    }

    public ObservableCollection<AiDetectionItemViewModel> Items { get; }

    public RelayCommand StartScanCommand { get; }
    public RelayCommand CancelScanCommand { get; }
    public RelayCommand MarkSafeCommand { get; }
    public RelayCommand MarkProtectedCommand { get; }

    public bool IsModelLoaded => _onnxClassifier.IsModelLoaded;
    public bool ShowFallbackBanner => !IsModelLoaded;
    public string ModelStatusMessage => _onnxClassifier.StatusMessage;

    public bool HasScanned
    {
        get => _hasScanned;
        private set
        {
            if (SetProperty(ref _hasScanned, value))
            {
                NotifyVisibilityStates();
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
                StartScanCommand.RaiseCanExecuteChanged();
                CancelScanCommand.RaiseCanExecuteChanged();
                NotifyVisibilityStates();
            }
        }
    }

    public string CurrentScanPath
    {
        get => _currentScanPath;
        private set => SetProperty(ref _currentScanPath, value);
    }

    public string ErrorMessage
    {
        get => _errorMessage;
        private set
        {
            if (SetProperty(ref _errorMessage, value))
            {
                OnPropertyChanged(nameof(HasError));
                NotifyVisibilityStates();
            }
        }
    }

    public bool HasError => !string.IsNullOrWhiteSpace(_errorMessage);

    public string FeedbackMessage
    {
        get => _feedbackMessage;
        private set
        {
            if (SetProperty(ref _feedbackMessage, value))
            {
                OnPropertyChanged(nameof(HasFeedback));
            }
        }
    }

    public bool HasFeedback => !string.IsNullOrWhiteSpace(_feedbackMessage);

    public bool HasItems => Items.Count > 0;
    public bool ShowPreScanEmptyState => !HasScanned && !IsScanning && !HasError;
    public bool ShowNoResultsEmptyState => HasScanned && !IsScanning && !HasError && Items.Count == 0;
    public string SummaryCountText =>
        LocalizationService.Current.Format("Str_Ai_SummaryCountFmt", Items.Count.ToString("N0", CultureInfo.InvariantCulture));

    public void SetScanningState(bool isScanning, string currentPath = "")
    {
        IsScanning = isScanning;
        CurrentScanPath = currentPath;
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

    public void LoadEntries(IReadOnlyList<AiScanEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);

        Items.Clear();
        foreach (var entry in entries
                     .Where(e => e.Classification.Source != ClassificationSource.UserOverride)
                     .OrderByDescending(e => e.Candidate.TotalBytes)
                     .ThenBy(e => e.Candidate.Path, StringComparer.OrdinalIgnoreCase))
        {
            Items.Add(new AiDetectionItemViewModel(entry));
        }

        HasScanned = true;
        IsScanning = false;
        ErrorMessage = string.Empty;
        FeedbackMessage = string.Empty;
        NotifyListChanged();
        _onReviewCountChanged?.Invoke(Items.Count);
    }

    private void ApplyOverride(AiDetectionItemViewModel? item, SafetyZone zone)
    {
        if (item == null)
        {
            return;
        }

        ErrorMessage = string.Empty;
        bool saved;
        string error;
        try
        {
            saved = _userOverrides.TrySetOverride(item.Path, zone, out error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            ErrorMessage = $"Gagal menyimpan user_overrides.json ke disk: {ex.Message}";
            return;
        }

        if (!saved)
        {
            ErrorMessage = string.IsNullOrWhiteSpace(error)
                ? "Gagal menyimpan keputusan pengguna untuk folder tersebut."
                : error;
            return;
        }

        Items.Remove(item);
        FeedbackMessage = zone == SafetyZone.Safe
            ? $"Folder '{item.Path}' ditandai Aman Permanen dan disimpan ke user_overrides.json."
            : $"Folder '{item.Path}' ditambahkan ke daftar Dilindungi (Jangan Hapus).";

        NotifyListChanged();
        _onReviewCountChanged?.Invoke(Items.Count);
        _onOverrideChanged?.Invoke();
    }

    private void NotifyListChanged()
    {
        OnPropertyChanged(nameof(HasItems));
        OnPropertyChanged(nameof(SummaryCountText));
        NotifyVisibilityStates();
    }

    private void NotifyVisibilityStates()
    {
        OnPropertyChanged(nameof(ShowPreScanEmptyState));
        OnPropertyChanged(nameof(ShowNoResultsEmptyState));
    }
}
