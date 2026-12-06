using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.App.ViewModels;

public sealed class ProtectedEntryViewModel : ObservableObject
{
    public ProtectedEntryViewModel(string path, SafetyZone zone, bool isSystemBlocklist)
    {
        Path = path ?? throw new ArgumentNullException(nameof(path));
        Zone = zone;
        IsSystemBlocklist = isSystemBlocklist;

        ZoneBadgeText = isSystemBlocklist
            ? "DILARANG (SISTEM)"
            : zone == SafetyZone.Safe
                ? "AMAN (PENGGUNA)"
                : "DILARANG (PENGGUNA)";

        SourceDescription = isSystemBlocklist
            ? "Terkunci permanen oleh Hard Blocklist sistem (hanya baca)."
            : zone == SafetyZone.Safe
                ? "Ditandai Aman Permanen oleh pengguna (user_overrides.json)."
                : "Dikecualikan dari pembersihan oleh pengguna (user_overrides.json).";
    }

    public string Path { get; }
    public SafetyZone Zone { get; }
    public bool IsSystemBlocklist { get; }
    public bool CanRemove => !IsSystemBlocklist;
    public bool IsUserSafeOverride => !IsSystemBlocklist && Zone == SafetyZone.Safe;
    public string ZoneBadgeText { get; }
    public string SourceDescription { get; }
}

public sealed class ProtectedViewModel : ObservableObject
{
    private readonly HardBlocklistGuard _blocklist;
    private readonly UserOverrideStore _userOverrides;
    private readonly Action? _onOverrideChanged;

    private string _errorMessage = string.Empty;
    private string _statusMessage = string.Empty;

    public ProtectedViewModel(
        HardBlocklistGuard blocklist,
        UserOverrideStore userOverrides,
        Action? onOverrideChanged = null)
    {
        _blocklist = blocklist ?? throw new ArgumentNullException(nameof(blocklist));
        _userOverrides = userOverrides ?? throw new ArgumentNullException(nameof(userOverrides));
        _onOverrideChanged = onOverrideChanged;

        SystemBlocklistEntries = new ObservableCollection<ProtectedEntryViewModel>();
        UserOverrideEntries = new ObservableCollection<ProtectedEntryViewModel>();

        RefreshCommand = new RelayCommand(Refresh);
        RemoveOverrideCommand = new RelayCommand(
            param => RemoveOverride(param as ProtectedEntryViewModel),
            param => param is ProtectedEntryViewModel entry && entry.CanRemove);

        Refresh();
    }

    public ObservableCollection<ProtectedEntryViewModel> SystemBlocklistEntries { get; }
    public ObservableCollection<ProtectedEntryViewModel> UserOverrideEntries { get; }

    public RelayCommand RefreshCommand { get; }
    public RelayCommand RemoveOverrideCommand { get; }

    public string ErrorMessage
    {
        get => _errorMessage;
        private set
        {
            if (SetProperty(ref _errorMessage, value))
            {
                OnPropertyChanged(nameof(HasError));
            }
        }
    }

    public bool HasError => !string.IsNullOrWhiteSpace(_errorMessage);

    public string StatusMessage
    {
        get => _statusMessage;
        private set
        {
            if (SetProperty(ref _statusMessage, value))
            {
                OnPropertyChanged(nameof(HasStatusMessage));
            }
        }
    }

    public bool HasStatusMessage => !string.IsNullOrWhiteSpace(_statusMessage);

    public bool HasUserOverrides => UserOverrideEntries.Count > 0;
    public int TotalProtectedCount =>
        SystemBlocklistEntries.Count + UserOverrideEntries.Count(e => e.Zone == SafetyZone.Protected);
    public string SystemBlocklistCountText =>
        LocalizationService.Current.Format("Str_Protected_CountBlocklistFmt", SystemBlocklistEntries.Count.ToString("N0", CultureInfo.InvariantCulture));
    public string UserOverridesCountText =>
        LocalizationService.Current.Format("Str_Protected_CountOverrideFmt", UserOverrideEntries.Count.ToString("N0", CultureInfo.InvariantCulture));

    public void Refresh()
    {
        ErrorMessage = string.Empty;

        SystemBlocklistEntries.Clear();
        foreach (string prefix in _blocklist.GetExpandedPrefixes()
                     .OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            SystemBlocklistEntries.Add(new ProtectedEntryViewModel(prefix, SafetyZone.Protected, isSystemBlocklist: true));
        }

        UserOverrideEntries.Clear();
        var overrides = _userOverrides.LoadAll(out string? warning);
        foreach (var (path, zone) in overrides.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            UserOverrideEntries.Add(new ProtectedEntryViewModel(path, zone, isSystemBlocklist: false));
        }

        if (!string.IsNullOrWhiteSpace(warning))
        {
            ErrorMessage = warning;
        }

        NotifyCounts();
    }

    private void RemoveOverride(ProtectedEntryViewModel? entry)
    {
        if (entry == null)
        {
            return;
        }

        if (entry.IsSystemBlocklist)
        {
            ErrorMessage = "Jalur Hard Blocklist sistem bersifat permanen dan tidak dapat dihapus.";
            return;
        }

        ErrorMessage = string.Empty;
        bool removed;
        try
        {
            removed = _userOverrides.TryRemoveOverride(entry.Path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            ErrorMessage = $"Gagal memperbarui user_overrides.json di disk: {ex.Message}";
            return;
        }

        if (!removed)
        {
            Refresh();
            ErrorMessage = $"Pengecualian untuk '{entry.Path}' tidak ditemukan atau sudah dihapus.";
            return;
        }

        UserOverrideEntries.Remove(entry);
        StatusMessage = $"Pengecualian pengguna untuk '{entry.Path}' telah dihapus.";
        NotifyCounts();
        _onOverrideChanged?.Invoke();
    }

    private void NotifyCounts()
    {
        OnPropertyChanged(nameof(HasUserOverrides));
        OnPropertyChanged(nameof(TotalProtectedCount));
        OnPropertyChanged(nameof(SystemBlocklistCountText));
        OnPropertyChanged(nameof(UserOverridesCountText));
    }
}
