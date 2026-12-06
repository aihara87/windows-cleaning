using System.Diagnostics;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Ml;

namespace WindowsCleaner.App.ViewModels;

public sealed class SettingsViewModel : ObservableObject
{
    private const int MinAllowedAgeHours = 0;
    private const int MaxAllowedAgeHours = 720;

    private readonly ThemeService _themeService;
    private readonly AppSettingsStore _settingsStore;
    private readonly OnnxFolderClassifier _onnxClassifier;
    private readonly Action<string> _openFolderAction;
    private readonly Action? _onSettingsChanged;

    private string _currentTheme;
    private int _minAgeHours;
    private string _minAgeHoursInput;
    private string _errorMessage = string.Empty;
    private string _statusMessage = string.Empty;

    public SettingsViewModel(
        ThemeService themeService,
        AppSettingsStore settingsStore,
        OnnxFolderClassifier onnxClassifier,
        Action<string>? openFolderAction = null,
        Action? onSettingsChanged = null)
    {
        _themeService = themeService ?? throw new ArgumentNullException(nameof(themeService));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _onnxClassifier = onnxClassifier ?? throw new ArgumentNullException(nameof(onnxClassifier));
        _openFolderAction = openFolderAction ?? OpenFolderWithShell;
        _onSettingsChanged = onSettingsChanged;

        var loaded = _settingsStore.Load();
        _currentTheme = ThemeService.NormalizeThemeName(loaded.Theme);
        _minAgeHours = Math.Clamp(loaded.TempMinAgeHours, MinAllowedAgeHours, MaxAllowedAgeHours);
        _minAgeHoursInput = _minAgeHours.ToString(CultureInfo.InvariantCulture);

        ToggleThemeCommand = new RelayCommand(ToggleTheme);
        SelectDarkThemeCommand = new RelayCommand(() => ApplyTheme(ThemeService.DarkThemeName));
        SelectLightThemeCommand = new RelayCommand(() => ApplyTheme(ThemeService.LightThemeName));
        SaveMinAgeCommand = new RelayCommand(SaveMinAgeFromInput);
        OpenConfigFolderCommand = new RelayCommand(OpenConfigFolder);
    }

    public RelayCommand ToggleThemeCommand { get; }
    public RelayCommand SelectDarkThemeCommand { get; }
    public RelayCommand SelectLightThemeCommand { get; }
    public RelayCommand SaveMinAgeCommand { get; }
    public RelayCommand OpenConfigFolderCommand { get; }

    public string AppDataDirectory => _settingsStore.AppDataDirectory;
    public string SettingsFilePath => _settingsStore.SettingsPath;
    public bool IsModelLoaded => _onnxClassifier.IsModelLoaded;
    public string OnnxModelStatus => _onnxClassifier.StatusMessage;
    public string OnnxModelBadgeText => IsModelLoaded ? "AKTIF" : "TIDAK AKTIF";

    public bool IsDarkTheme => string.Equals(_currentTheme, ThemeService.DarkThemeName, StringComparison.OrdinalIgnoreCase);
    public bool IsLightTheme => !IsDarkTheme;
    public string ActiveThemeDisplayText => IsDarkTheme ? "Mode Gelap (Clean Slate)" : "Mode Terang";

    public int MinAgeHours
    {
        get => _minAgeHours;
        set
        {
            int clamped = Math.Clamp(value, MinAllowedAgeHours, MaxAllowedAgeHours);
            bool changed = SetProperty(ref _minAgeHours, clamped);
            string formatted = clamped.ToString(CultureInfo.InvariantCulture);
            if (!string.Equals(_minAgeHoursInput, formatted, StringComparison.Ordinal))
            {
                _minAgeHoursInput = formatted;
                OnPropertyChanged(nameof(MinAgeHoursInput));
            }

            if (changed)
            {
                PersistSettings($"Batas umur minimal file sementara disimpan: {clamped} jam.");
            }
        }
    }

    public string MinAgeHoursInput
    {
        get => _minAgeHoursInput;
        set
        {
            if (SetProperty(ref _minAgeHoursInput, value))
            {
                ErrorMessage = string.Empty;
            }
        }
    }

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

    private void ToggleTheme()
    {
        string next = IsDarkTheme ? ThemeService.LightThemeName : ThemeService.DarkThemeName;
        ApplyTheme(next);
    }

    private void ApplyTheme(string themeName)
    {
        string normalized = ThemeService.NormalizeThemeName(themeName);
        _currentTheme = normalized;
        _themeService.ApplyTheme(normalized);

        OnPropertyChanged(nameof(IsDarkTheme));
        OnPropertyChanged(nameof(IsLightTheme));
        OnPropertyChanged(nameof(ActiveThemeDisplayText));

        PersistSettings($"Tema aktif diubah ke {(IsDarkTheme ? "Mode Gelap" : "Mode Terang")}.");
    }

    private void SaveMinAgeFromInput()
    {
        ErrorMessage = string.Empty;
        if (!int.TryParse(_minAgeHoursInput?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
        {
            ErrorMessage = "Masukkan angka bulat dalam jam (0 sampai 720) untuk umur minimal file sementara.";
            return;
        }

        int clamped = Math.Clamp(parsed, MinAllowedAgeHours, MaxAllowedAgeHours);
        _minAgeHours = clamped;
        _minAgeHoursInput = clamped.ToString(CultureInfo.InvariantCulture);
        OnPropertyChanged(nameof(MinAgeHours));
        OnPropertyChanged(nameof(MinAgeHoursInput));

        string note = parsed != clamped
            ? $"Nilai disesuaikan ke batas yang diizinkan ({clamped} jam) dan disimpan."
            : $"Batas umur minimal file sementara disimpan: {clamped} jam.";
        PersistSettings(note);
    }

    private void PersistSettings(string confirmationMessage)
    {
        ErrorMessage = string.Empty;
        try
        {
            _settingsStore.Save(new AppSettings
            {
                Theme = _currentTheme,
                TempMinAgeHours = _minAgeHours,
                PreferRecycleBinForConfirm = true
            });
            StatusMessage = confirmationMessage;
            _onSettingsChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Gagal menyimpan pengaturan ke disk: {ex.Message}";
        }
    }

    private void OpenConfigFolder()
    {
        ErrorMessage = string.Empty;
        try
        {
            Directory.CreateDirectory(_settingsStore.AppDataDirectory);
            _openFolderAction(_settingsStore.AppDataDirectory);
            StatusMessage = $"Membuka folder konfigurasi: {_settingsStore.AppDataDirectory}";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Gagal membuka folder konfigurasi: {ex.Message}";
        }
    }

    private static void OpenFolderWithShell(string directoryPath)
    {
        Process.Start(new ProcessStartInfo
        {
            FileName = directoryPath,
            UseShellExecute = true
        });
    }
}
