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
    private readonly LocalizationService _localization;
    private readonly Action<string> _openFolderAction;
    private readonly Action? _onSettingsChanged;

    private string _currentTheme;
    private string _currentLanguage;
    private int _minAgeHours;
    private string _minAgeHoursInput;
    private string _errorMessage = string.Empty;
    private string _statusMessage = string.Empty;

    public SettingsViewModel(
        ThemeService themeService,
        AppSettingsStore settingsStore,
        OnnxFolderClassifier onnxClassifier,
        Action<string>? openFolderAction = null,
        Action? onSettingsChanged = null,
        LocalizationService? localizationService = null)
    {
        _themeService = themeService ?? throw new ArgumentNullException(nameof(themeService));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _onnxClassifier = onnxClassifier ?? throw new ArgumentNullException(nameof(onnxClassifier));
        _localization = localizationService ?? LocalizationService.Current;
        _openFolderAction = openFolderAction ?? OpenFolderWithShell;
        _onSettingsChanged = onSettingsChanged;

        var loaded = _settingsStore.Load();
        _currentTheme = ThemeService.NormalizeThemeName(loaded.Theme);
        _currentLanguage = LocalizationService.NormalizeLanguageCode(loaded.Language);
        _minAgeHours = Math.Clamp(loaded.TempMinAgeHours, MinAllowedAgeHours, MaxAllowedAgeHours);
        _minAgeHoursInput = _minAgeHours.ToString(CultureInfo.InvariantCulture);

        ToggleThemeCommand = new RelayCommand(ToggleTheme);
        SelectDarkThemeCommand = new RelayCommand(() => ApplyTheme(ThemeService.DarkThemeName));
        SelectLightThemeCommand = new RelayCommand(() => ApplyTheme(ThemeService.LightThemeName));
        ToggleLanguageCommand = new RelayCommand(ToggleLanguage);
        SelectIndonesianCommand = new RelayCommand(() => ApplyLanguage(LocalizationService.IndonesianCode));
        SelectEnglishCommand = new RelayCommand(() => ApplyLanguage(LocalizationService.EnglishCode));
        SaveMinAgeCommand = new RelayCommand(SaveMinAgeFromInput);
        OpenConfigFolderCommand = new RelayCommand(OpenConfigFolder);

        _localization.LanguageChanged += OnLanguageChanged;
    }

    public RelayCommand ToggleThemeCommand { get; }
    public RelayCommand SelectDarkThemeCommand { get; }
    public RelayCommand SelectLightThemeCommand { get; }
    public RelayCommand ToggleLanguageCommand { get; }
    public RelayCommand SelectIndonesianCommand { get; }
    public RelayCommand SelectEnglishCommand { get; }
    public RelayCommand SaveMinAgeCommand { get; }
    public RelayCommand OpenConfigFolderCommand { get; }

    public string AppDataDirectory => _settingsStore.AppDataDirectory;
    public string SettingsFilePath => _settingsStore.SettingsPath;
    public bool IsModelLoaded => _onnxClassifier.IsModelLoaded;
    public string OnnxModelStatus => _onnxClassifier.StatusMessage;
    public string OnnxModelBadgeText => IsModelLoaded
        ? _localization.Get("Str_Settings_BadgeActive", "AKTIF")
        : _localization.Get("Str_Settings_BadgeInactive", "TIDAK AKTIF");

    public bool IsDarkTheme => string.Equals(_currentTheme, ThemeService.DarkThemeName, StringComparison.OrdinalIgnoreCase);
    public bool IsLightTheme => !IsDarkTheme;
    public string ActiveThemeDisplayText => IsDarkTheme
        ? _localization.Get("Str_Settings_ThemeDarkDisplay", "Mode Gelap (Clean Slate)")
        : _localization.Get("Str_Settings_ThemeLightDisplay", "Mode Terang");

    public bool IsIndonesian => string.Equals(_currentLanguage, LocalizationService.IndonesianCode, StringComparison.OrdinalIgnoreCase);
    public bool IsEnglish => !IsIndonesian;
    public string ActiveLanguageDisplayText => IsEnglish ? "English" : "Bahasa Indonesia";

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
                PersistSettings(_localization.Format("Str_Settings_SavedMinAgeFmt", clamped));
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

    private void ToggleLanguage()
    {
        string next = IsIndonesian ? LocalizationService.EnglishCode : LocalizationService.IndonesianCode;
        ApplyLanguage(next);
    }

    private void ApplyLanguage(string languageCode)
    {
        string normalized = LocalizationService.NormalizeLanguageCode(languageCode);
        _currentLanguage = normalized;
        _localization.ApplyLanguage(normalized);

        OnPropertyChanged(nameof(IsIndonesian));
        OnPropertyChanged(nameof(IsEnglish));
        OnPropertyChanged(nameof(ActiveLanguageDisplayText));
        OnPropertyChanged(nameof(ActiveThemeDisplayText));
        OnPropertyChanged(nameof(OnnxModelBadgeText));

        PersistSettings(_localization.Format("Str_Settings_SavedLanguageFmt", ActiveLanguageDisplayText));
    }

    private void OnLanguageChanged(object? sender, string languageCode)
    {
        _currentLanguage = LocalizationService.NormalizeLanguageCode(languageCode);
        OnPropertyChanged(nameof(IsIndonesian));
        OnPropertyChanged(nameof(IsEnglish));
        OnPropertyChanged(nameof(ActiveLanguageDisplayText));
        OnPropertyChanged(nameof(ActiveThemeDisplayText));
        OnPropertyChanged(nameof(OnnxModelBadgeText));
    }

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

        string themeDisplay = IsDarkTheme
            ? _localization.Get("Str_Settings_ThemeDarkDisplay", "Mode Gelap")
            : _localization.Get("Str_Settings_ThemeLightDisplay", "Mode Terang");
        PersistSettings(_localization.Format("Str_Settings_SavedThemeFmt", themeDisplay));
    }

    private void SaveMinAgeFromInput()
    {
        ErrorMessage = string.Empty;
        if (!int.TryParse(_minAgeHoursInput?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
        {
            ErrorMessage = _localization.Get("Str_Settings_InvalidMinAge");
            return;
        }

        int clamped = Math.Clamp(parsed, MinAllowedAgeHours, MaxAllowedAgeHours);
        _minAgeHours = clamped;
        _minAgeHoursInput = clamped.ToString(CultureInfo.InvariantCulture);
        OnPropertyChanged(nameof(MinAgeHours));
        OnPropertyChanged(nameof(MinAgeHoursInput));

        string note = parsed != clamped
            ? _localization.Format("Str_Settings_ClampedMinAgeFmt", clamped)
            : _localization.Format("Str_Settings_SavedMinAgeFmt", clamped);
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
                Language = _currentLanguage,
                TempMinAgeHours = _minAgeHours,
                PreferRecycleBinForConfirm = true
            });
            StatusMessage = confirmationMessage;
            _onSettingsChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ErrorMessage = _localization.Format("Str_Settings_SaveFailedFmt", ex.Message);
        }
    }

    private void OpenConfigFolder()
    {
        ErrorMessage = string.Empty;
        try
        {
            Directory.CreateDirectory(_settingsStore.AppDataDirectory);
            _openFolderAction(_settingsStore.AppDataDirectory);
            StatusMessage = _localization.Format("Str_Settings_OpenFolderStatusFmt", _settingsStore.AppDataDirectory);
        }
        catch (Exception ex)
        {
            ErrorMessage = _localization.Format("Str_Settings_OpenFolderFailedFmt", ex.Message);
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
