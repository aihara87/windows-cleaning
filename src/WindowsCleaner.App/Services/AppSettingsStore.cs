using System.IO;
using System.Text;
using System.Text.Json;

namespace WindowsCleaner.App.Services;

public sealed class AppSettings
{
    public string Theme { get; set; } = ThemeService.DarkThemeName;
    public string Language { get; set; } = LocalizationService.IndonesianCode;
    public int TempMinAgeHours { get; set; } = 24;
    public bool PreferRecycleBinForConfirm { get; set; } = true;
}

public sealed class AppSettingsStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly string _settingsPath;

    public AppSettingsStore(string? settingsPath = null)
    {
        AppDataDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WindowsCleaner");
        _settingsPath = string.IsNullOrWhiteSpace(settingsPath)
            ? Path.Combine(AppDataDirectory, "settings.json")
            : settingsPath;
    }

    public string AppDataDirectory { get; }
    public string SettingsPath => _settingsPath;

    public AppSettings Load()
    {
        if (!File.Exists(_settingsPath))
        {
            return new AppSettings();
        }

        try
        {
            string json = File.ReadAllText(_settingsPath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
            loaded.Theme = ThemeService.NormalizeThemeName(loaded.Theme);
            loaded.Language = LocalizationService.NormalizeLanguageCode(loaded.Language);
            loaded.TempMinAgeHours = Math.Clamp(loaded.TempMinAgeHours, 0, 720);
            return loaded;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var normalized = new AppSettings
        {
            Theme = ThemeService.NormalizeThemeName(settings.Theme),
            Language = LocalizationService.NormalizeLanguageCode(settings.Language),
            TempMinAgeHours = Math.Clamp(settings.TempMinAgeHours, 0, 720),
            PreferRecycleBinForConfirm = settings.PreferRecycleBinForConfirm
        };

        string? dir = Path.GetDirectoryName(_settingsPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string json = JsonSerializer.Serialize(normalized, SerializerOptions);
        File.WriteAllText(_settingsPath, json, Utf8NoBom);
    }
}
