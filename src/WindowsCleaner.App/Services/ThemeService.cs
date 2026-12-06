using System.Windows;

namespace WindowsCleaner.App.Services;

public sealed class ThemeService
{
    public const string DarkThemeName = "Dark";
    public const string LightThemeName = "Light";

    private const string DarkThemeSuffix = "Themes/DarkTheme.xaml";
    private const string LightThemeSuffix = "Themes/LightTheme.xaml";
    private const string DarkThemePackUri = "pack://application:,,,/WindowsCleaner.App;component/Themes/DarkTheme.xaml";
    private const string LightThemePackUri = "pack://application:,,,/WindowsCleaner.App;component/Themes/LightTheme.xaml";

    public string CurrentTheme { get; private set; } = DarkThemeName;

    public event EventHandler<string>? ThemeChanged;

    public static string NormalizeThemeName(string? themeName) =>
        string.Equals(themeName, LightThemeName, StringComparison.OrdinalIgnoreCase)
            ? LightThemeName
            : DarkThemeName;

    public void ApplyTheme(string themeName)
    {
        string normalized = NormalizeThemeName(themeName);
        CurrentTheme = normalized;

        var app = Application.Current;
        if (app == null ||
            app.Dispatcher.HasShutdownStarted ||
            app.Dispatcher.HasShutdownFinished ||
            !app.Dispatcher.Thread.IsAlive)
        {
            ThemeChanged?.Invoke(this, CurrentTheme);
            return;
        }

        string targetSource = normalized == LightThemeName ? LightThemePackUri : DarkThemePackUri;
        if (app.Dispatcher.CheckAccess())
        {
            SwapThemeDictionary(app, targetSource);
        }
        else
        {
            app.Dispatcher.Invoke(() => SwapThemeDictionary(app, targetSource));
        }

        ThemeChanged?.Invoke(this, CurrentTheme);
    }

    private static void SwapThemeDictionary(Application app, string targetSource)
    {
        var newDictionary = new ResourceDictionary
        {
            Source = new Uri(targetSource, UriKind.Absolute)
        };

        var merged = app.Resources.MergedDictionaries;
        ResourceDictionary? existingTheme = null;
        foreach (var dict in merged)
        {
            string? src = dict.Source?.OriginalString;
            if (src != null &&
                (src.EndsWith(DarkThemeSuffix, StringComparison.OrdinalIgnoreCase) ||
                 src.EndsWith(LightThemeSuffix, StringComparison.OrdinalIgnoreCase)))
            {
                existingTheme = dict;
                break;
            }
        }

        if (existingTheme != null)
        {
            int idx = merged.IndexOf(existingTheme);
            merged[idx] = newDictionary;
        }
        else
        {
            merged.Insert(0, newDictionary);
        }
    }
}
