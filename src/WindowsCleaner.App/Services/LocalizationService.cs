using System.Globalization;
using System.Resources;
using System.Windows;
using System.Xml.Linq;

namespace WindowsCleaner.App.Services;

public sealed class LocalizationService
{
    public const string IndonesianCode = "id";
    public const string EnglishCode = "en";

    private const string IndonesianSuffix = "Localization/Strings.id.xaml";
    private const string EnglishSuffix = "Localization/Strings.en.xaml";
    private const string IndonesianPackUri = "pack://application:,,,/WindowsCleaner.App;component/Localization/Strings.id.xaml";
    private const string EnglishPackUri = "pack://application:,,,/WindowsCleaner.App;component/Localization/Strings.en.xaml";
    private const string IndonesianResourceKey = "localization/strings.id.xaml";
    private const string EnglishResourceKey = "localization/strings.en.xaml";

    private static readonly Lazy<IReadOnlyDictionary<string, string>> IndonesianStrings =
        new(() => LoadStringsFromWpfResource(IndonesianResourceKey));

    private static readonly Lazy<IReadOnlyDictionary<string, string>> EnglishStrings =
        new(() => LoadStringsFromWpfResource(EnglishResourceKey));

    public static LocalizationService Current { get; } = new();

    public string CurrentLanguage { get; private set; } = IndonesianCode;

    public bool IsEnglish => string.Equals(CurrentLanguage, EnglishCode, StringComparison.OrdinalIgnoreCase);

    public event EventHandler<string>? LanguageChanged;

    public static string NormalizeLanguageCode(string? languageCode) =>
        string.Equals(languageCode?.Trim(), EnglishCode, StringComparison.OrdinalIgnoreCase)
            ? EnglishCode
            : IndonesianCode;

    public string Get(string key, string fallback = "")
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return fallback;
        }

        var map = IsEnglish ? EnglishStrings.Value : IndonesianStrings.Value;
        if (map.TryGetValue(key, out string? value) && value != null)
        {
            return value;
        }

        if (IndonesianStrings.Value.TryGetValue(key, out string? idFallback) && idFallback != null)
        {
            return idFallback;
        }

        return string.IsNullOrEmpty(fallback) ? key : fallback;
    }

    public string Format(string key, params object[] args)
    {
        string template = Get(key);
        try
        {
            return string.Format(CultureInfo.InvariantCulture, template, args);
        }
        catch (FormatException)
        {
            return template;
        }
    }

    public void ApplyLanguage(string languageCode)
    {
        string normalized = NormalizeLanguageCode(languageCode);
        CurrentLanguage = normalized;

        var app = Application.Current;
        if (app != null &&
            !app.Dispatcher.HasShutdownStarted &&
            !app.Dispatcher.HasShutdownFinished &&
            app.Dispatcher.Thread.IsAlive)
        {
            string targetSource = normalized == EnglishCode ? EnglishPackUri : IndonesianPackUri;
            if (app.Dispatcher.CheckAccess())
            {
                SwapLanguageDictionary(app, targetSource);
            }
            else
            {
                app.Dispatcher.Invoke(() => SwapLanguageDictionary(app, targetSource));
            }
        }

        LanguageChanged?.Invoke(this, CurrentLanguage);
    }

    private static void SwapLanguageDictionary(Application app, string targetSource)
    {
        var newDictionary = new ResourceDictionary
        {
            Source = new Uri(targetSource, UriKind.Absolute)
        };

        var merged = app.Resources.MergedDictionaries;
        ResourceDictionary? existing = null;
        foreach (var dict in merged)
        {
            string? src = dict.Source?.OriginalString;
            if (src != null &&
                (src.EndsWith(IndonesianSuffix, StringComparison.OrdinalIgnoreCase) ||
                 src.EndsWith(EnglishSuffix, StringComparison.OrdinalIgnoreCase)))
            {
                existing = dict;
                break;
            }
        }

        if (existing != null)
        {
            int idx = merged.IndexOf(existing);
            merged[idx] = newDictionary;
        }
        else
        {
            merged.Add(newDictionary);
        }
    }

    private static IReadOnlyDictionary<string, string> LoadStringsFromWpfResource(string resourceKey)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var rm = new ResourceManager("WindowsCleaner.App.g", typeof(LocalizationService).Assembly);
        using var stream = rm.GetStream(resourceKey, CultureInfo.InvariantCulture);
        if (stream == null)
        {
            return result;
        }

        XNamespace xNs = "http://schemas.microsoft.com/winfx/2006/xaml";
        var doc = XDocument.Load(stream);
        if (doc.Root == null)
        {
            return result;
        }

        foreach (var element in doc.Root.Elements())
        {
            string? key = element.Attribute(xNs + "Key")?.Value;
            if (!string.IsNullOrWhiteSpace(key))
            {
                result[key] = element.Value;
            }
        }

        return result;
    }
}
