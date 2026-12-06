using System.IO;
using System.Windows;
using WindowsCleaner.App.Services;
using WindowsCleaner.App.ViewModels;
using WindowsCleaner.App.Views;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.App;

public partial class App : Application
{
    private MainViewModel? _mainViewModel;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var settingsStore = new AppSettingsStore();
        var settings = settingsStore.Load();

        var themeService = new ThemeService();
        themeService.ApplyTheme(settings.Theme);

        LocalizationService.Current.ApplyLanguage(settings.Language);

        var elevationService = new ElevationService();

        string baseDir = AppContext.BaseDirectory;
        string blocklistPath = ResolveAssetPath(baseDir, "rules", "hard_blocklist.json");
        string knownRulesPath = ResolveAssetPath(baseDir, "rules", "known_rules.json");
        string onnxModelPath = ResolveAssetPath(baseDir, Path.Combine("assets", "model"), "classifier.onnx");
        string schemaPath = ResolveAssetPath(baseDir, Path.Combine("assets", "model"), "feature_schema.json");

        try
        {
            var blocklist = HardBlocklistGuard.LoadFromFile(blocklistPath);
            string overridesPath = Path.Combine(settingsStore.AppDataDirectory, "user_overrides.json");
            var userOverrides = new UserOverrideStore(overridesPath, blocklist);
            var knownRules = KnownRuleEngine.LoadFromFile(knownRulesPath, out _);
            var onnxClassifier = OnnxFolderClassifier.TryCreate(onnxModelPath, schemaPath);
            var hybridClassifier = new HybridClassifier(blocklist, userOverrides, knownRules, onnxClassifier);

            var hardlinkTracker = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinkTracker);
            var processDetector = new ProcessDetector();
            var orchestrator = new CleaningOrchestrator(blocklist, userOverrides: userOverrides);
            var driverCleaner = new PnpUtilDriverCleaner();
            var dismCleaner = new DismWinSxSCleaner();
            var wevtCleaner = new WevtUtilCleaner();
            var auditLogger = new JsonAuditLogger(Path.Combine(settingsStore.AppDataDirectory, "logs"));

            _mainViewModel = new MainViewModel(
                elevationService,
                themeService,
                settingsStore,
                blocklist,
                userOverrides,
                knownRules,
                onnxClassifier,
                hybridClassifier,
                scanner,
                hardlinkTracker,
                processDetector,
                orchestrator,
                driverCleaner,
                dismCleaner,
                wevtCleaner,
                auditLogger);

            var mainWindow = new MainWindow(_mainViewModel);
            MainWindow = mainWindow;
            mainWindow.Show();
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"WindowsCleaner tidak dapat dimulai karena berkas aturan keamanan gagal dimuat: {ex.Message}",
                "WindowsCleaner - Gagal Memulai",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _mainViewModel?.Dispose();
        base.OnExit(e);
    }

    private static string ResolveAssetPath(string baseDir, string relativeFolder, string fileName)
    {
        string primary = Path.Combine(baseDir, relativeFolder, fileName);
        if (File.Exists(primary))
        {
            return primary;
        }

        // Fallback for running directly from build output during development.
        DirectoryInfo? current = new DirectoryInfo(baseDir);
        for (int i = 0; i < 6 && current != null; i++)
        {
            string candidate = Path.Combine(current.FullName, relativeFolder, fileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            current = current.Parent;
        }

        return primary;
    }
}
