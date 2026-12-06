using System.IO;
using WindowsCleaner.App.Services;
using WindowsCleaner.App.ViewModels;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public sealed class CleaningViewModelTests
{
    private const long OneMb = 1024L * 1024L;
    private const long UserSafeBytes = 200L * OneMb;
    private const long AdminSafeBytes = 346L * OneMb;
    private const long ConfirmBytes = 1638L * OneMb;

    [Fact]
    public void NonAdminMode_LocksAdminSafeCategories_AndExcludesThemFromSelectedHeroBytes()
    {
        var vm = new CleaningViewModel(isElevated: false);
        var groups = CreateStandardTestGroups(isElevated: false);

        vm.LoadScanResults(groups);

        Assert.Equal(2, vm.SafeGroups.Count);
        Assert.Single(vm.ConfirmGroups);

        var userSafe = Assert.Single(vm.SafeGroups, g => g.CategoryId == "user_temp");
        var adminSafe = Assert.Single(vm.SafeGroups, g => g.CategoryId == "windows_temp");
        var confirmGroup = Assert.Single(vm.ConfirmGroups, g => g.CategoryId == "downloads_old_installers");

        Assert.True(userSafe.IsSelected);
        Assert.False(userSafe.RequiresElevationToSelect);

        Assert.False(adminSafe.IsSelected);
        Assert.True(adminSafe.RequiresElevationToSelect);

        Assert.False(confirmGroup.IsSelected);
        Assert.False(confirmGroup.RequiresElevationToSelect);

        Assert.Equal(UserSafeBytes + AdminSafeBytes + ConfirmBytes, vm.TotalFoundBytes);
        Assert.Equal(UserSafeBytes, vm.SelectedBytes);
        Assert.Equal(AdminSafeBytes, vm.LockedAdminBytes);
        Assert.True(vm.HasLockedAdminGroups);
        Assert.True(vm.CanClean);

        // Attempting to check a locked admin category while Non-Admin must remain rejected.
        adminSafe.IsSelected = true;
        Assert.False(adminSafe.IsSelected);
        Assert.Equal(UserSafeBytes, vm.SelectedBytes);
    }

    [Fact]
    public void AdminMode_PreSelectsAdminSafeCategories_StillLeavesConfirmUnchecked()
    {
        var vm = new CleaningViewModel(isElevated: true);
        var groups = CreateStandardTestGroups(isElevated: true);

        vm.LoadScanResults(groups);

        var userSafe = Assert.Single(vm.SafeGroups, g => g.CategoryId == "user_temp");
        var adminSafe = Assert.Single(vm.SafeGroups, g => g.CategoryId == "windows_temp");
        var confirmGroup = Assert.Single(vm.ConfirmGroups, g => g.CategoryId == "downloads_old_installers");

        Assert.True(userSafe.IsSelected);
        Assert.False(userSafe.RequiresElevationToSelect);

        Assert.True(adminSafe.IsSelected);
        Assert.False(adminSafe.RequiresElevationToSelect);

        Assert.False(confirmGroup.IsSelected);

        Assert.Equal(UserSafeBytes + AdminSafeBytes, vm.SelectedBytes);
        Assert.Equal(0L, vm.LockedAdminBytes);
        Assert.False(vm.HasLockedAdminGroups);
        Assert.True(vm.CanClean);
    }

    [Fact]
    public void TogglingConfirmAndSafeGroups_RecalculatesSelectedBytesAndCanClean()
    {
        var vm = new CleaningViewModel(isElevated: false);
        vm.LoadScanResults(CreateStandardTestGroups(isElevated: false));

        var userSafe = Assert.Single(vm.SafeGroups, g => g.CategoryId == "user_temp");
        var confirmGroup = Assert.Single(vm.ConfirmGroups, g => g.CategoryId == "downloads_old_installers");

        confirmGroup.IsSelected = true;
        Assert.Equal(UserSafeBytes + ConfirmBytes, vm.SelectedBytes);
        Assert.True(vm.CanClean);

        userSafe.IsSelected = false;
        confirmGroup.IsSelected = false;
        Assert.Equal(0L, vm.SelectedBytes);
        Assert.False(vm.CanClean);
    }

    [Fact]
    public void CleanCommand_OpensConfirmDialog_AndEscapeClosesIt()
    {
        var vm = new CleaningViewModel(isElevated: false);
        vm.LoadScanResults(CreateStandardTestGroups(isElevated: false));

        Assert.False(vm.IsConfirmDialogOpen);
        vm.CleanCommand.Execute(null);
        Assert.True(vm.IsConfirmDialogOpen);
        Assert.True(vm.IsAnyDialogOpen);

        bool handled = vm.HandleEscape();
        Assert.True(handled);
        Assert.False(vm.IsConfirmDialogOpen);
        Assert.False(vm.IsAnyDialogOpen);
    }

    [Fact]
    public void RealClean_PrunesSucceededItemsAndCategories_WhileDryRunKeepsThemIntact()
    {
        var vm = new CleaningViewModel(isElevated: false);

        const string fileA = @"C:\Users\Sample\AppData\Local\Temp\a.tmp";
        const string fileB = @"C:\Users\Sample\AppData\Local\Temp\b.tmp";
        const string fileC = @"C:\Users\Sample\AppData\Local\CrashDumps\c.dmp";

        var partialGroup = CategoryGroup.Create(
            "user_temp",
            "User Temp",
            SafetyZone.Safe,
            ExecutionMethod.SafeDirectDelete,
            requiresAdmin: false,
            riskNote: "Aman",
            items: new[]
            {
                MakeResult(fileA, "user_temp", SafetyZone.Safe, ExecutionMethod.SafeDirectDelete),
                MakeResult(fileB, "user_temp", SafetyZone.Safe, ExecutionMethod.SafeDirectDelete)
            },
            totalReclaimableBytes: 300L * OneMb,
            isElevated: false);

        var fullGroup = CategoryGroup.Create(
            "user_crash_dumps",
            "Crash Dumps",
            SafetyZone.Safe,
            ExecutionMethod.SafeDirectDelete,
            requiresAdmin: false,
            riskNote: "Aman",
            items: new[]
            {
                MakeResult(fileC, "user_crash_dumps", SafetyZone.Safe, ExecutionMethod.SafeDirectDelete)
            },
            totalReclaimableBytes: 100L * OneMb,
            isElevated: false);

        vm.LoadScanResults(new[] { partialGroup, fullGroup });
        Assert.Equal(400L * OneMb, vm.TotalFoundBytes);
        Assert.Equal(400L * OneMb, vm.SelectedBytes);

        // Dry-run must leave all categories and totals untouched.
        var dryRunSummary = new ExecutionSummary(
            DateTime.UtcNow,
            IsDryRun: true,
            TotalBytesFreed: 400L * OneMb,
            Results: new[]
            {
                new ExecutionItemResult(fileA, Succeeded: true, Skipped: false, BytesFreed: 120L * OneMb, Message: "Simulasi"),
                new ExecutionItemResult(fileC, Succeeded: true, Skipped: false, BytesFreed: 100L * OneMb, Message: "Simulasi")
            },
            OfficialCliOutput: null);

        vm.ApplyExecutionSummary(dryRunSummary);
        Assert.Equal(2, vm.SafeGroups.Count);
        Assert.Equal(400L * OneMb, vm.TotalFoundBytes);
        Assert.Equal(400L * OneMb, vm.SelectedBytes);

        // Real clean removes succeeded items, drops fully cleaned groups, and recalculates totals.
        var realSummary = new ExecutionSummary(
            DateTime.UtcNow,
            IsDryRun: false,
            TotalBytesFreed: 220L * OneMb,
            Results: new[]
            {
                new ExecutionItemResult(fileA, Succeeded: true, Skipped: false, BytesFreed: 120L * OneMb, Message: "Dihapus"),
                new ExecutionItemResult(fileB, Succeeded: false, Skipped: true, BytesFreed: 0, Message: "Sedang dipakai"),
                new ExecutionItemResult(fileC, Succeeded: true, Skipped: false, BytesFreed: 100L * OneMb, Message: "Dihapus")
            },
            OfficialCliOutput: null);

        vm.ApplyExecutionSummary(realSummary);

        var remaining = Assert.Single(vm.SafeGroups);
        Assert.Equal("user_temp", remaining.CategoryId);
        Assert.Equal(1, remaining.ItemCount);
        Assert.Equal(180L * OneMb, remaining.TotalReclaimableBytes);
        Assert.Equal(180L * OneMb, vm.TotalFoundBytes);
        Assert.Equal(180L * OneMb, vm.SelectedBytes);
    }

    [Fact]
    public void MainViewModel_IsAnyModalOpen_TracksCleaningAndSystemModals_AndResetsOnEscape()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc_modal_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);

        try
        {
            string blocklistPath = Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");
            string knownRulesPath = Path.Combine(AppContext.BaseDirectory, "rules", "known_rules.json");

            var blocklist = HardBlocklistGuard.LoadFromFile(blocklistPath);
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "overrides.json"), blocklist);
            var knownRules = KnownRuleEngine.LoadFromFile(knownRulesPath, out _);
            var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);
            var hybrid = new HybridClassifier(blocklist, overrides, knownRules, onnx);
            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);
            var processDetector = new ProcessDetector();
            var orchestrator = new CleaningOrchestrator(blocklist);
            var driverCleaner = new PnpUtilDriverCleaner();
            var dismCleaner = new DismWinSxSCleaner();
            var wevtCleaner = new WevtUtilCleaner();
            var auditLogger = new JsonAuditLogger(Path.Combine(tempRoot, "logs"));
            var settingsStore = new AppSettingsStore(Path.Combine(tempRoot, "settings.json"));
            var themeService = new ThemeService();

            using var mainVm = new MainViewModel(
                new FakeElevationService(isElevated: true),
                themeService,
                settingsStore,
                blocklist,
                overrides,
                knownRules,
                onnx,
                hybrid,
                scanner,
                hardlinks,
                processDetector,
                orchestrator,
                driverCleaner,
                dismCleaner,
                wevtCleaner,
                auditLogger);

            Assert.False(mainVm.IsAnyModalOpen);

            mainVm.CleaningViewModel.LoadScanResults(CreateStandardTestGroups(isElevated: true));
            mainVm.NavigateTo(NavPage.Pembersihan);
            mainVm.CleaningViewModel.CleanCommand.Execute(null);
            Assert.True(mainVm.IsAnyModalOpen);

            Assert.True(mainVm.HandleEscape());
            Assert.False(mainVm.IsAnyModalOpen);

            mainVm.NavigateTo(NavPage.SistemDriver);
            mainVm.SystemDriverViewModel.CleanWinSxSCommand.Execute(null);
            Assert.True(mainVm.IsAnyModalOpen);

            Assert.True(mainVm.HandleEscape());
            Assert.False(mainVm.IsAnyModalOpen);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static ClassificationResult MakeResult(
        string path,
        string categoryId,
        SafetyZone zone,
        ExecutionMethod method) =>
        new(
            Path: path,
            Zone: zone,
            Method: method,
            Source: ClassificationSource.KnownRule,
            CategoryId: categoryId,
            CategoryName: categoryId,
            Reason: "Test",
            Confidence: null,
            RequiresAdmin: false,
            PreserveRootDirectory: false,
            TopFeatures: Array.Empty<string>());

    private sealed class FakeElevationService : IElevationService
    {
        public FakeElevationService(bool isElevated) => IsElevated = isElevated;
        public bool IsElevated { get; }
        public bool TryRestartAsAdministrator(out string? errorMessage)
        {
            errorMessage = null;
            return true;
        }
    }

    private static IReadOnlyList<CategoryGroup> CreateStandardTestGroups(bool isElevated)
    {
        var userSafeItem = new ClassificationResult(
            Path: @"C:\Users\Sample\AppData\Local\Temp\stale.tmp",
            Zone: SafetyZone.Safe,
            Method: ExecutionMethod.SafeDirectDelete,
            Source: ClassificationSource.KnownRule,
            CategoryId: "user_temp",
            CategoryName: "File Sementara Pengguna (User Temp)",
            Reason: "Aman dihapus.",
            Confidence: null,
            RequiresAdmin: false,
            PreserveRootDirectory: false,
            TopFeatures: Array.Empty<string>());

        var adminSafeItem = new ClassificationResult(
            Path: @"C:\Windows\Temp\setup.log",
            Zone: SafetyZone.Safe,
            Method: ExecutionMethod.SafeDirectDelete,
            Source: ClassificationSource.KnownRule,
            CategoryId: "windows_temp",
            CategoryName: "File Sementara Sistem (Windows Temp)",
            Reason: "Aman dihapus dengan hak Administrator.",
            Confidence: null,
            RequiresAdmin: true,
            PreserveRootDirectory: false,
            TopFeatures: Array.Empty<string>());

        var confirmItem = new ClassificationResult(
            Path: @"C:\Users\Sample\Downloads\old-installer.exe",
            Zone: SafetyZone.Confirm,
            Method: ExecutionMethod.RecycleBin,
            Source: ClassificationSource.KnownRule,
            CategoryId: "downloads_old_installers",
            CategoryName: "Installer dan Arsip Lama di Downloads (> 30 Hari)",
            Reason: "Perlu persetujuan.",
            Confidence: null,
            RequiresAdmin: false,
            PreserveRootDirectory: false,
            TopFeatures: Array.Empty<string>());

        return new[]
        {
            CategoryGroup.Create(
                "user_temp",
                "File Sementara Pengguna (User Temp)",
                SafetyZone.Safe,
                ExecutionMethod.SafeDirectDelete,
                requiresAdmin: false,
                riskNote: "Aman dihapus.",
                items: new[] { userSafeItem },
                totalReclaimableBytes: UserSafeBytes,
                isElevated: isElevated),
            CategoryGroup.Create(
                "windows_temp",
                "File Sementara Sistem (Windows Temp)",
                SafetyZone.Safe,
                ExecutionMethod.SafeDirectDelete,
                requiresAdmin: true,
                riskNote: "Aman dihapus dengan hak Administrator.",
                items: new[] { adminSafeItem },
                totalReclaimableBytes: AdminSafeBytes,
                isElevated: isElevated),
            CategoryGroup.Create(
                "downloads_old_installers",
                "Installer dan Arsip Lama di Downloads (> 30 Hari)",
                SafetyZone.Confirm,
                ExecutionMethod.RecycleBin,
                requiresAdmin: false,
                riskNote: "Perlu persetujuan.",
                items: new[] { confirmItem },
                totalReclaimableBytes: ConfirmBytes,
                isElevated: isElevated)
        };
    }
}
