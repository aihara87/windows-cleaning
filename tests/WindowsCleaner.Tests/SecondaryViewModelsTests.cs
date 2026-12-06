using System.IO;
using System.Windows;
using System.Windows.Media;
using WindowsCleaner.App.Services;
using WindowsCleaner.App.ViewModels;
using WindowsCleaner.App.Views;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public sealed class SecondaryViewModelsTests
{
    [Fact]
    public void AiDetectionViewModel_ShowsFallbackBanner_WhenModelNotLoaded_AndSavesOverrides()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);
            using var unavailableClassifier = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);

            string folderSafe = Path.Combine(tempRoot, "SampleAppCache");
            string folderProtected = Path.Combine(tempRoot, "ImportantUserData");
            Directory.CreateDirectory(folderSafe);
            Directory.CreateDirectory(folderProtected);

            int? lastReviewCount = null;
            int overrideChangedCallbacks = 0;

            var vm = new AiDetectionViewModel(
                unavailableClassifier,
                overrides,
                onReviewCountChanged: count => lastReviewCount = count,
                onOverrideChanged: () => overrideChangedCallbacks++);

            Assert.False(vm.IsModelLoaded);
            Assert.True(vm.ShowFallbackBanner);
            Assert.Equal(OnnxFolderClassifier.ModelUnavailableMessage, vm.ModelStatusMessage);

            var entries = new[]
            {
                CreateAiEntry(folderSafe, SafetyZone.Confirm, 0.78, new[] { "Nama jalur mengandung kata 'cache'" }),
                CreateAiEntry(folderProtected, SafetyZone.Confirm, 0.62, new[] { "Mengandung berkas konfigurasi atau kredensial" })
            };

            vm.LoadEntries(entries);

            Assert.Equal(2, vm.Items.Count);
            Assert.True(vm.HasItems);

            var safeItem = Assert.Single(vm.Items, i => string.Equals(i.Path, folderSafe, StringComparison.OrdinalIgnoreCase));
            Assert.Equal("78.0%", safeItem.ConfidenceText);
            Assert.Single(safeItem.TopReasons);

            vm.MarkSafeCommand.Execute(safeItem);

            Assert.Single(vm.Items);
            Assert.Equal(1, lastReviewCount);
            Assert.Equal(1, overrideChangedCallbacks);
            Assert.True(overrides.TryMatch(folderSafe, out var safeZone, out _));
            Assert.Equal(SafetyZone.Safe, safeZone);

            var protectedItem = Assert.Single(vm.Items, i => string.Equals(i.Path, folderProtected, StringComparison.OrdinalIgnoreCase));
            Assert.Equal("62.0%", protectedItem.ConfidenceText);
            vm.MarkProtectedCommand.Execute(protectedItem);

            Assert.Empty(vm.Items);
            Assert.False(vm.HasItems);
            Assert.Equal(0, lastReviewCount);
            Assert.Equal(2, overrideChangedCallbacks);
            Assert.True(overrides.TryMatch(folderProtected, out var protectedZone, out _));
            Assert.Equal(SafetyZone.Protected, protectedZone);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public void ProtectedViewModel_PreventsRemovingSystemBlocklist_AllowsRemovingUserOverride()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);

            string userFolder = Path.Combine(tempRoot, "KeepThisFolder");
            string safeFolder = Path.Combine(tempRoot, "UserMarkedSafeFolder");
            Directory.CreateDirectory(userFolder);
            Directory.CreateDirectory(safeFolder);
            Assert.True(overrides.TrySetOverride(userFolder, SafetyZone.Protected, out _));
            Assert.True(overrides.TrySetOverride(safeFolder, SafetyZone.Safe, out _));

            int overrideChangedCallbacks = 0;
            var vm = new ProtectedViewModel(blocklist, overrides, () => overrideChangedCallbacks++);

            Assert.NotEmpty(vm.SystemBlocklistEntries);
            Assert.All(vm.SystemBlocklistEntries, entry =>
            {
                Assert.True(entry.IsSystemBlocklist);
                Assert.False(entry.CanRemove);
                Assert.False(vm.RemoveOverrideCommand.CanExecute(entry));
            });

            int initialBlocklistCount = vm.SystemBlocklistEntries.Count;
            // TotalProtectedCount must include Protected overrides and exclude Safe overrides.
            Assert.Equal(initialBlocklistCount + 1, vm.TotalProtectedCount);

            var firstSystemEntry = vm.SystemBlocklistEntries[0];

            // Calling Execute directly on a system entry must still refuse removal and report an error.
            vm.RemoveOverrideCommand.Execute(firstSystemEntry);
            Assert.Equal(initialBlocklistCount, vm.SystemBlocklistEntries.Count);
            Assert.True(vm.HasError);

            var userEntry = Assert.Single(vm.UserOverrideEntries, e => string.Equals(e.Path, userFolder, StringComparison.OrdinalIgnoreCase));
            Assert.False(userEntry.IsSystemBlocklist);
            Assert.True(userEntry.CanRemove);
            Assert.True(vm.RemoveOverrideCommand.CanExecute(userEntry));

            vm.RemoveOverrideCommand.Execute(userEntry);

            Assert.Single(vm.UserOverrideEntries);
            Assert.Equal(initialBlocklistCount, vm.TotalProtectedCount);
            Assert.True(vm.HasUserOverrides);
            Assert.False(vm.HasError);
            Assert.Equal(1, overrideChangedCallbacks);
            Assert.False(overrides.TryMatch(userFolder, out _, out _));
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public async Task AuditLogViewModel_ListsLogsNewestFirst_AndOpensSelectedLogFile()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            var logger = new JsonAuditLogger(Path.Combine(tempRoot, "logs"));

            var olderDryRun = new ExecutionSummary(
                TimestampUtc: new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc),
                IsDryRun: true,
                TotalBytesFreed: 50L * 1024L * 1024L,
                Results: new[]
                {
                    new ExecutionItemResult(@"C:\Temp\a.tmp", true, false, 50L * 1024L * 1024L, "Simulasi")
                },
                OfficialCliOutput: null);

            var newerClean = new ExecutionSummary(
                TimestampUtc: new DateTime(2026, 12, 5, 10, 30, 0, DateTimeKind.Utc),
                IsDryRun: false,
                TotalBytesFreed: 120L * 1024L * 1024L,
                Results: new[]
                {
                    new ExecutionItemResult(@"C:\Temp\b.tmp", true, false, 120L * 1024L * 1024L, "Dihapus"),
                    new ExecutionItemResult(@"C:\Temp\c.tmp", false, true, 0, "Sedang dipakai")
                },
                OfficialCliOutput: null);

            await logger.WriteAsync(olderDryRun);
            string newerPath = await logger.WriteAsync(newerClean);

            string? openedPath = null;
            var vm = new AuditLogViewModel(logger, openFileAction: p => openedPath = p);

            Assert.Equal(2, vm.Logs.Count);
            Assert.True(vm.HasLogs);
            Assert.False(vm.Logs[0].IsDryRun);
            Assert.True(vm.Logs[1].IsDryRun);
            Assert.Equal(1, vm.Logs[0].SucceededCount);
            Assert.Equal(1, vm.Logs[0].SkippedCount);

            vm.OpenLogFileCommand.Execute(vm.Logs[0]);
            Assert.Equal(newerPath, openedPath);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public void SettingsViewModel_PersistsThemeAndMinAgeHours()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            string settingsPath = Path.Combine(tempRoot, "settings.json");
            var store = new AppSettingsStore(settingsPath);
            var themeService = new ThemeService();
            using var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);

            string? openedFolder = null;
            int settingsChangedCallbacks = 0;

            var vm = new SettingsViewModel(
                themeService,
                store,
                onnx,
                openFolderAction: dir => openedFolder = dir,
                onSettingsChanged: () => settingsChangedCallbacks++);

            Assert.True(vm.IsDarkTheme);
            Assert.False(vm.IsLightTheme);
            Assert.Equal(24, vm.MinAgeHours);

            vm.ToggleThemeCommand.Execute(null);
            Assert.False(vm.IsDarkTheme);
            Assert.True(vm.IsLightTheme);
            Assert.Equal(ThemeService.LightThemeName, themeService.CurrentTheme);

            // Negative values must clamp to 0 and persist.
            vm.MinAgeHours = -15;
            Assert.Equal(0, vm.MinAgeHours);
            Assert.Equal(0, store.Load().TempMinAgeHours);

            // Valid value persists across reload while Confirm Recycle Bin policy stays enabled.
            vm.MinAgeHours = 48;

            var reloaded = store.Load();
            Assert.Equal(ThemeService.LightThemeName, reloaded.Theme);
            Assert.Equal(48, reloaded.TempMinAgeHours);
            Assert.True(reloaded.PreferRecycleBinForConfirm);
            Assert.True(settingsChangedCallbacks >= 3);

            vm.OpenConfigFolderCommand.Execute(null);
            Assert.Equal(store.AppDataDirectory, openedFolder);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public async Task AuditLogViewModel_OpenLogFile_OnDeletedFile_RefreshesListAndPreservesErrorMessage()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            var logger = new JsonAuditLogger(Path.Combine(tempRoot, "logs"));
            string logPath = await logger.WriteAsync(new ExecutionSummary(
                TimestampUtc: DateTime.UtcNow,
                IsDryRun: true,
                TotalBytesFreed: 1024,
                Results: new[] { new ExecutionItemResult(@"C:\Temp\x.tmp", true, false, 1024, "Simulasi") },
                OfficialCliOutput: null));

            bool openCalled = false;
            var vm = new AuditLogViewModel(logger, openFileAction: _ => openCalled = true);
            var staleItem = Assert.Single(vm.Logs);

            File.Delete(logPath);

            vm.OpenLogFileCommand.Execute(staleItem);

            Assert.False(openCalled);
            Assert.Empty(vm.Logs);
            Assert.True(vm.HasError);
            Assert.Contains(logPath, vm.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public void ProtectedViewModel_RemoveOverride_OnStaleEntry_RefreshesListAndPreservesErrorMessage()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);

            string userFolder = Path.Combine(tempRoot, "StaleOverrideFolder");
            Directory.CreateDirectory(userFolder);
            Assert.True(overrides.TrySetOverride(userFolder, SafetyZone.Protected, out _));

            var vm = new ProtectedViewModel(blocklist, overrides);
            var staleEntry = Assert.Single(vm.UserOverrideEntries);

            // Remove externally so UI holds a stale item.
            Assert.True(overrides.TryRemoveOverride(userFolder));

            vm.RemoveOverrideCommand.Execute(staleEntry);

            Assert.Empty(vm.UserOverrideEntries);
            Assert.True(vm.HasError);
            Assert.Contains(userFolder, vm.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public void AiDetectionViewModel_AndProtectedViewModel_HandleLockedOverridesFile_WithoutThrowing()
    {
        string tempRoot = CreateTempDirectory();
        string overridesPath = Path.Combine(tempRoot, "user_overrides.json");
        try
        {
            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(overridesPath, blocklist);
            using var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);

            string existingFolder = Path.Combine(tempRoot, "ExistingProtectedFolder");
            string candidateFolder = Path.Combine(tempRoot, "CandidateCacheFolder");
            Directory.CreateDirectory(existingFolder);
            Directory.CreateDirectory(candidateFolder);

            Assert.True(overrides.TrySetOverride(existingFolder, SafetyZone.Protected, out _));

            var aiVm = new AiDetectionViewModel(onnx, overrides);
            aiVm.LoadEntries(new[]
            {
                CreateAiEntry(candidateFolder, SafetyZone.Confirm, 0.81, new[] { "Nama jalur mengandung kata 'cache'" })
            });
            var aiItem = Assert.Single(aiVm.Items);

            var protectedVm = new ProtectedViewModel(blocklist, overrides);
            var existingEntry = Assert.Single(protectedVm.UserOverrideEntries);

            // Hold an exclusive lock on user_overrides.json to simulate disk write failure.
            using (new FileStream(overridesPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                aiVm.MarkSafeCommand.Execute(aiItem);
                Assert.True(aiVm.HasError);
                Assert.Contains("user_overrides.json", aiVm.ErrorMessage, StringComparison.OrdinalIgnoreCase);
                Assert.Single(aiVm.Items);

                protectedVm.RemoveOverrideCommand.Execute(existingEntry);
                Assert.True(protectedVm.HasError);
                Assert.Contains("user_overrides.json", protectedVm.ErrorMessage, StringComparison.OrdinalIgnoreCase);
                Assert.Single(protectedVm.UserOverrideEntries);
            }
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public async Task MainViewModel_SynchronizesSecondaryViews_OnAiOverrideAndCleaningExecution()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            using var mainVm = CreateTestMainViewModel(tempRoot, isElevated: true);

            // All 7 navigation pages must resolve to real ViewModels.
            foreach (NavPage page in Enum.GetValues<NavPage>())
            {
                mainVm.NavigateTo(page);
                Assert.NotNull(mainVm.CurrentViewModel);
            }

            // Override in Deteksi AI must immediately refresh Dilindungi and update Deteksi AI badge.
            string sampleFolder = Path.Combine(tempRoot, "GrayZoneFolder");
            Directory.CreateDirectory(sampleFolder);

            mainVm.AiDetectionViewModel.LoadEntries(new[]
            {
                CreateAiEntry(sampleFolder, SafetyZone.Confirm, 0.85, new[] { "Lokasi berada di AppData Local" })
            });

            Assert.Equal("1 folder", mainVm.OverviewViewModel.AiDetectedText);

            var aiItem = Assert.Single(mainVm.AiDetectionViewModel.Items);
            mainVm.AiDetectionViewModel.MarkProtectedCommand.Execute(aiItem);

            Assert.Empty(mainVm.AiDetectionViewModel.Items);
            Assert.Equal("0 folder", mainVm.OverviewViewModel.AiDetectedText);
            Assert.Contains(
                mainVm.ProtectedViewModel.UserOverrideEntries,
                e => string.Equals(e.Path, sampleFolder, StringComparison.OrdinalIgnoreCase));

            var aiNav = Assert.Single(mainVm.NavigationItems, n => n.Page == NavPage.DeteksiAi);
            Assert.Equal(string.Empty, aiNav.BadgeText);

            // Cleaning dry-run execution must immediately refresh Riwayat Log.
            Assert.Empty(mainVm.AuditLogViewModel.Logs);

            string tempFile = Path.Combine(tempRoot, "stale.tmp");
            File.WriteAllBytes(tempFile, new byte[4096]);
            var item = new ClassificationResult(
                Path: tempFile,
                Zone: SafetyZone.Safe,
                Method: ExecutionMethod.SafeDirectDelete,
                Source: ClassificationSource.KnownRule,
                CategoryId: "user_temp",
                CategoryName: "User Temp",
                Reason: "Aman",
                Confidence: null,
                RequiresAdmin: false,
                PreserveRootDirectory: false,
                TopFeatures: Array.Empty<string>());

            var group = CategoryGroup.Create(
                "user_temp",
                "User Temp",
                SafetyZone.Safe,
                ExecutionMethod.SafeDirectDelete,
                requiresAdmin: false,
                riskNote: "Aman",
                items: new[] { item },
                totalReclaimableBytes: 4096,
                isElevated: true);

            var dryRunDone = new TaskCompletionSource<ExecutionSummary>(TaskCreationOptions.RunContinuationsAsynchronously);
            mainVm.CleaningExecuted += (_, summary) => dryRunDone.TrySetResult(summary);

            mainVm.CleaningViewModel.LoadScanResults(new[] { group });
            mainVm.CleaningViewModel.SimulateCommand.Execute(null);
            await dryRunDone.Task.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Single(mainVm.AuditLogViewModel.Logs);
            Assert.True(mainVm.AuditLogViewModel.Logs[0].IsDryRun);

            // SystemDriver dry-run execution must also refresh AuditLogViewModel and fire CleaningExecuted.
            var sysDone = new TaskCompletionSource<ExecutionSummary>(TaskCreationOptions.RunContinuationsAsynchronously);
            mainVm.CleaningExecuted += (_, summary) => sysDone.TrySetResult(summary);
            mainVm.SystemDriverViewModel.SimulateWinSxSCommand.Execute(null);
            await sysDone.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(2, mainVm.AuditLogViewModel.Logs.Count);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public async Task EndToEnd_GrayZoneMarkSafe_RescanRoutesToSafeGroup_AndCleanPreservesRootViaRecycleBin()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            string grayRoot = Path.Combine(tempRoot, "GrayRoot");
            string customFolder = Path.Combine(grayRoot, "CustomVendorCache");
            string nestedSub = Path.Combine(customFolder, "nested");
            Directory.CreateDirectory(nestedSub);

            string fileA = Path.Combine(customFolder, "chunk_a.cache");
            string fileB = Path.Combine(nestedSub, "chunk_b.cache");
            File.WriteAllBytes(fileA, new byte[600 * 1024]);
            File.WriteAllBytes(fileB, new byte[600 * 1024]);
            long expectedBytes = 1200L * 1024L;

            string emptyRulesPath = Path.Combine(tempRoot, "empty_rules.json");
            File.WriteAllText(emptyRulesPath, "{\"rules\":[]}");

            var blocklist = LoadRealBlocklist();
            var movedToRecycleBin = new List<string>();
            var recycleOp = new RecycleBinOp(
                blocklist,
                deleteToRecycleBinInvoker: path =>
                {
                    movedToRecycleBin.Add(path);
                    if (File.Exists(path))
                    {
                        File.Delete(path);
                    }
                    else if (Directory.Exists(path))
                    {
                        Directory.Delete(path, recursive: true);
                    }

                    return (0, false);
                });

            var orchestrator = new CleaningOrchestrator(blocklist, recycleBinOp: recycleOp);
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);
            var knownRules = KnownRuleEngine.LoadFromFile(emptyRulesPath, out _);
            using var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);
            var hybrid = new HybridClassifier(blocklist, overrides, knownRules, onnx);
            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);

            using var mainVm = new MainViewModel(
                new FakeElevationService(isElevated: false),
                new ThemeService(),
                new AppSettingsStore(Path.Combine(tempRoot, "settings.json")),
                blocklist,
                overrides,
                knownRules,
                onnx,
                hybrid,
                scanner,
                hardlinks,
                new ProcessDetector(),
                orchestrator,
                new PnpUtilDriverCleaner(),
                new DismWinSxSCleaner(),
                new WevtUtilCleaner(),
                new JsonAuditLogger(Path.Combine(tempRoot, "logs")),
                grayZoneRootsProvider: () => new[] { grayRoot });

            int baselineProtectedCount = mainVm.ProtectedViewModel.TotalProtectedCount;

            // 1. Initial scan discovers GrayZone folder and lists it for AI review.
            await mainVm.RunFullScanAsync();

            var aiItem = Assert.Single(mainVm.AiDetectionViewModel.Items);
            Assert.Equal(customFolder, aiItem.Path, ignoreCase: true);
            Assert.Equal("1 folder", mainVm.OverviewViewModel.AiDetectedText);
            Assert.DoesNotContain(mainVm.CleaningViewModel.SafeGroups, g => g.CategoryId == "user_override_safe");

            // 2. User clicks "Tandai Aman Permanen" (MarkSafe).
            mainVm.AiDetectionViewModel.MarkSafeCommand.Execute(aiItem);

            Assert.Empty(mainVm.AiDetectionViewModel.Items);
            Assert.Equal("0 folder", mainVm.OverviewViewModel.AiDetectedText);
            Assert.Equal(baselineProtectedCount, mainVm.ProtectedViewModel.TotalProtectedCount);

            // 3. Rescan routes UserOverride Safe folder into CleaningViewModel.SafeGroups and excludes it from AiDetectionViewModel.
            await mainVm.RunFullScanAsync();

            Assert.Empty(mainVm.AiDetectionViewModel.Items);
            Assert.Equal("0 folder", mainVm.OverviewViewModel.AiDetectedText);

            var overrideGroup = Assert.Single(mainVm.CleaningViewModel.SafeGroups, g => g.CategoryId == "user_override_safe");
            Assert.Equal("Folder Aman Pilihan Pengguna", overrideGroup.Name);
            Assert.Equal(SafetyZone.Safe, overrideGroup.Zone);
            Assert.Equal(ExecutionMethod.RecycleBin, overrideGroup.Method);
            Assert.False(overrideGroup.RequiresAdmin);
            Assert.True(overrideGroup.IsSelected);
            Assert.Equal(expectedBytes, overrideGroup.TotalReclaimableBytes);

            var breakdown = Assert.Single(overrideGroup.Subfolders);
            Assert.Equal(customFolder, breakdown.FolderPath, ignoreCase: true);
            Assert.Equal(expectedBytes, breakdown.UniqueBytes);
            Assert.Equal(2, breakdown.FileCount);

            var groupItem = Assert.Single(overrideGroup.Group.Items);
            Assert.Equal(ExecutionMethod.RecycleBin, groupItem.Method);
            Assert.True(groupItem.PreserveRootDirectory);

            // 4. Real clean deletes only children via RecycleBin and preserves root directory.
            var cleanDone = new TaskCompletionSource<ExecutionSummary>(TaskCreationOptions.RunContinuationsAsynchronously);
            mainVm.CleaningExecuted += (_, summary) => cleanDone.TrySetResult(summary);

            mainVm.CleaningViewModel.ConfirmExecuteCleanCommand.Execute(null);
            var cleanSummary = await cleanDone.Task.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.False(cleanSummary.IsDryRun);
            Assert.True(Directory.Exists(customFolder));
            Assert.False(File.Exists(fileA));
            Assert.False(Directory.Exists(nestedSub));
            Assert.DoesNotContain(movedToRecycleBin, p => string.Equals(p, customFolder, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(movedToRecycleBin, p => string.Equals(p, fileA, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(movedToRecycleBin, p => string.Equals(p, nestedSub, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public async Task EndToEnd_OnnxSafeFolder_RoutesToAiDetectedSafeGroup_WithRecycleBinAndPreserveRoot()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            string grayRoot = Path.Combine(tempRoot, "NovaChat");
            string codeCacheDir = Path.Combine(grayRoot, "Code Cache");
            Directory.CreateDirectory(codeCacheDir);

            DateTime oldUtc = DateTime.UtcNow.AddDays(-10);
            long expectedBytes = 0;
            for (int i = 0; i < 40; i++)
            {
                string f = Path.Combine(codeCacheDir, $"entry_{i:D2}.cache");
                byte[] payload = new byte[32 * 1024];
                File.WriteAllBytes(f, payload);
                File.SetLastWriteTimeUtc(f, oldUtc);
                expectedBytes += payload.Length;
            }

            string emptyRulesPath = Path.Combine(tempRoot, "empty_rules.json");
            File.WriteAllText(emptyRulesPath, "{\"rules\":[]}");

            string onnxPath = Path.Combine(AppContext.BaseDirectory, "assets", "model", "classifier.onnx");
            string schemaPath = Path.Combine(AppContext.BaseDirectory, "assets", "model", "feature_schema.json");
            using var onnx = OnnxFolderClassifier.TryCreate(onnxPath, schemaPath);
            Assert.True(onnx.IsModelLoaded);

            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);
            var knownRules = KnownRuleEngine.LoadFromFile(emptyRulesPath, out _);
            var hybrid = new HybridClassifier(blocklist, overrides, knownRules, onnx);
            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);

            using var mainVm = new MainViewModel(
                new FakeElevationService(isElevated: false),
                new ThemeService(),
                new AppSettingsStore(Path.Combine(tempRoot, "settings.json")),
                blocklist,
                overrides,
                knownRules,
                onnx,
                hybrid,
                scanner,
                hardlinks,
                new ProcessDetector(),
                new CleaningOrchestrator(blocklist, userOverrides: overrides),
                new PnpUtilDriverCleaner(),
                new DismWinSxSCleaner(),
                new WevtUtilCleaner(),
                new JsonAuditLogger(Path.Combine(tempRoot, "logs")),
                grayZoneRootsProvider: () => new[] { grayRoot });

            await mainVm.RunFullScanAsync();

            var aiSafeGroup = Assert.Single(mainVm.CleaningViewModel.SafeGroups, g => g.CategoryId == "ai_detected_safe");
            Assert.Equal("Folder Aman Deteksi AI", aiSafeGroup.Name);
            Assert.Equal(SafetyZone.Safe, aiSafeGroup.Zone);
            Assert.Equal(ExecutionMethod.RecycleBin, aiSafeGroup.Method);
            Assert.False(aiSafeGroup.RequiresAdmin);
            Assert.True(aiSafeGroup.IsSelected);
            Assert.Equal(expectedBytes, aiSafeGroup.TotalReclaimableBytes);

            var breakdown = Assert.Single(aiSafeGroup.Subfolders);
            Assert.Equal(codeCacheDir, breakdown.FolderPath, ignoreCase: true);
            Assert.Equal(expectedBytes, breakdown.UniqueBytes);
            Assert.Equal(40, breakdown.FileCount);

            var item = Assert.Single(aiSafeGroup.Group.Items);
            Assert.Equal(ClassificationSource.OnnxModel, item.Source);
            Assert.Equal(ExecutionMethod.RecycleBin, item.Method);
            Assert.True(item.PreserveRootDirectory);

            // Same-session MarkProtected on an ONNX SAFE folder must immediately prune it from CleaningViewModel without rescan.
            var aiReviewRow = Assert.Single(mainVm.AiDetectionViewModel.Items, x => string.Equals(x.Path, codeCacheDir, StringComparison.OrdinalIgnoreCase));
            mainVm.AiDetectionViewModel.MarkProtectedCommand.Execute(aiReviewRow);

            Assert.DoesNotContain(mainVm.CleaningViewModel.SafeGroups, g => g.CategoryId == "ai_detected_safe");
            Assert.Equal(0L, mainVm.CleaningViewModel.SelectedBytes);
            Assert.Equal(0L, mainVm.CleaningViewModel.TotalFoundBytes);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public async Task SameSessionOverrideRemoval_PrunesUserOverrideSafeGroup_WithoutRescan()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            string grayRoot = Path.Combine(tempRoot, "GrayApps");
            string customDir = Path.Combine(grayRoot, "CustomScratch");
            Directory.CreateDirectory(customDir);
            File.WriteAllBytes(Path.Combine(customDir, "blob.dat"), new byte[1200 * 1024]);

            string emptyRulesPath = Path.Combine(tempRoot, "empty_rules.json");
            File.WriteAllText(emptyRulesPath, "{\"rules\":[]}");

            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);
            Assert.True(overrides.TrySetOverride(customDir, SafetyZone.Safe, out _));

            var knownRules = KnownRuleEngine.LoadFromFile(emptyRulesPath, out _);
            using var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);
            var hybrid = new HybridClassifier(blocklist, overrides, knownRules, onnx);
            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);

            using var mainVm = new MainViewModel(
                new FakeElevationService(isElevated: false),
                new ThemeService(),
                new AppSettingsStore(Path.Combine(tempRoot, "settings.json")),
                blocklist,
                overrides,
                knownRules,
                onnx,
                hybrid,
                scanner,
                hardlinks,
                new ProcessDetector(),
                new CleaningOrchestrator(blocklist, userOverrides: overrides),
                new PnpUtilDriverCleaner(),
                new DismWinSxSCleaner(),
                new WevtUtilCleaner(),
                new JsonAuditLogger(Path.Combine(tempRoot, "logs")),
                grayZoneRootsProvider: () => new[] { grayRoot });

            await mainVm.RunFullScanAsync();

            Assert.Single(mainVm.CleaningViewModel.SafeGroups, g => g.CategoryId == "user_override_safe");
            Assert.True(mainVm.CleaningViewModel.SelectedBytes > 0);

            var overrideRow = Assert.Single(mainVm.ProtectedViewModel.UserOverrideEntries);
            mainVm.ProtectedViewModel.RemoveOverrideCommand.Execute(overrideRow);

            Assert.DoesNotContain(mainVm.CleaningViewModel.SafeGroups, g => g.CategoryId == "user_override_safe");
            Assert.Equal(0L, mainVm.CleaningViewModel.SelectedBytes);
            Assert.Equal(0L, mainVm.CleaningViewModel.TotalFoundBytes);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public void WpfStaUiSmoke_AllSevenViewsInstantiate_AndThemeToggleSwitchesBrushesCleanly()
    {
        Exception? staException = null;
        var bindingErrors = new List<string>();

        var thread = new Thread(() =>
        {
            string tempRoot = CreateTempDirectory();
            var listener = new BindingErrorTraceListener(bindingErrors);
            System.Diagnostics.PresentationTraceSources.Refresh();
            System.Diagnostics.PresentationTraceSources.DataBindingSource.Listeners.Add(listener);
            System.Diagnostics.PresentationTraceSources.DataBindingSource.Switch.Level =
                System.Diagnostics.SourceLevels.Error;

            try
            {
                EnsureWpfApplicationResources();

                using var mainVm = CreateTestMainViewModel(tempRoot, isElevated: false);
                var window = new MainWindow(mainVm);

                // Seed realistic data across views so item templates, badges, and buttons are exercised.
                string tempFile = Path.Combine(tempRoot, "sample.tmp");
                File.WriteAllBytes(tempFile, new byte[8192]);
                string grayDir = Path.Combine(tempRoot, "VendorCache");
                Directory.CreateDirectory(grayDir);

                var sampleGroup = CategoryGroup.Create(
                    "user_temp",
                    "File Sementara Pengguna",
                    SafetyZone.Safe,
                    ExecutionMethod.SafeDirectDelete,
                    requiresAdmin: false,
                    riskNote: "Aman dibersihkan.",
                    items: new[]
                    {
                        new ClassificationResult(
                            Path: tempFile,
                            Zone: SafetyZone.Safe,
                            Method: ExecutionMethod.SafeDirectDelete,
                            Source: ClassificationSource.KnownRule,
                            CategoryId: "user_temp",
                            CategoryName: "File Sementara Pengguna",
                            Reason: "Aman",
                            Confidence: null,
                            RequiresAdmin: false,
                            PreserveRootDirectory: false,
                            TopFeatures: Array.Empty<string>())
                    },
                    totalReclaimableBytes: 8192,
                    isElevated: false);

                mainVm.CleaningViewModel.LoadScanResults(new[] { sampleGroup });
                mainVm.AiDetectionViewModel.LoadEntries(new[]
                {
                    CreateAiEntry(grayDir, SafetyZone.Confirm, 0.88, new[] { "Nama jalur mengandung kata 'cache'" })
                });

                var views = new FrameworkElement[]
                {
                    new OverviewView { DataContext = mainVm.OverviewViewModel },
                    new CleaningView { DataContext = mainVm.CleaningViewModel },
                    new SystemDriverView { DataContext = mainVm.SystemDriverViewModel },
                    new AiDetectionView { DataContext = mainVm.AiDetectionViewModel },
                    new ProtectedView { DataContext = mainVm.ProtectedViewModel },
                    new AuditLogView { DataContext = mainVm.AuditLogViewModel },
                    new SettingsView { DataContext = mainVm.SettingsViewModel }
                };

                // 1. Navigate across all 7 destinations + collapse/expand sidebar.
                foreach (NavPage page in Enum.GetValues<NavPage>())
                {
                    mainVm.SelectNavigationCommand.Execute(page);
                    Assert.Equal(page, mainVm.SelectedPage);
                }

                mainVm.ToggleSidebarCommand.Execute(null);
                Assert.True(mainVm.IsSidebarCollapsed);
                mainVm.ToggleSidebarCommand.Execute(null);
                Assert.False(mainVm.IsSidebarCollapsed);

                // 2. CleaningView interactive controls: checkbox, chevron expand/collapse, modal + Escape.
                var safeRow = Assert.Single(mainVm.CleaningViewModel.SafeGroups);
                safeRow.ToggleExpandCommand.Execute(null);
                Assert.True(safeRow.IsExpanded);
                safeRow.ToggleExpandCommand.Execute(null);
                Assert.False(safeRow.IsExpanded);
                safeRow.IsSelected = false;
                Assert.Equal(0L, mainVm.CleaningViewModel.SelectedBytes);
                safeRow.IsSelected = true;
                Assert.Equal(8192L, mainVm.CleaningViewModel.SelectedBytes);

                mainVm.NavigateTo(NavPage.Pembersihan);
                mainVm.CleaningViewModel.CleanCommand.Execute(null);
                Assert.True(mainVm.IsAnyModalOpen);
                Assert.True(mainVm.HandleEscape());
                Assert.False(mainVm.IsAnyModalOpen);

                // 3. SystemDriverView interactive controls: Non-Admin banner, /ResetBase toggle, modal + Escape.
                Assert.True(mainVm.SystemDriverViewModel.ShowAdminBanner);
                Assert.False(mainVm.SystemDriverViewModel.IncludeResetBase);
                mainVm.SystemDriverViewModel.IncludeResetBase = true;
                Assert.Contains("/ResetBase", mainVm.SystemDriverViewModel.DismCommandPreview, StringComparison.OrdinalIgnoreCase);
                mainVm.SystemDriverViewModel.IncludeResetBase = false;

                // 4. AiDetectionView -> ProtectedView live override sync + removal.
                var aiRow = Assert.Single(mainVm.AiDetectionViewModel.Items);
                mainVm.AiDetectionViewModel.MarkProtectedCommand.Execute(aiRow);
                var overrideRow = Assert.Single(mainVm.ProtectedViewModel.UserOverrideEntries);
                Assert.True(mainVm.ProtectedViewModel.RemoveOverrideCommand.CanExecute(overrideRow));
                mainVm.ProtectedViewModel.RemoveOverrideCommand.Execute(overrideRow);
                Assert.Empty(mainVm.ProtectedViewModel.UserOverrideEntries);

                // 5. SettingsView min_age_hours form submit + Dark -> Light -> Dark theme verification across all 7 views.
                mainVm.SettingsViewModel.MinAgeHoursInput = "36";
                mainVm.SettingsViewModel.SaveMinAgeCommand.Execute(null);
                Assert.Equal(36, mainVm.SettingsViewModel.MinAgeHours);

                mainVm.SettingsViewModel.SelectDarkThemeCommand.Execute(null);
                var darkBase = Assert.IsType<SolidColorBrush>(Application.Current.Resources["BaseBackgroundBrush"]);
                Assert.Equal(Color.FromRgb(0x1B, 0x22, 0x2C), darkBase.Color);

                foreach (var view in views)
                {
                    view.Measure(new Size(1160, 740));
                    view.Arrange(new Rect(0, 0, 1160, 740));
                    view.UpdateLayout();
                }

                mainVm.SettingsViewModel.ToggleThemeCommand.Execute(null);
                Assert.True(mainVm.SettingsViewModel.IsLightTheme);
                var lightBase = Assert.IsType<SolidColorBrush>(Application.Current.Resources["BaseBackgroundBrush"]);
                Assert.Equal(Color.FromRgb(0xF4, 0xF6, 0xF9), lightBase.Color);

                foreach (var view in views)
                {
                    view.Measure(new Size(1160, 740));
                    view.Arrange(new Rect(0, 0, 1160, 740));
                    view.UpdateLayout();
                }

                // Restore Dark theme and test live language toggle (Indonesian -> English -> Indonesian) across all 7 views.
                mainVm.SettingsViewModel.SelectDarkThemeCommand.Execute(null);

                mainVm.SettingsViewModel.SelectEnglishCommand.Execute(null);
                Assert.True(mainVm.SettingsViewModel.IsEnglish);
                var enSummaryNav = mainVm.NavigationItems.First(n => n.Page == NavPage.Ringkasan);
                Assert.Equal("Summary", enSummaryNav.Title);
                Assert.Contains("View drive capacity", enSummaryNav.Tooltip, StringComparison.Ordinal);
                Assert.Equal("Settings", Application.Current.Resources["Str_Settings_Title"] as string);
                Assert.NotNull(Application.Current.TryFindResource(typeof(System.Windows.Controls.ToolTip)));
                foreach (var view in views)
                {
                    view.Measure(new Size(1160, 740));
                    view.Arrange(new Rect(0, 0, 1160, 740));
                    view.UpdateLayout();
                }

                mainVm.SettingsViewModel.SelectIndonesianCommand.Execute(null);
                Assert.True(mainVm.SettingsViewModel.IsIndonesian);
                var idSummaryNav = mainVm.NavigationItems.First(n => n.Page == NavPage.Ringkasan);
                Assert.Equal("Ringkasan", idSummaryNav.Title);
                Assert.Contains("Lihat kapasitas drive", idSummaryNav.Tooltip, StringComparison.Ordinal);
                Assert.Equal("Pengaturan", Application.Current.Resources["Str_Settings_Title"] as string);

                window.Close();
            }
            catch (Exception ex)
            {
                staException = ex;
            }
            finally
            {
                System.Diagnostics.PresentationTraceSources.DataBindingSource.Listeners.Remove(listener);
                CleanupDirectory(tempRoot);
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        Assert.Null(staException);
        Assert.Empty(bindingErrors);
    }

    [Fact]
    public void OverviewViewModel_DriveSelection_UpdatesButtonLabelAndPreservesAcrossRefresh()
    {
        var vm = new OverviewViewModel(
            new FakeElevationService(isElevated: false),
            startScanAction: () => { },
            cancelScanAction: () => { },
            openCleaningAction: () => { });

        Assert.NotEmpty(vm.Drives);
        var sysDrive = Assert.Single(vm.Drives, d => d.IsSystemDrive);
        Assert.True(sysDrive.IsSelectedForScan);
        Assert.True(vm.HasSelectedDrive);
        Assert.True(vm.StartScanCommand.CanExecute(null));
        Assert.Contains(sysDrive.DriveName, vm.ScanButtonText, StringComparison.OrdinalIgnoreCase);

        foreach (var nonSystem in vm.Drives.Where(d => !d.IsSystemDrive))
        {
            Assert.False(nonSystem.IsSelectedForScan);
        }

        // Unselecting all drives disables StartScanCommand cleanly.
        foreach (var d in vm.Drives)
        {
            d.IsSelectedForScan = false;
        }
        Assert.False(vm.HasSelectedDrive);
        Assert.False(vm.StartScanCommand.CanExecute(null));
        Assert.Equal("Pilih Drive Dahulu", vm.ScanButtonText);

        // Selecting a non-system drive (if present) persists across RefreshDrives().
        var extraDrive = vm.Drives.FirstOrDefault(d => !d.IsSystemDrive);
        if (extraDrive != null)
        {
            extraDrive.IsSelectedForScan = true;
            Assert.True(vm.HasSelectedDrive);
            Assert.False(vm.IsSystemDriveSelected);
            Assert.Contains(extraDrive.DriveName, vm.ScanButtonText, StringComparison.OrdinalIgnoreCase);
            Assert.Single(vm.GetSelectedAdditionalDriveRoots());

            vm.RefreshDrives();
            var refreshedExtra = Assert.Single(vm.Drives, d => d.DriveName.Equals(extraDrive.DriveName, StringComparison.OrdinalIgnoreCase));
            Assert.True(refreshedExtra.IsSelectedForScan);
        }
    }

    [Fact]
    public async Task MainViewModel_AdditionalDriveScan_RoutesCleanCacheToConfirmRecycleBin_AndExcludesRiskyCache()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            string fakeDriveRoot = Path.Combine(tempRoot, "ExtraDrive");
            string cleanCacheDir = Path.Combine(fakeDriveRoot, "MyTool", "Cache");
            string riskyCacheDir = Path.Combine(fakeDriveRoot, "AnotherTool", "Temp");
            Directory.CreateDirectory(cleanCacheDir);
            Directory.CreateDirectory(riskyCacheDir);

            // >= 1 MB so it passes MinGrayZoneFolderBytes.
            File.WriteAllBytes(Path.Combine(cleanCacheDir, "shader.bin"), new byte[1100 * 1024]);
            File.WriteAllBytes(Path.Combine(riskyCacheDir, "payload.bin"), new byte[1100 * 1024]);
            File.WriteAllBytes(Path.Combine(riskyCacheDir, "helper.exe"), new byte[1024]);

            string emptyRulesPath = Path.Combine(tempRoot, "empty_rules.json");
            File.WriteAllText(emptyRulesPath, "{\"rules\":[]}");

            var blocklist = LoadRealBlocklist();
            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);
            var emptyKnownRules = KnownRuleEngine.LoadFromFile(emptyRulesPath, out _);
            using var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);
            var hybrid = new HybridClassifier(blocklist, overrides, emptyKnownRules, onnx);
            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);
            var orchestrator = new CleaningOrchestrator(blocklist, userOverrides: overrides);
            var logger = new JsonAuditLogger(Path.Combine(tempRoot, "logs"));
            var settingsStore = new AppSettingsStore(Path.Combine(tempRoot, "settings.json"));

            using var mainVm = new MainViewModel(
                new FakeElevationService(isElevated: false),
                new ThemeService(),
                settingsStore,
                blocklist,
                overrides,
                emptyKnownRules,
                onnx,
                hybrid,
                scanner,
                hardlinks,
                new ProcessDetector(),
                orchestrator,
                new PnpUtilDriverCleaner(),
                new DismWinSxSCleaner(),
                new WevtUtilCleaner(),
                logger,
                grayZoneRootsProvider: () => Array.Empty<string>(),
                additionalDriveRootsProvider: () => new[] { fakeDriveRoot });

            // Uncheck system drive so only our additional drive root is scanned.
            foreach (var d in mainVm.OverviewViewModel.Drives)
            {
                d.IsSelectedForScan = false;
            }

            await mainVm.RunFullScanAsync();

            // Non-system clean cache MUST never land in SafeGroups automatically.
            Assert.Empty(mainVm.CleaningViewModel.SafeGroups);

            var confirmGroup = Assert.Single(mainVm.CleaningViewModel.ConfirmGroups);
            Assert.False(confirmGroup.IsSelected);
            Assert.Equal(ExecutionMethod.RecycleBin, confirmGroup.Method);
            Assert.StartsWith("Cache & Temp di Drive ", confirmGroup.Name, StringComparison.Ordinal);

            // Clean cache folder is included; risky cache folder containing .exe is excluded from ConfirmGroups.
            var subfolder = Assert.Single(confirmGroup.Subfolders);
            Assert.Equal(cleanCacheDir, subfolder.FolderPath);
            Assert.DoesNotContain(confirmGroup.Subfolders, s => s.FolderPath.Equals(riskyCacheDir, StringComparison.OrdinalIgnoreCase));

            // Both are visible in Deteksi AI so user can inspect and mark Protected or Safe.
            Assert.Contains(mainVm.AiDetectionViewModel.Items, i => i.Path.Equals(cleanCacheDir, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    [Fact]
    public void LocalizationCatalogs_IdAndEn_HaveExactKeyParity_NoEmptyValues_AndNoEmDashes()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string idPath = Path.Combine(repoRoot, "src", "WindowsCleaner.App", "Localization", "Strings.id.xaml");
        string enPath = Path.Combine(repoRoot, "src", "WindowsCleaner.App", "Localization", "Strings.en.xaml");

        Assert.True(File.Exists(idPath), $"Missing {idPath}");
        Assert.True(File.Exists(enPath), $"Missing {enPath}");

        var idDoc = System.Xml.Linq.XDocument.Load(idPath);
        var enDoc = System.Xml.Linq.XDocument.Load(enPath);
        System.Xml.Linq.XNamespace xNs = "http://schemas.microsoft.com/winfx/2006/xaml";

        var idMap = idDoc.Root!.Elements().ToDictionary(e => e.Attribute(xNs + "Key")!.Value, e => e.Value);
        var enMap = enDoc.Root!.Elements().ToDictionary(e => e.Attribute(xNs + "Key")!.Value, e => e.Value);

        Assert.Equal(idMap.Count, enMap.Count);
        foreach (var kv in idMap)
        {
            Assert.True(enMap.ContainsKey(kv.Key), $"Missing English key: {kv.Key}");
            Assert.False(string.IsNullOrWhiteSpace(kv.Value), $"Empty Indonesian value: {kv.Key}");
            Assert.False(string.IsNullOrWhiteSpace(enMap[kv.Key]), $"Empty English value: {kv.Key}");
            Assert.DoesNotContain('\u2014', kv.Value);
            Assert.DoesNotContain('\u2014', enMap[kv.Key]);
        }
    }

    [Fact]
    public void SettingsViewModel_LanguageToggle_PersistsToDisk_AndAppliesViaLocalizationService()
    {
        string tempRoot = CreateTempDirectory();
        try
        {
            var settingsStore = new AppSettingsStore(Path.Combine(tempRoot, "settings.json"));
            var themeService = new ThemeService();
            var locService = new LocalizationService();
            using var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);

            var vm = new SettingsViewModel(themeService, settingsStore, onnx, localizationService: locService);
            Assert.True(vm.IsIndonesian);
            Assert.Equal("id", locService.CurrentLanguage);

            vm.SelectEnglishCommand.Execute(null);
            Assert.True(vm.IsEnglish);
            Assert.Equal("en", locService.CurrentLanguage);
            Assert.Equal("English", vm.ActiveLanguageDisplayText);
            Assert.Equal("en", settingsStore.Load().Language);

            vm.ToggleLanguageCommand.Execute(null);
            Assert.True(vm.IsIndonesian);
            Assert.Equal("id", locService.CurrentLanguage);
            Assert.Equal("Bahasa Indonesia", vm.ActiveLanguageDisplayText);
            Assert.Equal("id", settingsStore.Load().Language);
        }
        finally
        {
            CleanupDirectory(tempRoot);
        }
    }

    private sealed class BindingErrorTraceListener : System.Diagnostics.TraceListener
    {
        private readonly List<string> _errors;
        public BindingErrorTraceListener(List<string> errors) => _errors = errors;
        public override void Write(string? message) { }
        public override void WriteLine(string? message)
        {
            if (!string.IsNullOrWhiteSpace(message))
            {
                _errors.Add(message);
            }
        }
    }

    private static void EnsureWpfApplicationResources()
    {
        if (Application.Current == null)
        {
            var app = new WindowsCleaner.App.App();
            app.InitializeComponent();
        }
    }

    private static MainViewModel CreateTestMainViewModel(string tempRoot, bool isElevated)
    {
        var blocklist = LoadRealBlocklist();
        string knownRulesPath = Path.Combine(AppContext.BaseDirectory, "rules", "known_rules.json");
        var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), blocklist);
        var knownRules = KnownRuleEngine.LoadFromFile(knownRulesPath, out _);
        var onnx = OnnxFolderClassifier.TryCreate(string.Empty, string.Empty);
        var hybrid = new HybridClassifier(blocklist, overrides, knownRules, onnx);
        var hardlinks = new NtfsHardlinkTracker();
        var scanner = new ParallelFileScanner(hardlinks);
        var processDetector = new ProcessDetector();
        var orchestrator = new CleaningOrchestrator(blocklist, userOverrides: overrides);
        var driverCleaner = new PnpUtilDriverCleaner();
        var dismCleaner = new DismWinSxSCleaner();
        var wevtCleaner = new WevtUtilCleaner();
        var auditLogger = new JsonAuditLogger(Path.Combine(tempRoot, "logs"));
        var settingsStore = new AppSettingsStore(Path.Combine(tempRoot, "settings.json"));
        var themeService = new ThemeService();

        return new MainViewModel(
            new FakeElevationService(isElevated),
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
    }

    private static HardBlocklistGuard LoadRealBlocklist()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");
        return HardBlocklistGuard.LoadFromFile(path);
    }

    private static AiScanEntry CreateAiEntry(
        string folderPath,
        SafetyZone zone,
        double? confidence,
        IReadOnlyList<string> topFeatures)
    {
        var candidate = new FolderCandidate(
            Path: folderPath,
            TotalBytes: 25L * 1024L * 1024L,
            FileCount: 42,
            LatestWriteUtc: DateTime.UtcNow.AddDays(-14),
            HasExecutable: false,
            HasCredentialOrConfig: false,
            HasProjectMarker: false,
            ExtensionCounts: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { [".tmp"] = 42 });

        var classification = new ClassificationResult(
            Path: folderPath,
            Zone: zone,
            Method: zone == SafetyZone.Protected ? ExecutionMethod.None : ExecutionMethod.RecycleBin,
            Source: confidence.HasValue ? ClassificationSource.OnnxModel : ClassificationSource.Fallback,
            CategoryId: "ai_confirm_folder",
            CategoryName: "Folder Perlu Konfirmasi (AI)",
            Reason: "Klasifikasi AI lokal: perlu konfirmasi pengguna.",
            Confidence: confidence,
            RequiresAdmin: false,
            PreserveRootDirectory: false,
            TopFeatures: topFeatures);

        return new AiScanEntry(candidate, classification);
    }

    private static string CreateTempDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "wc_secondary_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true);
        }
    }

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
}
