using System.Diagnostics;
using System.ServiceProcess;
using WindowsCleaner.Core.Execution;
using WindowsCleaner.Core.Logging;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using Xunit;

namespace WindowsCleaner.Tests;

public class ExecutionEngineTests
{
    private static string BlocklistPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");

    private static HardBlocklistGuard LoadGuard() =>
        HardBlocklistGuard.LoadFromFile(BlocklistPath);

    private static string CreateTempDir(string prefix)
    {
        string path = Path.Combine(Path.GetTempPath(), $"wc-exec-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CreateJunction(string junctionPath, string targetPath)
    {
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionPath}\" \"{targetPath}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var proc = Process.Start(psi)!;
        proc.WaitForExit();
        Assert.Equal(0, proc.ExitCode);
    }

    private static ClassificationResult MakeItem(
        string path,
        SafetyZone zone = SafetyZone.Safe,
        ExecutionMethod method = ExecutionMethod.SafeDirectDelete,
        string categoryId = "user_temp",
        bool preserveRootDirectory = false) =>
        new(
            path,
            zone,
            method,
            ClassificationSource.KnownRule,
            categoryId,
            categoryId,
            "Test item",
            Confidence: null,
            RequiresAdmin: false,
            PreserveRootDirectory: preserveRootDirectory,
            TopFeatures: Array.Empty<string>());

    [Fact]
    public void SafeFileCleaner_RefusesBlocklistedPath_AndReparsePoint_FailClosed()
    {
        var guard = LoadGuard();
        var cleaner = new SafeFileCleaner(guard);

        var systemResult = cleaner.Delete(@"C:\Windows\System32\notepad.exe", isDryRun: false);
        Assert.False(systemResult.Succeeded);
        Assert.True(systemResult.Skipped);
        Assert.Equal(0, systemResult.BytesFreed);
        Assert.False(string.IsNullOrWhiteSpace(systemResult.Message));

        string tempRoot = CreateTempDir("reparse");
        string targetDir = Path.Combine(tempRoot, "target");
        string junctionDir = Path.Combine(tempRoot, "junction");
        string targetFile = Path.Combine(targetDir, "keep.txt");
        string fileViaJunction = Path.Combine(junctionDir, "keep.txt");

        try
        {
            Directory.CreateDirectory(targetDir);
            File.WriteAllText(targetFile, "important data");
            CreateJunction(junctionDir, targetDir);

            var junctionDirResult = cleaner.Delete(junctionDir, isDryRun: false);
            Assert.False(junctionDirResult.Succeeded);
            Assert.True(junctionDirResult.Skipped);
            Assert.True(File.Exists(targetFile));

            var junctionChildResult = cleaner.Delete(fileViaJunction, isDryRun: false);
            Assert.False(junctionChildResult.Succeeded);
            Assert.True(junctionChildResult.Skipped);
            Assert.True(File.Exists(targetFile));
        }
        finally
        {
            if (Directory.Exists(junctionDir))
            {
                Directory.Delete(junctionDir, recursive: false);
            }
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void SafeFileCleaner_DryRunDeletesZeroFiles()
    {
        var guard = LoadGuard();
        var cleaner = new SafeFileCleaner(guard);
        string tempRoot = CreateTempDir("dryrun");

        try
        {
            string f1 = Path.Combine(tempRoot, "a.tmp");
            string f2 = Path.Combine(tempRoot, "b.tmp");
            File.WriteAllBytes(f1, new byte[128]);
            File.WriteAllBytes(f2, new byte[256]);

            var results = cleaner.DeleteBatch(
                new[] { MakeItem(f1), MakeItem(f2) },
                isDryRun: true);

            Assert.Equal(2, results.Count);
            Assert.All(results, r => Assert.True(r.Succeeded));
            Assert.True(File.Exists(f1));
            Assert.True(File.Exists(f2));
            Assert.Equal(384, results.Sum(r => r.BytesFreed));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void SafeFileCleaner_SkipsLockedFile_AndDeletesRemainingFiles()
    {
        var guard = LoadGuard();
        var cleaner = new SafeFileCleaner(guard);
        string tempRoot = CreateTempDir("locked");

        try
        {
            string lockedPath = Path.Combine(tempRoot, "locked.tmp");
            string freePath = Path.Combine(tempRoot, "free.tmp");
            File.WriteAllText(lockedPath, "locked content");
            File.WriteAllText(freePath, "free content");

            IReadOnlyList<ExecutionItemResult> results;
            using (var stream = new FileStream(lockedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                results = cleaner.DeleteBatch(
                    new[] { MakeItem(lockedPath), MakeItem(freePath) },
                    isDryRun: false);
            }

            Assert.Equal(2, results.Count);

            var lockedResult = Assert.Single(results, r => r.Path.Equals(lockedPath, StringComparison.OrdinalIgnoreCase));
            Assert.False(lockedResult.Succeeded);
            Assert.True(lockedResult.Skipped);
            Assert.Equal(0, lockedResult.BytesFreed);
            Assert.Contains("terkunci", lockedResult.Message, StringComparison.OrdinalIgnoreCase);

            var freeResult = Assert.Single(results, r => r.Path.Equals(freePath, StringComparison.OrdinalIgnoreCase));
            Assert.True(freeResult.Succeeded);
            Assert.False(freeResult.Skipped);
            Assert.True(freeResult.BytesFreed > 0);

            Assert.True(File.Exists(lockedPath));
            Assert.False(File.Exists(freePath));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void SafeFileCleaner_PreserveRootDirectory_DeletesOnlyContents()
    {
        var guard = LoadGuard();
        var cleaner = new SafeFileCleaner(guard);
        string tempRoot = CreateTempDir("preserve");
        string cacheRoot = Path.Combine(tempRoot, "cache_root");
        string nestedDir = Path.Combine(cacheRoot, "nested");
        string outsideTarget = Path.Combine(tempRoot, "outside");
        string nestedJunction = Path.Combine(cacheRoot, "evil_junction");

        try
        {
            Directory.CreateDirectory(nestedDir);
            Directory.CreateDirectory(outsideTarget);
            File.WriteAllText(Path.Combine(cacheRoot, "top.tmp"), "12345");
            File.WriteAllText(Path.Combine(nestedDir, "child.tmp"), "67890");
            File.WriteAllText(Path.Combine(outsideTarget, "victim.txt"), "must survive");
            CreateJunction(nestedJunction, outsideTarget);

            var result = cleaner.Delete(cacheRoot, isDryRun: false, preserveRootDirectory: true);

            Assert.True(Directory.Exists(cacheRoot));
            Assert.False(File.Exists(Path.Combine(cacheRoot, "top.tmp")));
            Assert.False(Directory.Exists(nestedDir));
            Assert.True(File.Exists(Path.Combine(outsideTarget, "victim.txt")));
            Assert.True(result.BytesFreed >= 10);
        }
        finally
        {
            if (Directory.Exists(nestedJunction))
            {
                Directory.Delete(nestedJunction, recursive: false);
            }
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task PnpUtilParser_IdentifiesOnlySupersededNonActiveDrivers_AndFailsClosedOnUnparseable()
    {
        const string enumOutput = """
            Microsoft PnP Utility

            Published Name:     oem12.inf
            Original Name:      iigd_dch.inf
            Provider Name:      Intel Corporation
            Class Name:         Display adapters
            Driver Version:     05/19/2023 31.0.101.4369

            Published Name:     oem25.inf
            Original Name:      iigd_dch.inf
            Provider Name:      Intel Corporation
            Class Name:         Display adapters
            Driver Version:     11/10/2024 32.0.101.6078

            Published Name:     oem99.inf
            Original Name:      usbprint.inf
            Provider Name:      Example Corp
            Class Name:         Printers
            Driver Version:     01/01/2024 2.0.0.1

            Published Name:     oem_malformed.inf
            Original Name:      broken.inf
            Provider Name:      Bad Provider
            Driver Version:     NOT_A_VERSION
            """;

        var fakeRunner = new FakeProcessRunner((file, args) =>
        {
            if (args.Contains("/enum-drivers", StringComparison.OrdinalIgnoreCase))
            {
                return (0, enumOutput, string.Empty);
            }

            return (0, "Driver package deleted successfully.", string.Empty);
        });

        IReadOnlySet<string> activeInfs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "oem25.inf"
        };

        var cleaner = new PnpUtilDriverCleaner(fakeRunner, _ => Task.FromResult(activeInfs));

        var superseded = await cleaner.GetSupersededDriversAsync(CancellationToken.None);

        var only = Assert.Single(superseded);
        Assert.Equal("oem12.inf", only.PublishedName);
        Assert.Equal("iigd_dch.inf", only.OriginalName);
        Assert.Equal("Intel Corporation", only.Provider);
        Assert.Equal("31.0.101.4369", only.Version);
        Assert.False(only.IsActive);

        var deleteResult = await cleaner.DeleteDriverAsync("oem12.inf", dryRun: false, CancellationToken.None);
        Assert.True(deleteResult.Succeeded);

        var deleteCall = Assert.Single(fakeRunner.Calls, c => c.Arguments.Contains("/delete-driver", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("/delete-driver oem12.inf", deleteCall.Arguments);
        Assert.DoesNotContain("/force", deleteCall.Arguments, StringComparison.OrdinalIgnoreCase);

        // Reject argument injection / invalid publishedName fail-closed.
        var badResult = await cleaner.DeleteDriverAsync("oem12.inf /force", dryRun: false, CancellationToken.None);
        Assert.False(badResult.Succeeded);
        Assert.True(badResult.Skipped);
    }

    [Fact]
    public async Task DismCleaner_ParsesAnalyzeOutput_AndOnlyAddsResetBaseWhenOptedIn()
    {
        const string analyzeOutput = """
            Deployment Image Servicing and Management tool
            Version: 10.0.22621.2792

            Component Store (WinSxS) information:

            Windows Explorer Reported Size of Component Store : 9.85 GB
            Actual Size of Component Store : 9.42 GB
            Number of Reclaimable Packages : 2
            Component Store Cleanup Recommended : Yes

            The operation completed successfully.
            """;

        var fakeRunner = new FakeProcessRunner((file, args) =>
        {
            if (args.Contains("/AnalyzeComponentStore", StringComparison.OrdinalIgnoreCase))
            {
                return (0, analyzeOutput, string.Empty);
            }

            return (0, "The operation completed successfully.", string.Empty);
        });

        var cleaner = new DismWinSxSCleaner(fakeRunner);
        var status = await cleaner.AnalyzeAsync(CancellationToken.None);

        Assert.Equal("9.42 GB", status.ActualSize);
        Assert.True(status.CleanupRecommended);

        var defaultCleanup = await cleaner.RunCleanupAsync(resetBase: false, dryRun: false, onLog: null, CancellationToken.None);
        Assert.True(defaultCleanup.Succeeded);
        Assert.Equal("/Online /Cleanup-Image /StartComponentCleanup", fakeRunner.Calls[^1].Arguments);

        var resetBaseCleanup = await cleaner.RunCleanupAsync(resetBase: true, dryRun: false, onLog: null, CancellationToken.None);
        Assert.True(resetBaseCleanup.Succeeded);
        Assert.Equal("/Online /Cleanup-Image /StartComponentCleanup /ResetBase", fakeRunner.Calls[^1].Arguments);

        // Unparseable output fails closed (CleanupRecommended == false).
        var badRunner = new FakeProcessRunner((_, _) => (0, "Unexpected garbage output", string.Empty));
        var badStatus = await new DismWinSxSCleaner(badRunner).AnalyzeAsync(CancellationToken.None);
        Assert.False(badStatus.CleanupRecommended);
    }

    [Fact]
    public async Task WevtUtilCleaner_UnconditionallyExcludesSecurityChannel_AndFiltersBySize()
    {
        const string channelList = "Application\r\nSecurity\r\nSystem\r\nSetup\r\n";

        var fakeRunner = new FakeProcessRunner((_, args) =>
        {
            if (args.Equals("el", StringComparison.OrdinalIgnoreCase))
            {
                return (0, channelList, string.Empty);
            }

            if (args.Contains("Security", StringComparison.OrdinalIgnoreCase))
            {
                return (0, "fileSize: 104857600\r\n", string.Empty);
            }

            if (args.Contains("Application", StringComparison.OrdinalIgnoreCase))
            {
                return (0, "fileSize: 5242880\r\n", string.Empty);
            }

            if (args.Contains("System", StringComparison.OrdinalIgnoreCase))
            {
                return (0, "fileSize: 524288\r\n", string.Empty);
            }

            if (args.Contains("Setup", StringComparison.OrdinalIgnoreCase))
            {
                return (0, "fileSize: 2097152\r\n", string.Empty);
            }

            return (0, string.Empty, string.Empty);
        });

        var cleaner = new WevtUtilCleaner(fakeRunner);
        var logs = await cleaner.GetLargeNonSecurityLogsAsync(minBytes: 1024 * 1024, CancellationToken.None);

        Assert.Equal(2, logs.Count);
        Assert.DoesNotContain(logs, l => l.ChannelName.Equals("Security", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Application", logs[0].ChannelName);
        Assert.Equal(5242880, logs[0].FileSizeBytes);
        Assert.Equal("Setup", logs[1].ChannelName);
        Assert.DoesNotContain(fakeRunner.Calls, c => c.Arguments.Contains("Security", StringComparison.OrdinalIgnoreCase));

        var clearSecurity = await cleaner.ClearChannelAsync("Security", dryRun: false, CancellationToken.None);
        Assert.False(clearSecurity.Succeeded);
        Assert.True(clearSecurity.Skipped);

        var clearSecurityCase = await cleaner.ClearChannelAsync("security", dryRun: false, CancellationToken.None);
        Assert.False(clearSecurityCase.Succeeded);
        Assert.True(clearSecurityCase.Skipped);

        var clearInjection = await cleaner.ClearChannelAsync("Application\" & calc.exe", dryRun: false, CancellationToken.None);
        Assert.False(clearInjection.Succeeded);
        Assert.True(clearInjection.Skipped);

        Assert.True(WevtUtilCleaner.IsValidChannelName("Microsoft-Windows-TaskScheduler/Operational"));
        foreach (string invalidChannel in new[] { @"foo\bar", "-System", "/Application" })
        {
            Assert.False(WevtUtilCleaner.IsValidChannelName(invalidChannel));
            var rejected = await cleaner.ClearChannelAsync(invalidChannel, dryRun: false, CancellationToken.None);
            Assert.False(rejected.Succeeded);
            Assert.True(rejected.Skipped);
        }

        var clearApp = await cleaner.ClearChannelAsync("Application", dryRun: false, CancellationToken.None);
        Assert.True(clearApp.Succeeded);
        Assert.Contains("cl \"Application\"", fakeRunner.Calls[^1].Arguments);
    }

    [Fact]
    public async Task ServiceGuardedCleaner_RestartsServicesInFinally_EvenWhenDeleteThrows()
    {
        var guard = LoadGuard();
        var safeCleaner = new SafeFileCleaner(guard);
        var fakeServices = new FakeServiceControllerAdapter("bits", "wuauserv");
        string tempRoot = CreateTempDir("svc");

        try
        {
            string sampleFile = Path.Combine(tempRoot, "wu.cab");
            File.WriteAllText(sampleFile, "update payload");

            var guardedCleaner = new ServiceGuardedCleaner(
                safeCleaner,
                fakeServices,
                deleteAction: (_, _) => throw new InvalidOperationException("Simulated failure during delete"));

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                guardedCleaner.CleanAsync(
                    new[] { MakeItem(sampleFile, method: ExecutionMethod.ServiceGuardedDelete, categoryId: "windows_update_download") },
                    isDryRun: false,
                    progress: null,
                    CancellationToken.None));

            Assert.Contains("bits", fakeServices.StoppedServices, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("wuauserv", fakeServices.StoppedServices, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("bits", fakeServices.StartedServices, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("wuauserv", fakeServices.StartedServices, StringComparer.OrdinalIgnoreCase);

            // Dry-run and blocklisted items must never stop or start services.
            var dryServices = new FakeServiceControllerAdapter("bits", "wuauserv");
            var dryGuarded = new ServiceGuardedCleaner(safeCleaner, dryServices);
            var dryResults = await dryGuarded.CleanAsync(
                new[]
                {
                    MakeItem(sampleFile, method: ExecutionMethod.ServiceGuardedDelete),
                    MakeItem(@"C:\Windows\System32\cmd.exe", method: ExecutionMethod.ServiceGuardedDelete)
                },
                isDryRun: true,
                progress: null,
                CancellationToken.None);

            Assert.Empty(dryServices.StoppedServices);
            Assert.Empty(dryServices.StartedServices);
            Assert.True(File.Exists(sampleFile));
            Assert.Contains(dryResults, r => r.Path.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) && r.Skipped);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void RecycleBinOp_RefusesBlocklistAndReparse_PreservesRoot_AndUsesSystemDriveRoot()
    {
        var guard = LoadGuard();
        string tempRoot = CreateTempDir("rbop");
        string preserveDir = Path.Combine(tempRoot, "preserve_root");
        string outsideTarget = Path.Combine(tempRoot, "outside");
        string childJunction = Path.Combine(preserveDir, "junc");
        string safeChild = Path.Combine(preserveDir, "safe.tmp");
        string? capturedEmptyRoot = null;
        var movedPaths = new List<string>();

        try
        {
            Directory.CreateDirectory(preserveDir);
            Directory.CreateDirectory(outsideTarget);
            File.WriteAllText(safeChild, "payload");
            File.WriteAllText(Path.Combine(outsideTarget, "keep.txt"), "keep");
            CreateJunction(childJunction, outsideTarget);

            var rbOp = new RecycleBinOp(
                guard,
                deleteToRecycleBinInvoker: p =>
                {
                    movedPaths.Add(p);
                    return (0, false);
                },
                emptyRecycleBinInvoker: root =>
                {
                    capturedEmptyRoot = root;
                    return unchecked((int)0x8000FFFF); // Already empty (E_UNEXPECTED)
                },
                queryRecycleBinBytes: _ => 0);

            var blockResult = rbOp.MoveToRecycleBin(@"C:\Windows\System32\notepad.exe", isDryRun: false);
            Assert.False(blockResult.Succeeded);
            Assert.True(blockResult.Skipped);

            var juncResult = rbOp.MoveToRecycleBin(childJunction, isDryRun: false);
            Assert.False(juncResult.Succeeded);
            Assert.True(juncResult.Skipped);

            var preserveResult = rbOp.MoveToRecycleBin(preserveDir, isDryRun: false, preserveRootDirectory: true);
            Assert.True(preserveResult.Succeeded);
            Assert.Single(movedPaths, p => p.Equals(safeChild, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(movedPaths, p => p.Equals(childJunction, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(movedPaths, p => p.Equals(preserveDir, StringComparison.OrdinalIgnoreCase));

            var emptyResult = rbOp.EmptyRecycleBin(isDryRun: false);
            Assert.True(emptyResult.Succeeded);
            Assert.Equal(Path.GetPathRoot(Environment.SystemDirectory), capturedEmptyRoot);
        }
        finally
        {
            if (Directory.Exists(childJunction))
            {
                Directory.Delete(childJunction, recursive: false);
            }
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task CleaningOrchestrator_RoutesMethods_AndRejectsProtectedZone()
    {
        var guard = LoadGuard();
        string tempRoot = CreateTempDir("orch");

        try
        {
            string directFile = Path.Combine(tempRoot, "direct.tmp");
            string recycleFile = Path.Combine(tempRoot, "old_installer.exe");
            File.WriteAllBytes(directFile, new byte[100]);
            File.WriteAllBytes(recycleFile, new byte[200]);

            var recycledPaths = new List<string>();
            bool emptiedRecycleBin = false;
            var recycleOp = new RecycleBinOp(
                guard,
                deleteToRecycleBinInvoker: path =>
                {
                    recycledPaths.Add(path);
                    return (0, false);
                },
                emptyRecycleBinInvoker: _ =>
                {
                    emptiedRecycleBin = true;
                    return 0;
                },
                queryRecycleBinBytes: _ => 512);

            var fakeRunner = new FakeProcessRunner((_, _) => (0, "DO cache cleared", string.Empty));
            var safeCleaner = new SafeFileCleaner(guard);
            var orchestrator = new CleaningOrchestrator(
                guard,
                safeCleaner,
                recycleOp,
                new ServiceGuardedCleaner(safeCleaner, new FakeServiceControllerAdapter("bits", "wuauserv")),
                fakeRunner);

            var items = new[]
            {
                MakeItem(directFile, SafetyZone.Safe, ExecutionMethod.SafeDirectDelete, "user_temp"),
                MakeItem(recycleFile, SafetyZone.Confirm, ExecutionMethod.RecycleBin, "downloads_old_installers"),
                MakeItem(string.Empty, SafetyZone.Confirm, ExecutionMethod.OfficialCli, "recycle_bin"),
                MakeItem(string.Empty, SafetyZone.Safe, ExecutionMethod.OfficialCli, "delivery_optimization"),
                MakeItem(@"C:\Windows\System32\cmd.exe", SafetyZone.Protected, ExecutionMethod.None, "hard_blocklist_protected")
            };

            var summary = await orchestrator.ExecuteAsync(items, isDryRun: false, progress: null, CancellationToken.None);

            Assert.False(File.Exists(directFile));
            Assert.Contains(recycleFile, recycledPaths);
            Assert.True(emptiedRecycleBin);
            Assert.Contains(fakeRunner.Calls, c => c.Arguments.Contains("Delete-DeliveryOptimizationCache -Force -ErrorAction Stop", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(summary.Results, r => r.Path.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) && r.Skipped && !r.Succeeded);
            Assert.Equal(812, summary.TotalBytesFreed);
            Assert.Contains("DO cache cleared", summary.OfficialCliOutput ?? string.Empty);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task JsonAuditLogger_WritesFormattedLog_ListsNewestFirst_AndSkipsCorruptJson()
    {
        string tempRoot = CreateTempDir("audit");

        try
        {
            var logger = new JsonAuditLogger(tempRoot);

            var older = new ExecutionSummary(
                new DateTime(2026, 12, 5, 10, 0, 0, DateTimeKind.Utc),
                IsDryRun: true,
                TotalBytesFreed: 100,
                Results: new[] { new ExecutionItemResult("a.tmp", true, false, 100, "OK") },
                OfficialCliOutput: null);

            var newer = new ExecutionSummary(
                new DateTime(2026, 12, 6, 12, 30, 45, DateTimeKind.Utc),
                IsDryRun: false,
                TotalBytesFreed: 500,
                Results: new[]
                {
                    new ExecutionItemResult("b.tmp", true, false, 500, "OK"),
                    new ExecutionItemResult("c.tmp", false, true, 0, "Skipped")
                },
                OfficialCliOutput: "done");

            string olderPath = await logger.WriteAsync(older);
            string newerPath = await logger.WriteAsync(newer);

            Assert.Equal("2026-12-05_100000.json", Path.GetFileName(olderPath));
            Assert.Equal("2026-12-06_123045.json", Path.GetFileName(newerPath));

            // Write a corrupt JSON file alongside valid logs.
            File.WriteAllText(Path.Combine(tempRoot, "2026-12-06_999999.json"), "{corrupt json");

            var logs = logger.ListLogs();
            Assert.Equal(2, logs.Count);
            Assert.Equal("2026-12-06_123045.json", logs[0].FileName);
            Assert.Equal(500, logs[0].TotalBytesFreed);
            Assert.Equal(1, logs[0].SucceededCount);
            Assert.Equal(1, logs[0].SkippedCount);
            Assert.Equal("2026-12-05_100000.json", logs[1].FileName);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ServiceGuardedCleaner_RestartsOnStopTimeout_AndOrchestratorPreservesPriorResults()
    {
        var guard = LoadGuard();
        var safeCleaner = new SafeFileCleaner(guard);
        string tempRoot = CreateTempDir("svctimeout");

        try
        {
            string directFile = Path.Combine(tempRoot, "earlier.tmp");
            string wuFile = Path.Combine(tempRoot, "wu.cab");
            File.WriteAllBytes(directFile, new byte[64]);
            File.WriteAllBytes(wuFile, new byte[128]);

            var timingOutServices = new FakeServiceControllerAdapter(
                runningServices: new[] { "bits", "wuauserv" },
                onStop: svc =>
                {
                    if (svc.Equals("wuauserv", StringComparison.OrdinalIgnoreCase))
                    {
                        throw new System.ServiceProcess.TimeoutException("Timed out waiting for wuauserv to stop.");
                    }
                });

            var guardedCleaner = new ServiceGuardedCleaner(safeCleaner, timingOutServices);
            var directGuardedResults = await guardedCleaner.CleanAsync(
                new[] { MakeItem(wuFile, method: ExecutionMethod.ServiceGuardedDelete, categoryId: "windows_update_download") },
                isDryRun: false,
                progress: null,
                CancellationToken.None);

            // Both bits and wuauserv (which timed out during Stop) must be restarted in finally.
            Assert.Contains("bits", timingOutServices.StartedServices, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("wuauserv", timingOutServices.StartedServices, StringComparer.OrdinalIgnoreCase);
            var skippedWu = Assert.Single(directGuardedResults);
            Assert.False(skippedWu.Succeeded);
            Assert.True(skippedWu.Skipped);
            Assert.True(File.Exists(wuFile));

            // Orchestrator must preserve earlier SafeDirectDelete results when service-guarded step fails to stop services.
            var orchServices = new FakeServiceControllerAdapter(
                runningServices: new[] { "bits", "wuauserv" },
                onStop: _ => throw new System.ServiceProcess.TimeoutException("Service stop timeout"));
            var orchestrator = new CleaningOrchestrator(
                guard,
                safeCleaner,
                new RecycleBinOp(guard),
                new ServiceGuardedCleaner(safeCleaner, orchServices));

            var summary = await orchestrator.ExecuteAsync(
                new[]
                {
                    MakeItem(directFile, SafetyZone.Safe, ExecutionMethod.SafeDirectDelete, "user_temp"),
                    MakeItem(wuFile, SafetyZone.Safe, ExecutionMethod.ServiceGuardedDelete, "windows_update_download")
                },
                isDryRun: false,
                progress: null,
                CancellationToken.None);

            Assert.Equal(2, summary.Results.Count);
            Assert.False(File.Exists(directFile));
            Assert.Equal(64, summary.TotalBytesFreed);
            Assert.Contains(summary.Results, r => r.Path.Equals(directFile, StringComparison.OrdinalIgnoreCase) && r.Succeeded);
            Assert.Contains(summary.Results, r => r.Path.Equals(wuFile, StringComparison.OrdinalIgnoreCase) && r.Skipped && !r.Succeeded);
            Assert.Contains("bits", orchServices.StartedServices, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void SafeFileCleaner_AndRecycleBinOp_RefuseBareDriveRoots_FailClosed()
    {
        var guard = LoadGuard();
        var cleaner = new SafeFileCleaner(guard);
        bool shellInvoked = false;
        var rbOp = new RecycleBinOp(
            guard,
            deleteToRecycleBinInvoker: _ =>
            {
                shellInvoked = true;
                return (0, false);
            });

        foreach (string driveRoot in new[] { @"C:\", @"D:\", "D:/" })
        {
            var safeRes = cleaner.Delete(driveRoot, isDryRun: false);
            Assert.False(safeRes.Succeeded);
            Assert.True(safeRes.Skipped);
            Assert.Equal(0, safeRes.BytesFreed);

            var rbRes = rbOp.MoveToRecycleBin(driveRoot, isDryRun: false);
            Assert.False(rbRes.Succeeded);
            Assert.True(rbRes.Skipped);
            Assert.Equal(0, rbRes.BytesFreed);
        }

        Assert.False(shellInvoked);
    }

    [Fact]
    public async Task SafeFileCleaner_Delete_AndSystemProcessRunner_HonorCancelledToken()
    {
        var guard = LoadGuard();
        var cleaner = new SafeFileCleaner(guard);
        string tempRoot = CreateTempDir("cancel");

        try
        {
            string file = Path.Combine(tempRoot, "stay.tmp");
            File.WriteAllText(file, "must remain");

            using var cts = new CancellationTokenSource();
            cts.Cancel();

            Assert.Throws<OperationCanceledException>(() =>
                cleaner.Delete(file, isDryRun: false, preserveRootDirectory: false, ct: cts.Token));
            Assert.True(File.Exists(file));

            var runner = new SystemProcessRunner();
            await Assert.ThrowsAsync<OperationCanceledException>(() =>
                runner.RunAsync("cmd.exe", "/c echo should-not-run", null, cts.Token));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task CleaningOrchestrator_RefusesUserProtectedOverride_EvenIfClassificationWasSafe()
    {
        var guard = LoadGuard();
        string tempRoot = CreateTempDir("override_prot");
        try
        {
            string protectedDir = Path.Combine(tempRoot, "UserKeptCache");
            Directory.CreateDirectory(protectedDir);
            string childFile = Path.Combine(protectedDir, "keep.dat");
            File.WriteAllBytes(childFile, new byte[4096]);

            var overrides = new UserOverrideStore(Path.Combine(tempRoot, "user_overrides.json"), guard);
            Assert.True(overrides.TrySetOverride(protectedDir, SafetyZone.Protected, out _));

            bool shellInvoked = false;
            var recycle = new RecycleBinOp(guard, deleteToRecycleBinInvoker: _ =>
            {
                shellInvoked = true;
                return (0, false);
            });
            var orchestrator = new CleaningOrchestrator(
                guard,
                recycleBinOp: recycle,
                userOverrides: overrides);

            var staleSafeItem = new ClassificationResult(
                Path: protectedDir,
                Zone: SafetyZone.Safe,
                Method: ExecutionMethod.RecycleBin,
                Source: ClassificationSource.OnnxModel,
                CategoryId: "ai_detected_safe",
                CategoryName: "Folder Aman Deteksi AI",
                Reason: "Prediksi lama sebelum override",
                Confidence: 0.99,
                RequiresAdmin: false,
                PreserveRootDirectory: true,
                TopFeatures: Array.Empty<string>());

            var summary = await orchestrator.ExecuteAsync(new[] { staleSafeItem }, isDryRun: false);

            var result = Assert.Single(summary.Results);
            Assert.False(result.Succeeded);
            Assert.True(result.Skipped);
            Assert.Equal(0, result.BytesFreed);
            Assert.Contains("Dilindungi", result.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(shellInvoked);
            Assert.True(File.Exists(childFile));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private sealed class FakeProcessRunner : IProcessRunner
    {
        private readonly Func<string, string, (int ExitCode, string StdOut, string StdErr)> _handler;
        private readonly object _callsLock = new();

        public FakeProcessRunner(Func<string, string, (int ExitCode, string StdOut, string StdErr)> handler)
        {
            _handler = handler;
        }

        public List<(string FileName, string Arguments)> Calls { get; } = new();

        public Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
            string fileName,
            string arguments,
            Action<string>? onOutputLine,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (_callsLock)
            {
                Calls.Add((fileName, arguments));
            }
            var result = _handler(fileName, arguments);
            if (onOutputLine != null && !string.IsNullOrEmpty(result.StdOut))
            {
                foreach (var line in result.StdOut.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None))
                {
                    onOutputLine(line);
                }
            }

            return Task.FromResult(result);
        }
    }

    private sealed class FakeServiceControllerAdapter : IServiceControllerAdapter
    {
        private readonly HashSet<string> _services;
        private readonly Action<string>? _onStop;

        public FakeServiceControllerAdapter(params string[] runningServices)
            : this(runningServices, onStop: null)
        {
        }

        public FakeServiceControllerAdapter(IEnumerable<string> runningServices, Action<string>? onStop)
        {
            _services = new HashSet<string>(runningServices, StringComparer.OrdinalIgnoreCase);
            _onStop = onStop;
        }

        public List<string> StoppedServices { get; } = new();
        public List<string> StartedServices { get; } = new();

        public bool Exists(string serviceName) => _services.Contains(serviceName);

        public ServiceControllerStatus GetStatus(string serviceName) => ServiceControllerStatus.Running;

        public void Stop(string serviceName, TimeSpan timeout)
        {
            StoppedServices.Add(serviceName);
            _onStop?.Invoke(serviceName);
        }

        public void Start(string serviceName, TimeSpan timeout) => StartedServices.Add(serviceName);
    }
}
