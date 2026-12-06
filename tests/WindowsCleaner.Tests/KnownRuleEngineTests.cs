using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public class KnownRuleEngineTests
{
    private static string BlocklistPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");

    private static string KnownRulesPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "known_rules.json");

    [Fact]
    public async Task LoadsRealKnownRulesJson_WithZeroHardcodedUsernames_AndZeroBlocklistCollisions()
    {
        var blocklist = HardBlocklistGuard.LoadFromFile(BlocklistPath);
        var engine = KnownRuleEngine.LoadFromFile(KnownRulesPath, out var warning);

        Assert.True(string.IsNullOrEmpty(warning), $"Unexpected warning: {warning}");
        Assert.NotEmpty(engine.Rules);

        string rawJson = File.ReadAllText(KnownRulesPath);
        var hardcodedUserProfileRegex = new Regex(@"[A-Za-z]:\\Users\\[^\\""]+", RegexOptions.IgnoreCase);
        Assert.DoesNotMatch(hardcodedUserProfileRegex, rawJson);
        Assert.DoesNotContain('\u2014', rawJson);

        foreach (var rule in engine.Rules)
        {
            Assert.False(string.IsNullOrWhiteSpace(rule.Id));
            Assert.False(string.IsNullOrWhiteSpace(rule.Name));
            Assert.False(string.IsNullOrWhiteSpace(rule.RiskNote));
            Assert.DoesNotMatch(hardcodedUserProfileRegex, rule.Id);
            Assert.DoesNotMatch(hardcodedUserProfileRegex, rule.Name);
            Assert.DoesNotMatch(hardcodedUserProfileRegex, rule.RiskNote);
            Assert.DoesNotContain('\u2014', rule.Name);
            Assert.DoesNotContain('\u2014', rule.RiskNote);

            foreach (var pattern in rule.TargetPatterns)
            {
                Assert.DoesNotMatch(hardcodedUserProfileRegex, pattern);

                string expanded = Environment.ExpandEnvironmentVariables(pattern);
                if (!expanded.Contains('%') && !expanded.Contains('*') && !expanded.Contains('?'))
                {
                    Assert.False(blocklist.IsProtected(expanded, out var reason),
                        $"Rule '{rule.Id}' pattern '{pattern}' collides with HardBlocklist: {reason}");
                }
                else if (!expanded.Contains('%'))
                {
                    int wildcardIdx = expanded.IndexOfAny(new[] { '*', '?' });
                    string staticPrefix = wildcardIdx > 0
                        ? expanded[..wildcardIdx].TrimEnd('\\', '/')
                        : expanded;
                    if (!string.IsNullOrWhiteSpace(staticPrefix) && Path.IsPathRooted(staticPrefix))
                    {
                        Assert.False(blocklist.IsProtected(staticPrefix, out var reason),
                            $"Rule '{rule.Id}' static prefix '{staticPrefix}' collides with HardBlocklist: {reason}");
                    }
                }
            }
        }

        var downloadsRule = Assert.Single(engine.Rules, r => r.Id == "downloads_old_installers");
        Assert.Equal(SafetyZone.Confirm, downloadsRule.Zone);
        Assert.Equal(ExecutionMethod.RecycleBin, downloadsRule.Method);
        Assert.Equal(720, downloadsRule.MinAgeHours);

        var wuRule = Assert.Single(engine.Rules, r => r.Id == "windows_update_download");
        Assert.True(wuRule.RequiresAdmin);
        Assert.Equal(ExecutionMethod.ServiceGuardedDelete, wuRule.Method);

        Assert.Contains(engine.Rules, r => r.Id == "delivery_optimization" && r.Method == ExecutionMethod.OfficialCli && r.RequiresAdmin);
        Assert.Contains(engine.Rules, r => r.Id == "recycle_bin" && r.Method == ExecutionMethod.OfficialCli && r.Zone == SafetyZone.Confirm);

        var hardlinks = new NtfsHardlinkTracker();
        var scanner = new ParallelFileScanner(hardlinks);
        var groups = await engine.EvaluateAsync(
            scanner,
            blocklist,
            hardlinks,
            isElevated: false,
            tempMinAgeHoursOverride: 24,
            progress: null,
            CancellationToken.None);

        var downloadsGroup = Assert.Single(groups, g => g.CategoryId == "downloads_old_installers");
        Assert.Equal(SafetyZone.Confirm, downloadsGroup.Zone);
        Assert.False(downloadsGroup.DefaultSelected);

        var wuGroup = Assert.Single(groups, g => g.CategoryId == "windows_update_download");
        Assert.True(wuGroup.RequiresAdmin);
        Assert.False(wuGroup.DefaultSelected);

        Assert.Contains(groups, g => g.CategoryId == "delivery_optimization" && g.Method == ExecutionMethod.OfficialCli);
        Assert.Contains(groups, g => g.CategoryId == "recycle_bin" && g.Method == ExecutionMethod.OfficialCli);

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.True(engine.IsCoveredByKnownRule(Path.Combine(userProfile, "Downloads", "old_installer.exe")));
        Assert.False(engine.IsCoveredByKnownRule(Path.Combine(userProfile, "Downloads", "MyDocsFolder")));
        Assert.False(engine.IsCoveredByKnownRule(Path.Combine(userProfile, "Downloads", "notes.txt")));
    }

    [Fact]
    public async Task RespectsMinAgeHoursFilter()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-rule-age-" + Guid.NewGuid().ToString("N"));
        string rulesPath = Path.Combine(tempRoot, "rules.json");
        string targetDir = Path.Combine(tempRoot, "mock_temp");
        string freshFile = Path.Combine(targetDir, "fresh.tmp");
        string oldFile = Path.Combine(targetDir, "old.tmp");

        try
        {
            Directory.CreateDirectory(targetDir);
            File.WriteAllBytes(freshFile, new byte[1024]);
            File.WriteAllBytes(oldFile, new byte[4096]);

            DateTime nowUtc = DateTime.UtcNow;
            File.SetLastWriteTimeUtc(freshFile, nowUtc.AddHours(-1));
            File.SetLastWriteTimeUtc(oldFile, nowUtc.AddHours(-48));

            WriteSingleRuleJson(rulesPath, new
            {
                id = "mock_temp",
                name = "Mock Temp",
                zone = "Safe",
                method = "SafeDirectDelete",
                requires_admin = false,
                min_age_hours = 24,
                risk_note = "Aman dihapus.",
                target_patterns = new[] { Path.Combine(targetDir, "*") },
                related_processes = Array.Empty<string>(),
                include_extensions = Array.Empty<string>()
            });

            var blocklist = HardBlocklistGuard.LoadFromFile(BlocklistPath);
            var engine = KnownRuleEngine.LoadFromFile(rulesPath, out var warning);
            Assert.Null(warning);

            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);
            var groups = await engine.EvaluateAsync(
                scanner,
                blocklist,
                hardlinks,
                isElevated: false,
                tempMinAgeHoursOverride: 24,
                progress: null,
                CancellationToken.None);

            var group = Assert.Single(groups);
            var item = Assert.Single(group.Items);
            Assert.Equal(oldFile, item.Path, ignoreCase: true);
            Assert.Equal(4096L, group.TotalReclaimableBytes);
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
    public async Task NeverIncludesBlocklistedFile_EvenIfInsideRuleRoot()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-rule-block-" + Guid.NewGuid().ToString("N"));
        string rulesPath = Path.Combine(tempRoot, "rules.json");
        string cacheDir = Path.Combine(tempRoot, "mock_cache");
        string desktopIni = Path.Combine(cacheDir, "desktop.ini");
        string normalCache = Path.Combine(cacheDir, "data_0.bin");

        try
        {
            Directory.CreateDirectory(cacheDir);
            File.WriteAllText(desktopIni, "[.ShellClassInfo]");
            File.WriteAllBytes(normalCache, new byte[2048]);

            WriteSingleRuleJson(rulesPath, new
            {
                id = "mock_cache",
                name = "Mock Cache",
                zone = "Safe",
                method = "SafeDirectDelete",
                requires_admin = false,
                min_age_hours = 0,
                risk_note = "Aman dihapus.",
                target_patterns = new[] { Path.Combine(cacheDir, "*") },
                related_processes = Array.Empty<string>(),
                include_extensions = Array.Empty<string>()
            });

            var blocklist = HardBlocklistGuard.LoadFromFile(BlocklistPath);
            var engine = KnownRuleEngine.LoadFromFile(rulesPath, out var warning);
            Assert.Null(warning);

            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);
            var groups = await engine.EvaluateAsync(
                scanner,
                blocklist,
                hardlinks,
                isElevated: false,
                tempMinAgeHoursOverride: 24,
                progress: null,
                CancellationToken.None);

            var group = Assert.Single(groups);
            var item = Assert.Single(group.Items);
            Assert.Equal(normalCache, item.Path, ignoreCase: true);
            Assert.DoesNotContain(group.Items, i => i.Path.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(2048L, group.TotalReclaimableBytes);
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
    public async Task ExpandsMidPathAndFilenameWildcards_AndSkipsReparsePoints()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-rule-glob-" + Guid.NewGuid().ToString("N"));
        string rulesPath = Path.Combine(tempRoot, "rules.json");
        string profileCache = Path.Combine(tempRoot, "Profiles", "abc.default", "cache2");
        string profileBookmarks = Path.Combine(tempRoot, "Profiles", "abc.default", "Bookmarks");
        string explorerDir = Path.Combine(tempRoot, "Explorer");
        string junctionTarget = Path.Combine(tempRoot, "OutsideTarget");
        string junctionInsideCache = Path.Combine(profileCache, "linked");

        try
        {
            Directory.CreateDirectory(profileCache);
            Directory.CreateDirectory(explorerDir);
            Directory.CreateDirectory(junctionTarget);

            string cachedEntry = Path.Combine(profileCache, "entry1.dat");
            string thumbMatch = Path.Combine(explorerDir, "thumbcache_96.db");
            string thumbOther = Path.Combine(explorerDir, "iconcache_96.db");
            string outsideSecret = Path.Combine(junctionTarget, "secret.txt");

            File.WriteAllBytes(cachedEntry, new byte[1500]);
            File.WriteAllText(profileBookmarks, "keep");
            File.WriteAllBytes(thumbMatch, new byte[3000]);
            File.WriteAllBytes(thumbOther, new byte[5000]);
            File.WriteAllText(outsideSecret, "do not touch");

            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionInsideCache}\" \"{junctionTarget}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi)!;
            proc.WaitForExit();
            Assert.Equal(0, proc.ExitCode);

            var doc = new
            {
                rules = new object[]
                {
                    new
                    {
                        id = "mid_glob",
                        name = "Mid Glob",
                        zone = "Safe",
                        method = "SafeDirectDelete",
                        requires_admin = false,
                        min_age_hours = 0,
                        risk_note = "Aman.",
                        target_patterns = new[] { Path.Combine(tempRoot, "Profiles", "*", "cache2", "*") },
                        related_processes = Array.Empty<string>(),
                        include_extensions = Array.Empty<string>()
                    },
                    new
                    {
                        id = "file_glob",
                        name = "File Glob",
                        zone = "Safe",
                        method = "SafeDirectDelete",
                        requires_admin = false,
                        min_age_hours = 0,
                        risk_note = "Aman.",
                        target_patterns = new[] { Path.Combine(explorerDir, "thumbcache_*.db") },
                        related_processes = Array.Empty<string>(),
                        include_extensions = Array.Empty<string>()
                    }
                }
            };
            File.WriteAllText(rulesPath, JsonSerializer.Serialize(doc));

            var blocklist = HardBlocklistGuard.LoadFromFile(BlocklistPath);
            var engine = KnownRuleEngine.LoadFromFile(rulesPath, out var warning);
            Assert.Null(warning);

            var hardlinks = new NtfsHardlinkTracker();
            var scanner = new ParallelFileScanner(hardlinks);
            var groups = await engine.EvaluateAsync(
                scanner,
                blocklist,
                hardlinks,
                isElevated: false,
                tempMinAgeHoursOverride: 24,
                progress: null,
                CancellationToken.None);

            var midGroup = Assert.Single(groups, g => g.CategoryId == "mid_glob");
            var midItem = Assert.Single(midGroup.Items);
            Assert.Equal(cachedEntry, midItem.Path, ignoreCase: true);

            var fileGroup = Assert.Single(groups, g => g.CategoryId == "file_glob");
            var fileItem = Assert.Single(fileGroup.Items);
            Assert.Equal(thumbMatch, fileItem.Path, ignoreCase: true);

            Assert.True(engine.IsCoveredByKnownRule(profileCache));
            Assert.True(engine.IsCoveredByKnownRule(cachedEntry));
            Assert.False(engine.IsCoveredByKnownRule(profileBookmarks));
            Assert.True(engine.IsCoveredByKnownRule(thumbMatch));
            Assert.False(engine.IsCoveredByKnownRule(explorerDir));
            Assert.False(engine.IsCoveredByKnownRule(thumbOther));
        }
        finally
        {
            if (Directory.Exists(junctionInsideCache))
            {
                Directory.Delete(junctionInsideCache, recursive: false);
            }
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void LoadFromFile_FailsClosedOnMissingOrCorruptJson_WithoutThrowing()
    {
        var missingEngine = KnownRuleEngine.LoadFromFile(
            Path.Combine(Path.GetTempPath(), "does-not-exist-" + Guid.NewGuid().ToString("N") + ".json"),
            out var missingWarning);

        Assert.Empty(missingEngine.Rules);
        Assert.False(string.IsNullOrWhiteSpace(missingWarning));

        string tempFile = Path.Combine(Path.GetTempPath(), "wc-corrupt-rules-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(tempFile, "{not valid json");
            var corruptEngine = KnownRuleEngine.LoadFromFile(tempFile, out var corruptWarning);

            Assert.Empty(corruptEngine.Rules);
            Assert.False(string.IsNullOrWhiteSpace(corruptWarning));
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void ProcessDetector_DetectsCurrentRunningProcess_AndIgnoresMissingProcesses()
    {
        var detector = new ProcessDetector();
        string currentName = Process.GetCurrentProcess().ProcessName;
        string fakeName = "nonexistent-proc-" + Guid.NewGuid().ToString("N");

        var running = detector.GetRunningProcesses(new[]
        {
            currentName,
            currentName + ".exe",
            fakeName
        });

        Assert.Contains(currentName, running, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(fakeName, running, StringComparer.OrdinalIgnoreCase);
    }

    private static void WriteSingleRuleJson(string path, object rule)
    {
        var payload = new { rules = new[] { rule } };
        File.WriteAllText(path, JsonSerializer.Serialize(payload));
    }
}
