using System.Diagnostics;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public class SafetyGuardrailsTests
{
    private static string BlocklistPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");

    private static HardBlocklistGuard LoadGuard() =>
        HardBlocklistGuard.LoadFromFile(BlocklistPath);

    [Fact]
    public void BlocksCanonicalTraversalToSystem32()
    {
        var guard = LoadGuard();

        Assert.True(guard.IsProtected(@"C:\Users\..\Windows\System32\cmd.exe", out var reason1));
        Assert.False(string.IsNullOrWhiteSpace(reason1));

        Assert.True(guard.IsProtected("c:/windows/winsxs/foo.dll", out var reason2));
        Assert.False(string.IsNullOrWhiteSpace(reason2));

        Assert.True(guard.IsProtected(@"C:\Windows\System32\", out _));
        Assert.True(guard.IsProtected(@"\\?\C:\Windows\System32\cmd.exe", out _));
        Assert.True(guard.IsProtected("//?/C:/Windows/System32/cmd.exe", out _));
        Assert.True(guard.IsProtected(@"/\?/C:/Windows/System32/cmd.exe", out _));
        Assert.True(guard.IsProtected("//./C:/Windows/System32/cmd.exe", out _));
        Assert.True(guard.IsProtected("//?/C:/Users/../Windows/System32/cmd.exe", out _));
        Assert.True(guard.IsProtected(@"\\?\UNC\server\share\foo", out _));
        Assert.False(guard.IsProtected(@"C:\Windows\System320\not-system.txt", out _));
    }

    [Fact]
    public void BlocksInstallerRegistryCredentialsAndDesktopIni()
    {
        var guard = LoadGuard();
        string systemDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        Assert.True(guard.IsProtected(Path.Combine(windowsDir, "Installer", "14550.msi"), out _));
        Assert.True(guard.IsProtected(Path.Combine(programData, "Package Cache", "a.msi"), out _));
        Assert.True(guard.IsProtected(Path.Combine(systemDrive, "Users", "Demo", "NTUSER.DAT"), out _));
        Assert.True(guard.IsProtected(Path.Combine(systemDrive, "Users", "Demo", "Downloads", "desktop.ini"), out _));
        Assert.True(guard.IsProtected(Path.Combine(systemDrive, "Users", "Demo", "AppData", "Roaming", "Telegram Desktop", "tdata", "D877F783D5D3EF8C"), out _));
        Assert.True(guard.IsProtected(Path.Combine(systemDrive, "Users", "Demo", ".codex", "auth.json"), out _));
        Assert.True(guard.IsProtected(Path.Combine(systemDrive, "Users", "Demo", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cookies"), out _));

        // Telegram updates folder must remain cleanable (not confused with tdata).
        Assert.False(guard.IsProtected(Path.Combine(systemDrive, "Users", "Demo", "AppData", "Roaming", "Telegram Desktop", "tupdates", "update.bin"), out _));
    }

    [Fact]
    public void BlocksNodeModulesInsideInstalledApps_AndGitObjects()
    {
        var guard = LoadGuard();
        string localPrograms = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs");
        string roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        Assert.True(guard.IsProtected(
            Path.Combine(localPrograms, "Microsoft VS Code", "resources", "app", "node_modules", "pkg", "a.js"),
            out _));
        Assert.True(guard.IsProtected(
            Path.Combine(roamingAppData, "SomeInstalledTool", "node_modules", "pkg", "a.js"),
            out _));
        Assert.True(guard.IsProtected(
            @"C:\Users\Demo\scoop\buckets\main\.git\objects\pack\p.pack",
            out _));
        Assert.False(guard.IsProtected(@"E:\project\demo\node_modules\pkg\a.js", out _));

        var prefixes = guard.GetExpandedPrefixes();
        Assert.NotEmpty(prefixes);
        Assert.DoesNotContain(prefixes, p => p.Contains('%'));
    }

    [Fact]
    public void ReparseGuard_DetectsWindowsJunction()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-reparse-" + Guid.NewGuid().ToString("N"));
        string targetDir = Path.Combine(tempRoot, "target");
        string junctionDir = Path.Combine(tempRoot, "junction");

        try
        {
            Directory.CreateDirectory(Path.Combine(targetDir, "nested"));
            File.WriteAllText(Path.Combine(targetDir, "nested", "file.txt"), "hello");

            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{targetDir}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi)!;
            proc.WaitForExit();
            Assert.Equal(0, proc.ExitCode);

            Assert.False(ReparseGuard.IsReparsePoint(targetDir));
            Assert.True(ReparseGuard.IsReparsePoint(junctionDir));

            string childInsideJunction = Path.Combine(junctionDir, "nested", "file.txt");
            string childInsideTarget = Path.Combine(targetDir, "nested", "file.txt");

            Assert.True(ReparseGuard.HasReparsePointInPath(childInsideJunction, tempRoot));
            Assert.False(ReparseGuard.HasReparsePointInPath(childInsideTarget, tempRoot));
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
    public void UserOverrideStore_CannotOverrideHardBlocklist_AndHandlesCorruptJson()
    {
        var guard = LoadGuard();
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-override-" + Guid.NewGuid().ToString("N"));
        string overrideFile = Path.Combine(tempRoot, "user_overrides.json");
        string customFolder = Path.Combine(tempRoot, "SafeCustomCache");
        string targetDir = Path.Combine(tempRoot, "target");
        string junctionDir = Path.Combine(tempRoot, "junction");

        try
        {
            Directory.CreateDirectory(customFolder);
            Directory.CreateDirectory(targetDir);

            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{targetDir}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi)!;
            proc.WaitForExit();
            Assert.Equal(0, proc.ExitCode);

            var store = new UserOverrideStore(overrideFile, guard);

            Assert.False(store.TrySetOverride(@"C:\Windows\System32", SafetyZone.Safe, out var blocklistErr));
            Assert.False(string.IsNullOrWhiteSpace(blocklistErr));

            Assert.False(store.TrySetOverride(junctionDir, SafetyZone.Safe, out var reparseErr));
            Assert.False(string.IsNullOrWhiteSpace(reparseErr));

            Assert.True(store.TrySetOverride(customFolder + @"\", SafetyZone.Safe, out var okErr));
            Assert.True(string.IsNullOrEmpty(okErr));

            Assert.True(store.TryMatch(Path.Combine(customFolder, "sub", "cache.bin"), out var matchedZone, out var matchedRoot));
            Assert.Equal(SafetyZone.Safe, matchedZone);
            Assert.Equal(customFolder, matchedRoot);

            Assert.True(store.TryRemoveOverride(customFolder));
            Assert.False(store.TryMatch(Path.Combine(customFolder, "sub", "cache.bin"), out _, out _));

            File.WriteAllText(overrideFile, "{corrupt");
            var loaded = store.LoadAll(out var warning);
            Assert.Empty(loaded);
            Assert.False(string.IsNullOrWhiteSpace(warning));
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
    public void UserOverrideStore_RejectsJunctionAncestors_OnSetLoadAndMatch()
    {
        var guard = LoadGuard();
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-override-junc-" + Guid.NewGuid().ToString("N"));
        string overrideFile = Path.Combine(tempRoot, "user_overrides.json");
        string targetDir = Path.Combine(tempRoot, "target");
        string targetNested = Path.Combine(targetDir, "nested");
        string junctionDir = Path.Combine(tempRoot, "junction");
        string junctionNested = Path.Combine(junctionDir, "nested");
        string replaceableDir = Path.Combine(tempRoot, "replaceable");

        try
        {
            Directory.CreateDirectory(targetNested);
            Directory.CreateDirectory(replaceableDir);

            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{targetDir}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi)!;
            proc.WaitForExit();
            Assert.Equal(0, proc.ExitCode);

            var store = new UserOverrideStore(overrideFile, guard);

            // Setting an override on a child inside a junction must fail closed.
            Assert.False(store.TrySetOverride(junctionNested, SafetyZone.Safe, out var err));
            Assert.False(string.IsNullOrWhiteSpace(err));

            // Setting an override on a normal directory succeeds, then replacing it with a junction invalidates match and reload.
            Assert.True(store.TrySetOverride(replaceableDir, SafetyZone.Safe, out _));
            Directory.Delete(replaceableDir, recursive: false);

            var psi2 = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{replaceableDir}\" \"{targetDir}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc2 = Process.Start(psi2)!;
            proc2.WaitForExit();
            Assert.Equal(0, proc2.ExitCode);

            Assert.False(store.TryMatch(Path.Combine(replaceableDir, "file.txt"), out _, out _));

            // Also verify LoadAll drops both persisted junction-child and junction-replaced entries.
            string escapedJunctionNested = junctionNested.Replace(@"\", @"\\");
            string escapedReplaceable = replaceableDir.Replace(@"\", @"\\");
            File.WriteAllText(overrideFile, $"{{\"{escapedJunctionNested}\": \"Safe\", \"{escapedReplaceable}\": \"Safe\"}}");

            var loaded = store.LoadAll(out var warning);
            Assert.Null(warning);
            Assert.Empty(loaded);
            Assert.False(store.TryMatch(Path.Combine(junctionNested, "file.txt"), out _, out _));
        }
        finally
        {
            if (Directory.Exists(junctionDir))
            {
                Directory.Delete(junctionDir, recursive: false);
            }
            if (Directory.Exists(replaceableDir))
            {
                Directory.Delete(replaceableDir, recursive: false);
            }
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task UserOverrideStore_IsThreadSafeAndAtomic_UnderConcurrentAccess()
    {
        var guard = LoadGuard();
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-override-conc-" + Guid.NewGuid().ToString("N"));
        string overrideFile = Path.Combine(tempRoot, "user_overrides.json");

        try
        {
            Directory.CreateDirectory(tempRoot);
            var folders = Enumerable.Range(0, 12)
                .Select(i =>
                {
                    string dir = Path.Combine(tempRoot, $"Folder_{i}");
                    Directory.CreateDirectory(dir);
                    return dir;
                })
                .ToList();

            var store = new UserOverrideStore(overrideFile, guard);

            var tasks = folders.Select((dir, idx) => Task.Run(() =>
            {
                var zone = idx % 2 == 0 ? SafetyZone.Safe : SafetyZone.Protected;
                Assert.True(store.TrySetOverride(dir, zone, out var err), err);
                Assert.True(store.TryMatch(Path.Combine(dir, "child.bin"), out var matchedZone, out _));
                Assert.Equal(zone, matchedZone);
                _ = store.LoadAll(out var loadWarn);
                Assert.Null(loadWarn);
            })).ToArray();

            await Task.WhenAll(tasks);

            var reloaded = new UserOverrideStore(overrideFile, guard).LoadAll(out var warning);
            Assert.Null(warning);
            Assert.Equal(folders.Count, reloaded.Count);
            Assert.Empty(Directory.GetFiles(tempRoot, "*.tmp"));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData(@"D:\$RECYCLE.BIN\S-1-5-21\file.tmp")]
    [InlineData(@"E:\System Volume Information\tracking.log")]
    [InlineData(@"D:\Recovery\WindowsRE\winre.wim")]
    [InlineData(@"E:\WindowsApps\Microsoft.Store\cache.bin")]
    [InlineData(@"D:\WpSystem\S-1-5\AppData\Local\Cache")]
    [InlineData(@"E:\Config.Msi\1234.rbf")]
    [InlineData(@"D:\MSOCache\All Users\setup.cab")]
    public void HardBlocklist_ProtectsSystemRootFolders_OnAnyDrive(string protectedPath)
    {
        var guard = LoadGuard();
        Assert.True(guard.IsProtected(protectedPath, out var reason), $"Expected protected: {protectedPath}");
        Assert.NotEmpty(reason);
    }
}
