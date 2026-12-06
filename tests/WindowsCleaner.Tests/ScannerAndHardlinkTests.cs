using System.Diagnostics;
using System.Runtime.InteropServices;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public class ScannerAndHardlinkTests
{
    private static string BlocklistPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(
        string lpFileName,
        string lpExistingFileName,
        IntPtr lpSecurityAttributes);

    [Fact]
    public void HardlinkTracker_ReturnsZeroWhenSiblingLinkRemainsOutsideDeletionSet_AndFullSizeWhenAllLinksDeleted()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-hardlink-" + Guid.NewGuid().ToString("N"));
        string file1 = Path.Combine(tempRoot, "original.bin");
        string file2 = Path.Combine(tempRoot, "hardlink.bin");

        try
        {
            Directory.CreateDirectory(tempRoot);
            byte[] payload = new byte[65536];
            Array.Fill(payload, (byte)0x5A);
            File.WriteAllBytes(file1, payload);

            bool linked = CreateHardLinkW(file2, file1, IntPtr.Zero);
            Assert.True(linked, $"CreateHardLinkW failed with Win32 error {Marshal.GetLastWin32Error()}");

            var tracker = new NtfsHardlinkTracker();

            Assert.True(tracker.TryGetIdentity(file1, out var id1));
            Assert.True(tracker.TryGetIdentity(file2, out var id2));
            Assert.Equal(2, id1.LinkCount);
            Assert.Equal(2, id2.LinkCount);
            Assert.Equal(id1.VolumeSerial, id2.VolumeSerial);
            Assert.Equal(id1.FileIndex, id2.FileIndex);

            var now = DateTime.UtcNow;
            var item1 = new ScanItem(file1, false, 65536, 0, now, FileAttributes.Normal, id1.LinkCount, id1.VolumeSerial, id1.FileIndex);
            var item2 = new ScanItem(file2, false, 65536, 0, now, FileAttributes.Normal, id2.LinkCount, id2.VolumeSerial, id2.FileIndex);

            Assert.Equal(0L, tracker.ComputeTrueReclaimableBytes(new[] { item1 }));
            Assert.Equal(0L, tracker.ComputeTrueReclaimableBytes(new[] { item1, item1 }));
            Assert.Equal(65536L, tracker.ComputeTrueReclaimableBytes(new[] { item1, item2 }));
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
    public async Task Scanner_SkipsNtfsJunctions_AndRespectsCancellation()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-scan-junc-" + Guid.NewGuid().ToString("N"));
        string subDir = Path.Combine(tempRoot, "real");
        string realFile = Path.Combine(subDir, "cache.tmp");
        string rootFile = Path.Combine(tempRoot, "root.tmp");
        string junctionDir = Path.Combine(subDir, "loop-to-parent");

        try
        {
            Directory.CreateDirectory(subDir);
            File.WriteAllBytes(rootFile, new byte[1024]);
            File.WriteAllBytes(realFile, new byte[2048]);

            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{tempRoot}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi)!;
            proc.WaitForExit();
            Assert.Equal(0, proc.ExitCode);

            var scanner = new ParallelFileScanner();
            var reported = new List<ScanProgress>();
            var progress = new Progress<ScanProgress>(p =>
            {
                lock (reported)
                {
                    reported.Add(p);
                }
            });

            var items = await scanner.ScanTargetFilesAsync(
                new[] { tempRoot },
                progress,
                CancellationToken.None);

            Assert.Equal(2, items.Count);
            Assert.Contains(items, i => i.Path.Equals(rootFile, StringComparison.OrdinalIgnoreCase) && i.LogicalBytes == 1024);
            Assert.Contains(items, i => i.Path.Equals(realFile, StringComparison.OrdinalIgnoreCase) && i.LogicalBytes == 2048);
            Assert.All(items, i =>
            {
                Assert.False(i.IsDirectory);
                Assert.True(i.LinkCount >= 1);
                Assert.NotEqual(0UL, i.FileIndex);
            });

            using var cts = new CancellationTokenSource();
            cts.Cancel();

            await Assert.ThrowsAsync<OperationCanceledException>(() =>
                scanner.ScanTargetFilesAsync(new[] { tempRoot }, null, cts.Token));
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
    public async Task ScanGrayZoneFolders_ExtractsSiblingSignals_AndSkipsBlocklistedSubtrees()
    {
        var guard = HardBlocklistGuard.LoadFromFile(BlocklistPath);
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-grayzone-" + Guid.NewGuid().ToString("N"));

        string exeFolder = Path.Combine(tempRoot, "AppWithExe");
        string credFolder = Path.Combine(tempRoot, "FolderWithCreds");
        string projectFolder = Path.Combine(tempRoot, "ProjectFolder");
        string smallFolder = Path.Combine(tempRoot, "TinyFolder");
        string blockedRootFolder = Path.Combine(tempRoot, ".ssh");

        try
        {
            Directory.CreateDirectory(exeFolder);
            File.WriteAllBytes(Path.Combine(exeFolder, "helper.exe"), new byte[1024]);
            File.WriteAllBytes(Path.Combine(exeFolder, "cache.bin"), new byte[512]);

            Directory.CreateDirectory(credFolder);
            File.WriteAllBytes(Path.Combine(credFolder, ".env"), new byte[256]);
            File.WriteAllBytes(Path.Combine(credFolder, "notes.txt"), new byte[512]);

            Directory.CreateDirectory(Path.Combine(projectFolder, ".git", "objects", "pack"));
            Directory.CreateDirectory(Path.Combine(projectFolder, "src"));
            File.WriteAllBytes(Path.Combine(projectFolder, "package.json"), new byte[512]);
            File.WriteAllBytes(Path.Combine(projectFolder, ".git", "HEAD"), new byte[64]);
            // Protected subtree (.git\objects) must be skipped before enumerating its children.
            File.WriteAllBytes(Path.Combine(projectFolder, ".git", "objects", "pack", "pack-1.pack"), new byte[10000]);
            File.WriteAllBytes(Path.Combine(projectFolder, "src", "index.ts"), new byte[256]);

            Directory.CreateDirectory(smallFolder);
            File.WriteAllBytes(Path.Combine(smallFolder, "tiny.log"), new byte[32]);

            Directory.CreateDirectory(blockedRootFolder);
            File.WriteAllBytes(Path.Combine(blockedRootFolder, "id_rsa"), new byte[2048]);

            var scanner = new ParallelFileScanner();
            var candidates = await scanner.ScanGrayZoneFoldersAsync(
                new[] { tempRoot },
                guard,
                minFolderBytes: 128,
                progress: null,
                CancellationToken.None);

            Assert.DoesNotContain(candidates, c => c.Path.Equals(blockedRootFolder, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(candidates, c => c.Path.Equals(smallFolder, StringComparison.OrdinalIgnoreCase));

            var exeCandidate = Assert.Single(candidates, c => c.Path.Equals(exeFolder, StringComparison.OrdinalIgnoreCase));
            Assert.True(exeCandidate.HasExecutable);
            Assert.False(exeCandidate.HasCredentialOrConfig);
            Assert.False(exeCandidate.HasProjectMarker);
            Assert.Equal(2, exeCandidate.FileCount);
            Assert.Equal(1536, exeCandidate.TotalBytes);
            Assert.Equal(1, exeCandidate.ExtensionCounts[".exe"]);
            Assert.Equal(1, exeCandidate.ExtensionCounts[".bin"]);

            var credCandidate = Assert.Single(candidates, c => c.Path.Equals(credFolder, StringComparison.OrdinalIgnoreCase));
            Assert.False(credCandidate.HasExecutable);
            Assert.True(credCandidate.HasCredentialOrConfig);
            Assert.False(credCandidate.HasProjectMarker);
            Assert.Equal(2, credCandidate.FileCount);
            Assert.Equal(768, credCandidate.TotalBytes);

            var projCandidate = Assert.Single(candidates, c => c.Path.Equals(projectFolder, StringComparison.OrdinalIgnoreCase));
            Assert.False(projCandidate.HasExecutable);
            Assert.False(projCandidate.HasCredentialOrConfig);
            Assert.True(projCandidate.HasProjectMarker);
            // Only package.json (512) + .git\HEAD (64) + src\index.ts (256) = 832; .git\objects pack (10000) is skipped.
            Assert.Equal(3, projCandidate.FileCount);
            Assert.Equal(832, projCandidate.TotalBytes);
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
    public async Task HardlinkTracker_AndScanner_HandleLongPathsOver260Characters()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-longpath-" + Guid.NewGuid().ToString("N"));
        string deepDir = tempRoot;
        for (int i = 0; i < 6; i++)
        {
            deepDir = Path.Combine(deepDir, "nested-segment-" + new string('x', 30));
        }

        string longFilePath = Path.Combine(deepDir, "deep-cache-artifact.bin");
        Assert.True(longFilePath.Length >= 260, $"Expected path >= 260 chars, got {longFilePath.Length}");

        string extendedDeepDir = @"\\?\" + Path.GetFullPath(deepDir);
        string extendedFilePath = @"\\?\" + Path.GetFullPath(longFilePath);
        string extendedTempRoot = @"\\?\" + Path.GetFullPath(tempRoot);

        try
        {
            Directory.CreateDirectory(extendedDeepDir);
            File.WriteAllBytes(extendedFilePath, new byte[4096]);

            var tracker = new NtfsHardlinkTracker();
            Assert.True(tracker.TryGetIdentity(longFilePath, out var id));
            Assert.Equal(1, id.LinkCount);
            Assert.NotEqual(0UL, id.FileIndex);

            var scanner = new ParallelFileScanner(tracker);
            var items = await scanner.ScanTargetFilesAsync(new[] { tempRoot }, null, CancellationToken.None);

            var scanned = Assert.Single(items);
            Assert.False(scanned.Path.StartsWith(@"\\?\", StringComparison.Ordinal));
            Assert.True(scanned.Path.Length >= 260);
            Assert.Equal(1, scanned.LinkCount);
            Assert.Equal(id.VolumeSerial, scanned.VolumeSerial);
            Assert.Equal(id.FileIndex, scanned.FileIndex);
            Assert.Equal(4096L, scanned.ReclaimableBytes);
            Assert.Equal(4096L, tracker.ComputeTrueReclaimableBytes(items));
        }
        finally
        {
            if (Directory.Exists(extendedTempRoot))
            {
                Directory.Delete(extendedTempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Scanner_SkipsMissingRootAndMidScanVanishedDirectory_WithoutAborting()
    {
        var guard = HardBlocklistGuard.LoadFromFile(BlocklistPath);
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-vanish-" + Guid.NewGuid().ToString("N"));
        string missingRoot = Path.Combine(tempRoot, "does-not-exist");
        string validRoot = Path.Combine(tempRoot, "valid");
        string stableDir = Path.Combine(validRoot, "a-stable");
        string stableFile = Path.Combine(stableDir, "keep.tmp");
        string volatileDir = Path.Combine(validRoot, "z-volatile");
        string volatileFile = Path.Combine(volatileDir, "transient.tmp");

        try
        {
            Directory.CreateDirectory(stableDir);
            Directory.CreateDirectory(volatileDir);
            File.WriteAllBytes(stableFile, new byte[512]);
            File.WriteAllBytes(volatileFile, new byte[256]);

            // Add a root-level trigger file so progress fires before Parallel.ForEach starts on subDirsToScan.
            string triggerFile = Path.Combine(validRoot, "00-trigger.tmp");
            File.WriteAllBytes(triggerFile, new byte[128]);

            int deleted = 0;
            var syncProgress = new InlineProgress<ScanProgress>(_ =>
            {
                if (Interlocked.Exchange(ref deleted, 1) == 0 && Directory.Exists(volatileDir))
                {
                    Directory.Delete(volatileDir, recursive: true);
                }
            });

            var scanner = new ParallelFileScanner();
            var items = await scanner.ScanTargetFilesAsync(
                new[] { missingRoot, validRoot },
                syncProgress,
                CancellationToken.None);

            Assert.Contains(items, i => i.Path.Equals(triggerFile, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(items, i => i.Path.Equals(stableFile, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(items, i => i.Path.Equals(volatileFile, StringComparison.OrdinalIgnoreCase));

            var grayCandidates = await scanner.ScanGrayZoneFoldersAsync(
                new[] { missingRoot, validRoot },
                guard,
                minFolderBytes: 1,
                progress: null,
                CancellationToken.None);

            var stableCandidate = Assert.Single(grayCandidates);
            Assert.Equal(stableDir, stableCandidate.Path);
            Assert.Equal(512L, stableCandidate.TotalBytes);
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
    public async Task ScanAdditionalDriveCacheFolders_FindsNestedCaches_SkipsJunctionsGitAndNodeModules()
    {
        var guard = HardBlocklistGuard.LoadFromFile(BlocklistPath);
        string tempRoot = Path.Combine(Path.GetTempPath(), "wc-multidrive-" + Guid.NewGuid().ToString("N"));
        string driveRoot = Path.Combine(tempRoot, "FakeDriveE");
        string cleanCache = Path.Combine(driveRoot, "Apps", "Tool", "Cache");
        string innerCache = Path.Combine(cleanCache, "Temp");
        string pyCache = Path.Combine(driveRoot, "Work", "Sub", "__pycache__");
        string gitCache = Path.Combine(driveRoot, "Repo", ".git", "Cache");
        string nodeModulesCache = Path.Combine(driveRoot, "Repo", "node_modules", ".cache");
        string tooDeepCache = Path.Combine(driveRoot, "L1", "L2", "L3", "L4", "Cache");
        string outsideTarget = Path.Combine(tempRoot, "OutsideTarget");
        string junctionDir = Path.Combine(driveRoot, "LinkedTemp");

        try
        {
            Directory.CreateDirectory(innerCache);
            Directory.CreateDirectory(pyCache);
            Directory.CreateDirectory(gitCache);
            Directory.CreateDirectory(nodeModulesCache);
            Directory.CreateDirectory(tooDeepCache);
            Directory.CreateDirectory(outsideTarget);

            File.WriteAllBytes(Path.Combine(cleanCache, "blob.cache"), new byte[1024]);
            File.WriteAllBytes(Path.Combine(innerCache, "nested.tmp"), new byte[512]);
            File.WriteAllBytes(Path.Combine(pyCache, "mod.pyc"), new byte[2048]);
            File.WriteAllBytes(Path.Combine(gitCache, "pack.idx"), new byte[4096]);
            File.WriteAllBytes(Path.Combine(nodeModulesCache, "babel.json"), new byte[4096]);
            File.WriteAllBytes(Path.Combine(tooDeepCache, "deep.tmp"), new byte[4096]);
            File.WriteAllBytes(Path.Combine(outsideTarget, "real.tmp"), new byte[4096]);

            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c mklink /J \"{junctionDir}\" \"{outsideTarget}\"",
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = System.Diagnostics.Process.Start(psi)!;
            proc.WaitForExit();
            Assert.Equal(0, proc.ExitCode);

            var scanner = new ParallelFileScanner();
            var candidates = await scanner.ScanAdditionalDriveCacheFoldersAsync(
                new[] { driveRoot },
                guard,
                minFolderBytes: 100,
                progress: null,
                CancellationToken.None,
                maxDepth: 4);

            Assert.Equal(2, candidates.Count);
            var cleanCandidate = Assert.Single(candidates, c => c.Path.Equals(cleanCache, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(1536L, cleanCandidate.TotalBytes);
            Assert.Contains(candidates, c => c.Path.Equals(pyCache, StringComparison.OrdinalIgnoreCase));

            // Nested cache inside already-matched cleanCache is not double-counted as a separate entry.
            Assert.DoesNotContain(candidates, c => c.Path.Equals(innerCache, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(candidates, c => c.Path.Equals(gitCache, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(candidates, c => c.Path.Equals(nodeModulesCache, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(candidates, c => c.Path.Equals(tooDeepCache, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(candidates, c => c.Path.Equals(junctionDir, StringComparison.OrdinalIgnoreCase));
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

    private sealed class InlineProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
