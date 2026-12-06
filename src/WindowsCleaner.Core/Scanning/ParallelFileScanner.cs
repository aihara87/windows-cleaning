using System.Collections.Concurrent;
using System.IO.Enumeration;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.Core.Scanning;

public record ScanProgress(string CurrentPath, int FilesScanned, long BytesScanned);

public record FolderCandidate(
    string Path,
    long TotalBytes,
    int FileCount,
    DateTime LatestWriteUtc,
    bool HasExecutable,
    bool HasCredentialOrConfig,
    bool HasProjectMarker,
    IReadOnlyDictionary<string, int> ExtensionCounts);

/// <summary>
/// Bounded parallel file and gray-zone folder scanner that never enters NTFS reparse points
/// and skips blocklisted subtrees before enumerating their children.
/// </summary>
public sealed class ParallelFileScanner
{
    private const int ProgressReportInterval = 64;

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".msi", ".msix", ".appx", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".com", ".sys"
    };

    private static readonly HashSet<string> CredentialOrConfigExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".env", ".pem", ".key", ".pfx", ".p12", ".p8", ".cer", ".crt", ".jks", ".kdbx",
        ".ovpn", ".ppk", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".config"
    };

    private static readonly HashSet<string> CredentialOrConfigFilenames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".env", ".env.local", ".env.production", ".env.development", ".npmrc", ".pypirc", ".netrc",
        "id_rsa", "id_ed25519", "id_ecdsa", "known_hosts", "credentials",
        "secrets.json", "config.json", "settings.json", "appsettings.json"
    };

    private static readonly HashSet<string> ProjectMarkerFilenames = new(StringComparer.OrdinalIgnoreCase)
    {
        "package.json", "tsconfig.json", "Cargo.toml", "pyproject.toml", "setup.py", "requirements.txt",
        "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "CMakeLists.txt", "Makefile",
        "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Gemfile", "composer.json",
        "Directory.Build.props", "global.json", ".gitignore"
    };

    private static readonly HashSet<string> ProjectMarkerExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".csproj", ".fsproj", ".vbproj", ".vcxproj", ".sln", ".slnx", ".xcodeproj", ".pbxproj"
    };

    private static readonly HashSet<string> ProjectMarkerDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".svn", ".hg"
    };

    private static readonly HashSet<string> AdditionalDriveCacheDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Temp", "Tmp", "Cache", "Caches", ".cache",
        "GPUCache", "Code Cache", "ShaderCache", "DawnCache",
        "CrashDumps", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
        "pip-cache", "nuget-cache"
    };

    private static readonly HashSet<string> AdditionalDriveSkipTraverseNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".svn", ".hg", "node_modules",
        "Windows", "Program Files", "Program Files (x86)"
    };

    private readonly NtfsHardlinkTracker _hardlinkTracker;

    public ParallelFileScanner() : this(new NtfsHardlinkTracker())
    {
    }

    public ParallelFileScanner(NtfsHardlinkTracker hardlinkTracker)
    {
        _hardlinkTracker = hardlinkTracker ?? throw new ArgumentNullException(nameof(hardlinkTracker));
    }

    public async Task<IReadOnlyList<ScanItem>> ScanTargetFilesAsync(
        IEnumerable<string> rootPaths,
        IProgress<ScanProgress>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(rootPaths);
        ct.ThrowIfCancellationRequested();

        return await Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();

            var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var subDirsToScan = new List<string>();
            var results = new ConcurrentBag<ScanItem>();
            int filesScanned = 0;
            long bytesScanned = 0;

            var topLevelOptions = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = false,
                AttributesToSkip = FileAttributes.ReparsePoint
            };

            foreach (var rawRoot in rootPaths)
            {
                ct.ThrowIfCancellationRequested();

                if (!HardBlocklistGuard.TryNormalizePath(rawRoot, out var root) || !seenRoots.Add(root))
                {
                    continue;
                }

                if (ReparseGuard.HasReparsePointInPath(root, string.Empty))
                {
                    continue;
                }

                if (File.Exists(root))
                {
                    try
                    {
                        var fi = new FileInfo(root);
                        var item = BuildFileScanItem(fi.FullName, fi.Length, fi.LastWriteTimeUtc, fi.Attributes);
                        results.Add(item);
                        RecordProgress(progress, item.Path, item.LogicalBytes, ref filesScanned, ref bytesScanned);
                    }
                    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or UnauthorizedAccessException or IOException)
                    {
                        // File vanished or became inaccessible between File.Exists and metadata read.
                    }
                    continue;
                }

                if (!Directory.Exists(root))
                {
                    continue;
                }

                var topEntries = new SafeFileSystemEnumerable<(bool IsDir, string Path, ScanItem? Item)>(
                    root,
                    (ref FileSystemEntry entry) =>
                    {
                        string fullPath = entry.ToFullPath();
                        if (entry.IsDirectory)
                        {
                            return (true, fullPath, null);
                        }

                        var item = BuildFileScanItem(
                            fullPath,
                            entry.Length,
                            entry.LastWriteTimeUtc.UtcDateTime,
                            entry.Attributes);
                        return (false, fullPath, item);
                    },
                    topLevelOptions,
                    shouldInclude: (ref FileSystemEntry entry) =>
                    {
                        ct.ThrowIfCancellationRequested();
                        return (entry.Attributes & FileAttributes.ReparsePoint) == 0;
                    });

                IterateSafe(topEntries, entry =>
                {
                    if (entry.IsDir)
                    {
                        subDirsToScan.Add(entry.Path);
                    }
                    else if (entry.Item != null)
                    {
                        results.Add(entry.Item);
                        RecordProgress(progress, entry.Item.Path, entry.Item.LogicalBytes, ref filesScanned, ref bytesScanned);
                    }
                }, ct);
            }

            if (subDirsToScan.Count > 0)
            {
                var recursiveOptions = new EnumerationOptions
                {
                    IgnoreInaccessible = true,
                    RecurseSubdirectories = true,
                    AttributesToSkip = FileAttributes.ReparsePoint
                };

                var parallelOptions = new ParallelOptions
                {
                    CancellationToken = ct,
                    MaxDegreeOfParallelism = Environment.ProcessorCount
                };

                Parallel.ForEach(subDirsToScan, parallelOptions, subDir =>
                {
                    var fileEnum = new SafeFileSystemEnumerable<ScanItem>(
                        subDir,
                        (ref FileSystemEntry entry) => BuildFileScanItem(
                            entry.ToFullPath(),
                            entry.Length,
                            entry.LastWriteTimeUtc.UtcDateTime,
                            entry.Attributes),
                        recursiveOptions,
                        shouldInclude: (ref FileSystemEntry entry) =>
                        {
                            ct.ThrowIfCancellationRequested();
                            return !entry.IsDirectory && (entry.Attributes & FileAttributes.ReparsePoint) == 0;
                        },
                        shouldRecurse: (ref FileSystemEntry entry) =>
                        {
                            ct.ThrowIfCancellationRequested();
                            return (entry.Attributes & FileAttributes.ReparsePoint) == 0;
                        });

                    IterateSafe(fileEnum, item =>
                    {
                        results.Add(item);
                        RecordProgress(progress, item.Path, item.LogicalBytes, ref filesScanned, ref bytesScanned);
                    }, ct);
                });
            }

            if (filesScanned > 0)
            {
                progress?.Report(new ScanProgress(string.Empty, filesScanned, bytesScanned));
            }

            return (IReadOnlyList<ScanItem>)results
                .OrderBy(i => i.Path, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, CancellationToken.None).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<FolderCandidate>> ScanGrayZoneFoldersAsync(
        IEnumerable<string> grayZoneRoots,
        HardBlocklistGuard blocklist,
        long minFolderBytes,
        IProgress<ScanProgress>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(grayZoneRoots);
        ArgumentNullException.ThrowIfNull(blocklist);
        ct.ThrowIfCancellationRequested();

        return await Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();

            var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenCandidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var candidateDirs = new List<(string Path, DateTime LastWriteUtc)>();

            var topLevelOptions = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = false,
                AttributesToSkip = FileAttributes.ReparsePoint
            };

            foreach (var rawRoot in grayZoneRoots)
            {
                ct.ThrowIfCancellationRequested();

                if (!HardBlocklistGuard.TryNormalizePath(rawRoot, out var root) || !seenRoots.Add(root))
                {
                    continue;
                }

                if (!Directory.Exists(root) ||
                    ReparseGuard.HasReparsePointInPath(root, string.Empty) ||
                    blocklist.IsProtected(root, out _))
                {
                    continue;
                }

                var subDirEnum = new SafeFileSystemEnumerable<(string Path, DateTime LastWriteUtc)>(
                    root,
                    (ref FileSystemEntry entry) => (entry.ToFullPath(), entry.LastWriteTimeUtc.UtcDateTime),
                    topLevelOptions,
                    shouldInclude: (ref FileSystemEntry entry) =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (!entry.IsDirectory || (entry.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            return false;
                        }

                        string fullPath = entry.ToFullPath();
                        return !blocklist.IsProtected(fullPath, out _);
                    });

                IterateSafe(subDirEnum, subDir =>
                {
                    if (seenCandidates.Add(subDir.Path))
                    {
                        candidateDirs.Add(subDir);
                    }
                }, ct);
            }

            var candidates = AggregateCandidateDirectories(candidateDirs, blocklist, minFolderBytes, progress, ct);
            return candidates;
        }, CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>
    /// Scans non-system drives (e.g. D:\, E:\) up to a bounded depth for known cache/temp folder names,
    /// strictly skipping reparse points/junctions, blocklisted paths, VCS/dependency trees, and Windows system folders.
    /// </summary>
    public async Task<IReadOnlyList<FolderCandidate>> ScanAdditionalDriveCacheFoldersAsync(
        IEnumerable<string> driveRoots,
        HardBlocklistGuard blocklist,
        long minFolderBytes,
        IProgress<ScanProgress>? progress,
        CancellationToken ct,
        int maxDepth = 4)
    {
        ArgumentNullException.ThrowIfNull(driveRoots);
        ArgumentNullException.ThrowIfNull(blocklist);
        ct.ThrowIfCancellationRequested();

        int boundedMaxDepth = Math.Clamp(maxDepth, 1, 8);

        return await Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();

            var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenCandidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var candidateDirs = new List<(string Path, DateTime LastWriteUtc)>();

            var dirOptions = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = false,
                AttributesToSkip = FileAttributes.ReparsePoint
            };

            var queue = new Queue<(string Path, int Depth)>();
            foreach (var rawRoot in driveRoots)
            {
                ct.ThrowIfCancellationRequested();

                if (!HardBlocklistGuard.TryNormalizePath(rawRoot, out var root) || !seenRoots.Add(root))
                {
                    continue;
                }

                if (!Directory.Exists(root) ||
                    ReparseGuard.HasReparsePointInPath(root, string.Empty) ||
                    blocklist.IsProtected(root, out _))
                {
                    continue;
                }

                queue.Enqueue((root, 0));
            }

            while (queue.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                var (currentDir, depth) = queue.Dequeue();
                if (depth >= boundedMaxDepth)
                {
                    continue;
                }

                var subDirEnum = new SafeFileSystemEnumerable<(string Path, string Name, DateTime LastWriteUtc)>(
                    currentDir,
                    (ref FileSystemEntry entry) => (entry.ToFullPath(), entry.FileName.ToString(), entry.LastWriteTimeUtc.UtcDateTime),
                    dirOptions,
                    shouldInclude: (ref FileSystemEntry entry) =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (!entry.IsDirectory || (entry.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            return false;
                        }

                        string name = entry.FileName.ToString();
                        if (AdditionalDriveSkipTraverseNames.Contains(name))
                        {
                            return false;
                        }

                        string fullPath = entry.ToFullPath();
                        return !blocklist.IsProtected(fullPath, out _);
                    });

                IterateSafe(subDirEnum, subDir =>
                {
                    if (AdditionalDriveCacheDirectoryNames.Contains(subDir.Name))
                    {
                        if (seenCandidates.Add(subDir.Path))
                        {
                            candidateDirs.Add((subDir.Path, subDir.LastWriteUtc));
                        }
                    }
                    else if (depth + 1 < boundedMaxDepth)
                    {
                        queue.Enqueue((subDir.Path, depth + 1));
                    }
                }, ct);
            }

            return AggregateCandidateDirectories(candidateDirs, blocklist, minFolderBytes, progress, ct);
        }, CancellationToken.None).ConfigureAwait(false);
    }

    private static IReadOnlyList<FolderCandidate> AggregateCandidateDirectories(
        List<(string Path, DateTime LastWriteUtc)> candidateDirs,
        HardBlocklistGuard blocklist,
        long minFolderBytes,
        IProgress<ScanProgress>? progress,
        CancellationToken ct)
    {
        var candidates = new ConcurrentBag<FolderCandidate>();
        int filesScanned = 0;
        long bytesScanned = 0;

        if (candidateDirs.Count > 0)
        {
            var recursiveOptions = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            };

            var parallelOptions = new ParallelOptions
            {
                CancellationToken = ct,
                MaxDegreeOfParallelism = Environment.ProcessorCount
            };

            Parallel.ForEach(candidateDirs, parallelOptions, candidateInfo =>
            {
                long totalBytes = 0;
                int fileCount = 0;
                DateTime latestWriteUtc = candidateInfo.LastWriteUtc;
                bool hasExecutable = false;
                bool hasCredentialOrConfig = false;
                bool hasProjectMarker = ProjectMarkerDirectories.Contains(Path.GetFileName(candidateInfo.Path));
                var extensionCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

                var fileEnum = new SafeFileSystemEnumerable<(string Path, long Length)>(
                    candidateInfo.Path,
                    (ref FileSystemEntry entry) =>
                    {
                        long length = entry.Length;
                        totalBytes += length;
                        fileCount++;

                        DateTime writeUtc = entry.LastWriteTimeUtc.UtcDateTime;
                        if (writeUtc > latestWriteUtc)
                        {
                            latestWriteUtc = writeUtc;
                        }

                        string fileName = entry.FileName.ToString();
                        string ext = Path.GetExtension(fileName).ToLowerInvariant();
                        string extKey = string.IsNullOrEmpty(ext) ? "(none)" : ext;
                        extensionCounts[extKey] = extensionCounts.GetValueOrDefault(extKey) + 1;

                        if (!hasExecutable && IsExecutableFile(ext))
                        {
                            hasExecutable = true;
                        }

                        if (!hasCredentialOrConfig && IsCredentialOrConfigFile(fileName, ext))
                        {
                            hasCredentialOrConfig = true;
                        }

                        if (!hasProjectMarker && IsProjectMarkerFile(fileName, ext))
                        {
                            hasProjectMarker = true;
                        }

                        return (entry.ToFullPath(), length);
                    },
                    recursiveOptions,
                    shouldInclude: (ref FileSystemEntry entry) =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (entry.IsDirectory || (entry.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            return false;
                        }

                        return !blocklist.IsProtected(entry.ToFullPath(), out _);
                    },
                    shouldRecurse: (ref FileSystemEntry entry) =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            return false;
                        }

                        if (!hasProjectMarker && ProjectMarkerDirectories.Contains(entry.FileName.ToString()))
                        {
                            hasProjectMarker = true;
                        }

                        return !blocklist.IsProtected(entry.ToFullPath(), out _);
                    });

                IterateSafe(fileEnum, file =>
                {
                    RecordProgress(progress, file.Path, file.Length, ref filesScanned, ref bytesScanned);
                }, ct);

                if (totalBytes >= minFolderBytes && (fileCount > 0 || Directory.Exists(candidateInfo.Path)))
                {
                    candidates.Add(new FolderCandidate(
                        candidateInfo.Path,
                        totalBytes,
                        fileCount,
                        latestWriteUtc,
                        hasExecutable,
                        hasCredentialOrConfig,
                        hasProjectMarker,
                        extensionCounts));
                }
            });
        }

        if (filesScanned > 0)
        {
            progress?.Report(new ScanProgress(string.Empty, filesScanned, bytesScanned));
        }

        return candidates
            .OrderByDescending(c => c.TotalBytes)
            .ThenBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private ScanItem BuildFileScanItem(string fullPath, long length, DateTime lastWriteUtc, FileAttributes attributes)
    {
        if (_hardlinkTracker.TryGetIdentity(fullPath, out var identity))
        {
            long reclaimable = identity.LinkCount <= 1 ? length : 0;
            return new ScanItem(
                fullPath,
                false,
                length,
                reclaimable,
                lastWriteUtc,
                attributes,
                identity.LinkCount,
                identity.VolumeSerial,
                identity.FileIndex);
        }

        return new ScanItem(
            fullPath,
            false,
            length,
            0,
            lastWriteUtc,
            attributes,
            0,
            0,
            0);
    }

    private static void RecordProgress(
        IProgress<ScanProgress>? progress,
        string path,
        long bytes,
        ref int filesScanned,
        ref long bytesScanned)
    {
        int count = Interlocked.Increment(ref filesScanned);
        long totalBytes = Interlocked.Add(ref bytesScanned, bytes);

        if (progress != null && (count == 1 || count % ProgressReportInterval == 0))
        {
            progress.Report(new ScanProgress(path, count, totalBytes));
        }
    }

    private static bool IsExecutableFile(string ext) =>
        !string.IsNullOrEmpty(ext) && ExecutableExtensions.Contains(ext);

    private static bool IsCredentialOrConfigFile(string fileName, string ext)
    {
        if (CredentialOrConfigFilenames.Contains(fileName) ||
            (!string.IsNullOrEmpty(ext) && CredentialOrConfigExtensions.Contains(ext)))
        {
            return true;
        }

        return fileName.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) ||
               fileName.Contains("credential", StringComparison.OrdinalIgnoreCase) ||
               fileName.Contains("secret", StringComparison.OrdinalIgnoreCase) ||
               fileName.Contains("apikey", StringComparison.OrdinalIgnoreCase) ||
               fileName.Contains("api_key", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsProjectMarkerFile(string fileName, string ext) =>
        ProjectMarkerFilenames.Contains(fileName) ||
        (!string.IsNullOrEmpty(ext) && ProjectMarkerExtensions.Contains(ext));

    private static void IterateSafe<T>(IEnumerable<T> source, Action<T> onItem, CancellationToken ct)
    {
        try
        {
            foreach (var item in source)
            {
                ct.ThrowIfCancellationRequested();
                onItem(item);
            }
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException or UnauthorizedAccessException)
        {
            // Target or nested folder vanished or became inaccessible mid-scan; skip remaining entries in this subtree.
        }
    }

    private delegate T EntryTransform<out T>(ref FileSystemEntry entry);
    private delegate bool EntryPredicate(ref FileSystemEntry entry);

    private sealed class SafeFileSystemEnumerable<T> : IEnumerable<T>
    {
        private const int ErrorFileNotFound = 2;
        private const int ErrorPathNotFound = 3;
        private const int ErrorAccessDenied = 5;

        private readonly string _directory;
        private readonly EnumerationOptions _options;
        private readonly EntryTransform<T> _transform;
        private readonly EntryPredicate _shouldInclude;
        private readonly EntryPredicate? _shouldRecurse;

        public SafeFileSystemEnumerable(
            string directory,
            EntryTransform<T> transform,
            EnumerationOptions options,
            EntryPredicate shouldInclude,
            EntryPredicate? shouldRecurse = null)
        {
            _directory = directory;
            _transform = transform;
            _options = options;
            _shouldInclude = shouldInclude;
            _shouldRecurse = shouldRecurse;
        }

        public IEnumerator<T> GetEnumerator()
        {
            try
            {
                return new Enumerator(_directory, _options, _transform, _shouldInclude, _shouldRecurse);
            }
            catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException or UnauthorizedAccessException or IOException)
            {
                return Enumerable.Empty<T>().GetEnumerator();
            }
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

        private sealed class Enumerator : FileSystemEnumerator<T>
        {
            private readonly EntryTransform<T> _transform;
            private readonly EntryPredicate _shouldInclude;
            private readonly EntryPredicate? _shouldRecurse;

            public Enumerator(
                string directory,
                EnumerationOptions options,
                EntryTransform<T> transform,
                EntryPredicate shouldInclude,
                EntryPredicate? shouldRecurse)
                : base(directory, options)
            {
                _transform = transform;
                _shouldInclude = shouldInclude;
                _shouldRecurse = shouldRecurse;
            }

            protected override T TransformEntry(ref FileSystemEntry entry) => _transform(ref entry);

            protected override bool ShouldIncludeEntry(ref FileSystemEntry entry) => _shouldInclude(ref entry);

            protected override bool ShouldRecurseIntoEntry(ref FileSystemEntry entry) =>
                _shouldRecurse == null || _shouldRecurse(ref entry);

            protected override bool ContinueOnError(int error) =>
                error is ErrorFileNotFound or ErrorPathNotFound or ErrorAccessDenied ||
                base.ContinueOnError(error);
        }
    }
}
