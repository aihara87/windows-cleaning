using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Ml;

public sealed record AnonymizedFolderSample(
    [property: JsonPropertyName("anonymized_path")] string AnonymizedPath,
    [property: JsonPropertyName("root_bucket")] string RootBucket,
    [property: JsonPropertyName("depth")] int Depth,
    [property: JsonPropertyName("generic_tokens")] IReadOnlyList<string> GenericTokens,
    [property: JsonPropertyName("total_bytes")] long TotalBytes,
    [property: JsonPropertyName("file_count")] int FileCount,
    [property: JsonPropertyName("days_since_modified")] double DaysSinceModified,
    [property: JsonPropertyName("is_inside_installed_app_dir")] bool IsInsideInstalledAppDir,
    [property: JsonPropertyName("is_inside_dot_folder")] bool IsInsideDotFolder,
    [property: JsonPropertyName("has_executable")] bool HasExecutable,
    [property: JsonPropertyName("has_credential_or_config")] bool HasCredentialOrConfig,
    [property: JsonPropertyName("has_project_marker")] bool HasProjectMarker,
    [property: JsonPropertyName("extension_counts")] IReadOnlyDictionary<string, int> ExtensionCounts);

/// <summary>
/// Exports FolderCandidate metadata with usernames, personal path segments, and non-system
/// drive letters stripped so training exports contain zero PII.
/// </summary>
public static class DatasetExporter
{
    private static readonly Regex TokenRegex = new("[A-Za-z0-9_]+", RegexOptions.Compiled);
    private static readonly Regex SubtokenRegex = new(
        "[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+",
        RegexOptions.Compiled);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private static readonly HashSet<string> StructuralSegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "users", "appdata", "local", "roaming", "locallow", "downloads", "documents",
        "desktop", "pictures", "videos", "music", "programdata", "program files",
        "program files (x86)", "windows", "programs", "packages", "<USER>", "<FOLDER>"
    };

    private static readonly HashSet<string> PersonalRootSegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "downloads", "documents", "desktop", "pictures", "videos", "music"
    };

    private static readonly HashSet<string> DefaultGenericTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "users", "appdata", "local", "roaming", "locallow", "downloads", "documents", "desktop",
        "programdata", "program", "files", "x86", "windows", "system32", "syswow64", "winsxs",
        "servicing", "installer", "fonts", "microsoft", "net", "assembly", "package", "cache",
        "programs", "packages", "system", "volume", "information", "recovery", "temp", "tmp",
        "edge", "chrome", "firefox", "brave", "opera", "bravesoftware", "mozilla", "google",
        "user", "data", "userdata", "profile", "profiles", "code", "gpu", "gpucache",
        "shadercache", "shader", "mediacache", "media", "codecache", "dawncache",
        "dawnwebgpucache", "dawngraphitecache", "webgpu", "graphite", "dawn", "service",
        "worker", "cachestorage", "storage", "cache2", "d3dscache", "dxcache", "glcache",
        "nvidia", "intel", "amd", "perdriverversion", "npm", "pip", "uv", "gradle", "caches",
        "scoop", "telegram", "tupdates", "tdata", "crashdumps", "crash", "dumps", "wer",
        "explorer", "softwaredistribution", "download", "deliveryoptimization", "bin", "obj",
        "plugin", "plugins", "extension", "extensions", "node_modules", "node", "modules",
        "git", "objects", "lazy", "nvim", "buckets", "extras", "ssh", "saved", "games",
        "savedgames", "auth", "oauth", "creds", "credentials", "token", "tokens", "session",
        "sessions", "cookie", "cookies", "login", "bookmarks", "backup", "backups", "bak",
        "old", "log", "logs", "export", "exports", "archive", "archives", "database", "db",
        "sqlite", "config", "settings", "secrets", "secret", "pyenv", "python", "tools",
        "cargo", "rust", "go", "docker", "vscode", "zed", "languages", "elgato", "streamdeck",
        "discord", "electron", "steam", "epic", "unity", "unreal", "godot", "blender",
        "jetbrains", "android", "build", "dist", "target", "pycache", "venv", "vendor",
        "thumbnails", "thumbcache", "telemetry", "reports", "updates", "updater", "setup",
        "installers", "install", "uninstall", "resources", "app", "lib", "libs", "assets",
        "saves", "save", "state", "localstate", "history", "workspace", "workspacestorage",
        "globalstorage", "codex", "omp", "zcode", "gemini", "winget", "store", "uwp",
        "portable", "runtime", "sdk", "jdk", "dotnet", "nuget", "maven", "composer",
        "project", "projects", "repo", "repos", "src", "tests", "debug", "release", "x64",
        "minidump", "livekernelreports", "winevt", "driverstore", "filerepository", "prefetch",
        "webcache", "inetcache", "cryptneturlcache", "fontcache", "iconcache", "network",
        "browser", "software", "stable", "default", "vs", "core", "webview", "common",
        "shared", "dictionary", "helper", "updateservice", "roaming"
    };

    public static string ClassifyRootBucket(string path)
    {
        var (_, segments) = SplitDriveAndSegments(path);
        if (segments.Length >= 2 && segments[0].Equals("users", StringComparison.OrdinalIgnoreCase))
        {
            if (segments.Length >= 4 && segments[2].Equals("appdata", StringComparison.OrdinalIgnoreCase))
            {
                if (segments[3].Equals("locallow", StringComparison.OrdinalIgnoreCase))
                {
                    return "appdata_locallow";
                }

                if (segments[3].Equals("local", StringComparison.OrdinalIgnoreCase))
                {
                    return "appdata_local";
                }

                if (segments[3].Equals("roaming", StringComparison.OrdinalIgnoreCase))
                {
                    return "appdata_roaming";
                }
            }

            if (segments.Length >= 3)
            {
                if (segments[2].Equals("downloads", StringComparison.OrdinalIgnoreCase))
                {
                    return "downloads";
                }

                if (segments[2].Equals("documents", StringComparison.OrdinalIgnoreCase))
                {
                    return "documents";
                }

                if (segments[2].Equals("desktop", StringComparison.OrdinalIgnoreCase))
                {
                    return "desktop";
                }
            }

            return "user_profile";
        }

        if (segments.Length >= 1)
        {
            if (segments[0].Equals("programdata", StringComparison.OrdinalIgnoreCase))
            {
                return "program_data";
            }

            if (segments[0].Equals("program files", StringComparison.OrdinalIgnoreCase) ||
                segments[0].Equals("program files (x86)", StringComparison.OrdinalIgnoreCase))
            {
                return "program_files";
            }

            if (segments[0].Equals("windows", StringComparison.OrdinalIgnoreCase))
            {
                return "windows";
            }
        }

        return "other";
    }

    public static int ComputePathDepth(string path) => SplitDriveAndSegments(path).Segments.Length;

    public static bool IsInsideInstalledAppDirectory(string path)
    {
        var (_, segments) = SplitDriveAndSegments(path);
        if (segments.Length == 0)
        {
            return false;
        }

        if (segments[0].Equals("program files", StringComparison.OrdinalIgnoreCase) ||
            segments[0].Equals("program files (x86)", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (segments.Length >= 2 &&
            segments[0].Equals("programdata", StringComparison.OrdinalIgnoreCase) &&
            segments[1].Equals("package cache", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (segments.Length >= 5 &&
            segments[0].Equals("users", StringComparison.OrdinalIgnoreCase) &&
            segments[2].Equals("appdata", StringComparison.OrdinalIgnoreCase) &&
            segments[3].Equals("local", StringComparison.OrdinalIgnoreCase) &&
            (segments[4].Equals("programs", StringComparison.OrdinalIgnoreCase) ||
             segments[4].Equals("packages", StringComparison.OrdinalIgnoreCase) ||
             segments[4].Equals("zed", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    public static bool IsInsideDotFolder(string path)
    {
        var (_, segments) = SplitDriveAndSegments(path);
        return segments.Any(s => s.Length > 1 && s[0] == '.');
    }

    public static string AnonymizePath(
        string path,
        string? userProfilePath = null,
        string? userName = null,
        string? systemDriveRoot = null,
        IReadOnlySet<string>? allowedGenericTokens = null)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string normalized = path.Trim().Replace('/', '\\');
        string effectiveProfile = string.IsNullOrWhiteSpace(userProfilePath)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfilePath.Trim().Replace('/', '\\').TrimEnd('\\');
        string effectiveUserName = string.IsNullOrWhiteSpace(userName)
            ? Environment.UserName
            : userName.Trim();
        string effectiveSystemDrive = NormalizeDrivePrefix(
            string.IsNullOrWhiteSpace(systemDriveRoot)
                ? Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\"
                : systemDriveRoot);
        var genericSet = allowedGenericTokens ?? DefaultGenericTokens;

        if (!string.IsNullOrEmpty(effectiveProfile) &&
            normalized.StartsWith(effectiveProfile, StringComparison.OrdinalIgnoreCase) &&
            (normalized.Length == effectiveProfile.Length || normalized[effectiveProfile.Length] == '\\'))
        {
            string suffix = normalized.Length > effectiveProfile.Length
                ? normalized[effectiveProfile.Length..]
                : string.Empty;
            normalized = effectiveSystemDrive + @"\Users\<USER>" + suffix;
        }

        var (drivePrefix, segments) = SplitDriveAndSegments(normalized);
        if (!string.IsNullOrEmpty(drivePrefix) &&
            !drivePrefix.Equals(effectiveSystemDrive, StringComparison.OrdinalIgnoreCase))
        {
            drivePrefix = "<DRIVE>:";
        }

        Regex? userRegex = !string.IsNullOrWhiteSpace(effectiveUserName) && effectiveUserName.Length >= 2
            ? new Regex($@"(?<![A-Za-z0-9]){Regex.Escape(effectiveUserName)}(?![A-Za-z0-9])", RegexOptions.IgnoreCase)
            : null;

        bool insidePersonalRoot = false;
        var anonymizedSegments = new List<string>(segments.Length);

        for (int i = 0; i < segments.Length; i++)
        {
            string seg = segments[i];

            if (i == 1 && segments[0].Equals("users", StringComparison.OrdinalIgnoreCase))
            {
                anonymizedSegments.Add("<USER>");
                continue;
            }

            if (userRegex != null && userRegex.IsMatch(seg))
            {
                seg = userRegex.Replace(seg, "<USER>");
            }

            if (i == 2 &&
                segments[0].Equals("users", StringComparison.OrdinalIgnoreCase) &&
                PersonalRootSegments.Contains(seg))
            {
                insidePersonalRoot = true;
                anonymizedSegments.Add(seg);
                continue;
            }

            if (StructuralSegments.Contains(seg))
            {
                anonymizedSegments.Add(seg);
                continue;
            }

            bool allPartsGeneric = IsSegmentGeneric(seg, genericSet);
            bool containsRedactedUser = seg.Contains("<USER>", StringComparison.OrdinalIgnoreCase);

            if (containsRedactedUser || insidePersonalRoot || !allPartsGeneric)
            {
                anonymizedSegments.Add(seg.StartsWith('.') && seg.Length > 1 ? ".<FOLDER>" : "<FOLDER>");
            }
            else
            {
                anonymizedSegments.Add(seg);
            }
        }

        if (string.IsNullOrEmpty(drivePrefix))
        {
            return string.Join('\\', anonymizedSegments);
        }

        return anonymizedSegments.Count == 0
            ? drivePrefix + "\\"
            : drivePrefix + "\\" + string.Join('\\', anonymizedSegments);
    }

    public static IReadOnlyList<string> ExtractGenericTokens(
        string anonymizedPath,
        IReadOnlySet<string>? allowedGenericTokens = null)
    {
        var genericSet = allowedGenericTokens ?? DefaultGenericTokens;
        var (_, segments) = SplitDriveAndSegments(anonymizedPath);
        var result = new List<string>();

        for (int i = 0; i < segments.Length; i++)
        {
            if (i == 1 && segments[0].Equals("users", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string seg = segments[i];
            if (seg.Equals("<USER>", StringComparison.OrdinalIgnoreCase) ||
                seg.Equals("<FOLDER>", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var token in ExtractTokensFromSegment(seg))
            {
                if (genericSet.Contains(token) && !token.Equals("users", StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(token);
                }
            }
        }

        return result;
    }

    public static AnonymizedFolderSample ToAnonymizedRecord(
        FolderCandidate candidate,
        DateTime? referenceUtc = null,
        string? userProfilePath = null,
        string? userName = null,
        string? systemDriveRoot = null,
        IReadOnlySet<string>? allowedGenericTokens = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        DateTime effectiveNow = referenceUtc ?? DateTime.UtcNow;
        string anonymizedPath = AnonymizePath(
            candidate.Path,
            userProfilePath,
            userName,
            systemDriveRoot,
            allowedGenericTokens);

        double daysSinceModified = Math.Clamp(
            (effectiveNow - candidate.LatestWriteUtc).TotalDays,
            0.0,
            3650.0);

        var normalizedExts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var (ext, count) in candidate.ExtensionCounts)
        {
            if (!string.IsNullOrWhiteSpace(ext) && count > 0)
            {
                string key = ext.Trim().ToLowerInvariant();
                normalizedExts[key] = normalizedExts.GetValueOrDefault(key) + count;
            }
        }

        return new AnonymizedFolderSample(
            anonymizedPath,
            ClassifyRootBucket(candidate.Path),
            ComputePathDepth(candidate.Path),
            ExtractGenericTokens(anonymizedPath, allowedGenericTokens),
            Math.Max(0L, candidate.TotalBytes),
            Math.Max(0, candidate.FileCount),
            Math.Round(daysSinceModified, 4),
            IsInsideInstalledAppDirectory(candidate.Path),
            IsInsideDotFolder(candidate.Path),
            candidate.HasExecutable,
            candidate.HasCredentialOrConfig,
            candidate.HasProjectMarker,
            normalizedExts);
    }

    public static string ExportJson(
        IEnumerable<FolderCandidate> candidates,
        DateTime? referenceUtc = null,
        string? userProfilePath = null,
        string? userName = null,
        string? systemDriveRoot = null,
        IReadOnlySet<string>? allowedGenericTokens = null)
    {
        ArgumentNullException.ThrowIfNull(candidates);

        var samples = candidates
            .Select(c => ToAnonymizedRecord(
                c,
                referenceUtc,
                userProfilePath,
                userName,
                systemDriveRoot,
                allowedGenericTokens))
            .ToList();

        return JsonSerializer.Serialize(new { samples }, JsonOptions);
    }

    public static async Task ExportToFileAsync(
        string outputPath,
        IEnumerable<FolderCandidate> candidates,
        DateTime? referenceUtc = null,
        string? userProfilePath = null,
        string? userName = null,
        string? systemDriveRoot = null,
        IReadOnlySet<string>? allowedGenericTokens = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            throw new ArgumentException("Output path cannot be empty.", nameof(outputPath));
        }

        ct.ThrowIfCancellationRequested();
        string? dir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string json = ExportJson(
            candidates,
            referenceUtc,
            userProfilePath,
            userName,
            systemDriveRoot,
            allowedGenericTokens);

        await File.WriteAllTextAsync(outputPath, json, ct).ConfigureAwait(false);
    }

    private static bool IsSegmentGeneric(string segment, IReadOnlySet<string> genericSet)
    {
        var matches = TokenRegex.Matches(segment);
        if (matches.Count == 0)
        {
            return false;
        }

        foreach (Match rawMatch in matches)
        {
            string raw = rawMatch.Value;
            string lowered = raw.ToLowerInvariant();
            if (genericSet.Contains(lowered) || lowered.All(char.IsDigit))
            {
                continue;
            }

            var subtokens = new List<string>();
            foreach (string part in raw.Split('_', StringSplitOptions.RemoveEmptyEntries))
            {
                foreach (Match subMatch in SubtokenRegex.Matches(part))
                {
                    subtokens.Add(subMatch.Value.ToLowerInvariant());
                }
            }

            if (subtokens.Count == 0 || !subtokens.All(s => genericSet.Contains(s) || s.All(char.IsDigit)))
            {
                return false;
            }
        }

        return true;
    }

    private static List<string> ExtractTokensFromSegment(string segment)
    {
        var tokens = new List<string>();
        foreach (Match rawMatch in TokenRegex.Matches(segment))
        {
            string raw = rawMatch.Value;
            string lowered = raw.ToLowerInvariant();
            if (!string.IsNullOrEmpty(lowered))
            {
                tokens.Add(lowered);
            }

            var subtokens = new List<string>();
            foreach (string part in raw.Split('_', StringSplitOptions.RemoveEmptyEntries))
            {
                foreach (Match subMatch in SubtokenRegex.Matches(part))
                {
                    string sub = subMatch.Value.ToLowerInvariant();
                    if (sub.Length >= 2)
                    {
                        subtokens.Add(sub);
                    }
                }
            }

            if (subtokens.Count > 1 || (subtokens.Count == 1 && !subtokens[0].Equals(lowered, StringComparison.Ordinal)))
            {
                foreach (string sub in subtokens)
                {
                    if (!sub.Equals(lowered, StringComparison.Ordinal))
                    {
                        tokens.Add(sub);
                    }
                }
            }
        }

        return tokens;
    }

    private static (string DrivePrefix, string[] Segments) SplitDriveAndSegments(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return (string.Empty, Array.Empty<string>());
        }

        string normalized = path.Trim().Replace('/', '\\');
        string drivePrefix = string.Empty;
        string remainder = normalized;

        int colonIdx = normalized.IndexOf(':');
        if (colonIdx > 0 && (colonIdx == 1 || normalized.StartsWith("<DRIVE>:", StringComparison.OrdinalIgnoreCase)))
        {
            drivePrefix = normalized[..(colonIdx + 1)];
            remainder = normalized[(colonIdx + 1)..];
        }

        string[] segments = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return (drivePrefix, segments);
    }

    private static string NormalizeDrivePrefix(string driveRoot)
    {
        string trimmed = driveRoot.Trim().Replace('/', '\\').TrimEnd('\\');
        return trimmed.EndsWith(':') ? trimmed : trimmed + ":";
    }
}
