using System.Text.Json;
using System.Text.Json.Serialization;

namespace WindowsCleaner.Core.Rules;

/// <summary>
/// Lapis 1 deterministic hard blocklist that permanently protects system, registry,
/// credential, and installed-application paths from deletion or override.
/// </summary>
public sealed class HardBlocklistGuard
{
    private static readonly HashSet<string> ProtectedDriveRootDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "$RECYCLE.BIN",
        "System Volume Information",
        "Recovery",
        "WindowsApps",
        "WpSystem",
        "Config.Msi",
        "MSOCache"
    };

    private readonly List<string> _prefixes;
    private readonly HashSet<string> _filenames;
    private readonly HashSet<string> _singleSegmentPatterns;
    private readonly List<string> _multiSegmentPatterns;
    private readonly List<string> _appRoots;
    private readonly HashSet<string> _insideAppFolders;

    private HardBlocklistGuard(
        List<string> prefixes,
        HashSet<string> filenames,
        HashSet<string> singleSegmentPatterns,
        List<string> multiSegmentPatterns,
        List<string> appRoots,
        HashSet<string> insideAppFolders)
    {
        _prefixes = prefixes;
        _filenames = filenames;
        _singleSegmentPatterns = singleSegmentPatterns;
        _multiSegmentPatterns = multiSegmentPatterns;
        _appRoots = appRoots;
        _insideAppFolders = insideAppFolders;
    }

    public static HardBlocklistGuard LoadFromFile(string jsonPath)
    {
        if (string.IsNullOrWhiteSpace(jsonPath))
        {
            throw new ArgumentException("Blocklist path cannot be empty.", nameof(jsonPath));
        }

        if (!File.Exists(jsonPath))
        {
            throw new FileNotFoundException("Hard blocklist rules file not found.", jsonPath);
        }

        string json = File.ReadAllText(jsonPath);
        var dto = JsonSerializer.Deserialize<HardBlocklistDto>(json)
            ?? throw new InvalidDataException("Hard blocklist JSON deserialized to null.");

        var prefixes = ExpandAndNormalizeList(dto.NeverDeletePrefixes);
        if (prefixes.Count == 0)
        {
            throw new InvalidDataException("Hard blocklist must define at least one valid protected prefix.");
        }

        var filenames = new HashSet<string>(
            dto.NeverDeleteFilenames ?? [],
            StringComparer.OrdinalIgnoreCase);

        var singleSegmentPatterns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var multiSegmentPatterns = new List<string>();

        foreach (var pattern in (dto.ProtectedCredentialPatterns ?? []).Concat(dto.ProtectedPathSubstrings ?? []))
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            string normalizedPattern = pattern.Replace('/', '\\').Trim('\\');
            if (normalizedPattern.Contains('\\'))
            {
                multiSegmentPatterns.Add(normalizedPattern);
            }
            else
            {
                singleSegmentPatterns.Add(normalizedPattern);
            }
        }

        var appRoots = ExpandAndNormalizeList(dto.ProtectedAppRoots);
        var insideAppFolders = new HashSet<string>(
            dto.ProtectedInsideAppFolders ?? [],
            StringComparer.OrdinalIgnoreCase);

        return new HardBlocklistGuard(
            prefixes,
            filenames,
            singleSegmentPatterns,
            multiSegmentPatterns,
            appRoots,
            insideAppFolders);
    }

    public IReadOnlyList<string> GetExpandedPrefixes() => _prefixes;

    public bool IsProtected(string path, out string reason)
    {
        if (!TryNormalizePath(path, out var normalized))
        {
            reason = "Invalid or unresolvable path (fail-closed).";
            return true;
        }

        foreach (var prefix in _prefixes)
        {
            if (IsSameOrSubPath(normalized, prefix))
            {
                reason = $"Protected system or application prefix: {prefix}";
                return true;
            }
        }

        string root = Path.GetPathRoot(normalized) ?? string.Empty;
        string relativePart = normalized.Length > root.Length
            ? normalized[root.Length..]
            : string.Empty;
        string[] segments = relativePart.Split(
            new[] { '\\', '/' },
            StringSplitOptions.RemoveEmptyEntries);

        if (segments.Length > 0 && ProtectedDriveRootDirectories.Contains(segments[0]))
        {
            reason = $"Protected drive-root system directory: {segments[0]}";
            return true;
        }

        foreach (var segment in segments)
        {
            if (_filenames.Contains(segment))
            {
                reason = $"Protected filename: {segment}";
                return true;
            }

            if (_singleSegmentPatterns.Contains(segment))
            {
                reason = $"Protected credential or personal pattern: {segment}";
                return true;
            }
        }

        foreach (var multiPattern in _multiSegmentPatterns)
        {
            if (ContainsSubPathSequence(normalized, multiPattern))
            {
                reason = $"Protected path sequence: {multiPattern}";
                return true;
            }
        }

        if (_insideAppFolders.Count > 0)
        {
            foreach (var appRoot in _appRoots)
            {
                if (!IsSameOrSubPath(normalized, appRoot))
                {
                    continue;
                }

                string appRelative = normalized.Length > appRoot.Length
                    ? normalized[appRoot.Length..].TrimStart('\\')
                    : string.Empty;

                foreach (var segment in appRelative.Split('\\', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (_insideAppFolders.Contains(segment))
                    {
                        reason = $"Protected dependency or repository inside installed app root: {segment}";
                        return true;
                    }
                }
            }
        }

        reason = string.Empty;
        return false;
    }

    internal static bool TryNormalizePath(string? path, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            string candidate = path.Trim().Replace('/', '\\');
            if (candidate.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                if (candidate.Length >= 7 &&
                    char.IsLetter(candidate[4]) &&
                    candidate[5] == ':' &&
                    candidate[6] == '\\')
                {
                    candidate = candidate[4..];
                }
                else
                {
                    return false;
                }
            }
            else if (candidate.StartsWith(@"\\.\", StringComparison.Ordinal))
            {
                return false;
            }

            string full = Path.GetFullPath(candidate);
            if (full.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                full.StartsWith(@"\\.\", StringComparison.Ordinal))
            {
                return false;
            }

            string? root = Path.GetPathRoot(full);
            if (root != null && full.Length > root.Length)
            {
                full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }

            normalized = full;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return false;
        }
    }

    internal static bool IsSameOrSubPath(string candidate, string prefix)
    {
        if (candidate.Equals(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string prefixWithSep = prefix.EndsWith('\\') ? prefix : prefix + "\\";
        return candidate.StartsWith(prefixWithSep, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ContainsSubPathSequence(string normalizedPath, string multiSegmentPattern)
    {
        string needle = "\\" + multiSegmentPattern;
        int idx = normalizedPath.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
        while (idx >= 0)
        {
            int afterIdx = idx + needle.Length;
            if (afterIdx == normalizedPath.Length || normalizedPath[afterIdx] == '\\')
            {
                return true;
            }

            idx = normalizedPath.IndexOf(needle, idx + 1, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static List<string> ExpandAndNormalizeList(IEnumerable<string>? rawPatterns)
    {
        var result = new List<string>();
        if (rawPatterns == null)
        {
            return result;
        }

        foreach (var raw in rawPatterns)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string expanded = Environment.ExpandEnvironmentVariables(raw);
            // Skip entries whose environment variable did not resolve.
            if (expanded.Contains('%'))
            {
                continue;
            }

            if (TryNormalizePath(expanded, out var normalized) &&
                !result.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                result.Add(normalized);
            }
        }

        return result;
    }

    private sealed class HardBlocklistDto
    {
        [JsonPropertyName("never_delete_prefixes")]
        public List<string>? NeverDeletePrefixes { get; set; }

        [JsonPropertyName("never_delete_filenames")]
        public List<string>? NeverDeleteFilenames { get; set; }

        [JsonPropertyName("protected_credential_patterns")]
        public List<string>? ProtectedCredentialPatterns { get; set; }

        [JsonPropertyName("protected_app_roots")]
        public List<string>? ProtectedAppRoots { get; set; }

        [JsonPropertyName("protected_inside_app_folders")]
        public List<string>? ProtectedInsideAppFolders { get; set; }

        [JsonPropertyName("protected_path_substrings")]
        public List<string>? ProtectedPathSubstrings { get; set; }
    }
}
