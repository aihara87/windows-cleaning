using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Rules;

public record KnownRuleDefinition(
    string Id,
    string Name,
    SafetyZone Zone,
    ExecutionMethod Method,
    bool RequiresAdmin,
    int MinAgeHours,
    string RiskNote,
    IReadOnlyList<string> TargetPatterns,
    IReadOnlyList<string> RelatedProcesses,
    IReadOnlyList<string> IncludeExtensions);

/// <summary>
/// Lapis 2 declarative rule engine for verified Windows, browser, GPU, and package-manager cleanup targets.
/// </summary>
public sealed class KnownRuleEngine
{
    private readonly IReadOnlyList<KnownRuleDefinition> _rules;

    private KnownRuleEngine(IReadOnlyList<KnownRuleDefinition> rules)
    {
        _rules = rules;
    }

    public IReadOnlyList<KnownRuleDefinition> Rules => _rules;

    public static KnownRuleEngine LoadFromFile(string jsonPath, out string? warning)
    {
        warning = null;
        if (string.IsNullOrWhiteSpace(jsonPath))
        {
            warning = "Known rules path cannot be empty; using empty rule set.";
            return new KnownRuleEngine(Array.Empty<KnownRuleDefinition>());
        }

        if (!File.Exists(jsonPath))
        {
            warning = $"Known rules file not found: {jsonPath}; using empty rule set.";
            return new KnownRuleEngine(Array.Empty<KnownRuleDefinition>());
        }

        try
        {
            string json = File.ReadAllText(jsonPath);
            using var doc = JsonDocument.Parse(json);
            List<KnownRuleDto>? dtos;

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                dtos = JsonSerializer.Deserialize<List<KnownRuleDto>>(json);
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var wrapper = JsonSerializer.Deserialize<KnownRulesDocumentDto>(json);
                dtos = wrapper?.Rules;
            }
            else
            {
                warning = "Known rules JSON root must be an object or array; using empty rule set.";
                return new KnownRuleEngine(Array.Empty<KnownRuleDefinition>());
            }

            if (dtos == null)
            {
                warning = "Known rules JSON contained no rules array; using empty rule set.";
                return new KnownRuleEngine(Array.Empty<KnownRuleDefinition>());
            }

            var rules = new List<KnownRuleDefinition>();
            int skippedCount = 0;

            foreach (var dto in dtos)
            {
                if (!TryConvertDto(dto, out var rule))
                {
                    skippedCount++;
                    continue;
                }

                rules.Add(rule);
            }

            if (skippedCount > 0)
            {
                warning = $"Skipped {skippedCount} invalid rule definition(s) in known_rules.json.";
            }

            return new KnownRuleEngine(rules);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            warning = $"Failed to load known rules ({ex.Message}); using empty rule set.";
            return new KnownRuleEngine(Array.Empty<KnownRuleDefinition>());
        }
    }

    public async Task<IReadOnlyList<CategoryGroup>> EvaluateAsync(
        ParallelFileScanner scanner,
        HardBlocklistGuard blocklist,
        NtfsHardlinkTracker hardlinks,
        bool isElevated,
        int tempMinAgeHoursOverride,
        IProgress<ScanProgress>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(scanner);
        ArgumentNullException.ThrowIfNull(blocklist);
        ArgumentNullException.ThrowIfNull(hardlinks);
        ct.ThrowIfCancellationRequested();

        var groups = new List<CategoryGroup>(_rules.Count);
        DateTime evaluationUtc = DateTime.UtcNow;

        foreach (var rule in _rules)
        {
            ct.ThrowIfCancellationRequested();

            if (rule.Method == ExecutionMethod.OfficialCli && rule.TargetPatterns.Count == 0)
            {
                long officialBytes = string.Equals(rule.Id, "recycle_bin", StringComparison.OrdinalIgnoreCase)
                    ? TryQueryRecycleBinBytes()
                    : 0;

                groups.Add(CategoryGroup.Create(
                    rule.Id,
                    rule.Name,
                    rule.Zone,
                    rule.Method,
                    rule.RequiresAdmin,
                    rule.RiskNote,
                    Array.Empty<ClassificationResult>(),
                    officialBytes,
                    isElevated));
                continue;
            }

            var targetPaths = ResolveRuleTargetPaths(rule, blocklist, ct);
            if (targetPaths.Count == 0)
            {
                groups.Add(CategoryGroup.Create(
                    rule.Id,
                    rule.Name,
                    rule.Zone,
                    rule.Method,
                    rule.RequiresAdmin,
                    rule.RiskNote,
                    Array.Empty<ClassificationResult>(),
                    0,
                    isElevated));
                continue;
            }

            var scannedItems = await scanner.ScanTargetFilesAsync(targetPaths, progress, ct).ConfigureAwait(false);
            var filteredItems = FilterScannedItems(rule, scannedItems, blocklist, tempMinAgeHoursOverride, evaluationUtc, ct);
            long reclaimableBytes = hardlinks.ComputeTrueReclaimableBytes(filteredItems);

            var classifications = new List<ClassificationResult>(filteredItems.Count);
            foreach (var item in filteredItems)
            {
                classifications.Add(new ClassificationResult(
                    item.Path,
                    rule.Zone,
                    rule.Method,
                    ClassificationSource.KnownRule,
                    rule.Id,
                    rule.Name,
                    rule.RiskNote,
                    Confidence: null,
                    rule.RequiresAdmin,
                    PreserveRootDirectory: false,
                    Array.Empty<string>()));
            }

            groups.Add(CategoryGroup.Create(
                rule.Id,
                rule.Name,
                rule.Zone,
                rule.Method,
                rule.RequiresAdmin,
                rule.RiskNote,
                classifications,
                reclaimableBytes,
                isElevated));
        }

        return groups;
    }

    public bool IsCoveredByKnownRule(string path) => TryMatchRule(path, out _);

    public bool TryMatchRule(string path, out KnownRuleDefinition? matchedRule)
    {
        matchedRule = null;
        if (!HardBlocklistGuard.TryNormalizePath(path, out var normalized))
        {
            return false;
        }

        if (!TrySplitRootAndSegments(normalized, out var pathRoot, out var pathSegments))
        {
            return false;
        }

        foreach (var rule in _rules)
        {
            foreach (var rawPattern in rule.TargetPatterns)
            {
                if (IsPatternCoveringPath(rawPattern, rule.IncludeExtensions, normalized, pathRoot, pathSegments))
                {
                    matchedRule = rule;
                    return true;
                }
            }
        }

        return false;
    }

    private static List<string> ResolveRuleTargetPaths(
        KnownRuleDefinition rule,
        HardBlocklistGuard blocklist,
        CancellationToken ct)
    {
        var targets = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawPattern in rule.TargetPatterns)
        {
            ct.ThrowIfCancellationRequested();

            if (!TryExpandAndParsePattern(rawPattern, out var root, out var segments, out bool trailingStar))
            {
                continue;
            }

            if (trailingStar)
            {
                var dirs = ResolveMatchingDirectories(root, segments, blocklist, ct);
                foreach (var dir in dirs)
                {
                    if (seen.Add(dir))
                    {
                        targets.Add(dir);
                    }
                }
                continue;
            }

            if (segments.Length > 0 && HasWildcards(segments[^1]))
            {
                var parentDirs = ResolveMatchingDirectories(root, segments[..^1], blocklist, ct);
                string filePattern = segments[^1];
                var fileOptions = new EnumerationOptions
                {
                    IgnoreInaccessible = true,
                    RecurseSubdirectories = false,
                    AttributesToSkip = FileAttributes.ReparsePoint
                };

                foreach (var dir in parentDirs)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        foreach (var filePath in Directory.EnumerateFiles(dir, "*", fileOptions))
                        {
                            ct.ThrowIfCancellationRequested();
                            string fileName = Path.GetFileName(filePath);
                            if (!FileSystemName.MatchesSimpleExpression(filePattern, fileName, ignoreCase: true))
                            {
                                continue;
                            }

                            if (!HardBlocklistGuard.TryNormalizePath(filePath, out var normalizedFile) ||
                                blocklist.IsProtected(normalizedFile, out _) ||
                                ReparseGuard.IsReparsePoint(normalizedFile))
                            {
                                continue;
                            }

                            if (seen.Add(normalizedFile))
                            {
                                targets.Add(normalizedFile);
                            }
                        }
                    }
                    catch (Exception ex) when (ex is DirectoryNotFoundException or UnauthorizedAccessException or IOException)
                    {
                        // Directory inaccessible or vanished during resolution.
                    }
                }
                continue;
            }

            var resolved = ResolveMatchingDirectories(root, segments, blocklist, ct);
            foreach (var dir in resolved)
            {
                if (seen.Add(dir))
                {
                    targets.Add(dir);
                }
            }

            // Also support exact file patterns without wildcards.
            if (!segments.Any(HasWildcards))
            {
                string literal = Path.Combine(new[] { root }.Concat(segments).ToArray());
                if (HardBlocklistGuard.TryNormalizePath(literal, out var normalizedLiteral) &&
                    File.Exists(normalizedLiteral) &&
                    !blocklist.IsProtected(normalizedLiteral, out _) &&
                    !ReparseGuard.HasReparsePointInPath(normalizedLiteral, string.Empty) &&
                    seen.Add(normalizedLiteral))
                {
                    targets.Add(normalizedLiteral);
                }
            }
        }

        return targets;
    }

    private static List<string> ResolveMatchingDirectories(
        string root,
        string[] segments,
        HardBlocklistGuard blocklist,
        CancellationToken ct)
    {
        if (!HardBlocklistGuard.TryNormalizePath(root, out var normalizedRoot) ||
            !Directory.Exists(normalizedRoot) ||
            blocklist.IsProtected(normalizedRoot, out _) ||
            ReparseGuard.HasReparsePointInPath(normalizedRoot, string.Empty))
        {
            return new List<string>();
        }

        var currentDirs = new List<string> { normalizedRoot };
        var dirOptions = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        foreach (var segment in segments)
        {
            ct.ThrowIfCancellationRequested();
            if (currentDirs.Count == 0)
            {
                break;
            }

            var nextDirs = new List<string>();
            bool isWildcard = HasWildcards(segment);

            foreach (var dir in currentDirs)
            {
                ct.ThrowIfCancellationRequested();

                if (!isWildcard)
                {
                    string candidate = Path.Combine(dir, segment);
                    if (HardBlocklistGuard.TryNormalizePath(candidate, out var normalizedCandidate) &&
                        Directory.Exists(normalizedCandidate) &&
                        !blocklist.IsProtected(normalizedCandidate, out _) &&
                        !ReparseGuard.IsReparsePoint(normalizedCandidate))
                    {
                        nextDirs.Add(normalizedCandidate);
                    }
                    continue;
                }

                try
                {
                    foreach (var subDir in Directory.EnumerateDirectories(dir, "*", dirOptions))
                    {
                        ct.ThrowIfCancellationRequested();
                        string name = Path.GetFileName(subDir);
                        if (!FileSystemName.MatchesSimpleExpression(segment, name, ignoreCase: true))
                        {
                            continue;
                        }

                        if (HardBlocklistGuard.TryNormalizePath(subDir, out var normalizedSub) &&
                            !blocklist.IsProtected(normalizedSub, out _) &&
                            !ReparseGuard.IsReparsePoint(normalizedSub))
                        {
                            nextDirs.Add(normalizedSub);
                        }
                    }
                }
                catch (Exception ex) when (ex is DirectoryNotFoundException or UnauthorizedAccessException or IOException)
                {
                    // Skip directories that cannot be enumerated.
                }
            }

            currentDirs = nextDirs;
        }

        return currentDirs;
    }

    private static List<ScanItem> FilterScannedItems(
        KnownRuleDefinition rule,
        IReadOnlyList<ScanItem> scannedItems,
        HardBlocklistGuard blocklist,
        int tempMinAgeHoursOverride,
        DateTime evaluationUtc,
        CancellationToken ct)
    {
        int effectiveMinAgeHours = tempMinAgeHoursOverride >= 0 && IsTempRule(rule.Id)
            ? tempMinAgeHoursOverride
            : rule.MinAgeHours;
        DateTime? cutoffUtc = effectiveMinAgeHours > 0
            ? evaluationUtc.AddHours(-effectiveMinAgeHours)
            : null;

        HashSet<string>? allowedExtensions = rule.IncludeExtensions.Count > 0
            ? new HashSet<string>(rule.IncludeExtensions, StringComparer.OrdinalIgnoreCase)
            : null;

        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var filtered = new List<ScanItem>();

        foreach (var item in scannedItems)
        {
            ct.ThrowIfCancellationRequested();

            if (item.IsDirectory)
            {
                continue;
            }

            if (!HardBlocklistGuard.TryNormalizePath(item.Path, out var normalized) || !seenPaths.Add(normalized))
            {
                continue;
            }

            if (blocklist.IsProtected(normalized, out _) || ReparseGuard.IsReparsePoint(normalized))
            {
                continue;
            }

            if (allowedExtensions != null)
            {
                string ext = Path.GetExtension(normalized);
                if (string.IsNullOrEmpty(ext) || !allowedExtensions.Contains(ext))
                {
                    continue;
                }
            }

            if (cutoffUtc.HasValue && item.LastWriteUtc > cutoffUtc.Value)
            {
                continue;
            }

            filtered.Add(item);
        }

        return filtered;
    }

    private static bool IsPatternCoveringPath(
        string rawPattern,
        IReadOnlyList<string> includeExtensions,
        string normalizedPath,
        string pathRoot,
        string[] pathSegments)
    {
        if (!TryExpandAndParsePattern(rawPattern, out var patRoot, out var patSegments, out bool trailingStar))
        {
            return false;
        }

        if (!string.Equals(pathRoot, patRoot, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (trailingStar)
        {
            if (pathSegments.Length < patSegments.Length || !SegmentsMatchPrefix(patSegments, pathSegments))
            {
                return false;
            }

            if (includeExtensions.Count > 0)
            {
                if (pathSegments.Length == patSegments.Length)
                {
                    return false;
                }

                string ext = Path.GetExtension(normalizedPath);
                return !string.IsNullOrEmpty(ext) &&
                       includeExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase);
            }

            return true;
        }

        bool hasFilenameWildcard = patSegments.Length > 0 && HasWildcards(patSegments[^1]);
        if (hasFilenameWildcard)
        {
            if (pathSegments.Length != patSegments.Length || !SegmentsMatchPrefix(patSegments, pathSegments))
            {
                return false;
            }
        }
        else
        {
            if (pathSegments.Length < patSegments.Length || !SegmentsMatchPrefix(patSegments, pathSegments))
            {
                return false;
            }
        }

        if (includeExtensions.Count > 0)
        {
            string ext = Path.GetExtension(normalizedPath);
            return !string.IsNullOrEmpty(ext) &&
                   includeExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase);
        }

        return true;
    }

    private static bool SegmentsMatchPrefix(string[] patternSegments, string[] pathSegments)
    {
        for (int i = 0; i < patternSegments.Length; i++)
        {
            if (!FileSystemName.MatchesSimpleExpression(patternSegments[i], pathSegments[i], ignoreCase: true))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryExpandAndParsePattern(
        string rawPattern,
        out string root,
        out string[] segments,
        out bool trailingStar)
    {
        root = string.Empty;
        segments = Array.Empty<string>();
        trailingStar = false;

        if (string.IsNullOrWhiteSpace(rawPattern))
        {
            return false;
        }

        string expanded = Environment.ExpandEnvironmentVariables(rawPattern).Trim().Replace('/', '\\');
        if (expanded.Contains('%'))
        {
            return false;
        }

        if (expanded.EndsWith("\\*", StringComparison.Ordinal))
        {
            trailingStar = true;
            expanded = expanded[..^2];
        }

        // Canonicalize static prefix before the first wildcard so '..' segments resolve cleanly.
        int wildcardIdx = expanded.IndexOfAny(['*', '?']);
        string staticPrefix = wildcardIdx >= 0 ? expanded[..wildcardIdx] : expanded;
        int sepIdx = staticPrefix.LastIndexOf('\\');
        if (wildcardIdx >= 0 && sepIdx >= 0)
        {
            string basePrefix = expanded[..(sepIdx + 1)];
            string remainder = expanded[(sepIdx + 1)..];
            if (!HardBlocklistGuard.TryNormalizePath(basePrefix, out var normalizedBase))
            {
                return false;
            }

            expanded = Path.Combine(normalizedBase, remainder);
        }
        else if (wildcardIdx < 0)
        {
            if (!HardBlocklistGuard.TryNormalizePath(expanded, out var normalizedFull))
            {
                return false;
            }

            expanded = normalizedFull;
        }

        return TrySplitRootAndSegments(expanded, out root, out segments);
    }

    private static bool TrySplitRootAndSegments(string path, out string root, out string[] segments)
    {
        root = string.Empty;
        segments = Array.Empty<string>();

        if (!Path.IsPathRooted(path))
        {
            return false;
        }

        string? parsedRoot = Path.GetPathRoot(path);
        if (string.IsNullOrEmpty(parsedRoot))
        {
            return false;
        }

        root = parsedRoot;
        string remainder = path.Length > parsedRoot.Length ? path[parsedRoot.Length..] : string.Empty;
        segments = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return true;
    }

    private static bool HasWildcards(string value) =>
        value.IndexOfAny(['*', '?']) >= 0;

    private static bool IsTempRule(string ruleId) =>
        string.Equals(ruleId, "user_temp", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(ruleId, "windows_temp", StringComparison.OrdinalIgnoreCase);

    private static bool TryConvertDto(KnownRuleDto? dto, out KnownRuleDefinition rule)
    {
        rule = null!;
        if (dto == null ||
            string.IsNullOrWhiteSpace(dto.Id) ||
            string.IsNullOrWhiteSpace(dto.Name))
        {
            return false;
        }

        if (!Enum.TryParse<SafetyZone>(dto.Zone, ignoreCase: true, out var zone) ||
            !Enum.IsDefined(zone) ||
            zone == SafetyZone.Protected)
        {
            return false;
        }

        if (!Enum.TryParse<ExecutionMethod>(dto.Method, ignoreCase: true, out var method) ||
            !Enum.IsDefined(method))
        {
            return false;
        }

        var patterns = (dto.TargetPatterns ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .ToArray();

        var processes = (dto.RelatedProcesses ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .ToArray();

        var extensions = (dto.IncludeExtensions ?? [])
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .Select(e =>
            {
                string trimmed = e.Trim();
                return trimmed.StartsWith('.') ? trimmed : "." + trimmed;
            })
            .ToArray();

        rule = new KnownRuleDefinition(
            dto.Id.Trim(),
            dto.Name.Trim(),
            zone,
            method,
            dto.RequiresAdmin,
            Math.Max(0, dto.MinAgeHours),
            dto.RiskNote?.Trim() ?? string.Empty,
            patterns,
            processes,
            extensions);
        return true;
    }

    private static long TryQueryRecycleBinBytes()
    {
        try
        {
            string? systemDrive = Path.GetPathRoot(Environment.SystemDirectory);
            var info = new ShQueryRbInfo { cbSize = Marshal.SizeOf<ShQueryRbInfo>() };
            int hr = SHQueryRecycleBinW(systemDrive, ref info);
            return hr == 0 && info.i64Size > 0 ? info.i64Size : 0;
        }
        catch
        {
            return 0;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShQueryRbInfo
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHQueryRecycleBinW(string? pszRootPath, ref ShQueryRbInfo pSHQueryRBInfo);

    private sealed class KnownRulesDocumentDto
    {
        [JsonPropertyName("rules")]
        public List<KnownRuleDto>? Rules { get; set; }
    }

    private sealed class KnownRuleDto
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("zone")]
        public string? Zone { get; set; }

        [JsonPropertyName("method")]
        public string? Method { get; set; }

        [JsonPropertyName("requires_admin")]
        public bool RequiresAdmin { get; set; }

        [JsonPropertyName("min_age_hours")]
        public int MinAgeHours { get; set; }

        [JsonPropertyName("risk_note")]
        public string? RiskNote { get; set; }

        [JsonPropertyName("target_patterns")]
        public List<string>? TargetPatterns { get; set; }

        [JsonPropertyName("related_processes")]
        public List<string>? RelatedProcesses { get; set; }

        [JsonPropertyName("include_extensions")]
        public List<string>? IncludeExtensions { get; set; }
    }
}
