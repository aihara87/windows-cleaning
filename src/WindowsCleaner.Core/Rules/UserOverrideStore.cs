using System.Text.Json;
using System.Text.Json.Serialization;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Rules;

/// <summary>
/// Persists user Safe/Protected folder overrides while enforcing Lapis 1 precedence.
/// </summary>
public sealed class UserOverrideStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _filePath;
    private readonly HardBlocklistGuard _blocklist;
    private readonly object _syncLock = new();
    private Dictionary<string, SafetyZone>? _cache;

    public UserOverrideStore(string filePath, HardBlocklistGuard blocklist)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("Override file path cannot be empty.", nameof(filePath));
        }

        _filePath = filePath;
        _blocklist = blocklist ?? throw new ArgumentNullException(nameof(blocklist));
    }

    public IReadOnlyDictionary<string, SafetyZone> LoadAll(out string? warning)
    {
        lock (_syncLock)
        {
            return LoadAllLocked(out warning);
        }
    }

    private Dictionary<string, SafetyZone> LoadAllLocked(out string? warning)
    {
        warning = null;
        var loaded = new Dictionary<string, SafetyZone>(StringComparer.OrdinalIgnoreCase);

        if (!File.Exists(_filePath))
        {
            _cache = loaded;
            return new Dictionary<string, SafetyZone>(loaded, StringComparer.OrdinalIgnoreCase);
        }

        try
        {
            string json = File.ReadAllText(_filePath);
            var raw = JsonSerializer.Deserialize<Dictionary<string, SafetyZone>>(json, JsonOptions);
            if (raw == null)
            {
                warning = "User overrides file was empty or null; ignoring overrides.";
                _cache = loaded;
                return new Dictionary<string, SafetyZone>(loaded, StringComparer.OrdinalIgnoreCase);
            }

            foreach (var (rawPath, zone) in raw)
            {
                if (!Enum.IsDefined(zone) ||
                    !HardBlocklistGuard.TryNormalizePath(rawPath, out var normalized))
                {
                    continue;
                }

                // Lapis 1 always beats persisted user overrides.
                if (_blocklist.IsProtected(normalized, out _) ||
                    ReparseGuard.HasReparsePointInPath(normalized, string.Empty))
                {
                    continue;
                }

                loaded[normalized] = zone;
            }

            _cache = loaded;
            return new Dictionary<string, SafetyZone>(loaded, StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            warning = $"Failed to load user overrides ({ex.Message}); ignoring overrides.";
            _cache = loaded;
            return new Dictionary<string, SafetyZone>(loaded, StringComparer.OrdinalIgnoreCase);
        }
    }

    public bool TrySetOverride(string folderPath, SafetyZone zone, out string error)
    {
        if (!HardBlocklistGuard.TryNormalizePath(folderPath, out var normalized))
        {
            error = "Invalid folder path.";
            return false;
        }

        if (_blocklist.IsProtected(normalized, out var blockReason))
        {
            error = $"Cannot override hard-blocklisted path: {blockReason}";
            return false;
        }

        if (ReparseGuard.HasReparsePointInPath(normalized, string.Empty))
        {
            error = "Cannot override a path containing a reparse point (junction or symlink).";
            return false;
        }

        lock (_syncLock)
        {
            var current = EnsureLoadedLocked();
            current[normalized] = zone;
            SaveLocked(current);
            _cache = current;
        }

        error = string.Empty;
        return true;
    }

    public bool TryRemoveOverride(string folderPath)
    {
        if (!HardBlocklistGuard.TryNormalizePath(folderPath, out var normalized))
        {
            return false;
        }

        lock (_syncLock)
        {
            var current = EnsureLoadedLocked();
            if (!current.Remove(normalized))
            {
                return false;
            }

            SaveLocked(current);
            _cache = current;
            return true;
        }
    }

    public bool TryMatch(string path, out SafetyZone zone, out string matchedRoot)
    {
        zone = default;
        matchedRoot = string.Empty;

        if (!HardBlocklistGuard.TryNormalizePath(path, out var normalized))
        {
            return false;
        }

        if (_blocklist.IsProtected(normalized, out _) ||
            ReparseGuard.HasReparsePointInPath(normalized, string.Empty))
        {
            return false;
        }

        Dictionary<string, SafetyZone> current;
        lock (_syncLock)
        {
            current = EnsureLoadedLocked();
        }

        string? bestRoot = null;
        SafetyZone bestZone = default;

        foreach (var (root, entryZone) in current)
        {
            if (HardBlocklistGuard.IsSameOrSubPath(normalized, root) &&
                (bestRoot == null || root.Length > bestRoot.Length))
            {
                bestRoot = root;
                bestZone = entryZone;
            }
        }

        if (bestRoot == null)
        {
            return false;
        }

        zone = bestZone;
        matchedRoot = bestRoot;
        return true;
    }

    private Dictionary<string, SafetyZone> EnsureLoadedLocked()
    {
        if (_cache != null)
        {
            return new Dictionary<string, SafetyZone>(_cache, StringComparer.OrdinalIgnoreCase);
        }

        LoadAllLocked(out _);
        return new Dictionary<string, SafetyZone>(_cache!, StringComparer.OrdinalIgnoreCase);
    }

    private void SaveLocked(Dictionary<string, SafetyZone> entries)
    {
        string? dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tmpPath = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        string json = JsonSerializer.Serialize(entries, JsonOptions);
        try
        {
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, _filePath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tmpPath))
                {
                    File.Delete(tmpPath);
                }
            }
            catch
            {
                // Best-effort cleanup of temp file.
            }

            throw;
        }
    }
}
