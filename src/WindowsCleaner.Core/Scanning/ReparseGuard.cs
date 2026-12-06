using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.Core.Scanning;

/// <summary>
/// Fail-closed guard that detects NTFS junctions, symbolic links, and other reparse points.
/// </summary>
public static class ReparseGuard
{
    public static bool IsReparsePoint(string path)
    {
        if (!HardBlocklistGuard.TryNormalizePath(path, out var normalized))
        {
            return true;
        }

        try
        {
            var attrs = File.GetAttributes(normalized);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        catch
        {
            // Fail closed on access denied or I/O errors so protected links cannot be bypassed.
            return true;
        }
    }

    public static bool HasReparsePointInPath(string path, string stopAtRoot)
    {
        if (!HardBlocklistGuard.TryNormalizePath(path, out var current))
        {
            return true;
        }

        string? normalizedRoot = null;
        if (!string.IsNullOrWhiteSpace(stopAtRoot) &&
            !HardBlocklistGuard.TryNormalizePath(stopAtRoot, out normalizedRoot))
        {
            return true;
        }

        while (!string.IsNullOrEmpty(current))
        {
            if (IsReparsePoint(current))
            {
                return true;
            }

            if (normalizedRoot != null &&
                current.Equals(normalizedRoot, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            string? parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || parent.Equals(current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent;
        }

        return false;
    }
}
