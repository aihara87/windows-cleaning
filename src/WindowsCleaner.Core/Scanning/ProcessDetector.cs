using System.Diagnostics;

namespace WindowsCleaner.Core.Scanning;

/// <summary>
/// Detects running processes matching rule hints so the UI can advise closing active apps before cleaning.
/// </summary>
public sealed class ProcessDetector
{
    public IReadOnlyList<string> GetRunningProcesses(IEnumerable<string> processNames)
    {
        ArgumentNullException.ThrowIfNull(processNames);

        var requested = new List<(string Raw, string Normalized)>();
        var seenRequested = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in processNames)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim();
            string normalized = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? trimmed[..^4]
                : trimmed;

            if (string.IsNullOrWhiteSpace(normalized))
            {
                continue;
            }

            if (seenRequested.Add(trimmed))
            {
                requested.Add((trimmed, normalized));
            }
        }

        if (requested.Count == 0)
        {
            return Array.Empty<string>();
        }

        var runningNormalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch
        {
            return Array.Empty<string>();
        }

        foreach (var process in processes)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(process.ProcessName))
                {
                    runningNormalized.Add(process.ProcessName);
                }
            }
            catch
            {
                // Process exited or denied metadata access mid-enumeration.
            }
            finally
            {
                process.Dispose();
            }
        }

        var matches = new List<string>();
        foreach (var (raw, normalized) in requested)
        {
            if (runningNormalized.Contains(normalized))
            {
                matches.Add(raw);
            }
        }

        return matches;
    }
}
