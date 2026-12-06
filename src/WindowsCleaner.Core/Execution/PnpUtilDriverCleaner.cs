using System.Management;
using System.Text.RegularExpressions;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.Core.Execution;

public record DriverPackageInfo(
    string PublishedName,
    string OriginalName,
    string Provider,
    string Version,
    string Date,
    bool IsActive);

/// <summary>
/// Safe wrapper around pnputil.exe that identifies strictly superseded (older, non-active)
/// OEM driver packages and deletes them without ever passing /force.
/// </summary>
public sealed class PnpUtilDriverCleaner
{
    private static readonly Regex PublishedNameRegex = new(
        @"^oem\d+\.inf$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private readonly IProcessRunner _processRunner;
    private readonly Func<CancellationToken, Task<IReadOnlySet<string>>> _activeInfProvider;

    public PnpUtilDriverCleaner(
        IProcessRunner? processRunner = null,
        Func<CancellationToken, Task<IReadOnlySet<string>>>? activeInfProvider = null)
    {
        _processRunner = processRunner ?? new SystemProcessRunner();
        _activeInfProvider = activeInfProvider ?? QueryActiveInfNamesFromWmiAsync;
    }

    public async Task<IReadOnlyList<DriverPackageInfo>> GetSupersededDriversAsync(CancellationToken ct = default)
    {
        var (exitCode, stdOut, _) = await _processRunner
            .RunAsync("pnputil.exe", "/enum-drivers", null, ct)
            .ConfigureAwait(false);

        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
        {
            return Array.Empty<DriverPackageInfo>();
        }

        IReadOnlySet<string> activeInfs;
        try
        {
            activeInfs = await _activeInfProvider(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // Fail closed: without reliable active-driver data, never report any driver as superseded.
            return Array.Empty<DriverPackageInfo>();
        }

        if (activeInfs.Count == 0)
        {
            return Array.Empty<DriverPackageInfo>();
        }

        var parsed = ParseEnumDriversOutput(stdOut, activeInfs);
        if (parsed.Count == 0)
        {
            return Array.Empty<DriverPackageInfo>();
        }

        var superseded = new List<DriverPackageInfo>();
        var groups = parsed.GroupBy(
            p => (Original: p.Info.OriginalName.ToUpperInvariant(), Provider: p.Info.Provider.ToUpperInvariant()));

        foreach (var group in groups)
        {
            var members = group.ToList();
            if (members.Count < 2)
            {
                continue;
            }

            foreach (var candidate in members)
            {
                if (candidate.Info.IsActive)
                {
                    continue;
                }

                // Only mark superseded when a strictly newer version of the same driver is actively in use.
                bool hasNewerActiveVersion = members.Any(other =>
                    other.Info.IsActive &&
                    other.ParsedVersion > candidate.ParsedVersion);

                if (hasNewerActiveVersion)
                {
                    superseded.Add(candidate.Info);
                }
            }
        }

        return superseded
            .OrderBy(d => d.OriginalName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(d => d.PublishedName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<ExecutionItemResult> DeleteDriverAsync(
        string publishedName,
        bool dryRun,
        CancellationToken ct = default)
    {
        string trimmed = publishedName?.Trim() ?? string.Empty;
        if (!IsValidPublishedName(trimmed))
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: false,
                Skipped: true,
                BytesFreed: 0,
                Message: "Nama paket driver tidak valid (harus berformat oemXX.inf).");
        }

        if (dryRun)
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: true,
                Skipped: false,
                BytesFreed: 0,
                Message: $"[Simulasi] Akan menjalankan pnputil /delete-driver {trimmed} tanpa /force.");
        }

        // Never pass /force so Windows refuses to remove any in-use driver package.
        var (exitCode, stdOut, stdErr) = await _processRunner
            .RunAsync("pnputil.exe", $"/delete-driver {trimmed}", null, ct)
            .ConfigureAwait(false);

        if (exitCode == 0)
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: true,
                Skipped: false,
                BytesFreed: 0,
                Message: $"Paket driver lama {trimmed} berhasil dihapus.");
        }

        string detail = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
        return new ExecutionItemResult(
            trimmed,
            Succeeded: false,
            Skipped: false,
            BytesFreed: 0,
            Message: string.IsNullOrWhiteSpace(detail)
                ? $"Gagal menghapus driver {trimmed} (kode {exitCode})."
                : $"Gagal menghapus driver {trimmed} (kode {exitCode}): {detail}");
    }

    public static bool IsValidPublishedName(string? publishedName) =>
        !string.IsNullOrWhiteSpace(publishedName) &&
        PublishedNameRegex.IsMatch(publishedName.Trim());

    private static List<(DriverPackageInfo Info, Version ParsedVersion)> ParseEnumDriversOutput(
        string output,
        IReadOnlySet<string> activeInfs)
    {
        var results = new List<(DriverPackageInfo Info, Version ParsedVersion)>();
        var currentFields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        void FlushBlock()
        {
            if (currentFields.Count == 0)
            {
                return;
            }

            if (TryBuildDriverEntry(currentFields, activeInfs, out var entry))
            {
                results.Add(entry);
            }

            currentFields.Clear();
        }

        foreach (string rawLine in output.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None))
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line))
            {
                FlushBlock();
                continue;
            }

            int colonIdx = line.IndexOf(':');
            if (colonIdx <= 0)
            {
                continue;
            }

            string key = line[..colonIdx].Trim();
            string value = line[(colonIdx + 1)..].Trim();

            if (key.Equals("Published Name", StringComparison.OrdinalIgnoreCase) && currentFields.Count > 0)
            {
                FlushBlock();
            }

            currentFields[key] = value;
        }

        FlushBlock();
        return results;
    }

    private static bool TryBuildDriverEntry(
        Dictionary<string, string> fields,
        IReadOnlySet<string> activeInfs,
        out (DriverPackageInfo Info, Version ParsedVersion) entry)
    {
        entry = default;

        if (!fields.TryGetValue("Published Name", out string? publishedName) ||
            !IsValidPublishedName(publishedName))
        {
            return false;
        }

        if (!fields.TryGetValue("Original Name", out string? originalName) ||
            string.IsNullOrWhiteSpace(originalName))
        {
            return false;
        }

        if ((!fields.TryGetValue("Provider Name", out string? provider) &&
             !fields.TryGetValue("Provider", out provider)) ||
            string.IsNullOrWhiteSpace(provider))
        {
            return false;
        }

        if (!fields.TryGetValue("Driver Version", out string? rawVersion) ||
            string.IsNullOrWhiteSpace(rawVersion))
        {
            return false;
        }

        string date = fields.TryGetValue("Driver Date", out string? rawDate) ? rawDate.Trim() : string.Empty;
        string[] tokens = rawVersion.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        string versionText;

        if (tokens.Length >= 2 && Version.TryParse(tokens[^1], out var parsedWithDate))
        {
            if (string.IsNullOrEmpty(date))
            {
                date = tokens[0];
            }

            versionText = tokens[^1];
            bool isActive = activeInfs.Contains(publishedName.Trim());
            entry = (
                new DriverPackageInfo(
                    publishedName.Trim(),
                    originalName.Trim(),
                    provider.Trim(),
                    versionText,
                    date,
                    isActive),
                parsedWithDate);
            return true;
        }

        if (tokens.Length == 1 && Version.TryParse(tokens[0], out var parsedOnly))
        {
            versionText = tokens[0];
            bool isActive = activeInfs.Contains(publishedName.Trim());
            entry = (
                new DriverPackageInfo(
                    publishedName.Trim(),
                    originalName.Trim(),
                    provider.Trim(),
                    versionText,
                    date,
                    isActive),
                parsedOnly);
            return true;
        }

        return false;
    }

    private static Task<IReadOnlySet<string>> QueryActiveInfNamesFromWmiAsync(CancellationToken ct)
    {
        return Task.Run<IReadOnlySet<string>>(() =>
        {
            ct.ThrowIfCancellationRequested();
            var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            using var searcher = new ManagementObjectSearcher(
                "SELECT InfName FROM Win32_PnPSignedDriver WHERE InfName IS NOT NULL");
            using var collection = searcher.Get();

            foreach (ManagementBaseObject obj in collection)
            {
                ct.ThrowIfCancellationRequested();
                using (obj)
                {
                    if (obj["InfName"] is string infName && !string.IsNullOrWhiteSpace(infName))
                    {
                        active.Add(infName.Trim());
                    }
                }
            }

            return active;
        }, ct);
    }
}
