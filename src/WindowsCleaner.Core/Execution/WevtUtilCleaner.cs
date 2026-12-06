using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.Core.Execution;

public record EventLogChannelInfo(string ChannelName, long FileSizeBytes);

/// <summary>
/// Safe wrapper around wevtutil.exe that enumerates large non-Security Windows Event Logs
/// and unconditionally blocks clearing or querying the Security channel.
/// </summary>
public sealed class WevtUtilCleaner
{
    public const long DefaultMinBytes = 1024L * 1024L;

    private static readonly char[] ForbiddenChars = ['"', '\'', '&', '|', ';', '<', '>', '`', '$', '%', '\\'];

    private static readonly Regex FileSizeRegex = new(
        @"^\s*fileSize\s*:\s*(\d+)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline | RegexOptions.Compiled);

    private readonly IProcessRunner _processRunner;

    public WevtUtilCleaner(IProcessRunner? processRunner = null)
    {
        _processRunner = processRunner ?? new SystemProcessRunner();
    }

    public async Task<IReadOnlyList<EventLogChannelInfo>> GetLargeNonSecurityLogsAsync(
        long minBytes = DefaultMinBytes,
        CancellationToken ct = default)
    {
        long threshold = Math.Max(0, minBytes);

        var (exitCode, stdOut, _) = await _processRunner
            .RunAsync("wevtutil.exe", "el", null, ct)
            .ConfigureAwait(false);

        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
        {
            return Array.Empty<EventLogChannelInfo>();
        }

        var channels = stdOut
            .Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries)
            .Select(rawLine => rawLine.Trim())
            .Where(channel => IsValidChannelName(channel) && !IsSecurityChannel(channel))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var results = new ConcurrentBag<EventLogChannelInfo>();
        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = 8,
            CancellationToken = ct
        };

        await Parallel.ForEachAsync(channels, parallelOptions, async (channel, token) =>
        {
            var (infoExit, infoOut, _) = await _processRunner
                .RunAsync("wevtutil.exe", $"gli \"{channel}\"", null, token)
                .ConfigureAwait(false);

            if (infoExit != 0 || string.IsNullOrWhiteSpace(infoOut))
            {
                return;
            }

            var match = FileSizeRegex.Match(infoOut);
            if (match.Success &&
                long.TryParse(match.Groups[1].Value, out long fileSizeBytes) &&
                fileSizeBytes >= threshold)
            {
                results.Add(new EventLogChannelInfo(channel, fileSizeBytes));
            }
        }).ConfigureAwait(false);

        return results
            .OrderByDescending(l => l.FileSizeBytes)
            .ThenBy(l => l.ChannelName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<ExecutionItemResult> ClearChannelAsync(
        string channelName,
        bool dryRun,
        CancellationToken ct = default)
    {
        string trimmed = channelName?.Trim() ?? string.Empty;
        if (!IsValidChannelName(trimmed))
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: false,
                Skipped: true,
                BytesFreed: 0,
                Message: "Nama channel Event Log tidak valid.");
        }

        if (IsSecurityChannel(trimmed))
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: false,
                Skipped: true,
                BytesFreed: 0,
                Message: "Channel Security dilindungi dan tidak pernah boleh dibersihkan.");
        }

        if (dryRun)
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: true,
                Skipped: false,
                BytesFreed: 0,
                Message: $"[Simulasi] Akan menjalankan wevtutil cl \"{trimmed}\".");
        }

        var (exitCode, stdOut, stdErr) = await _processRunner
            .RunAsync("wevtutil.exe", $"cl \"{trimmed}\"", null, ct)
            .ConfigureAwait(false);

        if (exitCode == 0)
        {
            return new ExecutionItemResult(
                trimmed,
                Succeeded: true,
                Skipped: false,
                BytesFreed: 0,
                Message: $"Event Log channel '{trimmed}' berhasil dibersihkan.");
        }

        string detail = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
        return new ExecutionItemResult(
            trimmed,
            Succeeded: false,
            Skipped: false,
            BytesFreed: 0,
            Message: string.IsNullOrWhiteSpace(detail)
                ? $"Gagal membersihkan channel '{trimmed}' (kode {exitCode})."
                : $"Gagal membersihkan channel '{trimmed}' (kode {exitCode}): {detail}");
    }

    public static bool IsSecurityChannel(string? channelName) =>
        string.Equals(channelName?.Trim(), "Security", StringComparison.OrdinalIgnoreCase);

    public static bool IsValidChannelName(string? channelName)
    {
        if (string.IsNullOrWhiteSpace(channelName))
        {
            return false;
        }

        string trimmed = channelName.Trim();
        if (trimmed[0] == '-' || trimmed[0] == '/')
        {
            return false;
        }

        foreach (char c in trimmed)
        {
            if (char.IsControl(c) || Array.IndexOf(ForbiddenChars, c) >= 0)
            {
                return false;
            }
        }

        return true;
    }
}
