using System.Globalization;
using System.Text;
using System.Text.Json;
using WindowsCleaner.Core.Models;

namespace WindowsCleaner.Core.Logging;

public record AuditLogHeader(
    string FilePath,
    string FileName,
    DateTime TimestampUtc,
    bool IsDryRun,
    long TotalBytesFreed,
    int SucceededCount,
    int SkippedCount,
    int FailedCount);

/// <summary>
/// Writes structured UTF-8 JSON audit logs for every cleaning run and lists
/// saved log headers newest-first while skipping corrupt files safely.
/// </summary>
public sealed class JsonAuditLogger
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly string _logDirectory;

    public JsonAuditLogger(string? logDirectory = null)
    {
        _logDirectory = string.IsNullOrWhiteSpace(logDirectory)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WindowsCleaner",
                "logs")
            : logDirectory;
    }

    public string LogDirectory => _logDirectory;

    public async Task<string> WriteAsync(ExecutionSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);
        Directory.CreateDirectory(_logDirectory);

        string baseName = summary.TimestampUtc.ToUniversalTime()
            .ToString("yyyy-MM-dd_HHmmss", CultureInfo.InvariantCulture);

        string filePath = Path.Combine(_logDirectory, baseName + ".json");
        int suffix = 1;
        while (File.Exists(filePath))
        {
            filePath = Path.Combine(_logDirectory, $"{baseName}_{suffix:00}.json");
            suffix++;
        }

        string json = JsonSerializer.Serialize(summary, SerializerOptions);
        await File.WriteAllTextAsync(filePath, json, Utf8NoBom).ConfigureAwait(false);
        return filePath;
    }

    public IReadOnlyList<AuditLogHeader> ListLogs()
    {
        if (!Directory.Exists(_logDirectory))
        {
            return Array.Empty<AuditLogHeader>();
        }

        var headers = new List<AuditLogHeader>();

        foreach (string file in Directory.EnumerateFiles(_logDirectory, "*.json", SearchOption.TopDirectoryOnly))
        {
            try
            {
                string json = File.ReadAllText(file, Encoding.UTF8);
                var summary = JsonSerializer.Deserialize<ExecutionSummary>(json);
                if (summary?.Results == null)
                {
                    continue;
                }

                int succeeded = summary.Results.Count(r => r.Succeeded);
                int skipped = summary.Results.Count(r => r.Skipped);
                int failed = summary.Results.Count(r => !r.Succeeded && !r.Skipped);

                headers.Add(new AuditLogHeader(
                    file,
                    Path.GetFileName(file),
                    summary.TimestampUtc,
                    summary.IsDryRun,
                    summary.TotalBytesFreed,
                    succeeded,
                    skipped,
                    failed));
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
            {
                // Skip unreadable or corrupt audit log files without crashing the UI.
            }
        }

        return headers
            .OrderByDescending(h => h.TimestampUtc)
            .ThenByDescending(h => h.FileName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
