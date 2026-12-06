using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Execution;

/// <summary>
/// Fail-closed direct file and directory cleaner that re-verifies the hard blocklist
/// and NTFS reparse-point guards immediately before touching disk.
/// </summary>
public sealed class SafeFileCleaner
{
    private readonly HardBlocklistGuard _blocklist;

    public SafeFileCleaner(HardBlocklistGuard blocklist)
    {
        _blocklist = blocklist ?? throw new ArgumentNullException(nameof(blocklist));
    }

    internal HardBlocklistGuard Blocklist => _blocklist;

    public ExecutionItemResult Delete(
        string path,
        bool isDryRun,
        bool preserveRootDirectory = false,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!TryPreflightCheck(path, out string normalized, out string rejectReason))
        {
            return new ExecutionItemResult(path ?? string.Empty, Succeeded: false, Skipped: true, BytesFreed: 0, Message: rejectReason);
        }

        if (File.Exists(normalized))
        {
            return DeleteSingleFile(normalized, isDryRun);
        }

        if (Directory.Exists(normalized))
        {
            return DeleteDirectory(normalized, isDryRun, preserveRootDirectory, ct);
        }

        return new ExecutionItemResult(normalized, Succeeded: false, Skipped: true, BytesFreed: 0, Message: "Target tidak ditemukan di disk.");
    }

    public IReadOnlyList<ExecutionItemResult> DeleteBatch(
        IEnumerable<ClassificationResult> items,
        bool isDryRun,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        var results = new List<ExecutionItemResult>();

        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();

            if (item.Zone == SafetyZone.Protected)
            {
                results.Add(new ExecutionItemResult(
                    item.Path,
                    Succeeded: false,
                    Skipped: true,
                    BytesFreed: 0,
                    Message: "Ditolak karena item berada di zona Terlindungi (Protected)."));
                continue;
            }

            progress?.Report($"Memproses: {item.Path}");
            results.Add(Delete(item.Path, isDryRun, item.PreserveRootDirectory, ct));
        }

        return results;
    }

    internal bool TryPreflightCheck(string? path, out string normalized, out string rejectReason)
    {
        normalized = string.Empty;
        if (!HardBlocklistGuard.TryNormalizePath(path, out normalized))
        {
            rejectReason = "Path tidak valid atau tidak dapat dinormalisasi (fail-closed).";
            return false;
        }

        string? root = Path.GetPathRoot(normalized);
        if (string.IsNullOrEmpty(root) ||
            normalized.TrimEnd('\\').Equals(root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            rejectReason = "Ditolak karena target adalah root drive atau root direktori (fail-closed).";
            return false;
        }

        if (_blocklist.IsProtected(normalized, out string blockReason))
        {
            rejectReason = $"Ditolak oleh daftar blokir permanen: {blockReason}";
            return false;
        }

        if (ReparseGuard.HasReparsePointInPath(normalized, string.Empty))
        {
            rejectReason = "Ditolak karena terdeteksi NTFS junction, symlink, atau reparse point (fail-closed).";
            return false;
        }

        rejectReason = string.Empty;
        return true;
    }

    private ExecutionItemResult DeleteSingleFile(string normalizedPath, bool isDryRun)
    {
        // Re-check immediately before touching disk.
        if (_blocklist.IsProtected(normalizedPath, out string blockReason))
        {
            return new ExecutionItemResult(normalizedPath, false, true, 0, $"Ditolak oleh daftar blokir permanen: {blockReason}");
        }

        if (ReparseGuard.IsReparsePoint(normalizedPath))
        {
            return new ExecutionItemResult(normalizedPath, false, true, 0, "Ditolak karena file adalah reparse point (fail-closed).");
        }

        long size = TryGetFileLength(normalizedPath);

        if (isDryRun)
        {
            return new ExecutionItemResult(normalizedPath, Succeeded: true, Skipped: false, BytesFreed: size, Message: "[Simulasi] File akan dihapus.");
        }

        try
        {
            var attrs = File.GetAttributes(normalizedPath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return new ExecutionItemResult(normalizedPath, false, true, 0, "Ditolak karena file adalah reparse point (fail-closed).");
            }

            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(normalizedPath, attrs & ~FileAttributes.ReadOnly);
            }

            File.Delete(normalizedPath);
            return new ExecutionItemResult(normalizedPath, Succeeded: true, Skipped: false, BytesFreed: size, Message: "File berhasil dihapus.");
        }
        catch (FileNotFoundException)
        {
            return new ExecutionItemResult(normalizedPath, Succeeded: false, Skipped: true, BytesFreed: 0, Message: "File sudah tidak ditemukan.");
        }
        catch (IOException ex)
        {
            return new ExecutionItemResult(normalizedPath, Succeeded: false, Skipped: true, BytesFreed: 0, Message: $"File terkunci atau sedang digunakan proses lain: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            return new ExecutionItemResult(normalizedPath, Succeeded: false, Skipped: true, BytesFreed: 0, Message: $"Akses ditolak saat menghapus file: {ex.Message}");
        }
    }

    private ExecutionItemResult DeleteDirectory(
        string rootDir,
        bool isDryRun,
        bool preserveRootDirectory,
        CancellationToken ct)
    {
        long bytesFreed = 0;
        int deletedCount = 0;
        int skippedCount = 0;

        CleanDirectoryRecursive(rootDir, isDryRun, deleteThisDir: !preserveRootDirectory, ref bytesFreed, ref deletedCount, ref skippedCount, ct);

        if (isDryRun)
        {
            string note = preserveRootDirectory
                ? "[Simulasi] Isi folder akan dihapus (folder induk dipertahankan)."
                : "[Simulasi] Folder dan isinya akan dihapus.";
            return new ExecutionItemResult(rootDir, Succeeded: true, Skipped: false, BytesFreed: bytesFreed, Message: note);
        }

        if (deletedCount == 0 && skippedCount > 0)
        {
            return new ExecutionItemResult(
                rootDir,
                Succeeded: false,
                Skipped: true,
                BytesFreed: 0,
                Message: $"Dilewati ({skippedCount} item terkunci, tidak dapat diakses, atau dilindungi).");
        }

        if (skippedCount > 0)
        {
            return new ExecutionItemResult(
                rootDir,
                Succeeded: true,
                Skipped: false,
                BytesFreed: bytesFreed,
                Message: $"Sebagian dibersihkan ({deletedCount} item dihapus, {skippedCount} item dilewati karena terkunci atau dilindungi).");
        }

        string successMessage = preserveRootDirectory
            ? "Isi folder berhasil dibersihkan (folder induk dipertahankan)."
            : "Folder berhasil dibersihkan.";
        return new ExecutionItemResult(rootDir, Succeeded: true, Skipped: false, BytesFreed: bytesFreed, Message: successMessage);
    }

    private bool CleanDirectoryRecursive(
        string dirPath,
        bool isDryRun,
        bool deleteThisDir,
        ref long bytesFreed,
        ref int deletedCount,
        ref int skippedCount,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (!TryPreflightCheck(dirPath, out string normalizedDir, out _))
        {
            skippedCount++;
            return false;
        }

        bool hasSkippedChild = false;
        var enumOptions = new EnumerationOptions
        {
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            AttributesToSkip = 0
        };

        List<string> entries;
        try
        {
            entries = Directory.EnumerateFileSystemEntries(normalizedDir, "*", enumOptions).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or DirectoryNotFoundException)
        {
            skippedCount++;
            return false;
        }

        foreach (string entry in entries)
        {
            ct.ThrowIfCancellationRequested();

            if (!TryPreflightCheck(entry, out string normalizedEntry, out _))
            {
                skippedCount++;
                hasSkippedChild = true;
                continue;
            }

            if (Directory.Exists(normalizedEntry))
            {
                bool childClean = CleanDirectoryRecursive(
                    normalizedEntry,
                    isDryRun,
                    deleteThisDir: true,
                    ref bytesFreed,
                    ref deletedCount,
                    ref skippedCount,
                    ct);

                if (!childClean)
                {
                    hasSkippedChild = true;
                }
            }
            else if (File.Exists(normalizedEntry))
            {
                var fileResult = DeleteSingleFile(normalizedEntry, isDryRun);
                if (fileResult.Succeeded)
                {
                    bytesFreed += fileResult.BytesFreed;
                    deletedCount++;
                }
                else
                {
                    skippedCount++;
                    hasSkippedChild = true;
                }
            }
        }

        if (deleteThisDir && !isDryRun && !hasSkippedChild)
        {
            try
            {
                Directory.Delete(normalizedDir, recursive: false);
                deletedCount++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DirectoryNotFoundException)
            {
                skippedCount++;
                return false;
            }
        }

        return !hasSkippedChild;
    }

    private static long TryGetFileLength(string path)
    {
        try
        {
            return new FileInfo(path).Length;
        }
        catch
        {
            return 0;
        }
    }
}
