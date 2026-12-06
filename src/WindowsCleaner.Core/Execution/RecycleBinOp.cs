using System.Runtime.InteropServices;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Execution;

/// <summary>
/// Safe P/Invoke wrapper for moving items to the Windows Recycle Bin (SHFileOperationW)
/// and emptying the Recycle Bin (SHEmptyRecycleBinW) with AllowUnsafeBlocks=false.
/// </summary>
public sealed class RecycleBinOp
{
    private const uint FO_DELETE = 0x0003;
    private const ushort FOF_SILENT = 0x0004;
    private const ushort FOF_NOCONFIRMATION = 0x0010;
    private const ushort FOF_ALLOWUNDO = 0x0040;
    private const ushort FOF_NOERRORUI = 0x0400;

    private const uint SHERB_NOCONFIRMATION = 0x00000001;
    private const uint SHERB_NOPROGRESSUI = 0x00000002;
    private const uint SHERB_NOSOUND = 0x00000004;
    private const int E_UNEXPECTED = unchecked((int)0x8000FFFF);

    private readonly HardBlocklistGuard _blocklist;
    private readonly Func<string, (int ResultCode, bool Aborted)> _deleteToRecycleBinInvoker;
    private readonly Func<string?, int> _emptyRecycleBinInvoker;
    private readonly Func<string?, long> _queryRecycleBinBytes;

    public RecycleBinOp(
        HardBlocklistGuard blocklist,
        Func<string, (int ResultCode, bool Aborted)>? deleteToRecycleBinInvoker = null,
        Func<string?, int>? emptyRecycleBinInvoker = null,
        Func<string?, long>? queryRecycleBinBytes = null)
    {
        _blocklist = blocklist ?? throw new ArgumentNullException(nameof(blocklist));
        _deleteToRecycleBinInvoker = deleteToRecycleBinInvoker ?? InvokeShFileOperationDelete;
        _emptyRecycleBinInvoker = emptyRecycleBinInvoker ?? InvokeShEmptyRecycleBin;
        _queryRecycleBinBytes = queryRecycleBinBytes ?? TryQueryRecycleBinBytes;
    }

    public ExecutionItemResult MoveToRecycleBin(string path, bool isDryRun, bool preserveRootDirectory = false)
    {
        if (!TryPreflightCheck(path, out string normalized, out string rejectReason))
        {
            return new ExecutionItemResult(path ?? string.Empty, Succeeded: false, Skipped: true, BytesFreed: 0, Message: rejectReason);
        }

        bool isFile = File.Exists(normalized);
        bool isDir = !isFile && Directory.Exists(normalized);
        if (!isFile && !isDir)
        {
            return new ExecutionItemResult(normalized, Succeeded: false, Skipped: true, BytesFreed: 0, Message: "Target tidak ditemukan di disk.");
        }

        if (isDir && preserveRootDirectory)
        {
            return MoveDirectoryChildrenToRecycleBin(normalized, isDryRun);
        }

        long bytes;
        if (isFile)
        {
            bytes = TryGetFileLength(normalized);
        }
        else
        {
            if (!TryVerifyTreeSafe(normalized, out bytes, out string treeRejectReason))
            {
                return new ExecutionItemResult(normalized, Succeeded: false, Skipped: true, BytesFreed: 0, Message: treeRejectReason);
            }
        }

        if (isDryRun)
        {
            return new ExecutionItemResult(normalized, Succeeded: true, Skipped: false, BytesFreed: bytes, Message: "[Simulasi] Target akan dipindahkan ke Recycle Bin.");
        }

        var (code, aborted) = _deleteToRecycleBinInvoker(normalized);
        if (code == 0 && !aborted)
        {
            return new ExecutionItemResult(normalized, Succeeded: true, Skipped: false, BytesFreed: bytes, Message: "Berhasil dipindahkan ke Recycle Bin.");
        }

        return new ExecutionItemResult(
            normalized,
            Succeeded: false,
            Skipped: true,
            BytesFreed: 0,
            Message: aborted
                ? "Pemindahan ke Recycle Bin dibatalkan oleh sistem."
                : $"Gagal memindahkan ke Recycle Bin (kode 0x{code:X}).");
    }

    public ExecutionItemResult EmptyRecycleBin(bool isDryRun, string? rootPath = null)
    {
        // Align default root with KnownRuleEngine preview (system drive, e.g. C:\).
        string? targetRoot = rootPath ?? Path.GetPathRoot(Environment.SystemDirectory);
        long bytes = Math.Max(0, _queryRecycleBinBytes(targetRoot));

        if (isDryRun)
        {
            return new ExecutionItemResult(
                "Recycle Bin",
                Succeeded: true,
                Skipped: false,
                BytesFreed: bytes,
                Message: "[Simulasi] Recycle Bin akan dikosongkan melalui API resmi Windows.");
        }

        int hr = _emptyRecycleBinInvoker(targetRoot);
        if (hr == 0)
        {
            return new ExecutionItemResult(
                "Recycle Bin",
                Succeeded: true,
                Skipped: false,
                BytesFreed: bytes,
                Message: "Recycle Bin berhasil dikosongkan.");
        }

        if (hr == E_UNEXPECTED)
        {
            return new ExecutionItemResult(
                "Recycle Bin",
                Succeeded: true,
                Skipped: false,
                BytesFreed: 0,
                Message: "Recycle Bin sudah kosong.");
        }

        return new ExecutionItemResult(
            "Recycle Bin",
            Succeeded: false,
            Skipped: false,
            BytesFreed: 0,
            Message: $"Gagal mengosongkan Recycle Bin (HRESULT 0x{hr:X8}).");
    }

    private ExecutionItemResult MoveDirectoryChildrenToRecycleBin(string rootDir, bool isDryRun)
    {
        long totalBytes = 0;
        int movedCount = 0;
        int skippedCount = 0;

        var options = new EnumerationOptions
        {
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            AttributesToSkip = 0
        };

        List<string> children;
        try
        {
            children = Directory.EnumerateFileSystemEntries(rootDir, "*", options).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DirectoryNotFoundException)
        {
            return new ExecutionItemResult(rootDir, false, true, 0, $"Gagal membaca isi folder: {ex.Message}");
        }

        foreach (string child in children)
        {
            var res = MoveToRecycleBin(child, isDryRun, preserveRootDirectory: false);
            if (res.Succeeded)
            {
                totalBytes += res.BytesFreed;
                movedCount++;
            }
            else
            {
                skippedCount++;
            }
        }

        if (isDryRun)
        {
            return new ExecutionItemResult(
                rootDir,
                Succeeded: true,
                Skipped: false,
                BytesFreed: totalBytes,
                Message: "[Simulasi] Isi folder akan dipindahkan ke Recycle Bin (folder induk dipertahankan).");
        }

        if (movedCount == 0 && skippedCount > 0)
        {
            return new ExecutionItemResult(
                rootDir,
                Succeeded: false,
                Skipped: true,
                BytesFreed: 0,
                Message: $"Dilewati ({skippedCount} item terkunci atau dilindungi).");
        }

        string msg = skippedCount > 0
            ? $"Sebagian isi dipindahkan ke Recycle Bin ({movedCount} dipindahkan, {skippedCount} dilewati)."
            : "Isi folder berhasil dipindahkan ke Recycle Bin (folder induk dipertahankan).";
        return new ExecutionItemResult(rootDir, Succeeded: true, Skipped: false, BytesFreed: totalBytes, Message: msg);
    }

    private bool TryPreflightCheck(string? path, out string normalized, out string rejectReason)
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

    private bool TryVerifyTreeSafe(string rootDir, out long totalBytes, out string rejectReason)
    {
        totalBytes = 0;
        rejectReason = string.Empty;

        var stack = new Stack<string>();
        stack.Push(rootDir);

        var options = new EnumerationOptions
        {
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            AttributesToSkip = 0
        };

        while (stack.Count > 0)
        {
            string current = stack.Pop();
            if (!TryPreflightCheck(current, out string normalized, out rejectReason))
            {
                return false;
            }

            try
            {
                foreach (string entry in Directory.EnumerateFileSystemEntries(normalized, "*", options))
                {
                    if (!TryPreflightCheck(entry, out string normalizedEntry, out rejectReason))
                    {
                        return false;
                    }

                    if (Directory.Exists(normalizedEntry))
                    {
                        stack.Push(normalizedEntry);
                    }
                    else
                    {
                        totalBytes += TryGetFileLength(normalizedEntry);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DirectoryNotFoundException)
            {
                rejectReason = $"Folder tidak dapat diverifikasi secara aman (fail-closed): {ex.Message}";
                return false;
            }
        }

        return true;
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

    private static (int ResultCode, bool Aborted) InvokeShFileOperationDelete(string normalizedPath)
    {
        // SHFileOperationW requires a double-null-terminated UTF-16 string in pFrom.
        IntPtr pFrom = Marshal.StringToHGlobalUni(normalizedPath + "\0\0");
        ushort flags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI);

        try
        {
            if (IntPtr.Size == 4)
            {
                var op32 = new ShFileOpStruct32
                {
                    hwnd = IntPtr.Zero,
                    wFunc = FO_DELETE,
                    pFrom = pFrom,
                    pTo = IntPtr.Zero,
                    fFlags = flags,
                    fAnyOperationsAborted = 0,
                    hNameMappings = IntPtr.Zero,
                    lpszProgressTitle = IntPtr.Zero
                };

                int code32 = SHFileOperation32(ref op32);
                return (code32, op32.fAnyOperationsAborted != 0);
            }

            var op64 = new ShFileOpStruct64
            {
                hwnd = IntPtr.Zero,
                wFunc = FO_DELETE,
                pFrom = pFrom,
                pTo = IntPtr.Zero,
                fFlags = flags,
                fAnyOperationsAborted = 0,
                hNameMappings = IntPtr.Zero,
                lpszProgressTitle = IntPtr.Zero
            };

            int code64 = SHFileOperation64(ref op64);
            return (code64, op64.fAnyOperationsAborted != 0);
        }
        finally
        {
            Marshal.FreeHGlobal(pFrom);
        }
    }

    private static int InvokeShEmptyRecycleBin(string? rootPath)
    {
        uint flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        return SHEmptyRecycleBinW(IntPtr.Zero, rootPath, flags);
    }

    private static long TryQueryRecycleBinBytes(string? rootPath)
    {
        try
        {
            var info = new ShQueryRbInfo { cbSize = Marshal.SizeOf<ShQueryRbInfo>() };
            int hr = SHQueryRecycleBinW(rootPath, ref info);
            return hr == 0 && info.i64Size > 0 ? info.i64Size : 0;
        }
        catch
        {
            return 0;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Unicode)]
    private struct ShFileOpStruct32
    {
        public IntPtr hwnd;
        public uint wFunc;
        public IntPtr pFrom;
        public IntPtr pTo;
        public ushort fFlags;
        public int fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public IntPtr lpszProgressTitle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShFileOpStruct64
    {
        public IntPtr hwnd;
        public uint wFunc;
        public IntPtr pFrom;
        public IntPtr pTo;
        public ushort fFlags;
        public int fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public IntPtr lpszProgressTitle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShQueryRbInfo
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation32(ref ShFileOpStruct32 lpFileOp);

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation64(ref ShFileOpStruct64 lpFileOp);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHEmptyRecycleBinW(IntPtr hwnd, string? pszRootPath, uint dwFlags);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHQueryRecycleBinW(string? pszRootPath, ref ShQueryRbInfo pSHQueryRBInfo);
}
