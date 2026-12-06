using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;

namespace WindowsCleaner.Core.Scanning;

public record NtfsFileIdentity(uint VolumeSerial, ulong FileIndex, int LinkCount);

/// <summary>
/// Queries NTFS file identities and link counts so hardlinked files are not double-counted
/// or misreported as reclaimable when sibling links remain outside the deletion set.
/// </summary>
public sealed class NtfsHardlinkTracker
{
    private const uint FileShareAll = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;

    public bool TryGetIdentity(string filePath, out NtfsFileIdentity identity)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            identity = new NtfsFileIdentity(0, 0, 0);
            return false;
        }

        string win32Path;
        try
        {
            win32Path = ToWin32OpenPath(filePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            identity = new NtfsFileIdentity(0, 0, 0);
            return false;
        }

        using SafeFileHandle handle = CreateFileW(
            win32Path,
            dwDesiredAccess: 0,
            FileShareAll,
            IntPtr.Zero,
            OpenExisting,
            FileFlagBackupSemantics,
            IntPtr.Zero);

        if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var info))
        {
            identity = new NtfsFileIdentity(0, 0, 0);
            return false;
        }

        ulong fileIndex = ((ulong)info.nFileIndexHigh << 32) | info.nFileIndexLow;
        int linkCount = (int)Math.Min(info.nNumberOfLinks, int.MaxValue);
        identity = new NtfsFileIdentity(info.dwVolumeSerialNumber, fileIndex, linkCount);
        return true;
    }

    public long ComputeTrueReclaimableBytes(IEnumerable<ScanItem> deletionCandidates)
    {
        ArgumentNullException.ThrowIfNull(deletionCandidates);

        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var byFileId = new Dictionary<(uint VolumeSerial, ulong FileIndex), (int UniqueLinks, int LinkCount, long LogicalBytes)>();
        long unindexedBytes = 0;

        foreach (var item in deletionCandidates)
        {
            if (item.IsDirectory)
            {
                continue;
            }

            string pathKey = HardBlocklistGuard.TryNormalizePath(item.Path, out var normalized)
                ? normalized
                : item.Path;

            if (!seenPaths.Add(pathKey))
            {
                continue;
            }

            if (item.VolumeSerial == 0 && item.FileIndex == 0)
            {
                if (item.LinkCount == 1)
                {
                    unindexedBytes += item.LogicalBytes;
                }
                continue;
            }

            var key = (item.VolumeSerial, item.FileIndex);
            if (byFileId.TryGetValue(key, out var existing))
            {
                byFileId[key] = (
                    existing.UniqueLinks + 1,
                    Math.Max(existing.LinkCount, item.LinkCount),
                    Math.Max(existing.LogicalBytes, item.LogicalBytes));
            }
            else
            {
                byFileId[key] = (1, item.LinkCount, item.LogicalBytes);
            }
        }

        long total = unindexedBytes;
        foreach (var entry in byFileId.Values)
        {
            if (entry.LinkCount > 0 && entry.UniqueLinks >= entry.LinkCount)
            {
                total += entry.LogicalBytes;
            }
        }

        return total;
    }

    private static string ToWin32OpenPath(string filePath)
    {
        if (filePath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return filePath;
        }

        string fullPath = Path.GetFullPath(filePath);
        if (fullPath.Length < 260 || fullPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return fullPath;
        }

        return fullPath.StartsWith(@"\\", StringComparison.Ordinal)
            ? @"\\?\UNC\" + fullPath[2..]
            : @"\\?\" + fullPath;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint dwFileAttributes;
        public FileTime ftCreationTime;
        public FileTime ftLastAccessTime;
        public FileTime ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }
}
