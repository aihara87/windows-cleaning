using WindowsCleaner.Core.Models;
using Xunit;

namespace WindowsCleaner.Tests;

public class DomainModelsTests
{
    [Fact]
    public void CategoryGroup_NeverDefaultsSelected_WhenConfirmOrProtected()
    {
        var confirm = CategoryGroup.Create("downloads", "Downloads Lama", SafetyZone.Confirm, ExecutionMethod.RecycleBin, false, "File pribadi", Array.Empty<ClassificationResult>());
        var prot = CategoryGroup.Create("sys", "Sistem", SafetyZone.Protected, ExecutionMethod.None, false, "Terkunci", Array.Empty<ClassificationResult>());
        var safeUser = CategoryGroup.Create("temp", "User Temp", SafetyZone.Safe, ExecutionMethod.SafeDirectDelete, false, "Aman", Array.Empty<ClassificationResult>());
        var safeAdminNonElevated = CategoryGroup.Create("wu", "Windows Update", SafetyZone.Safe, ExecutionMethod.ServiceGuardedDelete, true, "Butuh Admin", Array.Empty<ClassificationResult>(), isElevated: false);

        Assert.False(confirm.DefaultSelected);
        Assert.False(prot.DefaultSelected);
        Assert.True(safeUser.DefaultSelected);
        Assert.False(safeAdminNonElevated.DefaultSelected);
    }

    [Fact]
    public void CategoryGroup_DefaultsSelected_WhenSafeAdminAndElevated()
    {
        var safeAdminElevated = CategoryGroup.Create("wu", "Windows Update", SafetyZone.Safe, ExecutionMethod.ServiceGuardedDelete, true, "Butuh Admin", Array.Empty<ClassificationResult>(), totalReclaimableBytes: 1024, isElevated: true);

        Assert.True(safeAdminElevated.DefaultSelected);
        Assert.Equal(1024, safeAdminElevated.TotalReclaimableBytes);
    }

    [Fact]
    public void ScanItem_PreservesVolumeSerialAndFileIndex()
    {
        var now = DateTime.UtcNow;
        var item = new ScanItem(@"C:\Temp\a.tmp", false, 4096, 4096, now, FileAttributes.Normal, 1, 0x1234ABCDu, 987654321UL);

        Assert.Equal(0x1234ABCDu, item.VolumeSerial);
        Assert.Equal(987654321UL, item.FileIndex);
    }
}
