namespace WindowsCleaner.Core.Models;

public enum SafetyZone
{
    Safe,
    Confirm,
    Protected
}

public enum ExecutionMethod
{
    None,
    SafeDirectDelete,
    RecycleBin,
    ServiceGuardedDelete,
    OfficialCli
}

public enum ClassificationSource
{
    HardBlocklist,
    UserOverride,
    KnownRule,
    OnnxModel,
    Fallback
}

public record ScanItem(
    string Path,
    bool IsDirectory,
    long LogicalBytes,
    long ReclaimableBytes,
    DateTime LastWriteUtc,
    FileAttributes Attributes,
    int LinkCount,
    uint VolumeSerial,
    ulong FileIndex);

public record ClassificationResult(
    string Path,
    SafetyZone Zone,
    ExecutionMethod Method,
    ClassificationSource Source,
    string CategoryId,
    string CategoryName,
    string Reason,
    double? Confidence,
    bool RequiresAdmin,
    bool PreserveRootDirectory,
    IReadOnlyList<string> TopFeatures);

public record CategoryGroup(
    string CategoryId,
    string Name,
    SafetyZone Zone,
    ExecutionMethod Method,
    bool RequiresAdmin,
    bool DefaultSelected,
    string RiskNote,
    IReadOnlyList<ClassificationResult> Items,
    long TotalReclaimableBytes)
{
    public static CategoryGroup Create(
        string categoryId,
        string name,
        SafetyZone zone,
        ExecutionMethod method,
        bool requiresAdmin,
        string riskNote,
        IReadOnlyList<ClassificationResult> items,
        long totalReclaimableBytes = 0,
        bool isElevated = false)
    {
        bool defaultSelected = zone == SafetyZone.Safe && (!requiresAdmin || isElevated);
        return new CategoryGroup(
            categoryId,
            name,
            zone,
            method,
            requiresAdmin,
            defaultSelected,
            riskNote,
            items,
            totalReclaimableBytes);
    }
}

public record ExecutionItemResult(
    string Path,
    bool Succeeded,
    bool Skipped,
    long BytesFreed,
    string Message);

public record ExecutionSummary(
    DateTime TimestampUtc,
    bool IsDryRun,
    long TotalBytesFreed,
    IReadOnlyList<ExecutionItemResult> Results,
    string? OfficialCliOutput);
