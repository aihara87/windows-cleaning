using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Rules;

/// <summary>
/// 4-stage hybrid folder classifier enforcing strict precedence:
/// 1. HardBlocklistGuard -> 2. UserOverrideStore -> 3. KnownRuleEngine -> 4. OnnxFolderClassifier.
/// </summary>
public sealed class HybridClassifier
{
    private readonly HardBlocklistGuard _blocklist;
    private readonly UserOverrideStore _userOverrides;
    private readonly KnownRuleEngine _knownRules;
    private readonly OnnxFolderClassifier _onnxClassifier;

    public HybridClassifier(
        HardBlocklistGuard blocklist,
        UserOverrideStore userOverrides,
        KnownRuleEngine knownRules,
        OnnxFolderClassifier onnxClassifier)
    {
        _blocklist = blocklist ?? throw new ArgumentNullException(nameof(blocklist));
        _userOverrides = userOverrides ?? throw new ArgumentNullException(nameof(userOverrides));
        _knownRules = knownRules ?? throw new ArgumentNullException(nameof(knownRules));
        _onnxClassifier = onnxClassifier ?? throw new ArgumentNullException(nameof(onnxClassifier));
    }

    public ClassificationResult ClassifyFolder(FolderCandidate candidate, DateTime? referenceUtc = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        // 1. Lapis 1: Hard Blocklist (and fail-closed reparse point protection).
        if (_blocklist.IsProtected(candidate.Path, out var blockReason))
        {
            return new ClassificationResult(
                Path: candidate.Path,
                Zone: SafetyZone.Protected,
                Method: ExecutionMethod.None,
                Source: ClassificationSource.HardBlocklist,
                CategoryId: "hard_blocklist",
                CategoryName: "Dilindungi Sistem",
                Reason: blockReason,
                Confidence: 1.0,
                RequiresAdmin: false,
                PreserveRootDirectory: false,
                TopFeatures: new[] { blockReason });
        }

        if (ReparseGuard.HasReparsePointInPath(candidate.Path, string.Empty))
        {
            const string reparseReason = "Jalur mengandung reparse point (junction atau symlink), dilindungi secara otomatis.";
            return new ClassificationResult(
                Path: candidate.Path,
                Zone: SafetyZone.Protected,
                Method: ExecutionMethod.None,
                Source: ClassificationSource.HardBlocklist,
                CategoryId: "hard_blocklist",
                CategoryName: "Dilindungi Sistem",
                Reason: reparseReason,
                Confidence: 1.0,
                RequiresAdmin: false,
                PreserveRootDirectory: false,
                TopFeatures: new[] { reparseReason });
        }

        // 2. User Override (Safe always forces RecycleBin + PreserveRootDirectory = true).
        if (_userOverrides.TryMatch(candidate.Path, out var overrideZone, out var matchedRoot))
        {
            return overrideZone switch
            {
                SafetyZone.Safe => new ClassificationResult(
                    Path: candidate.Path,
                    Zone: SafetyZone.Safe,
                    Method: ExecutionMethod.RecycleBin,
                    Source: ClassificationSource.UserOverride,
                    CategoryId: "user_override_safe",
                    CategoryName: "Aturan Pengguna (Aman)",
                    Reason: $"Ditandai aman oleh pengguna pada {matchedRoot}. Isi folder dipindahkan ke Recycle Bin tanpa menghapus folder induk.",
                    Confidence: 1.0,
                    RequiresAdmin: false,
                    PreserveRootDirectory: true,
                    TopFeatures: new[] { $"Override pengguna: {matchedRoot}" }),

                SafetyZone.Confirm => new ClassificationResult(
                    Path: candidate.Path,
                    Zone: SafetyZone.Confirm,
                    Method: ExecutionMethod.RecycleBin,
                    Source: ClassificationSource.UserOverride,
                    CategoryId: "user_override_confirm",
                    CategoryName: "Aturan Pengguna (Konfirmasi)",
                    Reason: $"Ditandai perlu konfirmasi oleh pengguna pada {matchedRoot}.",
                    Confidence: 1.0,
                    RequiresAdmin: false,
                    PreserveRootDirectory: true,
                    TopFeatures: new[] { $"Override pengguna: {matchedRoot}" }),

                _ => new ClassificationResult(
                    Path: candidate.Path,
                    Zone: SafetyZone.Protected,
                    Method: ExecutionMethod.None,
                    Source: ClassificationSource.UserOverride,
                    CategoryId: "user_override_protected",
                    CategoryName: "Dilindungi Pengguna",
                    Reason: $"Dilindungi oleh aturan pengguna pada {matchedRoot}.",
                    Confidence: 1.0,
                    RequiresAdmin: false,
                    PreserveRootDirectory: false,
                    TopFeatures: new[] { $"Override pengguna: {matchedRoot}" })
            };
        }

        // 3. Lapis 2: Known Rule Engine.
        if (_knownRules.TryMatchRule(candidate.Path, out var matchedRule) && matchedRule != null)
        {
            return new ClassificationResult(
                Path: candidate.Path,
                Zone: matchedRule.Zone,
                Method: matchedRule.Method,
                Source: ClassificationSource.KnownRule,
                CategoryId: matchedRule.Id,
                CategoryName: matchedRule.Name,
                Reason: matchedRule.RiskNote,
                Confidence: null,
                RequiresAdmin: matchedRule.RequiresAdmin,
                PreserveRootDirectory: false,
                TopFeatures: new[] { $"Aturan dikenal: {matchedRule.Name}" });
        }

        // 4. Lapis 3: Local ONNX AI Classifier with Confidence Safety Gate.
        return _onnxClassifier.Classify(candidate, referenceUtc);
    }
}
