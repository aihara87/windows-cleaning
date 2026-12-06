using System.Text.Json;
using System.Text.Json.Serialization;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Rules;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public class OnnxAndHybridClassifierTests
{
    private static string OnnxPath =>
        Path.Combine(AppContext.BaseDirectory, "assets", "model", "classifier.onnx");

    private static string SchemaPath =>
        Path.Combine(AppContext.BaseDirectory, "assets", "model", "feature_schema.json");

    private static string BlocklistPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "hard_blocklist.json");

    private static string KnownRulesPath =>
        Path.Combine(AppContext.BaseDirectory, "rules", "known_rules.json");

    private static string ResolveParityFixturePath()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            string candidate = Path.Combine(dir, "tests", "WindowsCleaner.Tests", "Fixtures", "ml_parity_samples.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            string direct = Path.Combine(dir, "Fixtures", "ml_parity_samples.json");
            if (File.Exists(direct))
            {
                return direct;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new FileNotFoundException("Could not locate ml_parity_samples.json fixture.");
    }

    [Fact]
    public void FeatureExtractor_MatchesPythonParityFixture_Within1e5()
    {
        string fixturePath = ResolveParityFixturePath();
        var fixture = JsonSerializer.Deserialize<ParityFixtureDto>(File.ReadAllText(fixturePath))
            ?? throw new InvalidDataException("Failed to deserialize parity fixture.");

        DateTime referenceUtc = DateTime.Parse(
            fixture.ReferenceUtc,
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal);

        var extractor = FeatureExtractor.Load(SchemaPath);
        using var classifier = OnnxFolderClassifier.TryCreate(OnnxPath, SchemaPath);

        Assert.True(classifier.IsModelLoaded, $"Expected ONNX model to load, got: {classifier.StatusMessage}");
        Assert.Equal(10, fixture.Samples.Count);

        foreach (var sample in fixture.Samples)
        {
            var candidate = new FolderCandidate(
                Path: sample.Path,
                TotalBytes: sample.TotalBytes,
                FileCount: sample.FileCount,
                LatestWriteUtc: referenceUtc.AddDays(-sample.DaysSinceModified),
                HasExecutable: sample.HasExecutable,
                HasCredentialOrConfig: sample.HasCredentialOrConfig,
                HasProjectMarker: sample.HasProjectMarker,
                ExtensionCounts: sample.ExtensionCounts);

            float[] features = extractor.Extract(candidate, out var activeFeatureNames, referenceUtc);

            Assert.Equal(fixture.NumFeatures, features.Length);
            Assert.NotEmpty(activeFeatureNames);

            for (int i = 0; i < sample.Features.Length; i++)
            {
                double diff = Math.Abs(features[i] - sample.Features[i]);
                Assert.True(
                    diff < 1e-5,
                    $"Sample '{sample.Id}' feature[{i}] mismatch: C#={features[i]} vs Python={sample.Features[i]} (diff={diff})");
            }

            bool predicted = classifier.TryPredictProbabilities(
                candidate,
                out var probs,
                out _,
                out _,
                referenceUtc);

            Assert.True(predicted, $"Inference failed for parity sample '{sample.Id}'.");
            Assert.Equal(3, probs.Length);

            for (int c = 0; c < 3; c++)
            {
                double diff = Math.Abs(probs[c] - sample.Probabilities[c]);
                Assert.True(
                    diff < 1e-5,
                    $"Sample '{sample.Id}' prob[{c}] mismatch: C#={probs[c]} vs Python={sample.Probabilities[c]} (diff={diff})");
            }

            var result = classifier.Classify(candidate, referenceUtc);
            Assert.Equal(ClassificationSource.OnnxModel, result.Source);
            Assert.InRange(result.TopFeatures.Count, 1, 3);
            Assert.DoesNotContain('\u2014', result.Reason);
            foreach (var tag in result.TopFeatures)
            {
                Assert.False(string.IsNullOrWhiteSpace(tag));
                Assert.DoesNotContain('\u2014', tag);
            }

            if (string.Equals(sample.ExpectedLabel, "Protected", StringComparison.OrdinalIgnoreCase))
            {
                Assert.NotEqual(SafetyZone.Safe, result.Zone);
            }

            if (sample.Id == "gz_safe_01")
            {
                // gz_safe_01 has P_SAFE ~ 0.913 (< 0.95) so Safety Gate must downgrade it to Confirm.
                Assert.Equal(SafetyZone.Confirm, result.Zone);
                Assert.Equal(ExecutionMethod.RecycleBin, result.Method);
            }

            if (sample.Id == "gz_safe_03")
            {
                // gz_safe_03 has P_SAFE ~ 0.9999 (>= 0.95) and clean flags.
                Assert.Equal(SafetyZone.Safe, result.Zone);
                Assert.Equal(ExecutionMethod.RecycleBin, result.Method);
            }
        }
    }

    [Fact]
    public void SafetyGate_DowngradesLowConfidenceSafe_AndBlocksExecutableOrCredentialFolder()
    {
        DateTime refUtc = new(2026, 12, 6, 0, 0, 0, DateTimeKind.Utc);
        var cleanCandidate = new FolderCandidate(
            Path: @"C:\Users\<USER>\AppData\Local\NovaChat\Code Cache",
            TotalBytes: 94_371_840,
            FileCount: 420,
            LatestWriteUtc: refUtc.AddDays(-5),
            HasExecutable: false,
            HasCredentialOrConfig: false,
            HasProjectMarker: false,
            ExtensionCounts: new Dictionary<string, int> { ["(none)"] = 380, [".cache"] = 40 });

        // Direct Safety Gate check: P_SAFE = 0.91 (< 0.95) must downgrade to Confirm + RecycleBin.
        var (lowConfZone, lowConfMethod, lowConfDowngraded) = OnnxFolderClassifier.ApplySafetyGate(
            cleanCandidate,
            pProtected: 0.04f,
            pConfirm: 0.05f,
            pSafe: 0.91f,
            safeConfidenceThreshold: 0.95);

        Assert.Equal(SafetyZone.Confirm, lowConfZone);
        Assert.Equal(ExecutionMethod.RecycleBin, lowConfMethod);
        Assert.True(lowConfDowngraded);

        // High P_SAFE = 0.99 with executable or credential flags must NEVER return Safe.
        var exeCandidate = cleanCandidate with { HasExecutable = true };
        var (exeGateZone, exeGateMethod, _) = OnnxFolderClassifier.ApplySafetyGate(
            exeCandidate,
            pProtected: 0.005f,
            pConfirm: 0.005f,
            pSafe: 0.99f,
            safeConfidenceThreshold: 0.95);
        Assert.NotEqual(SafetyZone.Safe, exeGateZone);
        Assert.Equal(SafetyZone.Confirm, exeGateZone);
        Assert.Equal(ExecutionMethod.RecycleBin, exeGateMethod);

        var credCandidate = cleanCandidate with { HasCredentialOrConfig = true };
        var (credGateZone, credGateMethod, _) = OnnxFolderClassifier.ApplySafetyGate(
            credCandidate,
            pProtected: 0.005f,
            pConfirm: 0.005f,
            pSafe: 0.99f,
            safeConfidenceThreshold: 0.95);
        Assert.NotEqual(SafetyZone.Safe, credGateZone);
        Assert.Equal(SafetyZone.Confirm, credGateZone);
        Assert.Equal(ExecutionMethod.RecycleBin, credGateMethod);

        // End-to-end check through real ONNX model.
        using var classifier = OnnxFolderClassifier.TryCreate(OnnxPath, SchemaPath);
        Assert.True(classifier.IsModelLoaded);

        var exeResult = classifier.Classify(exeCandidate, refUtc);
        Assert.NotEqual(SafetyZone.Safe, exeResult.Zone);

        var credResult = classifier.Classify(credCandidate, refUtc);
        Assert.NotEqual(SafetyZone.Safe, credResult.Zone);
    }

    [Fact]
    public void AiDetectedSafe_AlwaysUsesRecycleBin_NeverDirectDelete()
    {
        DateTime refUtc = new(2026, 12, 6, 0, 0, 0, DateTimeKind.Utc);
        using var classifier = OnnxFolderClassifier.TryCreate(OnnxPath, SchemaPath);
        Assert.True(classifier.IsModelLoaded);

        var safeCandidates = new[]
        {
            new FolderCandidate(
                Path: @"C:\Users\<USER>\AppData\Local\NovaChat\Code Cache",
                TotalBytes: 94_371_840,
                FileCount: 420,
                LatestWriteUtc: refUtc.AddDays(-5),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { ["(none)"] = 380, [".cache"] = 40 }),
            new FolderCandidate(
                Path: @"C:\Users\<USER>\AppData\Roaming\SignalStudio\MediaCache",
                TotalBytes: 134_217_728,
                FileCount: 265,
                LatestWriteUtc: refUtc.AddDays(-18),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".tmp"] = 120, [".cache"] = 145 })
        };

        foreach (var candidate in safeCandidates)
        {
            var result = classifier.Classify(candidate, refUtc);
            Assert.Equal(SafetyZone.Safe, result.Zone);
            Assert.Equal(ExecutionMethod.RecycleBin, result.Method);
            Assert.NotEqual(ExecutionMethod.SafeDirectDelete, result.Method);
            Assert.Equal(ClassificationSource.OnnxModel, result.Source);
            Assert.True(result.Confidence >= 0.95);
        }
    }

    [Fact]
    public void MissingOrCorruptOnnx_FallsBackGracefully_WithoutThrowing()
    {
        using var missingClassifier = OnnxFolderClassifier.TryCreate("missing.onnx", "missing.json");
        Assert.False(missingClassifier.IsModelLoaded);
        Assert.Contains("Model AI lokal belum aktif", missingClassifier.StatusMessage);

        var candidate = new FolderCandidate(
            Path: @"C:\Users\<USER>\AppData\Local\NovaChat\Code Cache",
            TotalBytes: 10_000_000,
            FileCount: 50,
            LatestWriteUtc: DateTime.UtcNow.AddDays(-10),
            HasExecutable: false,
            HasCredentialOrConfig: false,
            HasProjectMarker: false,
            ExtensionCounts: new Dictionary<string, int> { [".cache"] = 50 });

        var fallbackResult = missingClassifier.Classify(candidate);
        Assert.Equal(SafetyZone.Confirm, fallbackResult.Zone);
        Assert.Equal(ExecutionMethod.RecycleBin, fallbackResult.Method);
        Assert.Equal(ClassificationSource.Fallback, fallbackResult.Source);

        string tempDir = Path.Combine(Path.GetTempPath(), "wc-corrupt-onnx-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            string corruptOnnx = Path.Combine(tempDir, "corrupt.onnx");
            string corruptSchema = Path.Combine(tempDir, "corrupt_schema.json");
            File.WriteAllText(corruptOnnx, "not an onnx protobuf");
            File.WriteAllText(corruptSchema, "{broken json");

            using var corruptModelClassifier = OnnxFolderClassifier.TryCreate(corruptOnnx, SchemaPath);
            Assert.False(corruptModelClassifier.IsModelLoaded);
            Assert.Contains("Model AI lokal belum aktif", corruptModelClassifier.StatusMessage);

            using var corruptSchemaClassifier = OnnxFolderClassifier.TryCreate(OnnxPath, corruptSchema);
            Assert.False(corruptSchemaClassifier.IsModelLoaded);
            Assert.Contains("Model AI lokal belum aktif", corruptSchemaClassifier.StatusMessage);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void HybridClassifier_RespectsStrictPrecedence()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "wc-hybrid-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            string overridesPath = Path.Combine(tempDir, "user_overrides.json");
            string customRulesPath = Path.Combine(tempDir, "known_rules_custom.json");

            string blocklistedPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "System32",
                "Code Cache");
            string overrideSafeDir = Path.Combine(tempDir, "UserMarkedSafe");
            string overrideProtectedDir = Path.Combine(tempDir, "UserMarkedProtected", "Code Cache");
            string knownRuleDir = Path.Combine(tempDir, "KnownRuleCache");
            Directory.CreateDirectory(overrideSafeDir);
            Directory.CreateDirectory(overrideProtectedDir);
            Directory.CreateDirectory(knownRuleDir);

            // Seed a tampered override file that attempts to mark a HardBlocklist path as Safe.
            File.WriteAllText(
                overridesPath,
                JsonSerializer.Serialize(new Dictionary<string, string>
                {
                    [blocklistedPath] = "Safe",
                    [overrideSafeDir] = "Safe",
                    [overrideProtectedDir] = "Protected"
                }));

            // Known rule covering both overrideSafeDir (to prove UserOverride > KnownRule) and knownRuleDir (to prove KnownRule > AI).
            var customRulesPayload = new
            {
                rules = new object[]
                {
                    new
                    {
                        id = "test_override_vs_known",
                        name = "Test Known Overridden",
                        zone = "Safe",
                        method = "SafeDirectDelete",
                        requires_admin = false,
                        min_age_hours = 0,
                        risk_note = "Aturan uji.",
                        target_patterns = new[] { Path.Combine(overrideSafeDir, "*") },
                        related_processes = Array.Empty<string>(),
                        include_extensions = Array.Empty<string>()
                    },
                    new
                    {
                        id = "test_known_cache",
                        name = "Test Known Cache",
                        zone = "Safe",
                        method = "SafeDirectDelete",
                        requires_admin = false,
                        min_age_hours = 0,
                        risk_note = "Cache dikenal aman.",
                        target_patterns = new[] { Path.Combine(knownRuleDir, "*") },
                        related_processes = Array.Empty<string>(),
                        include_extensions = Array.Empty<string>()
                    }
                }
            };
            File.WriteAllText(customRulesPath, JsonSerializer.Serialize(customRulesPayload));

            var blocklist = HardBlocklistGuard.LoadFromFile(BlocklistPath);
            var overrides = new UserOverrideStore(overridesPath, blocklist);
            var knownRules = KnownRuleEngine.LoadFromFile(customRulesPath, out var warning);
            Assert.Null(warning);

            using var onnx = OnnxFolderClassifier.TryCreate(OnnxPath, SchemaPath);
            Assert.True(onnx.IsModelLoaded);

            var hybrid = new HybridClassifier(blocklist, overrides, knownRules, onnx);
            DateTime refUtc = new(2026, 12, 6, 0, 0, 0, DateTimeKind.Utc);

            // 1. HardBlocklist beats tampered UserOverride and AI.
            var blockResult = hybrid.ClassifyFolder(new FolderCandidate(
                Path: blocklistedPath,
                TotalBytes: 50_000_000,
                FileCount: 200,
                LatestWriteUtc: refUtc.AddDays(-10),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".cache"] = 200 }), refUtc);

            Assert.Equal(SafetyZone.Protected, blockResult.Zone);
            Assert.Equal(ExecutionMethod.None, blockResult.Method);
            Assert.Equal(ClassificationSource.HardBlocklist, blockResult.Source);

            // 2a. UserOverride Safe beats KnownRule and forces RecycleBin + PreserveRootDirectory == true.
            var overrideSafeResult = hybrid.ClassifyFolder(new FolderCandidate(
                Path: overrideSafeDir,
                TotalBytes: 25_000_000,
                FileCount: 40,
                LatestWriteUtc: refUtc.AddDays(-15),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".dat"] = 40 }), refUtc);

            Assert.Equal(SafetyZone.Safe, overrideSafeResult.Zone);
            Assert.Equal(ExecutionMethod.RecycleBin, overrideSafeResult.Method);
            Assert.True(overrideSafeResult.PreserveRootDirectory);
            Assert.Equal(ClassificationSource.UserOverride, overrideSafeResult.Source);

            // 2b. UserOverride Protected beats AI even for a folder named "Code Cache".
            var overrideProtectedResult = hybrid.ClassifyFolder(new FolderCandidate(
                Path: overrideProtectedDir,
                TotalBytes: 94_371_840,
                FileCount: 420,
                LatestWriteUtc: refUtc.AddDays(-5),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { ["(none)"] = 380, [".cache"] = 40 }), refUtc);

            Assert.Equal(SafetyZone.Protected, overrideProtectedResult.Zone);
            Assert.Equal(ExecutionMethod.None, overrideProtectedResult.Method);
            Assert.Equal(ClassificationSource.UserOverride, overrideProtectedResult.Source);

            // 3. KnownRule beats AI.
            var knownResult = hybrid.ClassifyFolder(new FolderCandidate(
                Path: knownRuleDir,
                TotalBytes: 12_000_000,
                FileCount: 30,
                LatestWriteUtc: refUtc.AddDays(-12),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".tmp"] = 30 }), refUtc);

            Assert.Equal(SafetyZone.Safe, knownResult.Zone);
            Assert.Equal(ExecutionMethod.SafeDirectDelete, knownResult.Method);
            Assert.Equal(ClassificationSource.KnownRule, knownResult.Source);
            Assert.Equal("test_known_cache", knownResult.CategoryId);

            // 4. Uncovered gray-zone folder falls through to ONNX model.
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var aiResult = hybrid.ClassifyFolder(new FolderCandidate(
                Path: Path.Combine(localAppData, "NovaChat", "Code Cache"),
                TotalBytes: 94_371_840,
                FileCount: 420,
                LatestWriteUtc: refUtc.AddDays(-5),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { ["(none)"] = 380, [".cache"] = 40 }), refUtc);

            Assert.Equal(SafetyZone.Safe, aiResult.Zone);
            Assert.Equal(ExecutionMethod.RecycleBin, aiResult.Method);
            Assert.Equal(ClassificationSource.OnnxModel, aiResult.Source);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ClassifyAfterDispose_ReturnsFailClosedFallback_WithNonContradictoryReason()
    {
        var classifier = OnnxFolderClassifier.TryCreate(OnnxPath, SchemaPath);
        Assert.True(classifier.IsModelLoaded);
        classifier.Dispose();

        var candidate = new FolderCandidate(
            Path: @"C:\Users\<USER>\AppData\Local\NovaChat\Code Cache",
            TotalBytes: 94_371_840,
            FileCount: 420,
            LatestWriteUtc: DateTime.UtcNow.AddDays(-5),
            HasExecutable: false,
            HasCredentialOrConfig: false,
            HasProjectMarker: false,
            ExtensionCounts: new Dictionary<string, int> { ["(none)"] = 380, [".cache"] = 40 });

        var result = classifier.Classify(candidate);

        Assert.Equal(SafetyZone.Confirm, result.Zone);
        Assert.Equal(ExecutionMethod.RecycleBin, result.Method);
        Assert.Equal(ClassificationSource.Fallback, result.Source);
        Assert.Equal("Deteksi AI (Fallback)", result.CategoryName);
        Assert.DoesNotContain("Model AI lokal aktif", result.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("gagal", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FeatureExtractor_ClampsSafeConfidenceThreshold_ToAtLeast095()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "wc-schema-clamp-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            string weakenedSchemaPath = Path.Combine(tempDir, "weakened_schema.json");
            var schemaNode = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(SchemaPath))!.AsObject();
            schemaNode["safe_confidence_threshold"] = 0.50;
            File.WriteAllText(weakenedSchemaPath, schemaNode.ToJsonString());

            var extractor = FeatureExtractor.Load(weakenedSchemaPath);
            Assert.Equal(0.95, extractor.SafeConfidenceThreshold);

            // End-to-end check: gz_safe_01 (P_SAFE ~ 0.913) must still downgrade to Confirm.
            DateTime refUtc = new(2026, 12, 6, 0, 0, 0, DateTimeKind.Utc);
            var candidate = new FolderCandidate(
                Path: @"C:\Users\<USER>\AppData\Local\VortexPlayer\ShaderCache",
                TotalBytes: 48_234_496,
                FileCount: 312,
                LatestWriteUtc: refUtc.AddDays(-12),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".bin"] = 210, [".cache"] = 102 });

            using var classifier = OnnxFolderClassifier.TryCreate(OnnxPath, weakenedSchemaPath);
            Assert.True(classifier.IsModelLoaded);
            var result = classifier.Classify(candidate, refUtc);
            Assert.Equal(SafetyZone.Confirm, result.Zone);
            Assert.Equal(ExecutionMethod.RecycleBin, result.Method);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class ParityFixtureDto
    {
        [JsonPropertyName("reference_utc")]
        public string ReferenceUtc { get; set; } = string.Empty;

        [JsonPropertyName("label_order")]
        public List<string> LabelOrder { get; set; } = new();

        [JsonPropertyName("num_features")]
        public int NumFeatures { get; set; }

        [JsonPropertyName("samples")]
        public List<ParitySampleDto> Samples { get; set; } = new();
    }

    private sealed class ParitySampleDto
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("expected_label")]
        public string ExpectedLabel { get; set; } = string.Empty;

        [JsonPropertyName("path")]
        public string Path { get; set; } = string.Empty;

        [JsonPropertyName("total_bytes")]
        public long TotalBytes { get; set; }

        [JsonPropertyName("file_count")]
        public int FileCount { get; set; }

        [JsonPropertyName("days_since_modified")]
        public double DaysSinceModified { get; set; }

        [JsonPropertyName("has_executable")]
        public bool HasExecutable { get; set; }

        [JsonPropertyName("has_credential_or_config")]
        public bool HasCredentialOrConfig { get; set; }

        [JsonPropertyName("has_project_marker")]
        public bool HasProjectMarker { get; set; }

        [JsonPropertyName("extension_counts")]
        public Dictionary<string, int> ExtensionCounts { get; set; } = new();

        [JsonPropertyName("features")]
        public double[] Features { get; set; } = Array.Empty<double>();

        [JsonPropertyName("probabilities")]
        public double[] Probabilities { get; set; } = Array.Empty<double>();
    }
}
