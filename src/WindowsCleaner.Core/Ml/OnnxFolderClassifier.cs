using System.Globalization;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using WindowsCleaner.Core.Models;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Ml;

/// <summary>
/// Local ONNX folder classifier with fail-closed Confidence Safety Gate and Indonesian top-3 explanations.
/// </summary>
public sealed class OnnxFolderClassifier : IDisposable
{
    public const string ModelUnavailableMessage = "Model AI lokal belum aktif";

    private readonly InferenceSession? _session;
    private readonly FeatureExtractor? _extractor;
    private readonly int _protectedIndex;
    private readonly int _confirmIndex;
    private readonly int _safeIndex;
    private bool _disposed;

    private OnnxFolderClassifier(
        InferenceSession? session,
        FeatureExtractor? extractor,
        int protectedIndex,
        int confirmIndex,
        int safeIndex,
        bool isModelLoaded,
        string statusMessage)
    {
        _session = session;
        _extractor = extractor;
        _protectedIndex = protectedIndex;
        _confirmIndex = confirmIndex;
        _safeIndex = safeIndex;
        IsModelLoaded = isModelLoaded;
        StatusMessage = statusMessage;
    }

    public bool IsModelLoaded { get; }

    public string StatusMessage { get; }

    public static OnnxFolderClassifier TryCreate(string onnxPath, string schemaPath)
    {
        InferenceSession? session = null;
        try
        {
            if (string.IsNullOrWhiteSpace(onnxPath) ||
                string.IsNullOrWhiteSpace(schemaPath) ||
                !File.Exists(onnxPath) ||
                !File.Exists(schemaPath))
            {
                return CreateUnavailable();
            }

            var extractor = FeatureExtractor.Load(schemaPath);
            int protectedIdx = FindLabelIndex(extractor.LabelOrder, "Protected");
            int confirmIdx = FindLabelIndex(extractor.LabelOrder, "Confirm");
            int safeIdx = FindLabelIndex(extractor.LabelOrder, "Safe");
            if (protectedIdx < 0 || confirmIdx < 0 || safeIdx < 0)
            {
                return CreateUnavailable();
            }

            session = new InferenceSession(onnxPath);
            if (!session.InputMetadata.ContainsKey(extractor.OnnxInputName) ||
                session.OutputMetadata.Count <= extractor.OnnxProbabilitiesOutputIndex)
            {
                session.Dispose();
                return CreateUnavailable();
            }

            return new OnnxFolderClassifier(
                session,
                extractor,
                protectedIdx,
                confirmIdx,
                safeIdx,
                isModelLoaded: true,
                statusMessage: "Model AI lokal aktif");
        }
        catch
        {
            session?.Dispose();
            return CreateUnavailable();
        }
    }

    public bool TryPredictProbabilities(
        FolderCandidate candidate,
        out float[] probabilities,
        out float[] features,
        out IReadOnlyList<string> activeFeatureNames,
        DateTime? referenceUtc = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        probabilities = Array.Empty<float>();
        features = Array.Empty<float>();
        activeFeatureNames = Array.Empty<string>();

        if (!IsModelLoaded || _disposed || _session == null || _extractor == null)
        {
            return false;
        }

        try
        {
            features = _extractor.Extract(candidate, out activeFeatureNames, referenceUtc);
            var tensor = new DenseTensor<float>(features, new[] { 1, features.Length });
            var inputs = new List<NamedOnnxValue>(1)
            {
                NamedOnnxValue.CreateFromTensor(_extractor.OnnxInputName, tensor)
            };

            using var results = _session.Run(inputs);
            if (results.Count <= _extractor.OnnxProbabilitiesOutputIndex)
            {
                return false;
            }

            var probTensor = results[_extractor.OnnxProbabilitiesOutputIndex].AsTensor<float>();
            if (probTensor.Length != 3)
            {
                return false;
            }

            var probs = new float[3];
            int idx = 0;
            foreach (float val in probTensor)
            {
                if (float.IsNaN(val) || float.IsInfinity(val))
                {
                    return false;
                }

                probs[idx++] = val;
            }

            probabilities = probs;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static (SafetyZone Zone, ExecutionMethod Method, bool DowngradedBySafetyGate) ApplySafetyGate(
        FolderCandidate candidate,
        float pProtected,
        float pConfirm,
        float pSafe,
        double safeConfidenceThreshold)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        double effectiveThreshold = double.IsFinite(safeConfidenceThreshold)
            ? Math.Clamp(safeConfidenceThreshold, FeatureExtractor.MinSafeConfidenceThreshold, 1.0)
            : FeatureExtractor.MinSafeConfidenceThreshold;

        // Fail-closed tie breaking: Protected > Confirm > Safe.
        SafetyZone topZone;
        if (pProtected >= pConfirm && pProtected >= pSafe)
        {
            topZone = SafetyZone.Protected;
        }
        else if (pConfirm >= pSafe)
        {
            topZone = SafetyZone.Confirm;
        }
        else
        {
            topZone = SafetyZone.Safe;
        }

        if (topZone == SafetyZone.Safe)
        {
            bool passesGate = pSafe >= effectiveThreshold &&
                              !candidate.HasExecutable &&
                              !candidate.HasCredentialOrConfig;
            if (passesGate)
            {
                return (SafetyZone.Safe, ExecutionMethod.RecycleBin, false);
            }

            return (SafetyZone.Confirm, ExecutionMethod.RecycleBin, true);
        }

        if (topZone == SafetyZone.Confirm)
        {
            return (SafetyZone.Confirm, ExecutionMethod.RecycleBin, false);
        }

        return (SafetyZone.Protected, ExecutionMethod.None, false);
    }

    public ClassificationResult Classify(FolderCandidate candidate, DateTime? referenceUtc = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        if (!TryPredictProbabilities(candidate, out var probs, out var features, out _, referenceUtc) ||
            _extractor == null)
        {
            bool inferenceFailedAfterLoad = IsModelLoaded;
            return new ClassificationResult(
                Path: candidate.Path,
                Zone: SafetyZone.Confirm,
                Method: ExecutionMethod.RecycleBin,
                Source: ClassificationSource.Fallback,
                CategoryId: "ai_fallback",
                CategoryName: inferenceFailedAfterLoad ? "Deteksi AI (Fallback)" : "Deteksi AI (Belum Aktif)",
                Reason: inferenceFailedAfterLoad
                    ? "Inferensi model AI lokal gagal, dialihkan ke Perlu Konfirmasi."
                    : StatusMessage,
                Confidence: null,
                RequiresAdmin: false,
                PreserveRootDirectory: false,
                TopFeatures: Array.Empty<string>());
        }

        float pProtected = probs[_protectedIndex];
        float pConfirm = probs[_confirmIndex];
        float pSafe = probs[_safeIndex];

        var (zone, method, downgraded) = ApplySafetyGate(
            candidate,
            pProtected,
            pConfirm,
            pSafe,
            _extractor.SafeConfidenceThreshold);

        double confidence = zone switch
        {
            SafetyZone.Safe => pSafe,
            SafetyZone.Protected => pProtected,
            _ => downgraded ? pSafe : pConfirm
        };

        string categoryId = zone switch
        {
            SafetyZone.Safe => "ai_safe_cache",
            SafetyZone.Protected => "ai_protected_folder",
            _ => "ai_confirm_folder"
        };

        string categoryName = zone switch
        {
            SafetyZone.Safe => "Cache Terdeteksi AI",
            SafetyZone.Protected => "Folder Dilindungi (AI)",
            _ => "Folder Perlu Konfirmasi (AI)"
        };

        string reason = BuildReason(zone, downgraded, candidate, confidence, _extractor.SafeConfidenceThreshold);
        string explanationClass = downgraded ? "Safe" : zone.ToString();
        var topReasons = BuildTopReasons(candidate, features, explanationClass);

        return new ClassificationResult(
            Path: candidate.Path,
            Zone: zone,
            Method: method,
            Source: ClassificationSource.OnnxModel,
            CategoryId: categoryId,
            CategoryName: categoryName,
            Reason: reason,
            Confidence: confidence,
            RequiresAdmin: false,
            PreserveRootDirectory: zone == SafetyZone.Safe,
            TopFeatures: topReasons);
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _session?.Dispose();
        }
    }

    private IReadOnlyList<string> BuildTopReasons(
        FolderCandidate candidate,
        float[] features,
        string classLabel)
    {
        if (_extractor == null ||
            !_extractor.FeatureWeights.TryGetValue(classLabel, out var weights))
        {
            return Array.Empty<string>();
        }

        var means = _extractor.ScalerMeans;
        var names = _extractor.FeatureNames;
        var scored = new List<(string Text, double Score)>();

        for (int i = 0; i < features.Length; i++)
        {
            string name = names[i];
            float val = features[i];

            // Sparse indicators (TF-IDF, root bucket, boolean flags, extension ratios) only explain when active.
            bool isContinuous = name is "depth" or "log_size_bytes" or "file_count_log" or "days_since_modified";
            if (!isContinuous && val <= 0.0f)
            {
                continue;
            }

            double contribution = weights[i] * (val - means[i]);
            if (contribution <= 0.0)
            {
                continue;
            }

            string text = FormatFeatureIndonesian(name, val, candidate);
            if (!string.IsNullOrEmpty(text))
            {
                scored.Add((text, contribution));
            }
        }

        var top = scored
            .OrderByDescending(x => x.Score)
            .Select(x => x.Text)
            .Distinct(StringComparer.Ordinal)
            .Take(3)
            .ToList();

        if (top.Count == 0)
        {
            for (int i = 0; i < features.Length && top.Count < 3; i++)
            {
                if (features[i] > 0.0f)
                {
                    string text = FormatFeatureIndonesian(names[i], features[i], candidate);
                    if (!string.IsNullOrEmpty(text) && !top.Contains(text, StringComparer.Ordinal))
                    {
                        top.Add(text);
                    }
                }
            }
        }

        return top;
    }

    private static string FormatFeatureIndonesian(string featureName, float value, FolderCandidate candidate)
    {
        if (featureName.StartsWith("tfidf:", StringComparison.Ordinal))
        {
            string token = featureName["tfidf:".Length..];
            return $"Nama jalur mengandung kata '{token}'";
        }

        if (featureName.StartsWith("root:", StringComparison.Ordinal))
        {
            return featureName["root:".Length..] switch
            {
                "appdata_local" => "Lokasi berada di AppData Local",
                "appdata_roaming" => "Lokasi berada di AppData Roaming",
                "appdata_locallow" => "Lokasi berada di AppData LocalLow",
                "downloads" => "Lokasi berada di folder Downloads",
                "documents" => "Lokasi berada di folder Documents",
                "desktop" => "Lokasi berada di folder Desktop",
                "user_profile" => "Lokasi berada di profil pengguna",
                "program_data" => "Lokasi berada di ProgramData",
                "program_files" => "Lokasi berada di Program Files",
                "windows" => "Lokasi berada di direktori Windows",
                _ => "Lokasi berada di direktori penyimpanan lain"
            };
        }

        return featureName switch
        {
            "depth" => $"Kedalaman folder {(int)Math.Round(value)} tingkat",
            "log_size_bytes" => "Ukuran folder sesuai pola kategori",
            "file_count_log" => $"Jumlah berkas di folder ({candidate.FileCount} berkas)",
            "days_since_modified" => $"Terakhir diubah sekitar {(int)Math.Round(value)} hari lalu",
            "is_inside_installed_app_dir" => "Berada di dalam direktori aplikasi terpasang",
            "is_inside_dot_folder" => "Berada di dalam folder konfigurasi bertitik",
            "has_executable" => "Mengandung berkas eksekusi atau pustaka",
            "has_credential_or_config" => "Mengandung berkas konfigurasi atau kredensial",
            "has_project_marker" => "Mengandung penanda proyek kode sumber",
            "ratio_temp_log_ext" => $"Dominasi berkas sementara atau log ({Math.Round(value * 100)}%)",
            "ratio_binary_ext" => $"Dominasi berkas biner atau arsip ({Math.Round(value * 100)}%)",
            "ratio_db_config_ext" => $"Dominasi berkas basis data atau konfigurasi ({Math.Round(value * 100)}%)",
            _ => string.Empty
        };
    }

    private static string BuildReason(
        SafetyZone zone,
        bool downgraded,
        FolderCandidate candidate,
        double confidence,
        double safeThreshold)
    {
        string pct = (confidence * 100.0).ToString("0.0", CultureInfo.InvariantCulture) + "%";
        string thresholdPct = (safeThreshold * 100.0).ToString("0", CultureInfo.InvariantCulture) + "%";

        if (downgraded)
        {
            if (candidate.HasExecutable || candidate.HasCredentialOrConfig)
            {
                return "Diturunkan ke Perlu Konfirmasi karena folder mengandung berkas eksekusi, konfigurasi, atau kredensial.";
            }

            return $"Keyakinan AI lokal ({pct}) di bawah ambang aman ({thresholdPct}), diturunkan ke Perlu Konfirmasi.";
        }

        return zone switch
        {
            SafetyZone.Safe => $"Klasifikasi AI lokal: aman dibersihkan ({pct}), dipindahkan ke Recycle Bin.",
            SafetyZone.Protected => $"Klasifikasi AI lokal: dilindungi ({pct}), tidak akan dihapus.",
            _ => $"Klasifikasi AI lokal: perlu konfirmasi pengguna ({pct})."
        };
    }

    private static int FindLabelIndex(IReadOnlyList<string> labels, string name)
    {
        for (int i = 0; i < labels.Count; i++)
        {
            if (string.Equals(labels[i], name, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static OnnxFolderClassifier CreateUnavailable() =>
        new(null, null, -1, -1, -1, isModelLoaded: false, statusMessage: ModelUnavailableMessage);
}
