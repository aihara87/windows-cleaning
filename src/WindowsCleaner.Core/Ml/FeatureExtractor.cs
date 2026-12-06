using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using WindowsCleaner.Core.Scanning;

namespace WindowsCleaner.Core.Ml;

/// <summary>
/// Deterministic path and folder feature extractor matching ml/extract_dataset.py
/// and assets/model/feature_schema.json for Python-to-C# ONNX parity.
/// </summary>
public sealed class FeatureExtractor
{
    public const double MinSafeConfidenceThreshold = 0.95;

    private readonly Regex _tokenRegex;
    private readonly Regex _subtokenRegex;
    private readonly int _minSubtokenLength;
    private readonly bool _l2NormalizeTfidf;
    private readonly (string Token, double Idf)[] _tfidfVocab;
    private readonly string[] _rootBuckets;
    private readonly string[] _numericFeatures;
    private readonly HashSet<string> _tempLogExtensions;
    private readonly HashSet<string> _binaryExtensions;
    private readonly HashSet<string> _dbConfigExtensions;
    private readonly string[] _featureNames;
    private readonly string[] _labelOrder;
    private readonly double[] _scalerMeans;
    private readonly double[] _scalerScales;
    private readonly Dictionary<string, double[]> _featureWeights;

    private FeatureExtractor(
        Regex tokenRegex,
        Regex subtokenRegex,
        int minSubtokenLength,
        bool l2NormalizeTfidf,
        (string Token, double Idf)[] tfidfVocab,
        string[] rootBuckets,
        string[] numericFeatures,
        HashSet<string> tempLogExtensions,
        HashSet<string> binaryExtensions,
        HashSet<string> dbConfigExtensions,
        string[] featureNames,
        string[] labelOrder,
        double safeConfidenceThreshold,
        string onnxInputName,
        int onnxProbabilitiesOutputIndex,
        double[] scalerMeans,
        double[] scalerScales,
        Dictionary<string, double[]> featureWeights)
    {
        _tokenRegex = tokenRegex;
        _subtokenRegex = subtokenRegex;
        _minSubtokenLength = minSubtokenLength;
        _l2NormalizeTfidf = l2NormalizeTfidf;
        _tfidfVocab = tfidfVocab;
        _rootBuckets = rootBuckets;
        _numericFeatures = numericFeatures;
        _tempLogExtensions = tempLogExtensions;
        _binaryExtensions = binaryExtensions;
        _dbConfigExtensions = dbConfigExtensions;
        _featureNames = featureNames;
        _labelOrder = labelOrder;
        SafeConfidenceThreshold = safeConfidenceThreshold;
        OnnxInputName = onnxInputName;
        OnnxProbabilitiesOutputIndex = onnxProbabilitiesOutputIndex;
        _scalerMeans = scalerMeans;
        _scalerScales = scalerScales;
        _featureWeights = featureWeights;
    }

    public int FeatureCount => _featureNames.Length;

    public IReadOnlyList<string> FeatureNames => _featureNames;

    public IReadOnlyList<string> LabelOrder => _labelOrder;

    public double SafeConfidenceThreshold { get; }

    public string OnnxInputName { get; }

    public int OnnxProbabilitiesOutputIndex { get; }

    public IReadOnlyList<double> ScalerMeans => _scalerMeans;

    public IReadOnlyList<double> ScalerScales => _scalerScales;

    public IReadOnlyDictionary<string, double[]> FeatureWeights => _featureWeights;

    public static FeatureExtractor Load(string schemaJsonPath)
    {
        if (string.IsNullOrWhiteSpace(schemaJsonPath))
        {
            throw new ArgumentException("Feature schema path cannot be empty.", nameof(schemaJsonPath));
        }

        if (!File.Exists(schemaJsonPath))
        {
            throw new FileNotFoundException("Feature schema file not found.", schemaJsonPath);
        }

        string json = File.ReadAllText(schemaJsonPath);
        var dto = JsonSerializer.Deserialize<FeatureSchemaDto>(json)
            ?? throw new InvalidDataException("Feature schema JSON deserialized to null.");

        if (string.IsNullOrWhiteSpace(dto.TokenizerRegex) ||
            string.IsNullOrWhiteSpace(dto.SubtokenRegex) ||
            dto.TfidfVocab == null || dto.TfidfVocab.Count == 0 ||
            dto.RootBuckets == null || dto.RootBuckets.Count == 0 ||
            dto.NumericFeatures == null || dto.NumericFeatures.Count == 0 ||
            dto.FeatureNames == null || dto.LabelOrder == null || dto.LabelOrder.Count != 3 ||
            dto.ScalerMeans == null || dto.ScalerScales == null ||
            dto.FeatureWeights == null ||
            string.IsNullOrWhiteSpace(dto.OnnxInputName) ||
            dto.OnnxProbabilitiesOutputIndex < 0)
        {
            throw new InvalidDataException("Feature schema JSON is missing required fields.");
        }

        int expectedFeatureCount = dto.TfidfVocab.Count + dto.RootBuckets.Count + dto.NumericFeatures.Count;
        if (dto.FeatureNames.Count != expectedFeatureCount ||
            dto.ScalerMeans.Count != expectedFeatureCount ||
            dto.ScalerScales.Count != expectedFeatureCount)
        {
            throw new InvalidDataException(
                $"Feature schema dimension mismatch: expected {expectedFeatureCount} features.");
        }

        var tfidfVocab = new (string Token, double Idf)[dto.TfidfVocab.Count];
        for (int i = 0; i < dto.TfidfVocab.Count; i++)
        {
            var entry = dto.TfidfVocab[i];
            if (string.IsNullOrEmpty(entry.Token))
            {
                throw new InvalidDataException($"TF-IDF vocabulary entry at index {i} has an empty token.");
            }

            tfidfVocab[i] = (entry.Token, entry.Idf);
        }

        var weights = new Dictionary<string, double[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var label in dto.LabelOrder)
        {
            if (!dto.FeatureWeights.TryGetValue(label, out var w) || w == null || w.Count != expectedFeatureCount)
            {
                throw new InvalidDataException($"Feature weights missing or invalid for label '{label}'.");
            }

            weights[label] = w.ToArray();
        }

        var tokenRegex = new Regex(dto.TokenizerRegex, RegexOptions.Compiled | RegexOptions.CultureInvariant);
        var subtokenRegex = new Regex(dto.SubtokenRegex, RegexOptions.Compiled | RegexOptions.CultureInvariant);

        var tempLogSet = new HashSet<string>(
            (dto.TempLogExtensions ?? []).Select(e => e.ToLowerInvariant()),
            StringComparer.Ordinal);
        var binarySet = new HashSet<string>(
            (dto.BinaryExtensions ?? []).Select(e => e.ToLowerInvariant()),
            StringComparer.Ordinal);
        var dbCfgSet = new HashSet<string>(
            (dto.DbConfigExtensions ?? []).Select(e => e.ToLowerInvariant()),
            StringComparer.Ordinal);

        // Enforce a hard 0.95 floor so a modified schema file can never weaken the Safety Gate.
        double threshold = double.IsFinite(dto.SafeConfidenceThreshold)
            ? Math.Clamp(dto.SafeConfidenceThreshold, MinSafeConfidenceThreshold, 1.0)
            : MinSafeConfidenceThreshold;

        return new FeatureExtractor(
            tokenRegex,
            subtokenRegex,
            dto.MinSubtokenLength > 0 ? dto.MinSubtokenLength : 2,
            dto.L2NormalizeTfidf,
            tfidfVocab,
            dto.RootBuckets.ToArray(),
            dto.NumericFeatures.ToArray(),
            tempLogSet,
            binarySet,
            dbCfgSet,
            dto.FeatureNames.ToArray(),
            dto.LabelOrder.ToArray(),
            threshold,
            dto.OnnxInputName,
            dto.OnnxProbabilitiesOutputIndex,
            dto.ScalerMeans.ToArray(),
            dto.ScalerScales.ToArray(),
            weights);
    }

    public float[] Extract(
        FolderCandidate candidate,
        out IReadOnlyList<string> activeFeatureNames,
        DateTime? referenceUtc = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        string path = candidate.Path ?? string.Empty;
        var segments = SplitSegments(path);
        var tokens = TokenizeSegments(segments);

        var tokenCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var tok in tokens)
        {
            tokenCounts[tok] = tokenCounts.TryGetValue(tok, out int c) ? c + 1 : 1;
        }

        var vector = new float[_featureNames.Length];
        int offset = 0;

        // 1. TF-IDF block (computed in float64 then cast to float32 to match Python).
        var tfidfRaw = new double[_tfidfVocab.Length];
        double normSq = 0.0;
        for (int i = 0; i < _tfidfVocab.Length; i++)
        {
            if (tokenCounts.TryGetValue(_tfidfVocab[i].Token, out int tf) && tf > 0)
            {
                double val = tf * _tfidfVocab[i].Idf;
                tfidfRaw[i] = val;
                normSq += val * val;
            }
        }

        if (_l2NormalizeTfidf && normSq > 0.0)
        {
            double invNorm = 1.0 / Math.Sqrt(normSq);
            for (int i = 0; i < tfidfRaw.Length; i++)
            {
                vector[offset + i] = (float)(tfidfRaw[i] * invNorm);
            }
        }
        else
        {
            for (int i = 0; i < tfidfRaw.Length; i++)
            {
                vector[offset + i] = (float)tfidfRaw[i];
            }
        }

        offset += _tfidfVocab.Length;

        // 2. Root bucket one-hot block.
        string bucket = ClassifyRootBucket(segments);
        for (int i = 0; i < _rootBuckets.Length; i++)
        {
            vector[offset + i] = string.Equals(_rootBuckets[i], bucket, StringComparison.Ordinal) ? 1.0f : 0.0f;
        }

        offset += _rootBuckets.Length;

        // 3. 12 numeric features.
        DateTime refUtc = referenceUtc.HasValue
            ? EnsureUtc(referenceUtc.Value)
            : DateTime.UtcNow;
        DateTime latestUtc = EnsureUtc(candidate.LatestWriteUtc);
        double daysSinceModified = Math.Clamp((refUtc - latestUtc).TotalDays, 0.0, 3650.0);

        long totalBytes = Math.Max(0L, candidate.TotalBytes);
        int fileCount = Math.Max(0, candidate.FileCount);

        long totalExt = 0;
        long tempLogCnt = 0;
        long binaryCnt = 0;
        long dbCfgCnt = 0;
        if (candidate.ExtensionCounts != null)
        {
            foreach (var (ext, count) in candidate.ExtensionCounts)
            {
                if (count <= 0)
                {
                    continue;
                }

                totalExt += count;
                string lowerExt = ext.ToLowerInvariant();
                if (_tempLogExtensions.Contains(lowerExt))
                {
                    tempLogCnt += count;
                }

                if (_binaryExtensions.Contains(lowerExt))
                {
                    binaryCnt += count;
                }

                if (_dbConfigExtensions.Contains(lowerExt))
                {
                    dbCfgCnt += count;
                }
            }
        }

        double ratioTemp = totalExt > 0 ? (double)tempLogCnt / totalExt : 0.0;
        double ratioBinary = totalExt > 0 ? (double)binaryCnt / totalExt : 0.0;
        double ratioDbConfig = totalExt > 0 ? (double)dbCfgCnt / totalExt : 0.0;

        bool insideAppDir = IsInsideInstalledAppDir(segments);
        bool insideDotFolder = IsInsideDotFolder(segments);

        for (int i = 0; i < _numericFeatures.Length; i++)
        {
            double val = _numericFeatures[i] switch
            {
                "depth" => segments.Count,
                "log_size_bytes" => Math.Log(1.0 + totalBytes),
                "file_count_log" => Math.Log(1.0 + fileCount),
                "days_since_modified" => daysSinceModified,
                "is_inside_installed_app_dir" => insideAppDir ? 1.0 : 0.0,
                "is_inside_dot_folder" => insideDotFolder ? 1.0 : 0.0,
                "has_executable" => candidate.HasExecutable ? 1.0 : 0.0,
                "has_credential_or_config" => candidate.HasCredentialOrConfig ? 1.0 : 0.0,
                "has_project_marker" => candidate.HasProjectMarker ? 1.0 : 0.0,
                "ratio_temp_log_ext" => ratioTemp,
                "ratio_binary_ext" => ratioBinary,
                "ratio_db_config_ext" => ratioDbConfig,
                _ => 0.0
            };
            vector[offset + i] = (float)val;
        }

        var active = new List<string>();
        for (int i = 0; i < vector.Length; i++)
        {
            if (vector[i] != 0.0f)
            {
                active.Add(_featureNames[i]);
            }
        }

        activeFeatureNames = active;
        return vector;
    }

    private List<string> TokenizeSegments(IReadOnlyList<string> segments)
    {
        var tokens = new List<string>();
        for (int idx = 0; idx < segments.Count; idx++)
        {
            string seg = segments[idx];
            if (idx == 1 && segments[0].Equals("users", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (seg is "<USER>" or "<FOLDER>" or "<ITEM>")
            {
                continue;
            }

            foreach (Match rawMatch in _tokenRegex.Matches(seg))
            {
                string raw = rawMatch.Value;
                string lowered = raw.ToLowerInvariant();
                if (lowered.Length >= _minSubtokenLength)
                {
                    tokens.Add(lowered);
                }

                var subtokens = new List<string>();
                foreach (var part in raw.Split('_'))
                {
                    if (part.Length == 0)
                    {
                        continue;
                    }

                    foreach (Match subMatch in _subtokenRegex.Matches(part))
                    {
                        string sub = subMatch.Value.ToLowerInvariant();
                        if (sub.Length >= _minSubtokenLength)
                        {
                            subtokens.Add(sub);
                        }
                    }
                }

                foreach (var sub in subtokens)
                {
                    if (!string.Equals(sub, lowered, StringComparison.Ordinal))
                    {
                        tokens.Add(sub);
                    }
                }
            }
        }

        return tokens;
    }

    private static List<string> SplitSegments(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return new List<string>();
        }

        string normalized = path.Trim().Replace('/', '\\');
        string remainder = normalized;
        int colonIdx = normalized.IndexOf(':');
        if (colonIdx > 0 &&
            (colonIdx == 1 || normalized.StartsWith("<drive>:", StringComparison.OrdinalIgnoreCase)))
        {
            remainder = normalized[(colonIdx + 1)..];
        }

        var segments = new List<string>();
        foreach (var seg in remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            segments.Add(seg);
        }

        return segments;
    }

    private static string ClassifyRootBucket(IReadOnlyList<string> segments)
    {
        if (segments.Count >= 2 && segments[0].Equals("users", StringComparison.OrdinalIgnoreCase))
        {
            if (segments.Count >= 4 && segments[2].Equals("appdata", StringComparison.OrdinalIgnoreCase))
            {
                if (segments[3].Equals("locallow", StringComparison.OrdinalIgnoreCase))
                {
                    return "appdata_locallow";
                }

                if (segments[3].Equals("local", StringComparison.OrdinalIgnoreCase))
                {
                    return "appdata_local";
                }

                if (segments[3].Equals("roaming", StringComparison.OrdinalIgnoreCase))
                {
                    return "appdata_roaming";
                }
            }

            if (segments.Count >= 3)
            {
                if (segments[2].Equals("downloads", StringComparison.OrdinalIgnoreCase))
                {
                    return "downloads";
                }

                if (segments[2].Equals("documents", StringComparison.OrdinalIgnoreCase))
                {
                    return "documents";
                }

                if (segments[2].Equals("desktop", StringComparison.OrdinalIgnoreCase))
                {
                    return "desktop";
                }
            }

            return "user_profile";
        }

        if (segments.Count >= 1)
        {
            if (segments[0].Equals("programdata", StringComparison.OrdinalIgnoreCase))
            {
                return "program_data";
            }

            if (segments[0].Equals("program files", StringComparison.OrdinalIgnoreCase) ||
                segments[0].Equals("program files (x86)", StringComparison.OrdinalIgnoreCase))
            {
                return "program_files";
            }

            if (segments[0].Equals("windows", StringComparison.OrdinalIgnoreCase))
            {
                return "windows";
            }
        }

        return "other";
    }

    private static bool IsInsideInstalledAppDir(IReadOnlyList<string> segments)
    {
        if (segments.Count == 0)
        {
            return false;
        }

        if (segments[0].Equals("program files", StringComparison.OrdinalIgnoreCase) ||
            segments[0].Equals("program files (x86)", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (segments.Count >= 2 &&
            segments[0].Equals("programdata", StringComparison.OrdinalIgnoreCase) &&
            segments[1].Equals("package cache", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (segments.Count >= 5 &&
            segments[0].Equals("users", StringComparison.OrdinalIgnoreCase) &&
            segments[2].Equals("appdata", StringComparison.OrdinalIgnoreCase) &&
            segments[3].Equals("local", StringComparison.OrdinalIgnoreCase) &&
            (segments[4].Equals("programs", StringComparison.OrdinalIgnoreCase) ||
             segments[4].Equals("packages", StringComparison.OrdinalIgnoreCase) ||
             segments[4].Equals("zed", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static bool IsInsideDotFolder(IReadOnlyList<string> segments)
    {
        for (int i = 0; i < segments.Count; i++)
        {
            if (segments[i].Length > 1 && segments[i][0] == '.')
            {
                return true;
            }
        }

        return false;
    }

    private static DateTime EnsureUtc(DateTime value) =>
        value.Kind == DateTimeKind.Unspecified
            ? DateTime.SpecifyKind(value, DateTimeKind.Utc)
            : value.ToUniversalTime();

    private sealed class FeatureSchemaDto
    {
        [JsonPropertyName("tokenizer_regex")]
        public string? TokenizerRegex { get; set; }

        [JsonPropertyName("subtoken_regex")]
        public string? SubtokenRegex { get; set; }

        [JsonPropertyName("min_subtoken_length")]
        public int MinSubtokenLength { get; set; }

        [JsonPropertyName("l2_normalize_tfidf")]
        public bool L2NormalizeTfidf { get; set; }

        [JsonPropertyName("tfidf_vocab")]
        public List<TfidfEntryDto>? TfidfVocab { get; set; }

        [JsonPropertyName("root_buckets")]
        public List<string>? RootBuckets { get; set; }

        [JsonPropertyName("numeric_features")]
        public List<string>? NumericFeatures { get; set; }

        [JsonPropertyName("temp_log_extensions")]
        public List<string>? TempLogExtensions { get; set; }

        [JsonPropertyName("binary_extensions")]
        public List<string>? BinaryExtensions { get; set; }

        [JsonPropertyName("db_config_extensions")]
        public List<string>? DbConfigExtensions { get; set; }

        [JsonPropertyName("label_order")]
        public List<string>? LabelOrder { get; set; }

        [JsonPropertyName("safe_confidence_threshold")]
        public double SafeConfidenceThreshold { get; set; }

        [JsonPropertyName("onnx_input_name")]
        public string? OnnxInputName { get; set; }

        [JsonPropertyName("onnx_probabilities_output_index")]
        public int OnnxProbabilitiesOutputIndex { get; set; }

        [JsonPropertyName("feature_names")]
        public List<string>? FeatureNames { get; set; }

        [JsonPropertyName("scaler_means")]
        public List<double>? ScalerMeans { get; set; }

        [JsonPropertyName("scaler_scales")]
        public List<double>? ScalerScales { get; set; }

        [JsonPropertyName("feature_weights")]
        public Dictionary<string, List<double>>? FeatureWeights { get; set; }
    }

    private sealed class TfidfEntryDto
    {
        [JsonPropertyName("token")]
        public string? Token { get; set; }

        [JsonPropertyName("idf")]
        public double Idf { get; set; }
    }
}
