"""Trains LogisticRegression on anonymized dataset, exports classifier.onnx, feature_schema.json, and parity samples."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
from onnxruntime import InferenceSession
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from extract_dataset import (
    BINARY_EXTENSIONS,
    DB_CONFIG_EXTENSIONS,
    LABEL_ORDER,
    LABEL_TO_INDEX,
    MIN_SUBTOKEN_LENGTH,
    NUMERIC_FEATURES,
    ROOT_BUCKETS,
    SAFE_CONFIDENCE_THRESHOLD,
    SUBTOKEN_REGEX,
    TEMP_LOG_EXTENSIONS,
    TOKENIZER_REGEX,
    build_tfidf_vocab,
    extract_feature_vector,
    generate_training_samples,
    normalize_path_key,
    split_train_test_by_path,
)


def build_feature_names(tfidf_vocab: list[dict[str, Any]]) -> list[str]:
    names = [f"tfidf:{entry['token']}" for entry in tfidf_vocab]
    names.extend(f"root:{bucket}" for bucket in ROOT_BUCKETS)
    names.extend(NUMERIC_FEATURES)
    return names


def samples_to_xy(
    samples: list[dict[str, Any]],
    tfidf_vocab: list[dict[str, Any]],
) -> tuple[np.ndarray, np.ndarray]:
    x = np.array(
        [extract_feature_vector(s, tfidf_vocab, ROOT_BUCKETS) for s in samples],
        dtype=np.float32,
    )
    y = np.array([LABEL_TO_INDEX[s["label"]] for s in samples], dtype=np.int64)
    return x, y


def select_parity_samples(
    test_samples: list[dict[str, Any]],
    grayzone_samples: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Selects 10 diverse anonymized FolderCandidate-compatible parity fixtures across all 3 zones."""
    desired_ids = [
        "gz_safe_01",   # ShaderCache
        "gz_safe_02",   # GPUCache
        "gz_safe_03",   # Code Cache
        "gz_safe_04",   # MediaCache (Roaming)
        "gz_confirm_01",  # Downloads
        "gz_confirm_02",  # Backups
        "gz_confirm_16",  # <DRIVE>:\Workspace\...\node_modules
        "gz_prot_03",   # UserData
        "gz_prot_08_hn1",  # AppData\Local\Programs\...\node_modules
        "gz_prot_13_hn3",  # .myagent\plugins\cache
    ]
    by_id = {s["id"]: s for s in grayzone_samples if "id" in s}
    chosen = [by_id[sid] for sid in desired_ids if sid in by_id]
    if len(chosen) < 10:
        for s in test_samples:
            if len(chosen) >= 10:
                break
            chosen.append(s)
    return chosen[:10]


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and export WindowsCleaner ONNX classifier.")
    parser.add_argument("--scan-export", type=Path, default=None, help="Optional anonymized scan export JSON.")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    model_dir = repo_root / "assets" / "model"
    model_dir.mkdir(parents=True, exist_ok=True)
    parity_path = repo_root / "tests" / "WindowsCleaner.Tests" / "Fixtures" / "ml_parity_samples.json"
    parity_path.parent.mkdir(parents=True, exist_ok=True)

    all_samples = generate_training_samples(repo_root, scan_export_path=args.scan_export, seed=42)
    train_samples, test_samples = split_train_test_by_path(all_samples, n_splits=5, seed=42)
    train_paths = sorted({normalize_path_key(s["path"]) for s in train_samples})

    tfidf_vocab = build_tfidf_vocab(train_samples, min_df=3, max_vocab=160)
    x_train, y_train = samples_to_xy(train_samples, tfidf_vocab)
    x_test, y_test = samples_to_xy(test_samples, tfidf_vocab)

    # Asymmetric penalty: 20x weight on Protected (index 0) to prevent Protected -> Safe errors.
    clf = LogisticRegression(
        C=2.0,
        max_iter=2000,
        class_weight={0: 20.0, 1: 2.0, 2: 1.0},
        random_state=42,
    )
    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", clf),
    ])
    pipe.fit(x_train, y_train)

    n_features = x_train.shape[1]
    onnx_model = convert_sklearn(
        pipe,
        initial_types=[("features", FloatTensorType([None, n_features]))],
        options={id(clf): {"zipmap": False}},
        target_opset=15,
    )

    onnx_path = model_dir / "classifier.onnx"
    onnx_path.write_bytes(onnx_model.SerializeToString())

    # Verify ONNX runtime contract: output[1] must be clean float32 [N, 3] tensor
    session = InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    outputs = session.run(None, {input_name: x_test[:4]})
    if len(outputs) < 2 or not isinstance(outputs[1], np.ndarray) or outputs[1].shape != (4, 3):
        raise RuntimeError(f"Unexpected ONNX probability output format: {[type(o) for o in outputs]}")

    scaler: StandardScaler = pipe.named_steps["scaler"]
    trained_clf: LogisticRegression = pipe.named_steps["clf"]
    feature_names = build_feature_names(tfidf_vocab)

    # Effective linear weights in unscaled space: w_eff = coef / scale (for top-3 explanations in C#)
    scales = np.where(scaler.scale_ == 0.0, 1.0, scaler.scale_)
    effective_weights = trained_clf.coef_ / scales[np.newaxis, :]

    schema: dict[str, Any] = {
        "version": 1,
        "tokenizer_regex": TOKENIZER_REGEX,
        "subtoken_regex": SUBTOKEN_REGEX,
        "min_subtoken_length": MIN_SUBTOKEN_LENGTH,
        "l2_normalize_tfidf": True,
        "tfidf_vocab": tfidf_vocab,
        "root_buckets": ROOT_BUCKETS,
        "numeric_features": NUMERIC_FEATURES,
        "temp_log_extensions": TEMP_LOG_EXTENSIONS,
        "binary_extensions": BINARY_EXTENSIONS,
        "db_config_extensions": DB_CONFIG_EXTENSIONS,
        "label_order": LABEL_ORDER,
        "safe_confidence_threshold": SAFE_CONFIDENCE_THRESHOLD,
        "onnx_input_name": input_name,
        "onnx_probabilities_output_index": 1,
        "feature_names": feature_names,
        "scaler_means": [round(float(v), 8) for v in scaler.mean_],
        "scaler_scales": [round(float(v), 8) for v in scales],
        "feature_weights": {
            label: [round(float(w), 8) for w in effective_weights[idx]]
            for idx, label in enumerate(LABEL_ORDER)
        },
    }
    schema_path = model_dir / "feature_schema.json"
    schema_path.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    # Save held-out test split and train path keys into .cache so evaluate_gates.py verifies zero leakage
    test_split_path = repo_root / ".cache" / "ml_test_split.json"
    test_split_path.parent.mkdir(parents=True, exist_ok=True)
    test_split_path.write_text(
        json.dumps({"samples": test_samples, "train_paths": train_paths}, indent=2),
        encoding="utf-8",
    )

    # Generate 10 parity samples with exact Python feature vector & ONNX probabilities
    benchmark = json.loads((repo_root / "ml" / "grayzone_benchmark.json").read_text(encoding="utf-8"))
    ref_utc = benchmark.get("reference_utc", "2026-12-06T00:00:00Z")
    parity_raw = select_parity_samples(test_samples, benchmark.get("samples", []))
    x_parity = np.array(
        [extract_feature_vector(s, tfidf_vocab, ROOT_BUCKETS) for s in parity_raw],
        dtype=np.float32,
    )
    parity_probs = session.run(None, {input_name: x_parity})[1]

    parity_entries: list[dict[str, Any]] = []
    for idx, sample in enumerate(parity_raw):
        parity_entries.append(
            {
                "id": sample.get("id", f"parity_{idx:02d}"),
                "expected_label": sample["label"],
                "path": sample["path"],
                "total_bytes": int(sample["total_bytes"]),
                "file_count": int(sample["file_count"]),
                "days_since_modified": float(sample["days_since_modified"]),
                "has_executable": bool(sample["has_executable"]),
                "has_credential_or_config": bool(sample["has_credential_or_config"]),
                "has_project_marker": bool(sample["has_project_marker"]),
                "extension_counts": sample["extension_counts"],
                "features": [float(v) for v in x_parity[idx]],
                "probabilities": [float(p) for p in parity_probs[idx]],
            }
        )

    parity_payload = {
        "reference_utc": ref_utc,
        "label_order": LABEL_ORDER,
        "num_features": int(n_features),
        "samples": parity_entries,
    }
    parity_path.write_text(json.dumps(parity_payload, indent=2), encoding="utf-8")

    print(f"Trained LogisticRegression on {len(train_samples)} samples ({n_features} features, {len(tfidf_vocab)} tfidf tokens).")
    print(f"Exported ONNX: {onnx_path} ({onnx_path.stat().st_size} bytes)")
    print(f"Exported Schema: {schema_path}")
    print(f"Exported Parity Fixture: {parity_path} ({len(parity_entries)} samples)")


if __name__ == "__main__":
    main()
