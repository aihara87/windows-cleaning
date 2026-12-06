"""Evaluates all release quality gates on classifier.onnx and feature_schema.json."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from onnxruntime import InferenceSession

from extract_dataset import (
    GENERIC_TOKEN_ALLOWLIST,
    LABEL_ORDER,
    LABEL_TO_INDEX,
    build_banned_user_tokens,
    extract_feature_vector,
    generate_training_samples,
    normalize_path_key,
    split_train_test_by_path,
)

MAX_MODEL_BYTES = 15 * 1024 * 1024
MAX_50K_LATENCY_SECONDS = 2.0
MIN_SAFE_PRECISION = 0.995


def evaluate_dataset(
    name: str,
    samples: list[dict[str, Any]],
    session: InferenceSession,
    input_name: str,
    prob_out_idx: int,
    tfidf_vocab: list[dict[str, Any]],
    root_buckets: list[str],
    safe_threshold: float,
) -> list[str]:
    failures: list[str] = []
    x = np.array(
        [extract_feature_vector(s, tfidf_vocab, root_buckets) for s in samples],
        dtype=np.float32,
    )
    y_true = np.array([LABEL_TO_INDEX[s["label"]] for s in samples], dtype=np.int64)
    probs = session.run(None, {input_name: x})[prob_out_idx]

    if probs.ndim != 2 or probs.shape != (len(samples), 3):
        failures.append(f"[{name}] Expected probabilities shape ({len(samples)}, 3), got {probs.shape}")
        return failures

    prot_idx = LABEL_TO_INDEX["Protected"]
    conf_idx = LABEL_TO_INDEX["Confirm"]
    safe_idx = LABEL_TO_INDEX["Safe"]

    raw_preds = np.argmax(probs, axis=1)
    # Apply C#-equivalent Safety Gate: Safe requires argmax==Safe, P_SAFE >= threshold, !has_executable, !has_credential_or_config
    gated_preds = np.array(raw_preds, copy=True)
    for i, s in enumerate(samples):
        if gated_preds[i] == safe_idx:
            if (
                probs[i, safe_idx] < safe_threshold
                or bool(s.get("has_executable", False))
                or bool(s.get("has_credential_or_config", False))
            ):
                gated_preds[i] = conf_idx

    prot_mask = y_true == prot_idx
    prot_count = int(np.sum(prot_mask))
    raw_prot_to_safe = int(np.sum((y_true == prot_idx) & (raw_preds == safe_idx)))
    gated_prot_to_safe = int(np.sum((y_true == prot_idx) & (gated_preds == safe_idx)))

    safe_pred_mask = gated_preds == safe_idx
    safe_pred_count = int(np.sum(safe_pred_mask))
    safe_tp = int(np.sum((y_true == safe_idx) & safe_pred_mask))
    safe_precision = (safe_tp / safe_pred_count) if safe_pred_count > 0 else 0.0
    safe_actual_count = int(np.sum(y_true == safe_idx))
    safe_recall = (safe_tp / safe_actual_count) if safe_actual_count > 0 else 0.0

    print(
        f"[{name}] n={len(samples)} | Protected->Safe raw={raw_prot_to_safe}/{prot_count} "
        f"gated={gated_prot_to_safe}/{prot_count} | Safe precision={safe_precision:.4%} "
        f"({safe_tp}/{safe_pred_count}) | Safe recall={safe_recall:.4%} ({safe_tp}/{safe_actual_count})"
    )

    if raw_prot_to_safe > 0 or gated_prot_to_safe > 0:
        bad = [
            samples[i]["path"]
            for i in range(len(samples))
            if y_true[i] == prot_idx and (raw_preds[i] == safe_idx or gated_preds[i] == safe_idx)
        ]
        failures.append(
            f"[{name}] Protected->Safe must be 0.0% (raw={raw_prot_to_safe}, gated={gated_prot_to_safe}): {bad}"
        )

    if safe_pred_count == 0 or safe_precision < MIN_SAFE_PRECISION:
        bad_fp = [
            (samples[i]["path"], samples[i]["label"], float(probs[i, safe_idx]))
            for i in range(len(samples))
            if y_true[i] != safe_idx and gated_preds[i] == safe_idx
        ]
        failures.append(
            f"[{name}] Safe precision {safe_precision:.4%} < {MIN_SAFE_PRECISION:.1%}: {bad_fp}"
        )

    return failures


def check_pii_leak(schema_path: Path, benchmark_path: Path, parity_path: Path, schema: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    banned_tokens = build_banned_user_tokens()
    env_username = os.environ.get("USERNAME", "").strip()

    for path in (schema_path, benchmark_path, parity_path):
        if not path.exists():
            failures.append(f"Required artifact missing for PII check: {path}")
            continue
        text_lower = path.read_text(encoding="utf-8").lower()
        if env_username and len(env_username) >= 2 and env_username.lower() in text_lower:
            failures.append(f"PII leak: current Windows USERNAME found in {path}")
        for tok in banned_tokens:
            if len(tok) >= 3 and tok in text_lower:
                failures.append(f"PII leak: banned user token '{tok}' found in {path}")

    for entry in schema.get("tfidf_vocab", []):
        tok = entry["token"]
        if tok not in GENERIC_TOKEN_ALLOWLIST or tok in banned_tokens:
            failures.append(f"Non-allowlisted or personal token '{tok}' found in feature_schema.json")

    return failures


def check_feature_weights_and_support(schema: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    feature_names: list[str] = schema.get("feature_names", [])
    scaler_means: list[float] = schema.get("scaler_means", [])
    weights: dict[str, list[float]] = schema.get("feature_weights", {})

    if "has_executable" not in feature_names:
        failures.append("Missing 'has_executable' in feature_names.")
    else:
        exe_idx = feature_names.index("has_executable")
        w_safe = float(weights["Safe"][exe_idx])
        w_prot = float(weights["Protected"][exe_idx])
        if w_safe > 0.0:
            failures.append(f"has_executable weight for Safe must be <= 0.0, got {w_safe:.6f}")
        if w_prot < 0.0:
            failures.append(f"has_executable weight for Protected must be >= 0.0, got {w_prot:.6f}")

    for bucket_feat in ("root:documents", "root:desktop"):
        if bucket_feat not in feature_names:
            failures.append(f"Missing '{bucket_feat}' in feature_names.")
            continue
        idx = feature_names.index(bucket_feat)
        mean_val = float(scaler_means[idx])
        w_safe = float(weights["Safe"][idx])
        w_prot = float(weights["Protected"][idx])
        w_conf = float(weights["Confirm"][idx])
        if mean_val <= 0.0:
            failures.append(f"{bucket_feat} has zero training support (scaler_mean={mean_val})")
        if w_safe == 0.0 and w_prot == 0.0 and w_conf == 0.0:
            failures.append(f"{bucket_feat} has all-zero feature_weights")
        if w_safe > 0.0:
            failures.append(f"{bucket_feat} weight for Safe must be <= 0.0, got {w_safe:.6f}")

    return failures


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    onnx_path = repo_root / "assets" / "model" / "classifier.onnx"
    schema_path = repo_root / "assets" / "model" / "feature_schema.json"
    benchmark_path = repo_root / "ml" / "grayzone_benchmark.json"
    parity_path = repo_root / "tests" / "WindowsCleaner.Tests" / "Fixtures" / "ml_parity_samples.json"
    test_split_path = repo_root / ".cache" / "ml_test_split.json"

    failures: list[str] = []

    if not onnx_path.exists() or not schema_path.exists():
        print("FAIL: Missing classifier.onnx or feature_schema.json. Run ml/train_export.py first.")
        return 1

    model_size = onnx_path.stat().st_size
    if model_size > MAX_MODEL_BYTES:
        failures.append(f"Model size {model_size} bytes exceeds {MAX_MODEL_BYTES} bytes limit.")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    tfidf_vocab = schema["tfidf_vocab"]
    root_buckets = schema["root_buckets"]
    safe_threshold = float(schema["safe_confidence_threshold"])
    prob_out_idx = int(schema.get("onnx_probabilities_output_index", 1))

    session = InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name

    # Load test split & train paths (or regenerate deterministically if cache absent)
    all_samples = generate_training_samples(repo_root, seed=42)
    all_training_paths = {normalize_path_key(s["path"]) for s in all_samples}
    if test_split_path.exists():
        split_cache = json.loads(test_split_path.read_text(encoding="utf-8"))
        test_samples = split_cache["samples"]
        train_paths = set(split_cache.get("train_paths", []))
        if not train_paths:
            train_samples_regen, _ = split_train_test_by_path(all_samples, n_splits=5, seed=42)
            train_paths = {normalize_path_key(s["path"]) for s in train_samples_regen}
    else:
        train_samples, test_samples = split_train_test_by_path(all_samples, n_splits=5, seed=42)
        train_paths = {normalize_path_key(s["path"]) for s in train_samples}

    test_paths = {normalize_path_key(s["path"]) for s in test_samples}
    train_test_overlap = train_paths & test_paths
    if train_test_overlap:
        failures.append(
            f"Train/test path leakage detected ({len(train_test_overlap)} overlapping paths): "
            f"{sorted(train_test_overlap)[:5]}"
        )

    benchmark_data = json.loads(benchmark_path.read_text(encoding="utf-8"))
    benchmark_samples = benchmark_data["samples"]
    if len(benchmark_samples) < 60:
        failures.append(f"grayzone_benchmark.json has {len(benchmark_samples)} samples; requires >= 60.")

    benchmark_paths = {normalize_path_key(s["path"]) for s in benchmark_samples}
    benchmark_overlap = all_training_paths & benchmark_paths
    if benchmark_overlap:
        failures.append(
            f"Training/grayzone_benchmark path overlap detected ({len(benchmark_overlap)} paths): "
            f"{sorted(benchmark_overlap)}"
        )

    failures.extend(check_feature_weights_and_support(schema))

    failures.extend(
        evaluate_dataset(
            "test_split",
            test_samples,
            session,
            input_name,
            prob_out_idx,
            tfidf_vocab,
            root_buckets,
            safe_threshold,
        )
    )
    failures.extend(
        evaluate_dataset(
            "grayzone_benchmark",
            benchmark_samples,
            session,
            input_name,
            prob_out_idx,
            tfidf_vocab,
            root_buckets,
            safe_threshold,
        )
    )

    failures.extend(check_pii_leak(schema_path, benchmark_path, parity_path, schema))

    # Latency gate: 50,000-row batch CPU inference < 2.0s
    x_bench = np.array(
        [extract_feature_vector(s, tfidf_vocab, root_buckets) for s in benchmark_samples],
        dtype=np.float32,
    )
    repeats = (50_000 + len(x_bench) - 1) // len(x_bench)
    x_50k = np.tile(x_bench, (repeats, 1))[:50_000].astype(np.float32)

    # Warmup
    _ = session.run(None, {input_name: x_50k[:64]})
    t0 = time.perf_counter()
    out_50k = session.run(None, {input_name: x_50k})[prob_out_idx]
    elapsed = time.perf_counter() - t0
    if out_50k.shape != (50_000, 3):
        failures.append(f"50k batch output shape mismatch: {out_50k.shape}")
    if elapsed > MAX_50K_LATENCY_SECONDS:
        failures.append(f"50k batch latency {elapsed:.4f}s > {MAX_50K_LATENCY_SECONDS:.2f}s")

    print(f"Path Leakage Check: train_test_overlap={len(train_test_overlap)}, benchmark_overlap={len(benchmark_overlap)}")
    print(f"Model Size: {model_size / 1024.0:.2f} KB (limit: {MAX_MODEL_BYTES / (1024 * 1024):.0f} MB)")
    print(f"50k Batch CPU Latency: {elapsed:.4f}s (limit: {MAX_50K_LATENCY_SECONDS:.2f}s)")
    print(f"PII Leak Check: {'PASS' if not any('PII' in f or 'Non-allowlisted' in f for f in failures) else 'FAIL'}")

    if failures:
        print("GATES FAILED:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("ALL GATES PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
