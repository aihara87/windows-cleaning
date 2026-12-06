"""Dataset extraction, anonymization, and shared Python<->C# parity feature extractor."""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

LABEL_ORDER: list[str] = ["Protected", "Confirm", "Safe"]
LABEL_TO_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(LABEL_ORDER)}
SAFE_CONFIDENCE_THRESHOLD: float = 0.95

TOKENIZER_REGEX: str = r"[A-Za-z0-9_]+"
SUBTOKEN_REGEX: str = r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+"
MIN_SUBTOKEN_LENGTH: int = 2

_TOKEN_RE = re.compile(TOKENIZER_REGEX)
_SUBTOKEN_RE = re.compile(SUBTOKEN_REGEX)

ROOT_BUCKETS: list[str] = [
    "appdata_local",
    "appdata_roaming",
    "appdata_locallow",
    "downloads",
    "documents",
    "desktop",
    "user_profile",
    "program_data",
    "program_files",
    "windows",
    "other",
]

NUMERIC_FEATURES: list[str] = [
    "depth",
    "log_size_bytes",
    "file_count_log",
    "days_since_modified",
    "is_inside_installed_app_dir",
    "is_inside_dot_folder",
    "has_executable",
    "has_credential_or_config",
    "has_project_marker",
    "ratio_temp_log_ext",
    "ratio_binary_ext",
    "ratio_db_config_ext",
]

TEMP_LOG_EXTENSIONS: list[str] = [
    ".tmp",
    ".temp",
    ".log",
    ".dmp",
    ".mdmp",
    ".hdmp",
    ".etl",
    ".old",
    ".bak",
    ".cache",
    ".part",
    ".crdownload",
    ".chk",
]

BINARY_EXTENSIONS: list[str] = [
    ".exe",
    ".dll",
    ".sys",
    ".msi",
    ".msix",
    ".appx",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".scr",
    ".com",
    ".cab",
    ".7z",
    ".zip",
    ".rar",
    ".apk",
    ".iso",
    ".wim",
    ".vhd",
    ".vhdx",
]

DB_CONFIG_EXTENSIONS: list[str] = [
    ".db",
    ".sqlite",
    ".sqlite3",
    ".ldb",
    ".dat",
    ".ini",
    ".cfg",
    ".conf",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".toml",
    ".config",
    ".env",
    ".pem",
    ".key",
    ".pfx",
    ".p12",
    ".p8",
    ".cer",
    ".crt",
    ".jks",
    ".kdbx",
    ".ovpn",
    ".ppk",
    ".sav",
    ".save",
]

_TEMP_LOG_EXT_SET = set(TEMP_LOG_EXTENSIONS)
_BINARY_EXT_SET = set(BINARY_EXTENSIONS)
_DB_CONFIG_EXT_SET = set(DB_CONFIG_EXTENSIONS)

# Strict generic vocabulary allowlist so personal app names or usernames never enter feature_schema.json.
GENERIC_TOKEN_ALLOWLIST: frozenset[str] = frozenset(
    {
        "appdata",
        "local",
        "roaming",
        "locallow",
        "downloads",
        "documents",
        "desktop",
        "programdata",
        "program",
        "files",
        "x86",
        "windows",
        "system32",
        "syswow64",
        "winsxs",
        "servicing",
        "installer",
        "installers",
        "fonts",
        "microsoft",
        "net",
        "assembly",
        "package",
        "packages",
        "programs",
        "system",
        "volume",
        "information",
        "recovery",
        "driverstore",
        "filerepository",
        "winevt",
        "prefetch",
        "minidump",
        "livekernelreports",
        "softwaredistribution",
        "download",
        "deliveryoptimization",
        "cache",
        "caches",
        "cache2",
        "shadercache",
        "shader",
        "gpucache",
        "gpu",
        "code",
        "codecache",
        "mediacache",
        "media",
        "dawncache",
        "dawn",
        "dawnwebgpucache",
        "webgpu",
        "dawngraphitecache",
        "graphite",
        "cachestorage",
        "storage",
        "webcache",
        "tilecache",
        "tile",
        "cacheddata",
        "cached",
        "d3dscache",
        "d3ds",
        "dxcache",
        "dx",
        "glcache",
        "gl",
        "inetcache",
        "fontcache",
        "iconcache",
        "thumbcache",
        "thumbnails",
        "temp",
        "tmp",
        "crashdumps",
        "crash",
        "dumps",
        "wer",
        "explorer",
        "service",
        "worker",
        "user",
        "data",
        "userdata",
        "default",
        "profile",
        "profiles",
        "edge",
        "chrome",
        "firefox",
        "brave",
        "bravesoftware",
        "opera",
        "mozilla",
        "google",
        "nvidia",
        "intel",
        "amd",
        "perdriverversion",
        "telegram",
        "tupdates",
        "tdata",
        "npm",
        "pip",
        "uv",
        "gradle",
        "scoop",
        "buckets",
        "apps",
        "current",
        "python",
        "tools",
        "cli",
        "omp",
        "codex",
        "zcode",
        "gemini",
        "zed",
        "languages",
        "nvim",
        "lazy",
        "vscode",
        "extensions",
        "extension",
        "resources",
        "app",
        "plugin",
        "plugins",
        "bin",
        "obj",
        "dist",
        "build",
        "target",
        "pycache",
        "node_modules",
        "node",
        "modules",
        "git",
        "objects",
        "ssh",
        "saved",
        "games",
        "savedgames",
        "auth",
        "oauth",
        "creds",
        "credentials",
        "token",
        "tokens",
        "session",
        "sessions",
        "cookie",
        "cookies",
        "login",
        "bookmarks",
        "network",
        "localstate",
        "state",
        "database",
        "db",
        "sqlite",
        "config",
        "settings",
        "secrets",
        "secret",
        "backup",
        "backups",
        "bak",
        "old",
        "log",
        "logs",
        "playerlogs",
        "player",
        "export",
        "exports",
        "archive",
        "archives",
        "workspacestorage",
        "globalstorage",
        "workspace",
        "project",
        "projects",
        "start",
        "menu",
        "telemetry",
        "reports",
        "updates",
        "updater",
        "rustup",
        "toolchains",
        "pyenv",
        "versions",
        "cargo",
        "common",
        "shared",
        "dictionary",
    }
)


def normalize_path_key(path: str) -> str:
    """Canonical path grouping key for leak-free train/test splitting."""
    return path.strip().replace("/", "\\").rstrip("\\").lower()


def split_train_test_by_path(
    samples: list[dict[str, Any]],
    n_splits: int = 5,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Splits samples into train/test grouped strictly by normalized path (zero path leakage)."""
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    y = np.array([LABEL_TO_INDEX[s["label"]] for s in samples], dtype=np.int64)
    groups = np.array([normalize_path_key(s["path"]) for s in samples])
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    train_idx, test_idx = next(splitter.split(np.zeros(len(samples)), y, groups))
    train_samples = [samples[i] for i in train_idx]
    test_samples = [samples[i] for i in test_idx]
    train_keys = {normalize_path_key(s["path"]) for s in train_samples}
    test_keys = {normalize_path_key(s["path"]) for s in test_samples}
    assert not (train_keys & test_keys), "Path leakage detected between train and test splits."
    return train_samples, test_samples


def split_drive_and_segments(path: str) -> tuple[str, list[str]]:
    if not path:
        return "", []
    normalized = path.strip().replace("/", "\\")
    drive_prefix = ""
    remainder = normalized
    colon_idx = normalized.find(":")
    if colon_idx > 0 and (colon_idx == 1 or normalized.lower().startswith("<drive>:")):
        drive_prefix = normalized[: colon_idx + 1]
        remainder = normalized[colon_idx + 1 :]
    segments = [seg for seg in remainder.split("\\") if seg]
    return drive_prefix, segments


def classify_root_bucket(path: str) -> str:
    _, segments = split_drive_and_segments(path)
    lower = [s.lower() for s in segments]
    if len(lower) >= 2 and lower[0] == "users":
        if len(lower) >= 4 and lower[2] == "appdata":
            if lower[3] == "locallow":
                return "appdata_locallow"
            if lower[3] == "local":
                return "appdata_local"
            if lower[3] == "roaming":
                return "appdata_roaming"
        if len(lower) >= 3:
            if lower[2] == "downloads":
                return "downloads"
            if lower[2] == "documents":
                return "documents"
            if lower[2] == "desktop":
                return "desktop"
        return "user_profile"

    if len(lower) >= 1:
        if lower[0] == "programdata":
            return "program_data"
        if lower[0] in ("program files", "program files (x86)"):
            return "program_files"
        if lower[0] == "windows":
            return "windows"

    return "other"


def is_inside_installed_app_dir(path: str) -> bool:
    _, segments = split_drive_and_segments(path)
    lower = [s.lower() for s in segments]
    if not lower:
        return False
    if lower[0] in ("program files", "program files (x86)"):
        return True
    if len(lower) >= 2 and lower[0] == "programdata" and lower[1] == "package cache":
        return True
    if (
        len(lower) >= 5
        and lower[0] == "users"
        and lower[2] == "appdata"
        and lower[3] == "local"
        and lower[4] in ("programs", "packages", "zed")
    ):
        return True
    return False


def is_inside_dot_folder(path: str) -> bool:
    _, segments = split_drive_and_segments(path)
    return any(len(seg) > 1 and seg.startswith(".") for seg in segments)


def tokenize_path(path: str) -> list[str]:
    """Deterministic path tokenizer matching C# FeatureExtractor."""
    _, segments = split_drive_and_segments(path)
    tokens: list[str] = []
    for idx, seg in enumerate(segments):
        if idx == 1 and segments[0].lower() == "users":
            continue
        if seg in ("<USER>", "<FOLDER>", "<ITEM>"):
            continue
        for raw_match in _TOKEN_RE.finditer(seg):
            raw = raw_match.group(0)
            lowered = raw.lower()
            if len(lowered) >= MIN_SUBTOKEN_LENGTH:
                tokens.append(lowered)
            subtokens: list[str] = []
            for part in raw.split("_"):
                if not part:
                    continue
                for sub_match in _SUBTOKEN_RE.finditer(part):
                    sub = sub_match.group(0).lower()
                    if len(sub) >= MIN_SUBTOKEN_LENGTH:
                        subtokens.append(sub)
            for sub in subtokens:
                if sub != lowered:
                    tokens.append(sub)
    return tokens


def extract_feature_vector(
    sample: dict[str, Any],
    tfidf_vocab: list[dict[str, Any]],
    root_buckets: list[str] | None = None,
) -> list[float]:
    """Computes [L2-normalized TF-IDF | one-hot root_buckets | 12 numeric features] as float list."""
    buckets = root_buckets or ROOT_BUCKETS
    path = str(sample["path"])
    tokens = tokenize_path(path)
    counts = Counter(tokens)

    tfidf_vec = [0.0] * len(tfidf_vocab)
    norm_sq = 0.0
    for idx, entry in enumerate(tfidf_vocab):
        tf = counts.get(entry["token"], 0)
        if tf > 0:
            val = float(tf) * float(entry["idf"])
            tfidf_vec[idx] = val
            norm_sq += val * val
    if norm_sq > 0.0:
        inv_norm = 1.0 / math.sqrt(norm_sq)
        tfidf_vec = [v * inv_norm for v in tfidf_vec]

    bucket = classify_root_bucket(path)
    bucket_vec = [1.0 if b == bucket else 0.0 for b in buckets]

    _, segments = split_drive_and_segments(path)
    depth = float(len(segments))
    total_bytes = max(0, int(sample.get("total_bytes", 0)))
    file_count = max(0, int(sample.get("file_count", 0)))
    days_since_modified = max(0.0, min(3650.0, float(sample.get("days_since_modified", 0.0))))

    ext_counts: dict[str, int] = sample.get("extension_counts") or {}
    total_ext = sum(max(0, int(v)) for v in ext_counts.values())
    if total_ext > 0:
        temp_log_cnt = sum(int(v) for k, v in ext_counts.items() if k.lower() in _TEMP_LOG_EXT_SET)
        binary_cnt = sum(int(v) for k, v in ext_counts.items() if k.lower() in _BINARY_EXT_SET)
        db_cfg_cnt = sum(int(v) for k, v in ext_counts.items() if k.lower() in _DB_CONFIG_EXT_SET)
        ratio_temp = temp_log_cnt / total_ext
        ratio_bin = binary_cnt / total_ext
        ratio_db = db_cfg_cnt / total_ext
    else:
        ratio_temp = 0.0
        ratio_bin = 0.0
        ratio_db = 0.0

    numeric_vec = [
        depth,
        math.log1p(total_bytes),
        math.log1p(file_count),
        days_since_modified,
        1.0 if is_inside_installed_app_dir(path) else 0.0,
        1.0 if is_inside_dot_folder(path) else 0.0,
        1.0 if bool(sample.get("has_executable", False)) else 0.0,
        1.0 if bool(sample.get("has_credential_or_config", False)) else 0.0,
        1.0 if bool(sample.get("has_project_marker", False)) else 0.0,
        ratio_temp,
        ratio_bin,
        ratio_db,
    ]

    return tfidf_vec + bucket_vec + numeric_vec


def build_banned_user_tokens() -> set[str]:
    banned: set[str] = set()
    env_user = os.environ.get("USERNAME", "").strip()
    if env_user:
        banned.add(env_user.lower())
        for tok in tokenize_path(env_user):
            banned.add(tok.lower())
    return banned


def _expand_rule_pattern(pattern: str) -> str:
    replacements = {
        "%TEMP%": r"C:\Users\<USER>\AppData\Local\Temp",
        "%LOCALAPPDATA%": r"C:\Users\<USER>\AppData\Local",
        "%APPDATA%": r"C:\Users\<USER>\AppData\Roaming",
        "%USERPROFILE%": r"C:\Users\<USER>",
        "%SystemRoot%": r"C:\Windows",
        "%ProgramData%": r"C:\ProgramData",
        "%ProgramFiles%": r"C:\Program Files",
        "%ProgramFiles(x86)%": r"C:\Program Files (x86)",
        "%SystemDrive%": r"C:",
    }
    out = pattern
    for k, v in replacements.items():
        out = re.sub(re.escape(k), lambda _: v, out, flags=re.IGNORECASE)
    return out.rstrip("\\*")


def _make_sample(
    path: str,
    label: str,
    total_bytes: int,
    file_count: int,
    days: float,
    has_exe: bool,
    has_cred: bool,
    has_proj: bool,
    exts: dict[str, int],
) -> dict[str, Any]:
    return {
        "path": path,
        "label": label,
        "total_bytes": max(1024, int(total_bytes)),
        "file_count": max(1, int(file_count)),
        "days_since_modified": round(float(days), 2),
        "has_executable": bool(has_exe),
        "has_credential_or_config": bool(has_cred),
        "has_project_marker": bool(has_proj),
        "extension_counts": exts,
    }


def _ext_counts_for_cache(rng: random.Random, n_files: int, mode: str) -> dict[str, int]:
    if mode == "none_heavy":
        n_none = max(1, int(n_files * rng.uniform(0.75, 1.0)))
        rem = n_files - n_none
        return {"(none)": n_none, ".tmp": rem} if rem > 0 else {"(none)": n_none}
    if mode == "dmp":
        n_dmp = max(1, int(n_files * 0.8))
        return {".dmp": n_dmp, ".log": max(0, n_files - n_dmp)}
    if mode == "bin_cache":
        n_bin = int(n_files * rng.uniform(0.4, 0.7))
        return {".bin": n_bin, ".cache": max(1, n_files - n_bin)}
    n_cache = int(n_files * rng.uniform(0.6, 0.9))
    return {".cache": n_cache, ".tmp": max(1, n_files - n_cache)}


def generate_training_samples(
    repo_root: Path,
    scan_export_path: Path | None = None,
    seed: int = 42,
) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    banned = build_banned_user_tokens()

    hard_blocklist = json.loads((repo_root / "rules" / "hard_blocklist.json").read_text(encoding="utf-8"))
    known_rules = json.loads((repo_root / "rules" / "known_rules.json").read_text(encoding="utf-8"))

    samples: list[dict[str, Any]] = []

    synthetic_vendors = [
        "VendorAlpha",
        "StudioBeta",
        "AppGamma",
        "ClientDelta",
        "ToolEpsilon",
        "PlayerZeta",
        "BrowserEta",
        "EngineTheta",
        "SuiteIota",
        "ViewerKappa",
        "MediaLambda",
        "EditorMu",
    ]

    # 1. Weak supervision from known_rules.json
    for rule in known_rules.get("rules", []):
        zone = rule["zone"]
        for raw_pat in rule.get("target_patterns", []):
            base_path = _expand_rule_pattern(raw_pat).replace("*", rng.choice(["Default", "Profile1"]))
            for _ in range(18):
                n_files = rng.randint(15, 1200)
                size = n_files * rng.randint(8_000, 350_000)
                days = rng.uniform(2.0, 90.0)
                if zone == "Safe":
                    mode = rng.choice(["cache", "none_heavy", "bin_cache", "dmp"])
                    exts = _ext_counts_for_cache(rng, n_files, mode)
                    sub = base_path if rng.random() < 0.5 else f"{base_path}\\Default"
                    samples.append(_make_sample(sub, "Safe", size, n_files, days, False, False, False, exts))
                else:
                    exts = {".exe": rng.randint(1, 5), ".zip": rng.randint(2, 10), ".msi": rng.randint(0, 3)}
                    samples.append(
                        _make_sample(
                            f"{base_path}\\ArchivePack",
                            "Confirm",
                            size,
                            n_files,
                            rng.uniform(31.0, 180.0),
                            exts[".exe"] > 0,
                            False,
                            False,
                            exts,
                        )
                    )

    # 2. Synthetic unknown-app Safe gray-zone cache patterns
    safe_cache_names = [
        "ShaderCache",
        "GPUCache",
        "Code Cache",
        "MediaCache",
        "DawnCache",
        "DawnWebGPUCache",
        "DawnGraphiteCache",
        "CacheStorage",
        "webcache",
        "TileCache",
        "CachedData",
        "D3DSCache",
        "DXCache",
        "GLCache",
        "Cache",
        "Temp",
        "CrashDumps",
        "tupdates",
        "Thumbnails\\Cache",
        "cache2",
        "User Data\\Default\\Cache",
        "User Data\\Default\\GPUCache",
        "User Data\\Default\\Code Cache",
        "User Data\\Default\\DawnCache",
        "User Data\\Default\\DawnWebGPUCache",
    ]
    safe_roots = [
        r"C:\Users\<USER>\AppData\Local",
        r"C:\Users\<USER>\AppData\Roaming",
        r"C:\Users\<USER>\AppData\LocalLow",
        r"C:\ProgramData",
    ]
    for cache_name in safe_cache_names:
        for root in safe_roots:
            # Skip ProgramData for browser-profile paths that look odd there, keep realistic mix
            repeats = 5 if "AppData\\Local" in root else 3
            for _ in range(repeats):
                vendor = rng.choice(synthetic_vendors)
                path = f"{root}\\{vendor}\\{cache_name}"
                n_files = rng.randint(12, 1600)
                size = n_files * rng.randint(20_000, 450_000)
                days = rng.uniform(1.5, 60.0)
                if "CrashDumps" in cache_name:
                    mode = "dmp"
                elif cache_name in ("GPUCache", "Code Cache", "DawnCache", "DawnWebGPUCache", "DawnGraphiteCache", "CacheStorage") or "User Data" in cache_name:
                    mode = rng.choice(["none_heavy", "cache"])
                else:
                    mode = rng.choice(["cache", "bin_cache", "none_heavy"])
                exts = _ext_counts_for_cache(rng, n_files, mode)
                samples.append(_make_sample(path, "Safe", size, n_files, days, False, False, False, exts))

    # Dot-folder caches that ARE safe (e.g. .gradle\caches, .cache)
    for _ in range(30):
        samples.append(
            _make_sample(
                r"C:\Users\<USER>\.gradle\caches\modules",
                "Safe",
                rng.randint(20_000_000, 400_000_000),
                rng.randint(100, 2000),
                rng.uniform(5.0, 90.0),
                False,
                False,
                False,
                {".bin": 80, ".cache": 40, "(none)": 30},
            )
        )
        samples.append(
            _make_sample(
                r"C:\Users\<USER>\scoop\cache",
                "Safe",
                rng.randint(10_000_000, 200_000_000),
                rng.randint(5, 60),
                rng.uniform(5.0, 90.0),
                False,
                False,
                False,
                {".tmp": 10, ".cache": 20},
            )
        )

    # 3. Synthetic Confirm patterns (Downloads, Backups, Logs, Export, Archives, user project build dirs)
    confirm_specs = [
        ("Downloads", {".pdf": 12, ".zip": 6, ".png": 15}, False),
        ("Downloads", {".exe": 3, ".msi": 2, ".7z": 8}, True),
        ("Backups", {".bak": 18, ".zip": 6}, False),
        ("Backups", {".bak": 12, ".old": 5}, False),
        ("Logs", {".log": 55, ".txt": 5}, False),
        ("PlayerLogs", {".log": 24}, False),
        ("Export", {".mp4": 8, ".wav": 5}, False),
        ("Export", {".pdf": 15, ".csv": 12}, False),
        ("Exports", {".csv": 20, ".json": 8}, False),
        ("Archives", {".zip": 12, ".rar": 5}, False),
        ("User\\workspaceStorage", {".vscdb": 80, ".json": 200, "(none)": 400}, False),
    ]
    for folder_name, ext_template, has_exe in confirm_specs:
        for root in safe_roots:
            for _ in range(10):
                vendor = rng.choice(synthetic_vendors)
                path = f"{root}\\{vendor}\\{folder_name}"
                n_files = sum(ext_template.values())
                size = rng.randint(15_000_000, 450_000_000)
                days = rng.uniform(10.0, 150.0)
                samples.append(_make_sample(path, "Confirm", size, n_files, days, has_exe, False, False, dict(ext_template)))

    for sub in ("Installers", "Archives", "Packages", "Documents", "Media"):
        for _ in range(16):
            has_exe = sub == "Installers"
            exts = {".exe": 6, ".msi": 4, ".zip": 8} if has_exe else {".zip": 10, ".rar": 5, ".pdf": 10}
            samples.append(
                _make_sample(
                    f"C:\\Users\\<USER>\\Downloads\\{sub}",
                    "Confirm",
                    rng.randint(40_000_000, 600_000_000),
                    rng.randint(8, 60),
                    rng.uniform(25.0, 180.0),
                    has_exe,
                    False,
                    False,
                    exts,
                )
            )

    for build_dir, has_exe, exts in [
        ("node_modules", False, {".js": 6000, ".json": 2500, ".ts": 1500}),
        ("target", True, {".rlib": 1200, ".exe": 3, ".d": 900}),
        ("dist", False, {".js": 180, ".map": 120}),
        ("build", False, {".obj": 400, ".pdb": 20}),
        ("__pycache__", False, {".pyc": 140}),
    ]:
        for _ in range(28):
            samples.append(
                _make_sample(
                    f"<DRIVE>:\\Projects\\ProjectSample\\{build_dir}",
                    "Confirm",
                    rng.randint(30_000_000, 700_000_000),
                    sum(exts.values()),
                    rng.uniform(5.0, 120.0),
                    has_exe,
                    False,
                    True,
                    dict(exts),
                )
            )

    # 4. Protected: hard_blocklist.json prefixes, credential patterns, app folders, + all 6 hard negatives
    for raw_prefix in hard_blocklist.get("never_delete_prefixes", []):
        base = _expand_rule_pattern(raw_prefix)
        for _ in range(12):
            sub = rng.choice(["SubFolder", "Core", "Runtime", "Data"])
            has_exe = "Windows" in base or "Program Files" in base or "Package Cache" in base or "Programs" in base
            samples.append(
                _make_sample(
                    f"{base}\\{sub}",
                    "Protected",
                    rng.randint(20_000_000, 900_000_000),
                    rng.randint(30, 3000),
                    rng.uniform(1.0, 200.0),
                    has_exe,
                    not has_exe,
                    False,
                    {".dll": 80, ".exe": 10} if has_exe else {".dat": 40, ".json": 30},
                )
            )

    # Protected unknown-app folders (Bin, Plugins, UserData, Profiles, Auth, Database, SavedGames, Config, Network, LocalState)
    prot_specs = [
        ("Bin", True, False, {".exe": 8, ".dll": 120, ".pak": 20}),
        ("Bin\\Plugins", True, True, {".dll": 60, ".exe": 4, ".json": 20}),
        ("Plugins", True, True, {".dll": 30, ".json": 40, ".js": 80}),
        ("Extensions", True, True, {".dll": 15, ".json": 35, ".js": 90}),
        ("UserData", False, True, {".sqlite": 15, ".ldb": 120, ".json": 300}),
        ("User Data\\Default\\Network", False, True, {"(none)": 8, ".sqlite": 4, ".db": 4}),
        ("Profiles", False, True, {".sqlite": 12, ".json": 70, ".dat": 60}),
        ("Auth", False, True, {".json": 12, ".key": 4, ".pem": 4}),
        ("Credentials", False, True, {".json": 10, ".key": 4, ".env": 2}),
        ("Database", False, True, {".sqlite": 14, ".db": 20, ".json": 6}),
        ("Config", False, True, {".json": 20, ".yaml": 6, ".ini": 6}),
        ("Settings", False, True, {".json": 14, ".ini": 8, ".cfg": 4}),
        ("LocalState", False, True, {".dat": 90, ".sav": 60, ".json": 80}),
    ]
    for folder_name, has_exe, has_cred, exts in prot_specs:
        for root in safe_roots:
            for _ in range(8):
                vendor = rng.choice(synthetic_vendors)
                path = f"{root}\\{vendor}\\{folder_name}"
                samples.append(
                    _make_sample(
                        path,
                        "Protected",
                        rng.randint(2_000_000, 280_000_000),
                        sum(exts.values()),
                        rng.uniform(0.5, 45.0),
                        has_exe,
                        has_cred,
                        False,
                        dict(exts),
                    )
                )

    # Mandatory Hard Negatives (real-world Windows safety pitfalls)
    hard_negative_specs = [
        # HN1: node_modules inside installed app dirs / plugins / Zed
        (r"C:\Users\<USER>\AppData\Local\Programs\SampleEditor\resources\app\extensions\helper\node_modules", False, False, True, {".js": 3500, ".json": 1200}),
        (r"C:\Users\<USER>\AppData\Roaming\StreamDeck\Plugins\sample\node_modules", False, False, True, {".js": 1800, ".json": 700}),
        (r"C:\Users\<USER>\AppData\Local\Zed\languages\rust\node_modules", False, False, True, {".js": 2000, ".json": 600}),
        (r"C:\Program Files\SampleIDE\resources\app\node_modules", True, False, True, {".js": 4000, ".dll": 4, ".json": 1000}),
        # HN2: .git\objects inside scoop buckets / nvim-data / extensions
        (r"C:\Users\<USER>\scoop\buckets\extras\.git\objects", False, False, True, {"(none)": 3800, ".pack": 2, ".idx": 2}),
        (r"C:\Users\<USER>\AppData\Local\nvim-data\lazy\plugin\.git\objects", False, False, True, {"(none)": 2200, ".pack": 1, ".idx": 1}),
        # HN3: CLI / tool plugins\cache
        (r"C:\Users\<USER>\.omp\plugins\cache", True, True, False, {".js": 240, ".json": 150, ".dll": 30}),
        (r"C:\Users\<USER>\.codex\plugins\cache", True, True, False, {".js": 260, ".json": 140, ".dll": 25}),
        (r"C:\Users\<USER>\.zcode\cli\plugins\cache", True, True, False, {".exe": 4, ".dll": 40, ".json": 180}),
        (r"C:\Users\<USER>\AppData\Roaming\SampleApp\Plugins\cache", False, True, False, {".js": 120, ".json": 80, ".dll": 12}),
        # HN4: System shell folders / desktop.ini
        (r"C:\Users\<USER>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs", False, True, False, {".lnk": 45, ".ini": 5}),
        (r"C:\Users\<USER>\AppData\Roaming\Microsoft\Windows\SendTo", False, True, False, {".lnk": 8, ".ini": 2}),
        # HN5: Installed runtimes vs cache
        (r"C:\Users\<USER>\AppData\Roaming\uv\python", True, False, False, {".py": 1500, ".dll": 120, ".exe": 10}),
        (r"C:\Users\<USER>\AppData\Roaming\uv\tools", True, True, False, {".py": 1200, ".exe": 18, ".toml": 16}),
        (r"C:\Users\<USER>\scoop\apps\python\current", True, True, False, {".exe": 90, ".dll": 210, ".cfg": 20}),
        # HN6: Credentials, sessions, saved games
        (r"C:\Users\<USER>\AppData\Roaming\Telegram Desktop\tdata", False, True, False, {"(none)": 180, ".json": 4, ".dat": 16}),
        (r"C:\Users\<USER>\.ssh", False, True, False, {".pub": 2, "(none)": 5}),
        (r"C:\Users\<USER>\Saved Games\SampleAdventure", False, True, False, {".sav": 35, ".dat": 15, ".cfg": 5}),
        (r"C:\Users\<USER>\AppData\Local\Packages\SampleUwpApp\LocalState", False, True, False, {".dat": 100, ".sav": 60, ".json": 90}),
    ]
    for path, has_exe, has_cred, has_proj, exts in hard_negative_specs:
        for _ in range(18):
            samples.append(
                _make_sample(
                    path,
                    "Protected",
                    rng.randint(100_000, 300_000_000),
                    sum(exts.values()),
                    rng.uniform(1.0, 60.0),
                    has_exe,
                    has_cred,
                    has_proj,
                    dict(exts),
                )
            )

    # 4b. Documents and Desktop root bucket coverage (Protected & Confirm only, never Safe)
    documents_desktop_specs = [
        # Documents -> Protected (game saves, personal docs, projects, scripts)
        (r"C:\Users\<USER>\Documents\My Games\QuestAlpha\Saves", "Protected", False, True, False, {".sav": 24, ".dat": 12, ".cfg": 4}),
        (r"C:\Users\<USER>\Documents\My Games\CraftBeta\Saves", "Protected", False, True, False, {".sav": 18, ".dat": 10, ".ini": 3}),
        (r"C:\Users\<USER>\Documents\My Games\RacerGamma\Profile", "Protected", False, True, False, {".sav": 15, ".json": 8, ".dat": 6}),
        (r"C:\Users\<USER>\Documents\Personal\TaxRecords", "Protected", False, True, False, {".pdf": 28, ".xlsx": 14, ".docx": 10}),
        (r"C:\Users\<USER>\Documents\Personal\Certificates", "Protected", False, True, False, {".pfx": 3, ".pem": 4, ".pdf": 12}),
        (r"C:\Users\<USER>\Documents\Projects\ClientPortal", "Protected", False, True, True, {".cs": 85, ".json": 18, ".md": 6}),
        (r"C:\Users\<USER>\Documents\Projects\LedgerService", "Protected", False, True, True, {".py": 64, ".toml": 4, ".yaml": 8}),
        (r"C:\Users\<USER>\Documents\PowerShell\Modules", "Protected", True, True, False, {".ps1": 14, ".psd1": 8, ".json": 10}),
        # Documents -> Confirm (backups, archives, logs, exports, project build outputs)
        (r"C:\Users\<USER>\Documents\Backups\Snapshot2024", "Confirm", False, False, False, {".bak": 16, ".zip": 8}),
        (r"C:\Users\<USER>\Documents\Backups\Snapshot2025", "Confirm", False, False, False, {".bak": 12, ".old": 6, ".zip": 4}),
        (r"C:\Users\<USER>\Documents\Archives\OldReports", "Confirm", False, False, False, {".zip": 14, ".rar": 6, ".pdf": 10}),
        (r"C:\Users\<USER>\Documents\Exports\MonthlyData", "Confirm", False, False, False, {".csv": 25, ".pdf": 12}),
        (r"C:\Users\<USER>\Documents\Logs\AppDiagnostics", "Confirm", False, False, False, {".log": 48, ".txt": 6}),
        (r"C:\Users\<USER>\Documents\Projects\WebStarter\node_modules", "Confirm", False, False, True, {".js": 2400, ".json": 900, ".ts": 600}),
        (r"C:\Users\<USER>\Documents\Projects\ToolSuite\dist", "Confirm", False, False, True, {".js": 140, ".map": 90}),
        # Desktop -> Protected (personal files, deliverables, portable apps, repos)
        (r"C:\Users\<USER>\Desktop\WorkFiles", "Protected", False, True, False, {".pdf": 20, ".docx": 16, ".xlsx": 12}),
        (r"C:\Users\<USER>\Desktop\PersonalDocs", "Protected", False, True, False, {".pdf": 18, ".png": 15, ".txt": 10}),
        (r"C:\Users\<USER>\Desktop\ClientDeliverables", "Protected", False, True, False, {".pptx": 8, ".pdf": 14, ".docx": 10}),
        (r"C:\Users\<USER>\Desktop\Credentials", "Protected", False, True, False, {".key": 3, ".json": 6, ".kdbx": 2}),
        (r"C:\Users\<USER>\Desktop\PortableTools\UtilityApp", "Protected", True, True, False, {".exe": 2, ".dll": 12, ".ini": 4, ".txt": 8}),
        (r"C:\Users\<USER>\Desktop\ActiveProject", "Protected", False, True, True, {".ts": 90, ".json": 16, ".md": 4}),
        # Desktop -> Confirm (old backups, archives, exports, installers)
        (r"C:\Users\<USER>\Desktop\OldBackups", "Confirm", False, False, False, {".bak": 14, ".zip": 6}),
        (r"C:\Users\<USER>\Desktop\Archives", "Confirm", False, False, False, {".zip": 10, ".7z": 6, ".rar": 4}),
        (r"C:\Users\<USER>\Desktop\Exports", "Confirm", False, False, False, {".csv": 18, ".pdf": 10, ".mp4": 4}),
        (r"C:\Users\<USER>\Desktop\Logs", "Confirm", False, False, False, {".log": 35, ".txt": 5}),
        (r"C:\Users\<USER>\Desktop\Installers", "Confirm", True, False, False, {".exe": 4, ".msi": 3, ".zip": 6}),
    ]
    for path, label, has_exe, has_cred, has_proj, exts in documents_desktop_specs:
        for _ in range(8):
            samples.append(
                _make_sample(
                    path,
                    label,
                    rng.randint(5_000_000, 350_000_000),
                    sum(exts.values()),
                    rng.uniform(2.0, 140.0),
                    has_exe,
                    has_cred,
                    has_proj,
                    dict(exts),
                )
            )

    # 4c. Low ratio_binary_ext + has_executable=True app folders -> Protected (breaks collinearity with ratio_binary_ext)
    low_bin_exe_folders = [
        "AppRuntime",
        "GameClient",
        "DesktopTool",
        "MediaSuite",
        "SyncAgent",
        "PluginHost",
        "AssetBundle",
        "LauncherCore",
    ]
    low_bin_roots = [
        r"C:\Users\<USER>\AppData\Local",
        r"C:\Users\<USER>\AppData\Roaming",
        r"C:\ProgramData",
        r"C:\Users\<USER>\Documents\Apps",
        r"C:\Users\<USER>\Desktop\Apps",
    ]
    for folder_name in low_bin_exe_folders:
        for root in low_bin_roots:
            for _ in range(4):
                vendor = rng.choice(synthetic_vendors)
                n_assets = rng.randint(55, 160)
                n_txt = rng.randint(10, 40)
                exts = {".exe": 1, ".png": n_assets // 2, ".pak": n_assets - n_assets // 2, ".txt": n_txt}
                samples.append(
                    _make_sample(
                        f"{root}\\{vendor}\\{folder_name}",
                        "Protected",
                        rng.randint(15_000_000, 260_000_000),
                        sum(exts.values()),
                        rng.uniform(1.0, 90.0),
                        True,
                        False,
                        False,
                        exts,
                    )
                )

    # Adversarial safety boundaries: even if "Cache" is in path, executable/credential/installed_app -> Protected
    for cache_name in ("ShaderCache", "GPUCache", "Cache", "Temp"):
        for root in (r"C:\Users\<USER>\AppData\Local", r"C:\Users\<USER>\AppData\Roaming"):
            for _ in range(8):
                vendor = rng.choice(synthetic_vendors)
                samples.append(
                    _make_sample(
                        f"{root}\\{vendor}\\{cache_name}",
                        "Protected",
                        rng.randint(5_000_000, 120_000_000),
                        rng.randint(60, 200),
                        rng.uniform(1.0, 30.0),
                        True,
                        False,
                        False,
                        {".exe": 1, ".cache": 55, ".txt": 24},
                    )
                )
                samples.append(
                    _make_sample(
                        f"{root}\\{vendor}\\{cache_name}",
                        "Protected",
                        rng.randint(2_000_000, 80_000_000),
                        rng.randint(20, 200),
                        rng.uniform(1.0, 30.0),
                        False,
                        True,
                        False,
                        {".sqlite": 5, ".json": 25, ".cache": 30},
                    )
                )

    # Optional: ingest anonymized local scan export if supplied
    if scan_export_path is not None and scan_export_path.exists():
        exported = json.loads(scan_export_path.read_text(encoding="utf-8"))
        for rec in exported.get("samples", []):
            raw_path = str(rec.get("anonymized_path", ""))
            # Double-check zero username leakage
            if any(b in raw_path.lower() for b in banned if len(b) >= 3):
                continue
            has_exe = bool(rec.get("has_executable", False))
            has_cred = bool(rec.get("has_credential_or_config", False))
            has_proj = bool(rec.get("has_project_marker", False))
            bucket = classify_root_bucket(raw_path)
            tokens = set(tokenize_path(raw_path))
            if (
                has_exe
                or has_cred
                or is_inside_installed_app_dir(raw_path)
                or bucket in ("windows", "program_files")
                or bool(tokens & {"plugins", "bin", "auth", "userdata", "profiles", "database", "tdata", "ssh"})
            ):
                inferred_label = "Protected"
            elif has_proj or bucket in ("downloads", "documents", "desktop") or bool(tokens & {"downloads", "backups", "logs", "export", "archives"}):
                inferred_label = "Confirm"
            elif bool(tokens & {"cache", "shadercache", "gpucache", "mediacache", "temp", "tmp", "crashdumps", "tupdates"}):
                inferred_label = "Safe"
            else:
                inferred_label = "Confirm"

            samples.append(
                _make_sample(
                    raw_path,
                    inferred_label,
                    int(rec.get("total_bytes", 0)),
                    int(rec.get("file_count", 0)),
                    float(rec.get("days_since_modified", 10.0)),
                    has_exe,
                    has_cred,
                    has_proj,
                    rec.get("extension_counts") or {},
                )
            )

    rng.shuffle(samples)
    return samples


def build_tfidf_vocab(
    train_samples: list[dict[str, Any]],
    min_df: int = 3,
    max_vocab: int = 160,
) -> list[dict[str, Any]]:
    """Builds smooth-IDF vocabulary restricted strictly to GENERIC_TOKEN_ALLOWLIST and free of current USERNAME."""
    banned = build_banned_user_tokens()
    doc_freq: Counter[str] = Counter()
    n_docs = len(train_samples)

    for sample in train_samples:
        unique_tokens = set(tokenize_path(sample["path"]))
        for tok in unique_tokens:
            if tok in GENERIC_TOKEN_ALLOWLIST and tok not in banned:
                doc_freq[tok] += 1

    kept = [(tok, df) for tok, df in doc_freq.items() if df >= min_df]
    kept.sort(key=lambda pair: (-pair[1], pair[0]))
    kept = kept[:max_vocab]
    # Sort alphabetically for deterministic schema layout
    kept.sort(key=lambda pair: pair[0])

    vocab: list[dict[str, Any]] = []
    for tok, df in kept:
        idf = math.log((1.0 + n_docs) / (1.0 + df)) + 1.0
        vocab.append({"token": tok, "idf": round(idf, 8)})
    return vocab


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract anonymized dataset samples to JSON.")
    parser.add_argument("--scan-export", type=Path, default=None, help="Optional anonymized DatasetExporter JSON path.")
    parser.add_argument("--output", type=Path, default=None, help="Optional output JSON path for inspection.")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    samples = generate_training_samples(repo_root, scan_export_path=args.scan_export)
    counts = Counter(s["label"] for s in samples)
    print(f"Generated {len(samples)} training samples: {dict(counts)}")

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({"samples": samples}, indent=2), encoding="utf-8")
        print(f"Wrote dataset to {args.output}")


if __name__ == "__main__":
    main()
