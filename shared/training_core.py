"""Shared anti-leakage columnar Parquet loader, sample weighting, validation calibration, and evidence exporter for all models."""

from collections import Counter
import gc
import json
import math
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

from shared.config import (
    DROP_COLUMNS,
    EXCLUDED_HARDWARE_FEATURES,
    INDEX_TO_LABEL,
    LABEL_COLUMN,
    LABEL_TO_INDEX,
    LABELS,
    NORMAL_INDEX,
    SEED,
)
from shared.feature_pipeline import FLOAT32_LIMIT, _clamp_float32, parse_ie_length_sum
from shared.flow_features import FLOW_FEATURE_COLUMNS, compute_flow_features_from_parquet

NORMAL_KEEP_RATIO = 0.30
CAP_PER_CLASS = 200_000
MAX_CATEGORIES = 250
MAX_TOKEN_LEN = 256
PREDICT_CHUNK = 200_000


def get_base_protocol_columns(parquet_path: Path) -> list[str]:
    schema = pq.read_schema(parquet_path)
    excluded = set(DROP_COLUMNS) | {LABEL_COLUMN}
    return [name for name in schema.names if name not in excluded]


def read_labels(parquet_path: Path) -> np.ndarray:
    raw_labels = pq.read_table(parquet_path, columns=[LABEL_COLUMN], use_threads=False)[LABEL_COLUMN].to_pylist()
    return np.fromiter(
        (LABEL_TO_INDEX.get(str(lbl).strip(), NORMAL_INDEX) for lbl in raw_labels),
        dtype=np.int64,
        count=len(raw_labels),
    )


def select_training_rows(
    y_all: np.ndarray,
    rng: np.random.Generator,
    normal_keep_ratio: float = NORMAL_KEEP_RATIO,
    cap_per_class: int = CAP_PER_CLASS,
) -> np.ndarray:
    keep = np.zeros(len(y_all), dtype=bool)
    for cls in np.unique(y_all):
        positions = np.flatnonzero(y_all == cls)
        if cls == NORMAL_INDEX:
            positions = positions[rng.random(len(positions)) < normal_keep_ratio]
        if len(positions) > cap_per_class:
            positions = rng.choice(positions, cap_per_class, replace=False)
        keep[positions] = True
    return np.flatnonzero(keep)


def compute_balanced_sample_weights(y: np.ndarray, power: float = 0.42, max_weight: float = 15.0) -> np.ndarray:
    counts = np.bincount(y, minlength=len(LABELS)).astype(np.float64)
    max_cnt = float(np.max(counts))
    class_weights = np.ones(len(LABELS), dtype=np.float32)
    for cls_id, cnt in enumerate(counts):
        if cnt > 0:
            w = (max_cnt / cnt) ** power
            class_weights[cls_id] = float(min(max(w, 1.0), max_weight))
    return class_weights[y]


def oversample_minority_classes(
    X: np.ndarray,
    y: np.ndarray,
    min_target: int = 20_000,
    seed: int = SEED,
) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    parts = [np.arange(len(y))]
    for cls in np.unique(y):
        positions = np.flatnonzero(y == cls)
        if 0 < len(positions) < min_target:
            extra = rng.choice(positions, min_target - len(positions), replace=True)
            parts.append(extra)
    idx = np.concatenate(parts)
    rng.shuffle(idx)
    return X[idx], y[idx]


def _build_top_category_map(raw_vals: list, col_name: str) -> dict[str, float]:
    counts: Counter[str] = Counter()
    seen_token: dict[str, str | None] = {}
    keep_commas = col_name == "wlan.tag"

    for v in raw_vals:
        if v is None or isinstance(v, (bool, int, float)):
            continue
        if v in seen_token:
            tok = seen_token[v]
            if tok is not None:
                counts[tok] += 1
            continue
        s = str(v).strip()
        if not s or len(s) > MAX_TOKEN_LEN or s.lower() in ("nan", "none", "?", "true", "false"):
            seen_token[v] = None
            continue
        token = s if keep_commas else (s.split(",", 1)[0].strip() if "," in s else s)
        if not token or token.startswith(("0x", "0X")):
            seen_token[v] = None
            continue
        try:
            float(token)
            seen_token[v] = None
        except (ValueError, OverflowError):
            seen_token[v] = token
            counts[token] += 1
    return {tok: float(idx + 1) for idx, (tok, _) in enumerate(counts.most_common(MAX_CATEGORIES))}


def _parse_scalar_token(raw_str: str, col_name: str, cmap: dict) -> float:
    s = raw_str.strip()
    if not s or s.lower() in ("nan", "none", "?"):
        return np.nan
    if col_name == "wlan.tag.length" and "," in s:
        return parse_ie_length_sum(s)
    if col_name == "wlan.tag":
        if s in cmap:
            return cmap[s]
        if "," in s:
            s = s.split(",", 1)[0].strip()
    elif "," in s:
        s = s.split(",", 1)[0].strip()

    if s.startswith(("0x", "0X")):
        try:
            return _clamp_float32(float(int(s, 16)))
        except (ValueError, OverflowError):
            return np.nan
    low = s.lower()
    if low == "true":
        return 1.0
    if low == "false":
        return 0.0
    try:
        return _clamp_float32(float(s))
    except (ValueError, OverflowError):
        if len(s) > MAX_TOKEN_LEN:
            return np.nan
        return cmap.get(s, np.nan)


def _convert_column_values(raw_vals: list, col_name: str, cmap: dict) -> np.ndarray:
    cache: dict[object, float] = {}
    out = np.empty(len(raw_vals), dtype=np.float32)
    for idx, v in enumerate(raw_vals):
        if v is None:
            out[idx] = np.nan
        elif isinstance(v, bool):
            out[idx] = 1.0 if v else 0.0
        elif isinstance(v, (int, float)):
            try:
                out[idx] = _clamp_float32(float(v))
            except OverflowError:
                out[idx] = np.nan
        elif v in cache:
            out[idx] = cache[v]
        else:
            parsed = _parse_scalar_token(str(v), col_name, cmap)
            cache[v] = parsed
            out[idx] = parsed
    return out


def load_train_dataset(parquet_path: Path) -> tuple[np.ndarray, np.ndarray, list[str], np.ndarray, dict]:
    """Load training split with causal flow features computed before subsampling."""
    rng = np.random.default_rng(SEED)
    base_cols = get_base_protocol_columns(parquet_path)
    feature_cols = base_cols + list(FLOW_FEATURE_COLUMNS)

    print("[INFO] Reading training labels and computing full-stream causal flow features...", flush=True)
    t0 = time.time()
    y_all = read_labels(parquet_path)
    keep_indices = select_training_rows(y_all, rng)
    y_train = y_all[keep_indices]
    del y_all

    flow_full = compute_flow_features_from_parquet(parquet_path)
    flow_sampled = flow_full[keep_indices].copy()
    del flow_full
    gc.collect()
    print(f"[INFO] Selected {len(y_train):,} training rows and computed flow features ({time.time() - t0:.1f}s)", flush=True)

    n_rows = len(keep_indices)
    n_base = len(base_cols)
    n_total = len(feature_cols)
    X_train = np.empty((n_rows, n_total), dtype=np.float32)
    col_medians = np.zeros(n_total, dtype=np.float32)
    cat_maps: dict[str, dict[str, float]] = {}

    for i, col_name in enumerate(base_cols):
        if col_name in EXCLUDED_HARDWARE_FEATURES:
            X_train[:, i] = 0.0
            col_medians[i] = 0.0
        else:
            col_vals = pq.read_table(parquet_path, columns=[col_name], use_threads=False)[col_name].to_pylist()
            sampled_vals = [col_vals[idx] for idx in keep_indices]
            del col_vals

            cmap = _build_top_category_map(sampled_vals, col_name)
            arr = _convert_column_values(sampled_vals, col_name, cmap)
            del sampled_vals

            if cmap:
                cat_maps[col_name] = cmap

            finite = np.isfinite(arr)
            med = float(np.median(arr[finite])) if np.any(finite) else 0.0
            col_medians[i] = med
            arr[~finite] = med
            X_train[:, i] = arr

        if (i + 1) % 60 == 0 or (i + 1) == n_base:
            print(f"    -> Train protocol columns: {i + 1}/{n_base}", flush=True)

    for j in range(len(FLOW_FEATURE_COLUMNS)):
        col_idx = n_base + j
        f_col = flow_sampled[:, j]
        med = float(np.median(f_col[np.isfinite(f_col)])) if np.any(np.isfinite(f_col)) else 0.0
        col_medians[col_idx] = med
        X_train[:, col_idx] = f_col

    del flow_sampled
    gc.collect()
    return X_train, y_train, feature_cols, col_medians, cat_maps


def load_eval_dataset(
    parquet_path: Path,
    feature_cols: list[str],
    col_medians: np.ndarray,
    cat_maps: dict,
    split_label: str = "Eval",
) -> tuple[np.ndarray, np.ndarray]:
    """Load full validation or test split with causal flow features."""
    t0 = time.time()
    y_true = read_labels(parquet_path)
    flow_mat = compute_flow_features_from_parquet(parquet_path)

    n_rows = len(y_true)
    n_flow = len(FLOW_FEATURE_COLUMNS)
    n_base = len(feature_cols) - n_flow
    base_cols = feature_cols[:n_base]
    X = np.empty((n_rows, len(feature_cols)), dtype=np.float32)

    for i, col_name in enumerate(base_cols):
        if col_name in EXCLUDED_HARDWARE_FEATURES:
            X[:, i] = 0.0
        else:
            col_vals = pq.read_table(parquet_path, columns=[col_name], use_threads=False)[col_name].to_pylist()
            cmap = cat_maps.get(col_name, {})
            arr = _convert_column_values(col_vals, col_name, cmap)
            del col_vals

            finite = np.isfinite(arr)
            arr[~finite] = col_medians[i]
            X[:, i] = arr

        if (i + 1) % 80 == 0 or (i + 1) == n_base:
            print(f"    -> {split_label} protocol columns: {i + 1}/{n_base}", flush=True)

    X[:, n_base:] = flow_mat
    del flow_mat
    gc.collect()
    print(f"[INFO] Loaded {split_label}: {X.shape} ({time.time() - t0:.1f}s)", flush=True)
    return X, y_true


def predict_proba_chunked(model, X: np.ndarray, chunk_size: int = PREDICT_CHUNK) -> np.ndarray:
    n_rows = len(X)
    probs = np.zeros((n_rows, len(LABELS)), dtype=np.float32)
    classes = np.asarray(getattr(model, "classes_", np.arange(len(LABELS))), dtype=int)
    for start in range(0, n_rows, chunk_size):
        stop = min(start + chunk_size, n_rows)
        probs[start:stop, classes] = np.asarray(model.predict_proba(X[start:stop]), dtype=np.float32)
    return probs


def tune_class_priors_on_val(val_probs: np.ndarray, y_val: np.ndarray) -> list[float]:
    """Coordinate search on validation probabilities to maximize Macro-F1 while preserving overall accuracy."""
    rng = np.random.default_rng(SEED)
    if len(y_val) > 300_000:
        keep_parts = []
        for cls_id in np.unique(y_val):
            pos = np.flatnonzero(y_val == cls_id)
            if len(pos) > 35_000:
                pos = rng.choice(pos, 35_000, replace=False)
            keep_parts.append(pos)
        sub_idx = np.sort(np.concatenate(keep_parts))
        probs_sub = val_probs[sub_idx]
        y_sub = y_val[sub_idx]
    else:
        probs_sub = val_probs
        y_sub = y_val

    priors = np.ones(len(LABELS), dtype=np.float32)
    base_preds = probs_sub.argmax(axis=1)
    best_f1 = float(f1_score(y_sub, base_preds, average="macro", zero_division=0))
    base_normal_recall = float((base_preds[y_sub == NORMAL_INDEX] == NORMAL_INDEX).mean()) if np.any(y_sub == NORMAL_INDEX) else 1.0

    grid = (0.35, 0.50, 0.65, 0.80, 0.90, 1.0, 1.15, 1.35, 1.60, 2.00, 2.50, 3.20)
    for _ in range(2):
        for cls_id in range(1, len(LABELS)):
            cur_best_m = priors[cls_id]
            for cand in grid:
                priors[cls_id] = cand
                preds = (probs_sub * priors[None, :]).argmax(axis=1)
                norm_rec = float((preds[y_sub == NORMAL_INDEX] == NORMAL_INDEX).mean()) if np.any(y_sub == NORMAL_INDEX) else 1.0
                if norm_rec < max(0.95, base_normal_recall - 0.02):
                    continue
                score = float(f1_score(y_sub, preds, average="macro", zero_division=0))
                if score > best_f1 + 1e-4:
                    best_f1 = score
                    cur_best_m = cand
            priors[cls_id] = cur_best_m

    return [round(float(v), 4) for v in priors]


def save_model_bundle_and_evidence(
    model_key: str,
    display_name: str,
    best_model,
    best_params: dict,
    feature_cols: list[str],
    col_medians: np.ndarray,
    cat_maps: dict,
    class_priors: list[float],
    y_test: np.ndarray,
    test_probs: np.ndarray,
    train_sec: float,
    latency_ms: float,
    out_dir: Path,
    feature_importances: np.ndarray | None = None,
    mlp_estimator=None,
) -> dict:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    artifacts_dir = out_dir / "artifacts"
    evidence_dir = out_dir / "evidence"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    priors_arr = np.asarray(class_priors, dtype=np.float32)
    y_pred = (test_probs * priors_arr[None, :]).argmax(axis=1)

    label_indices = list(range(len(LABELS)))
    metrics = {
        "model": display_name,
        "best_params": best_params,
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "macro_f1": float(f1_score(y_test, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_test, y_pred, average="weighted", zero_division=0)),
        "train_time_seconds": float(train_sec),
        "predict_latency_ms_per_packet": float(latency_ms),
        "total_test_packets": int(len(y_test)),
    }
    (evidence_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")

    report = classification_report(
        y_test, y_pred, labels=label_indices, target_names=LABELS, output_dict=True, zero_division=0
    )
    pd.DataFrame(report).T.to_csv(evidence_dir / "per_class_report.csv", index_label="class")

    cm = confusion_matrix(y_test, y_pred, labels=label_indices).astype(float)
    cm_norm = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1)
    fig, ax = plt.subplots(figsize=(11, 9))
    im = ax.imshow(cm_norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(label_indices, LABELS, rotation=55, ha="right")
    ax.set_yticks(label_indices, LABELS)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_title(f"{display_name} - Normalized Confusion Matrix (AWID3 Test)")
    fig.colorbar(im, ax=ax)
    fig.tight_layout()
    fig.savefig(evidence_dir / "confusion_matrix.png", dpi=160)
    plt.close(fig)

    if feature_importances is not None:
        imp_arr = np.asarray(feature_importances, dtype=np.float64)
        top_k = min(20, len(feature_cols))
        top_idx = np.argsort(imp_arr)[-top_k:]
        fig, ax = plt.subplots(figsize=(9.5, 6.2))
        ax.barh(np.asarray(feature_cols)[top_idx], imp_arr[top_idx], color="#2b7bba")
        ax.set_title(f"{display_name} - Top {top_k} Most Important Features")
        fig.tight_layout()
        fig.savefig(evidence_dir / "feature_importance.png", dpi=160)
        plt.close(fig)

    if mlp_estimator is not None and hasattr(mlp_estimator, "loss_curve_"):
        fig, (ax_loss, ax_acc) = plt.subplots(1, 2, figsize=(11, 4))
        ax_loss.plot(range(1, len(mlp_estimator.loss_curve_) + 1), mlp_estimator.loss_curve_, color="#2b7bba")
        ax_loss.set_title("MLP - Training Loss")
        ax_loss.set_xlabel("Epoch")
        if hasattr(mlp_estimator, "validation_scores_") and mlp_estimator.validation_scores_:
            ax_acc.plot(range(1, len(mlp_estimator.validation_scores_) + 1), mlp_estimator.validation_scores_, color="#d1495b")
            ax_acc.set_title("MLP - Internal Validation Score")
            ax_acc.set_xlabel("Epoch")
        fig.tight_layout()
        fig.savefig(evidence_dir / "training_curve.png", dpi=160)
        plt.close(fig)

    model_file = artifacts_dir / "model.joblib"
    joblib.dump(best_model, model_file, compress=3)

    metadata = {
        "model_name": model_key,
        "model_file": "model.joblib",
        "best_params": best_params,
        "feature_columns": feature_cols,
        "excluded_columns": sorted(EXCLUDED_HARDWARE_FEATURES),
        "class_priors": class_priors,
        "label_mapping": {str(k): v for k, v in INDEX_TO_LABEL.items()},
        "col_defaults": {col: float(val) for col, val in zip(feature_cols, col_medians)},
        "category_maps": cat_maps,
    }
    (artifacts_dir / "metadata.json").write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    return metrics


def export_contiguous_test_sample(test_parquet_path: Path, out_csv_path: Path, slice_per_class: int = 80) -> int:
    """Extract contiguous chronological packet bursts per class from test.parquet using bounded memory."""
    import pyarrow as pa

    y_test = read_labels(test_parquet_path)
    selected_set: set[int] = set()
    for cls_id in range(len(LABELS)):
        pos = np.flatnonzero(y_test == cls_id)
        if len(pos) == 0:
            continue
        start_offset = min(len(pos) // 4, max(0, len(pos) - slice_per_class))
        selected_set.update(pos[start_offset:start_offset + slice_per_class].tolist())

    pf = pq.ParquetFile(test_parquet_path)
    collected_tables = []
    offset = 0
    for batch in pf.iter_batches(batch_size=100_000):
        local_idx = [i for i in range(batch.num_rows) if (offset + i) in selected_set]
        if local_idx:
            collected_tables.append(pa.Table.from_batches([batch]).take(local_idx))
        offset += batch.num_rows

    if not collected_tables:
        return 0
    df = pa.concat_tables(collected_tables).to_pandas()
    out_csv_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out_csv_path, index=False)
    return len(df)
