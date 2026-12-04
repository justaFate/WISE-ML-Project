"""Multi-Layer Perceptron training and validation selection on the unified protocol + causal flow feature set."""

import gc
import json
import os
import sys
import time
from pathlib import Path

os.environ.setdefault("ARROW_DEFAULT_MEMORY_POOL", "system")
os.environ.setdefault("OMP_NUM_THREADS", "4")

import numpy as np
from sklearn.metrics import accuracy_score, f1_score
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from shared.config import LABELS, SEED, find_dataset_dir
from shared.feature_pipeline import log_compress_features
from shared.training_core import (
    load_eval_dataset,
    load_train_dataset,
    oversample_minority_classes,
    predict_proba_chunked,
    save_model_bundle_and_evidence,
    tune_class_priors_on_val,
)

MLP_DIR = Path(os.environ["MLP_OUT"]) if "MLP_OUT" in os.environ else PROJECT_ROOT / "models" / "mlp"
CLIP_VALUE = 10.0

CANDIDATES = [
    {"hidden_layer_sizes": [256, 128], "alpha": 1e-4, "learning_rate_init": 1e-3, "oversample_min": 20_000},
    {"hidden_layer_sizes": [256, 128, 64], "alpha": 3e-4, "learning_rate_init": 8e-4, "oversample_min": 25_000},
]


def build_mlp_pipeline(params: dict) -> Pipeline:
    return Pipeline([
        ("log_scale", FunctionTransformer(log_compress_features)),
        ("scaler", StandardScaler()),
        ("clip", FunctionTransformer(np.clip, kw_args={"a_min": -CLIP_VALUE, "a_max": CLIP_VALUE})),
        (
            "mlp",
            MLPClassifier(
                hidden_layer_sizes=tuple(params["hidden_layer_sizes"]),
                alpha=params["alpha"],
                learning_rate_init=params["learning_rate_init"],
                batch_size=1024,
                max_iter=35,
                early_stopping=True,
                n_iter_no_change=5,
                random_state=SEED,
            ),
        ),
    ])


def fit_and_select_mlp(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
) -> tuple[Pipeline, dict, list[float], float]:
    best_model, best_params, best_priors, best_sec, best_f1 = None, {}, [1.0] * len(LABELS), 0.0, -1.0

    for params in CANDIDATES:
        print(f"\n[MLP] Training candidate: {params}", flush=True)
        X_fit, y_fit = oversample_minority_classes(X_train, y_train, min_target=params["oversample_min"], seed=SEED)
        model = build_mlp_pipeline(params)
        ts = time.time()
        model.fit(X_fit, y_fit)
        elapsed = time.time() - ts
        del X_fit, y_fit
        gc.collect()

        val_probs = predict_proba_chunked(model, X_val)
        priors = tune_class_priors_on_val(val_probs, y_val)
        yv_pred = (val_probs * np.asarray(priors, dtype=np.float32)[None, :]).argmax(axis=1)
        val_f1 = float(f1_score(y_val, yv_pred, average="macro", zero_division=0))
        val_acc = float(accuracy_score(y_val, yv_pred))
        print(f"[MLP] {elapsed:.1f}s | Val Acc: {val_acc:.4f} | Val Macro-F1: {val_f1:.4f}", flush=True)

        if val_f1 > best_f1:
            best_f1 = val_f1
            best_model = model
            best_params = params
            best_priors = priors
            best_sec = elapsed
        else:
            del model
        del val_probs, yv_pred
        gc.collect()

    assert best_model is not None
    return best_model, best_params, best_priors, best_sec


def main() -> None:
    data_dir = find_dataset_dir()
    X_train, y_train, feature_cols, col_medians, cat_maps = load_train_dataset(data_dir / "train.parquet")
    X_val, y_val = load_eval_dataset(data_dir / "val.parquet", feature_cols, col_medians, cat_maps, "Validation")

    best_model, best_params, best_priors, best_sec = fit_and_select_mlp(X_train, y_train, X_val, y_val)
    del X_train, y_train, X_val, y_val
    gc.collect()

    X_test, y_test = load_eval_dataset(data_dir / "test.parquet", feature_cols, col_medians, cat_maps, "Test")
    sample_n = min(1000, len(X_test))
    t_lat = time.perf_counter()
    best_model.predict_proba(X_test[:sample_n])
    latency_ms = (time.perf_counter() - t_lat) * 1000.0 / sample_n

    test_probs = predict_proba_chunked(best_model, X_test)
    metrics = save_model_bundle_and_evidence(
        model_key="mlp",
        display_name="MLP",
        best_model=best_model,
        best_params=best_params,
        feature_cols=feature_cols,
        col_medians=col_medians,
        cat_maps=cat_maps,
        class_priors=best_priors,
        y_test=y_test,
        test_probs=test_probs,
        train_sec=best_sec,
        latency_ms=latency_ms,
        out_dir=MLP_DIR,
        mlp_estimator=best_model.named_steps["mlp"],
    )
    print("[MLP] Test metrics:", json.dumps(metrics, indent=2), flush=True)


if __name__ == "__main__":
    main()
