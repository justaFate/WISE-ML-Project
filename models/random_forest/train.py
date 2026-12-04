"""Random Forest training and validation selection on the unified protocol + causal flow feature set."""

import gc
import json
import os
import sys
import time
from pathlib import Path

os.environ.setdefault("ARROW_DEFAULT_MEMORY_POOL", "system")

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from shared.config import LABELS, SEED, find_dataset_dir
from shared.training_core import (
    compute_balanced_sample_weights,
    load_eval_dataset,
    load_train_dataset,
    predict_proba_chunked,
    save_model_bundle_and_evidence,
    tune_class_priors_on_val,
)

RF_DIR = Path(os.environ["RF_OUT"]) if "RF_OUT" in os.environ else PROJECT_ROOT / "models" / "random_forest"

CANDIDATES = [
    {"n_estimators": 120, "max_depth": 22, "min_samples_leaf": 8, "max_features": "sqrt"},
    {"n_estimators": 160, "max_depth": 26, "min_samples_leaf": 5, "max_features": "sqrt"},
]


def fit_and_select_random_forest(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
) -> tuple[RandomForestClassifier, dict, list[float], float]:
    w_train = compute_balanced_sample_weights(y_train)
    best_model, best_params, best_priors, best_sec, best_f1 = None, {}, [1.0] * len(LABELS), 0.0, -1.0

    for params in CANDIDATES:
        print(f"\n[RandomForest] Training candidate: {params}", flush=True)
        clf = RandomForestClassifier(
            n_estimators=params["n_estimators"],
            max_depth=params["max_depth"],
            min_samples_leaf=params["min_samples_leaf"],
            max_features=params["max_features"],
            n_jobs=4,
            random_state=SEED,
        )
        ts = time.time()
        clf.fit(X_train, y_train, sample_weight=w_train)
        elapsed = time.time() - ts

        val_probs = predict_proba_chunked(clf, X_val)
        priors = tune_class_priors_on_val(val_probs, y_val)
        yv_pred = (val_probs * np.asarray(priors, dtype=np.float32)[None, :]).argmax(axis=1)
        val_f1 = float(f1_score(y_val, yv_pred, average="macro", zero_division=0))
        val_acc = float(accuracy_score(y_val, yv_pred))
        print(f"[RandomForest] {elapsed:.1f}s | Val Acc: {val_acc:.4f} | Val Macro-F1: {val_f1:.4f}", flush=True)

        if val_f1 > best_f1:
            best_f1 = val_f1
            best_model = clf
            best_params = params
            best_priors = priors
            best_sec = elapsed
        else:
            del clf
        del val_probs, yv_pred
        gc.collect()

    assert best_model is not None
    return best_model, best_params, best_priors, best_sec


def main() -> None:
    data_dir = find_dataset_dir()
    X_train, y_train, feature_cols, col_medians, cat_maps = load_train_dataset(data_dir / "train.parquet")
    X_val, y_val = load_eval_dataset(data_dir / "val.parquet", feature_cols, col_medians, cat_maps, "Validation")

    best_model, best_params, best_priors, best_sec = fit_and_select_random_forest(X_train, y_train, X_val, y_val)
    del X_train, y_train, X_val, y_val
    gc.collect()

    X_test, y_test = load_eval_dataset(data_dir / "test.parquet", feature_cols, col_medians, cat_maps, "Test")
    sample_n = min(1000, len(X_test))
    t_lat = time.perf_counter()
    best_model.predict_proba(X_test[:sample_n])
    latency_ms = (time.perf_counter() - t_lat) * 1000.0 / sample_n

    test_probs = predict_proba_chunked(best_model, X_test)
    metrics = save_model_bundle_and_evidence(
        model_key="random_forest",
        display_name="Random Forest",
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
        out_dir=RF_DIR,
        feature_importances=best_model.feature_importances_,
    )
    print("[RandomForest] Test metrics:", json.dumps(metrics, indent=2), flush=True)


if __name__ == "__main__":
    main()
