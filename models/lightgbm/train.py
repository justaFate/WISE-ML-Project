"""LightGBM training and validation selection on the unified protocol + causal flow feature set."""

import gc
import json
import os
import sys
import time
import warnings
from pathlib import Path

os.environ.setdefault("ARROW_DEFAULT_MEMORY_POOL", "system")
os.environ.setdefault("OMP_NUM_THREADS", "4")

import lightgbm as lgb
import numpy as np
from sklearn.metrics import accuracy_score, f1_score

warnings.filterwarnings(
    "ignore",
    message="X does not have valid feature names, but LGBMClassifier was fitted with feature names",
    category=UserWarning,
)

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

LGBM_DIR = Path(os.environ["LGBM_OUT"]) if "LGBM_OUT" in os.environ else PROJECT_ROOT / "models" / "lightgbm"
EARLY_STOPPING_ROUNDS = 40
NUM_THREADS = 4

CANDIDATES = [
    {
        "n_estimators": 450,
        "learning_rate": 0.05,
        "num_leaves": 63,
        "max_depth": 12,
        "min_child_samples": 40,
        "subsample": 0.8,
        "colsample_bytree": 0.55,
        "reg_lambda": 2.0,
    },
    {
        "n_estimators": 500,
        "learning_rate": 0.04,
        "num_leaves": 95,
        "max_depth": 15,
        "min_child_samples": 50,
        "subsample": 0.8,
        "colsample_bytree": 0.5,
        "reg_lambda": 3.0,
    },
]


def fit_and_select_lightgbm(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
) -> tuple[lgb.LGBMClassifier, dict, list[float], float]:
    w_train = compute_balanced_sample_weights(y_train)
    w_val = compute_balanced_sample_weights(y_val)

    best_model, best_params, best_priors, best_sec, best_f1 = None, {}, [1.0] * len(LABELS), 0.0, -1.0

    for params in CANDIDATES:
        print(f"\n[LightGBM] Training candidate: {params}", flush=True)
        clf = lgb.LGBMClassifier(
            objective="multiclass",
            num_class=len(LABELS),
            n_estimators=params["n_estimators"],
            learning_rate=params["learning_rate"],
            num_leaves=params["num_leaves"],
            max_depth=params["max_depth"],
            min_child_samples=params["min_child_samples"],
            subsample=params["subsample"],
            subsample_freq=1,
            colsample_bytree=params["colsample_bytree"],
            reg_lambda=params["reg_lambda"],
            importance_type="gain",
            random_state=SEED,
            n_jobs=NUM_THREADS,
            verbose=-1,
        )

        ts = time.time()
        clf.fit(
            X_train,
            y_train,
            sample_weight=w_train,
            eval_set=[(X_val, y_val)],
            eval_sample_weight=[w_val],
            callbacks=[
                lgb.early_stopping(EARLY_STOPPING_ROUNDS, verbose=True),
                lgb.log_evaluation(50),
            ],
        )
        elapsed = time.time() - ts

        val_probs = predict_proba_chunked(clf, X_val)
        priors = tune_class_priors_on_val(val_probs, y_val)
        yv_pred = (val_probs * np.asarray(priors, dtype=np.float32)[None, :]).argmax(axis=1)
        val_f1 = float(f1_score(y_val, yv_pred, average="macro", zero_division=0))
        val_acc = float(accuracy_score(y_val, yv_pred))
        best_iter = int(getattr(clf, "best_iteration_", 0) or params["n_estimators"])
        print(
            f"[LightGBM] {elapsed:.1f}s (best_iter={best_iter}) | Val Acc: {val_acc:.4f} | Val Macro-F1: {val_f1:.4f}",
            flush=True,
        )

        if val_f1 > best_f1:
            best_f1 = val_f1
            best_model = clf
            best_params = {**params, "best_iteration": best_iter}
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

    best_model, best_params, best_priors, best_sec = fit_and_select_lightgbm(X_train, y_train, X_val, y_val)
    del X_train, y_train, X_val, y_val
    gc.collect()

    X_test, y_test = load_eval_dataset(data_dir / "test.parquet", feature_cols, col_medians, cat_maps, "Test")
    sample_n = min(1000, len(X_test))
    t_lat = time.perf_counter()
    best_model.predict_proba(X_test[:sample_n])
    latency_ms = (time.perf_counter() - t_lat) * 1000.0 / sample_n

    test_probs = predict_proba_chunked(best_model, X_test)
    metrics = save_model_bundle_and_evidence(
        model_key="lightgbm",
        display_name="LightGBM",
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
        out_dir=LGBM_DIR,
        feature_importances=best_model.feature_importances_,
    )
    print("[LightGBM] Test metrics:", json.dumps(metrics, indent=2), flush=True)


if __name__ == "__main__":
    main()
