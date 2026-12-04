#!/usr/bin/env python3
"""Single-pass orchestrator to train and evaluate LightGBM, Random Forest, and MLP on the exact same feature matrices."""

import gc
import json
import os
from pathlib import Path
import sys
import time
import zipfile

os.environ.setdefault("ARROW_DEFAULT_MEMORY_POOL", "system")
os.environ.setdefault("OMP_NUM_THREADS", "4")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from models.lightgbm.train import LGBM_DIR, fit_and_select_lightgbm
from models.mlp.train import MLP_DIR, fit_and_select_mlp
from models.random_forest.train import RF_DIR, fit_and_select_random_forest
from shared.compare import benchmark_models_on_sample, generate_model_comparison
from shared.config import find_dataset_dir
from shared.training_core import (
    export_contiguous_test_sample,
    load_eval_dataset,
    load_train_dataset,
    predict_proba_chunked,
    save_model_bundle_and_evidence,
)


def _bundle_outputs_zip(zip_path: Path) -> None:
    targets = [
        PROJECT_ROOT / "models" / "lightgbm" / "artifacts",
        PROJECT_ROOT / "models" / "lightgbm" / "evidence",
        PROJECT_ROOT / "models" / "random_forest" / "artifacts",
        PROJECT_ROOT / "models" / "random_forest" / "evidence",
        PROJECT_ROOT / "models" / "mlp" / "artifacts",
        PROJECT_ROOT / "models" / "mlp" / "evidence",
        PROJECT_ROOT / "comparison",
        PROJECT_ROOT / "shared" / "test_sample.csv",
    ]
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in targets:
            if item.is_file():
                zf.write(item, item.relative_to(PROJECT_ROOT))
            elif item.is_dir():
                for f in sorted(item.rglob("*")):
                    if f.is_file():
                        zf.write(f, f.relative_to(PROJECT_ROOT))


def main() -> None:
    t_start = time.time()
    data_dir = find_dataset_dir()
    train_path = data_dir / "train.parquet"
    val_path = data_dir / "val.parquet"
    test_path = data_dir / "test.parquet"

    print(f"[*] Dataset directory: {data_dir}", flush=True)
    X_train, y_train, feature_cols, col_medians, cat_maps = load_train_dataset(train_path)
    X_val, y_val = load_eval_dataset(val_path, feature_cols, col_medians, cat_maps, "Validation")

    lgb_model, lgb_params, lgb_priors, lgb_sec = fit_and_select_lightgbm(X_train, y_train, X_val, y_val)
    rf_model, rf_params, rf_priors, rf_sec = fit_and_select_random_forest(X_train, y_train, X_val, y_val)
    mlp_model, mlp_params, mlp_priors, mlp_sec = fit_and_select_mlp(X_train, y_train, X_val, y_val)

    del X_train, y_train, X_val, y_val
    gc.collect()

    print("\n[*] Evaluating all 3 models on identical Test split...", flush=True)
    X_test, y_test = load_eval_dataset(test_path, feature_cols, col_medians, cat_maps, "Test")
    sample_n = min(1000, len(X_test))

    evaluations = [
        ("lightgbm", "LightGBM", lgb_model, lgb_params, lgb_priors, lgb_sec, LGBM_DIR, lgb_model.feature_importances_, None),
        ("random_forest", "Random Forest", rf_model, rf_params, rf_priors, rf_sec, RF_DIR, rf_model.feature_importances_, None),
        ("mlp", "MLP", mlp_model, mlp_params, mlp_priors, mlp_sec, MLP_DIR, None, mlp_model.named_steps["mlp"]),
    ]

    all_metrics = {}
    for key, disp, model, params, priors, sec, out_dir, feat_imp, mlp_est in evaluations:
        t_lat = time.perf_counter()
        model.predict_proba(X_test[:sample_n])
        lat_ms = (time.perf_counter() - t_lat) * 1000.0 / sample_n

        probs = predict_proba_chunked(model, X_test)
        m = save_model_bundle_and_evidence(
            model_key=key,
            display_name=disp,
            best_model=model,
            best_params=params,
            feature_cols=feature_cols,
            col_medians=col_medians,
            cat_maps=cat_maps,
            class_priors=priors,
            y_test=y_test,
            test_probs=probs,
            train_sec=sec,
            latency_ms=lat_ms,
            out_dir=out_dir,
            feature_importances=feat_imp,
            mlp_estimator=mlp_est,
        )
        all_metrics[disp] = m
        del probs
        gc.collect()

    del X_test, y_test
    gc.collect()

    sample_csv = PROJECT_ROOT / "shared" / "test_sample.csv"
    exported_n = export_contiguous_test_sample(test_path, sample_csv, slice_per_class=80)
    print(f"\n[*] Exported contiguous burst test sample: {exported_n} frames -> {sample_csv}", flush=True)

    tables = generate_model_comparison(root_dir=PROJECT_ROOT)
    benchmark_models_on_sample(sample_csv, root_dir=PROJECT_ROOT)

    print("\n=== UNIFIED 3-MODEL TEST SUMMARY ===", flush=True)
    print(tables["summary"].to_string(index=False), flush=True)
    print("\n=== PER-CLASS F1 COMPARISON ===", flush=True)
    print(tables["per_class_f1"].to_string(), flush=True)

    zip_dest = Path("/kaggle/working/wids_v2_outputs.zip") if Path("/kaggle/working").is_dir() else (PROJECT_ROOT / "wids_v2_outputs.zip")
    _bundle_outputs_zip(zip_dest)
    print(f"\n[SUCCESS] Completed full 3-model pipeline in {(time.time() - t_start) / 60:.1f} minutes. Bundle saved to: {zip_dest}", flush=True)


if __name__ == "__main__":
    main()
