"""Comparative evaluation and chart generation across LightGBM, Random Forest, and MLP."""

import csv
import json
from pathlib import Path
import time

import numpy as np
import pandas as pd

from shared.config import LABEL_COLUMN, LABEL_TO_INDEX, LABELS, NORMAL_INDEX

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_ORDER = ("lightgbm", "random_forest", "mlp")


def generate_model_comparison(root_dir: Path = PROJECT_ROOT, out_dir: Path | None = None) -> dict[str, pd.DataFrame]:
    """Aggregate test-set metrics, per-class F1 scores, and feature decoding ablation tables."""
    out = out_dir or (root_dir / "comparison")
    out.mkdir(parents=True, exist_ok=True)

    summary_rows: list[dict] = []
    f1_by_model: dict[str, pd.Series] = {}

    for m_name in MODEL_ORDER:
        ev_dir = root_dir / "models" / m_name / "evidence"
        metrics_path = ev_dir / "metrics.json"
        report_path = ev_dir / "per_class_report.csv"
        if not metrics_path.is_file() or not report_path.is_file():
            continue

        raw_m = json.loads(metrics_path.read_text(encoding="utf-8"))
        latency = raw_m.get("predict_latency_ms_per_packet", raw_m.get("predict_latency_milliseconds", 0.0))
        display_name = raw_m.get("model", m_name)
        summary_rows.append({
            "model": display_name,
            "accuracy": round(float(raw_m["accuracy"]), 4),
            "macro_f1": round(float(raw_m["macro_f1"]), 4),
            "weighted_f1": round(float(raw_m["weighted_f1"]), 4),
            "train_time_seconds": round(float(raw_m["train_time_seconds"]), 2),
            "predict_latency_ms_per_packet": round(float(latency), 5),
            "total_test_packets": int(raw_m.get("total_test_packets", 1123085)),
        })

        rep_df = pd.read_csv(report_path, index_col="class")
        f1_by_model[display_name] = rep_df.loc[LABELS, "f1-score"].round(4)

    summary_df = pd.DataFrame(summary_rows)
    per_class_df = pd.DataFrame(f1_by_model)
    per_class_df.index.name = "class"

    if not summary_df.empty:
        summary_df.to_csv(out / "summary_table.csv", index=False)
        per_class_df.to_csv(out / "f1_per_attack_comparison.csv")
        _plot_summary_chart(summary_df, out / "comparison_chart.png")
        _plot_per_attack_f1_chart(per_class_df, out / "f1_per_attack_chart.png")

    ablation_df = _build_feature_decoding_ablation(root_dir, out)
    flow_ablation_df = _build_flow_window_ablation(root_dir, out)
    return {
        "summary": summary_df,
        "per_class_f1": per_class_df,
        "ablation": ablation_df,
        "flow_ablation": flow_ablation_df,
    }


def _build_flow_window_ablation(root_dir: Path, out_dir: Path) -> pd.DataFrame:
    base_dir = root_dir / "evidence" / "frame_only_baseline"
    if not base_dir.is_dir():
        return pd.DataFrame()
    rows = []
    for m_key in MODEL_ORDER:
        m1_p = base_dir / f"{m_key}_metrics.json"
        r1_p = base_dir / f"{m_key}_per_class_report.csv"
        m2_p = root_dir / "models" / m_key / "evidence" / "metrics.json"
        r2_p = root_dir / "models" / m_key / "evidence" / "per_class_report.csv"
        if not (m1_p.is_file() and r1_p.is_file() and m2_p.is_file() and r2_p.is_file()):
            continue
        m1 = json.loads(m1_p.read_text(encoding="utf-8"))
        m2 = json.loads(m2_p.read_text(encoding="utf-8"))
        r1 = pd.read_csv(r1_p, index_col="class")
        r2 = pd.read_csv(r2_p, index_col="class")
        rows.append({
            "model": m2.get("model", m_key),
            "frame_only_macro_f1": round(float(m1["macro_f1"]), 4),
            "flow_window_macro_f1": round(float(m2["macro_f1"]), 4),
            "delta_macro_f1": round(float(m2["macro_f1"]) - float(m1["macro_f1"]), 4),
            "frame_only_malware_f1": round(float(r1.loc["Malware", "f1-score"]), 4),
            "flow_window_malware_f1": round(float(r2.loc["Malware", "f1-score"]), 4),
            "frame_only_rogueap_f1": round(float(r1.loc["RogueAP", "f1-score"]), 4),
            "flow_window_rogueap_f1": round(float(r2.loc["RogueAP", "f1-score"]), 4),
            "frame_only_sqli_f1": round(float(r1.loc["SQL_Injection", "f1-score"]), 4),
            "flow_window_sqli_f1": round(float(r2.loc["SQL_Injection", "f1-score"]), 4),
            "frame_only_reassoc_f1": round(float(r1.loc["(Re)Assoc", "f1-score"]), 4),
            "flow_window_reassoc_f1": round(float(r2.loc["(Re)Assoc", "f1-score"]), 4),
        })
    df = pd.DataFrame(rows)
    if not df.empty:
        df.to_csv(out_dir / "flow_window_ablation.csv", index=False)
    return df


def _build_feature_decoding_ablation(root_dir: Path, out_dir: Path) -> pd.DataFrame:
    baseline_dir = root_dir / "evidence" / "numeric_only_baseline"
    if not baseline_dir.is_dir():
        baseline_dir = root_dir / "evidence" / "pipeline_v1_baseline"

    rows = []
    pairs = [
        (
            "LightGBM",
            baseline_dir / "lightgbm_metrics.json",
            baseline_dir / "lightgbm_per_class_report.csv",
            root_dir / "models" / "lightgbm" / "evidence" / "metrics.json",
            root_dir / "models" / "lightgbm" / "evidence" / "per_class_report.csv",
        ),
        (
            "MLP",
            baseline_dir / "mlp_metrics.json",
            baseline_dir / "mlp_per_class_report.csv",
            root_dir / "models" / "mlp" / "evidence" / "metrics.json",
            root_dir / "models" / "mlp" / "evidence" / "per_class_report.csv",
        ),
    ]
    for label, m1_path, r1_path, m2_path, r2_path in pairs:
        if not (m1_path.is_file() and r1_path.is_file() and m2_path.is_file() and r2_path.is_file()):
            continue
        m1 = json.loads(m1_path.read_text(encoding="utf-8"))
        m2 = json.loads(m2_path.read_text(encoding="utf-8"))
        r1 = pd.read_csv(r1_path, index_col="class")
        r2 = pd.read_csv(r2_path, index_col="class")
        rows.append({
            "model": label,
            "numeric_only_accuracy": round(float(m1["accuracy"]), 4),
            "typed_pipeline_accuracy": round(float(m2["accuracy"]), 4),
            "numeric_only_macro_f1": round(float(m1["macro_f1"]), 4),
            "typed_pipeline_macro_f1": round(float(m2["macro_f1"]), 4),
            "delta_macro_f1": round(float(m2["macro_f1"]) - float(m1["macro_f1"]), 4),
            "numeric_only_kr00k_f1": round(float(r1.loc["Kr00k", "f1-score"]), 4),
            "typed_pipeline_kr00k_f1": round(float(r2.loc["Kr00k", "f1-score"]), 4),
            "numeric_only_sqli_f1": round(float(r1.loc["SQL_Injection", "f1-score"]), 4),
            "typed_pipeline_sqli_f1": round(float(r2.loc["SQL_Injection", "f1-score"]), 4),
            "numeric_only_botnet_f1": round(float(r1.loc["Botnet", "f1-score"]), 4),
            "typed_pipeline_botnet_f1": round(float(r2.loc["Botnet", "f1-score"]), 4),
        })
    df = pd.DataFrame(rows)
    if not df.empty:
        df.to_csv(out_dir / "feature_decoding_ablation.csv", index=False)
    return df


def benchmark_models_on_sample(
    sample_csv: Path | str,
    out_dir: Path | None = None,
    root_dir: Path = PROJECT_ROOT,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Evaluate all 3 models under both raw tabular mode and clock-invariant live/PCAP mode."""
    from sklearn.metrics import accuracy_score, f1_score
    from shared.predictor import SUPPORTED_MODELS, load_predictor

    sample_path = Path(sample_csv)
    with sample_path.open("r", encoding="utf-8", errors="replace") as f:
        raw_rows = list(csv.DictReader(f))

    y_true = np.array([LABEL_TO_INDEX.get(str(r.get(LABEL_COLUMN, "")).strip(), NORMAL_INDEX) for r in raw_rows])
    sample_rows = []
    drift_rows = []

    for mode in SUPPORTED_MODELS:
        predictor = load_predictor(mode, root_dir=root_dir)

        t0 = time.perf_counter()
        preds_csv, confs_csv, _ = predictor.predict_rows(raw_rows, live_or_pcap=False)
        lat_ms = (time.perf_counter() - t0) * 1000.0 / max(len(raw_rows), 1)

        preds_live, confs_live, _ = predictor.predict_rows(raw_rows, live_or_pcap=True)

        acc_csv = float(accuracy_score(y_true, preds_csv))
        f1_csv = float(f1_score(y_true, preds_csv, average="macro", zero_division=0))
        wf1_csv = float(f1_score(y_true, preds_csv, average="weighted", zero_division=0))

        acc_live = float(accuracy_score(y_true, preds_live))
        f1_live = float(f1_score(y_true, preds_live, average="macro", zero_division=0))

        sample_rows.append({
            "model": mode,
            "samples": len(raw_rows),
            "accuracy": round(acc_csv, 4),
            "macro_f1": round(f1_csv, 4),
            "weighted_f1": round(wf1_csv, 4),
            "mean_confidence": round(float(np.mean(confs_csv)), 4),
            "latency_ms_per_packet": round(lat_ms, 4),
        })

        drift_rows.append({
            "model": mode,
            "csv_session_accuracy": round(acc_csv, 4),
            "clock_invariant_live_accuracy": round(acc_live, 4),
            "accuracy_shift": round(acc_live - acc_csv, 4),
            "csv_session_macro_f1": round(f1_csv, 4),
            "clock_invariant_live_macro_f1": round(f1_live, 4),
            "macro_f1_shift": round(f1_live - f1_csv, 4),
            "live_mean_confidence": round(float(np.mean(confs_live)), 4),
        })

    sample_df = pd.DataFrame(sample_rows)
    drift_df = pd.DataFrame(drift_rows)

    target_dir = out_dir or (root_dir / "comparison")
    target_dir.mkdir(parents=True, exist_ok=True)
    sample_df.to_csv(target_dir / "sample_replay_benchmark.csv", index=False)
    drift_df.to_csv(target_dir / "clock_drift_generalization.csv", index=False)
    _plot_clock_drift_chart(drift_df, target_dir / "clock_drift_chart.png")
    return sample_df, drift_df


def _plot_summary_chart(summary: pd.DataFrame, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    panels = [
        ("accuracy", "Accuracy"),
        ("macro_f1", "Macro-F1"),
        ("train_time_seconds", "Train Time (s)"),
        ("predict_latency_ms_per_packet", "Predict Latency (ms/pkt)"),
    ]
    colors = ["#2ca25f", "#2b7bba", "#e6550d"][:len(summary)]
    fig, axes = plt.subplots(1, len(panels), figsize=(15, 4.2))
    for ax, (col, title) in zip(axes, panels):
        bars = ax.bar(summary["model"], summary[col], color=colors, width=0.55)
        ax.set_ylim(0, float(summary[col].max()) * 1.18)
        ax.set_title(title, fontsize=11, fontweight="bold")
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        ax.tick_params(axis="x", rotation=12)
        for b in bars:
            h = b.get_height()
            fmt = f"{h:.4f}" if h < 1.0 else f"{h:.1f}"
            ax.annotate(
                fmt,
                xy=(b.get_x() + b.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
    fig.suptitle("AWID3 Test Split (1,123,085 frames) — Model Performance Comparison", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def _plot_per_attack_f1_chart(per_class_df: pd.DataFrame, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    attacks_df = per_class_df.drop(index=["Normal"], errors="ignore")
    x = np.arange(len(attacks_df.index))
    n_models = len(attacks_df.columns)
    width = 0.78 / max(n_models, 1)
    colors = ["#2ca25f", "#2b7bba", "#e6550d"]

    fig, ax = plt.subplots(figsize=(14, 5.5))
    for i, model_col in enumerate(attacks_df.columns):
        offset = (i - (n_models - 1) / 2) * width
        ax.bar(x + offset, attacks_df[model_col], width=width, label=model_col, color=colors[i % len(colors)])

    ax.set_xticks(x, attacks_df.index, rotation=35, ha="right")
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("F1-Score")
    ax.set_title("Per-Attack F1-Score Comparison Across Models (AWID3 Test Set)", fontsize=12, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def _plot_clock_drift_chart(drift_df: pd.DataFrame, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    x = np.arange(len(drift_df))
    width = 0.34
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    b1 = ax.bar(x - width / 2, drift_df["csv_session_macro_f1"], width, label="Lab Session Clocks Present", color="#6baed6")
    b2 = ax.bar(x + width / 2, drift_df["clock_invariant_live_macro_f1"], width, label="Clock-Invariant (Live / PCAP Mode)", color="#2ca25f")

    ax.set_xticks(x, [m.upper() for m in drift_df["model"]])
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Macro-F1 (14-class balanced sample)")
    ax.set_title("Generalization Under Session Clock Suppression (Live Capture Readiness)", fontsize=11.5, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper right")

    for bars in (b1, b2):
        for b in bars:
            h = b.get_height()
            ax.annotate(
                f"{h:.4f}",
                xy=(b.get_x() + b.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)
