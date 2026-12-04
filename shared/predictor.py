"""Unified inference wrapper for LightGBM (default), Random Forest, and MLP classifiers."""

import json
from pathlib import Path
import warnings

import joblib
import numpy as np

from shared.config import INDEX_TO_LABEL, LABELS
from shared.feature_pipeline import LiveFeatureProcessor
from shared.wireless_context import WirelessContextInspector

warnings.filterwarnings(
    "ignore",
    message="X does not have valid feature names, but LGBMClassifier was fitted with feature names",
    category=UserWarning,
)
warnings.filterwarnings("ignore", message="Trying to unpickle estimator")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL = "lightgbm"
SUPPORTED_MODELS = ("lightgbm", "random_forest", "mlp")

LEGACY_LGBM_EXCLUDED = frozenset({
    "frame.len", "frame.time", "frame.time_relative",
    "radiotap.channel.flags.cck", "radiotap.channel.flags.ofdm", "radiotap.channel.freq",
    "radiotap.datarate", "radiotap.dbm_antsignal", "radiotap.length", "radiotap.mactime",
    "radiotap.present.tsft", "radiotap.rxflags", "radiotap.timestamp.ts", "radiotap.vendor_oui",
    "wlan.fixed.timestamp", "wlan_radio.data_rate", "wlan_radio.duration", "wlan_radio.end_tsf",
    "wlan_radio.phy", "wlan_radio.start_tsf", "wlan_radio.timestamp",
})


class ModelPredictor:
    """Loads a trained model artifact and executes packet-level probability inference."""

    def __init__(self, model_name: str = DEFAULT_MODEL, root_dir: Path = PROJECT_ROOT):
        key = model_name.strip().lower()
        if key not in SUPPORTED_MODELS:
            raise ValueError(f"Unsupported model '{model_name}'. Choose from: {', '.join(SUPPORTED_MODELS)}")
        self.model_name = key
        self.artifacts_dir = root_dir / "models" / key / "artifacts"
        meta_path = self.artifacts_dir / "metadata.json"
        if not meta_path.is_file():
            raise FileNotFoundError(f"Missing metadata.json for '{key}' at {self.artifacts_dir}")

        self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        model_path = self.artifacts_dir / self.metadata["model_file"]
        if not model_path.is_file():
            raise FileNotFoundError(f"Missing model artifact '{model_path.name}' at {self.artifacts_dir}")

        self.model = joblib.load(model_path)
        self.feature_columns: list[str] = self.metadata["feature_columns"]
        self.label_mapping: dict[int, str] = {
            int(k): v for k, v in self.metadata.get("label_mapping", INDEX_TO_LABEL).items()
        }

        if "excluded_columns" in self.metadata:
            zeroed = frozenset(self.metadata["excluded_columns"])
        elif key == "lightgbm":
            zeroed = LEGACY_LGBM_EXCLUDED
        else:
            zeroed = frozenset()

        raw_priors = self.metadata.get("class_priors")
        if raw_priors and len(raw_priors) == len(LABELS):
            self.class_priors = np.asarray(raw_priors, dtype=np.float32)
        else:
            self.class_priors = None

        self.processor = LiveFeatureProcessor(
            self.feature_columns,
            self.metadata.get("col_defaults", {}),
            self.metadata.get("category_maps", {}),
            zeroed_columns=zeroed,
        )

    def reset_state(self) -> None:
        self.processor.reset_stream_state()

    def predict_proba_rows(
        self,
        raw_rows: list[dict],
        suppress_session_clocks: bool = False,
        chunk_size: int = 50_000,
        reset_stream: bool = True,
    ) -> np.ndarray:
        n_rows = len(raw_rows)
        if n_rows == 0:
            return np.empty((0, len(LABELS)), dtype=np.float32)
        if reset_stream:
            self.processor.reset_stream_state()

        full_probs = np.zeros((n_rows, len(LABELS)), dtype=np.float32)
        classes = getattr(self.model, "classes_", np.arange(len(LABELS)))
        classes_idx = np.asarray(classes, dtype=int)

        for start in range(0, n_rows, chunk_size):
            stop = min(start + chunk_size, n_rows)
            X = self.processor.transform_batch(
                raw_rows[start:stop],
                suppress_session_clocks=suppress_session_clocks,
            )
            if hasattr(self.model, "predict_proba"):
                probs = np.asarray(self.model.predict_proba(X), dtype=np.float32)
                full_probs[start:stop, classes_idx] = probs
            else:
                preds = np.asarray(self.model.predict(X), dtype=int)
                full_probs[np.arange(start, stop), preds] = 1.0

        if self.class_priors is not None:
            adjusted = full_probs * self.class_priors[None, :]
            denom = np.maximum(adjusted.sum(axis=1, keepdims=True), 1e-12)
            full_probs = adjusted / denom
        return full_probs

    def predict_rows(
        self,
        raw_rows: list[dict],
        live_or_pcap: bool = False,
        context_inspector: WirelessContextInspector | None = None,
        reset_stream: bool = True,
    ) -> tuple[np.ndarray, np.ndarray, dict[int, str]]:
        probs = self.predict_proba_rows(
            raw_rows,
            suppress_session_clocks=live_or_pcap,
            reset_stream=reset_stream,
        )
        if len(probs) == 0:
            return np.empty(0, dtype=np.int64), np.empty(0, dtype=np.float32), {}

        pred_indices = probs.argmax(axis=1).astype(np.int64)
        confidences = probs.max(axis=1).astype(np.float32)
        context_notes: dict[int, str] = {}

        if live_or_pcap and context_inspector is not None:
            pred_indices, confidences, context_notes = context_inspector.refine_live_predictions(
                raw_rows, pred_indices, confidences
            )
        return pred_indices, confidences, context_notes


def load_predictor(model_name: str = DEFAULT_MODEL, root_dir: Path = PROJECT_ROOT) -> ModelPredictor:
    return ModelPredictor(model_name=model_name, root_dir=root_dir)
