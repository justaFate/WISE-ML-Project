"""Bộ dự đoán Học máy hợp nhất (Random Forest, LightGBM, MLP và Soft-Voting Ensemble)."""

import json
from pathlib import Path
import warnings

import joblib
import numpy as np

from shared.config import EXCLUDED_HARDWARE_FEATURES, INDEX_TO_LABEL, LABELS
from shared.feature_pipeline import LiveFeatureProcessor

warnings.filterwarnings(
    "ignore",
    message="X does not have valid feature names, but LGBMClassifier was fitted with feature names",
    category=UserWarning,
)
warnings.filterwarnings("ignore", message="Trying to unpickle estimator")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SUPPORTED_MODELS = ("lightgbm", "random_forest", "mlp", "ensemble")

# Trọng số kết hợp xác suất cho Soft-Voting Ensemble (ưu tiên LightGBM đã khử nhiễu phần cứng và mạnh ở Kr00k/Botnet/SQLi)
DEFAULT_ENSEMBLE_WEIGHTS: dict[str, float] = {
    "lightgbm": 0.55,
    "random_forest": 0.30,
    "mlp": 0.15,
}


class SingleModelPredictor:
    """Bộ dự đoán đóng gói cho một mô hình đơn lẻ từ thư mục models/<name>/artifacts/."""

    def __init__(self, model_name: str, root_dir: Path = PROJECT_ROOT):
        self.model_name = model_name
        self.artifacts_dir = root_dir / "models" / model_name / "artifacts"
        meta_path = self.artifacts_dir / "metadata.json"
        if not meta_path.is_file():
            raise FileNotFoundError(
                f"Không tìm thấy metadata.json cho mô hình '{model_name}' tại {self.artifacts_dir}"
            )
        self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        model_path = self.artifacts_dir / self.metadata["model_file"]
        if not model_path.is_file():
            raise FileNotFoundError(
                f"Không tìm thấy tệp mô hình '{model_path.name}' tại {self.artifacts_dir}"
            )
        self.model = joblib.load(model_path)
        self.feature_columns: list[str] = self.metadata["feature_columns"]
        self.label_mapping: dict[int, str] = {
            int(k): v for k, v in self.metadata.get("label_mapping", INDEX_TO_LABEL).items()
        }
        zeroed = EXCLUDED_HARDWARE_FEATURES if model_name == "lightgbm" else frozenset()
        self.processor = LiveFeatureProcessor(
            self.feature_columns,
            self.metadata.get("col_defaults", {}),
            self.metadata.get("category_maps", {}),
            zeroed_columns=zeroed,
        )

    def predict_proba_rows(
        self,
        raw_rows: list[dict],
        live_or_pcap: bool = False,
        chunk_size: int = 50_000,
    ) -> np.ndarray:
        n_rows = len(raw_rows)
        if n_rows == 0:
            return np.empty((0, len(LABELS)), dtype=np.float32)

        full_probs = np.zeros((n_rows, len(LABELS)), dtype=np.float32)
        classes = getattr(self.model, "classes_", np.arange(len(LABELS)))
        classes_idx = np.asarray(classes, dtype=int)

        for start in range(0, n_rows, chunk_size):
            stop = min(start + chunk_size, n_rows)
            X = self.processor.transform_batch(
                raw_rows[start:stop],
                suppress_session_clocks=live_or_pcap,
            )
            if hasattr(self.model, "predict_proba"):
                probs = np.asarray(self.model.predict_proba(X), dtype=np.float32)
                full_probs[start:stop, classes_idx] = probs
            else:
                preds = np.asarray(self.model.predict(X), dtype=int)
                full_probs[np.arange(start, stop), preds] = 1.0
        return full_probs

    def predict_rows(
        self,
        raw_rows: list[dict],
        live_or_pcap: bool = False,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        probs = self.predict_proba_rows(raw_rows, live_or_pcap=live_or_pcap)
        if len(probs) == 0:
            return (
                np.empty(0, dtype=np.int64),
                np.empty(0, dtype=np.float32),
                probs,
            )
        pred_indices = probs.argmax(axis=1).astype(np.int64)
        confidences = probs.max(axis=1).astype(np.float32)
        return pred_indices, confidences, probs


class EnsemblePredictor:
    """Mô hình kết hợp xác suất có trọng số (Weighted Soft-Voting Ensemble) từ LightGBM, Random Forest và MLP."""

    def __init__(
        self,
        weights: dict[str, float] | None = None,
        root_dir: Path = PROJECT_ROOT,
    ):
        self.model_name = "ensemble"
        raw_weights = weights or DEFAULT_ENSEMBLE_WEIGHTS
        self.members: list[tuple[SingleModelPredictor, float]] = []
        for name, w in raw_weights.items():
            if w > 0:
                self.members.append((SingleModelPredictor(name, root_dir=root_dir), float(w)))
        if not self.members:
            raise ValueError("Ensemble cần ít nhất 1 mô hình thành viên hợp lệ.")

        # Suy ra tập cột đặc trưng hợp nhất để tshark trích xuất 1 lần cho mọi mô hình thành viên
        seen = set()
        self.feature_columns: list[str] = []
        for predictor, _ in self.members:
            for col in predictor.feature_columns:
                if col not in seen:
                    seen.add(col)
                    self.feature_columns.append(col)
        self.label_mapping = dict(INDEX_TO_LABEL)

    def predict_proba_rows(
        self,
        raw_rows: list[dict],
        live_or_pcap: bool = False,
        chunk_size: int = 50_000,
    ) -> np.ndarray:
        if not raw_rows:
            return np.empty((0, len(LABELS)), dtype=np.float32)
        # Khi chạy trên luồng PCAP / Live thực địa (card thu sóng khác phòng lab AWID3),
        # tăng trọng số cho LightGBM vì mô hình này đã loại bỏ các cột đồng hồ/phần cứng
        active_weights = []
        for predictor, w in self.members:
            if live_or_pcap and predictor.model_name == "lightgbm":
                active_weights.append(0.75)
            elif live_or_pcap:
                active_weights.append(0.125)
            else:
                active_weights.append(w)
        total_w = sum(active_weights)
        blended = np.zeros((len(raw_rows), len(LABELS)), dtype=np.float32)
        for (predictor, _), w in zip(self.members, active_weights):
            blended += (w / total_w) * predictor.predict_proba_rows(
                raw_rows, live_or_pcap=live_or_pcap, chunk_size=chunk_size
            )
        return blended

    def predict_rows(
        self,
        raw_rows: list[dict],
        live_or_pcap: bool = False,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        probs = self.predict_proba_rows(raw_rows, live_or_pcap=live_or_pcap)
        if len(probs) == 0:
            return (
                np.empty(0, dtype=np.int64),
                np.empty(0, dtype=np.float32),
                probs,
            )
        pred_indices = probs.argmax(axis=1).astype(np.int64)
        confidences = probs.max(axis=1).astype(np.float32)
        return pred_indices, confidences, probs


def load_predictor(
    model_name: str = "lightgbm",
    root_dir: Path = PROJECT_ROOT,
) -> SingleModelPredictor | EnsemblePredictor:
    """Khởi tạo bộ dự đoán theo tên ('lightgbm', 'random_forest', 'mlp', hoặc 'ensemble')."""
    key = model_name.strip().lower()
    if key not in SUPPORTED_MODELS:
        raise ValueError(f"Mô hình không hợp lệ '{model_name}'. Hỗ trợ: {', '.join(SUPPORTED_MODELS)}")
    if key == "ensemble":
        return EnsemblePredictor(root_dir=root_dir)
    return SingleModelPredictor(key, root_dir=root_dir)
