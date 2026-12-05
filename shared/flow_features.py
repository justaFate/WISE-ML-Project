"""Causal damped incremental flow and wireless state features (O(1) per packet for both batch Parquet and live CLI)."""

import math
from pathlib import Path

import numpy as np

FLOW_FEATURE_COLUMNS: list[str] = [
    "flow.src_iat",
    "flow.src_pkt_rate_1s",
    "flow.src_byte_rate_1s",
    "flow.conv_pkt_rate_1s",
    "flow.conv_mean_len_1s",
    "flow.conv_std_len_1s",
    "flow.src_mgmt_ratio_1s",
    "flow.src_port_churn_1s",
]

DECAY_TAU_SEC = 1.0
SESSION_RESET_SEC = 30.0
MAX_TRACKED_KEYS = 65_536


def _clean_str(val: object) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    if not s or s.lower() in ("nan", "none", "?", "<missing>"):
        return ""
    if "," in s:
        s = s.split(",", 1)[0].strip()
    return s


def _safe_float(val: object, default: float = 0.0) -> float:
    s = _clean_str(val)
    if not s:
        return default
    try:
        v = float(s)
        return v if math.isfinite(v) else default
    except ValueError:
        return default


class CausalFlowExtractor:
    """Computes O(1) exponentially damped causal per-transmitter and bidirectional conversation statistics."""

    def __init__(self, tau_sec: float = DECAY_TAU_SEC):
        self.tau_sec = tau_sec
        self.reset()

    def reset(self) -> None:
        self._global_last_ts: float | None = None
        self._src_ts: dict[str, float] = {}
        self._src_rate: dict[str, float] = {}
        self._src_bytes: dict[str, float] = {}
        self._src_mgmt: dict[str, float] = {}
        self._src_dport: dict[str, str] = {}
        self._src_churn: dict[str, float] = {}

        self._conv_ts: dict[tuple[str, str], float] = {}
        self._conv_rate: dict[tuple[str, str], float] = {}
        self._conv_mean_len: dict[tuple[str, str], float] = {}
        self._conv_sq_len: dict[tuple[str, str], float] = {}

    def _evict_if_full(self) -> None:
        if len(self._src_ts) > MAX_TRACKED_KEYS or len(self._conv_ts) > MAX_TRACKED_KEYS:
            self.reset()

    def step(
        self,
        ts: float,
        frame_len: float,
        fc_type: str,
        src_entity: str,
        dst_entity: str,
        dst_port: str,
    ) -> tuple[float, float, float, float, float, float, float, float]:
        if self._global_last_ts is not None and ts < self._global_last_ts - 1.0:
            self.reset()
        self._global_last_ts = ts
        self._evict_if_full()

        src_key = src_entity or "anon_src"
        dst_key = dst_entity or "anon_dst"
        conv_key = (src_key, dst_key) if src_key <= dst_key else (dst_key, src_key)
        is_mgmt = 1.0 if fc_type == "0" else 0.0

        prev_src_t = self._src_ts.get(src_key)
        if prev_src_t is None or ts < prev_src_t or (ts - prev_src_t) > SESSION_RESET_SEC:
            iat = 10.0
            s_rate = 1.0
            s_bytes = frame_len
            s_mgmt = is_mgmt
            s_churn = 0.0
        else:
            dt = ts - prev_src_t
            iat = dt if dt < 10.0 else 10.0
            alpha = math.exp(-dt / self.tau_sec) if dt > 0.0 else 1.0
            s_rate = self._src_rate[src_key] * alpha + 1.0
            s_bytes = self._src_bytes[src_key] * alpha + frame_len
            s_mgmt = self._src_mgmt[src_key] * alpha + is_mgmt
            port_changed = 1.0 if (dst_port and dst_port != self._src_dport.get(src_key, dst_port)) else 0.0
            s_churn = self._src_churn[src_key] * alpha + port_changed

        self._src_ts[src_key] = ts
        self._src_rate[src_key] = s_rate
        self._src_bytes[src_key] = s_bytes
        self._src_mgmt[src_key] = s_mgmt
        self._src_churn[src_key] = s_churn
        if dst_port:
            self._src_dport[src_key] = dst_port

        prev_conv_t = self._conv_ts.get(conv_key)
        if prev_conv_t is None or ts < prev_conv_t or (ts - prev_conv_t) > SESSION_RESET_SEC:
            c_rate = 1.0
            c_mean = frame_len
            c_sq = frame_len * frame_len
        else:
            dt_c = ts - prev_conv_t
            alpha_c = math.exp(-dt_c / self.tau_sec) if dt_c > 0.0 else 1.0
            c_rate = self._conv_rate[conv_key] * alpha_c + 1.0
            w = 1.0 / c_rate
            c_mean = self._conv_mean_len[conv_key] * (1.0 - w) + frame_len * w
            c_sq = self._conv_sq_len[conv_key] * (1.0 - w) + (frame_len * frame_len) * w

        self._conv_ts[conv_key] = ts
        self._conv_rate[conv_key] = c_rate
        self._conv_mean_len[conv_key] = c_mean
        self._conv_sq_len[conv_key] = c_sq

        variance = c_sq - c_mean * c_mean
        c_std = math.sqrt(variance) if variance > 0.0 else 0.0

        return (
            iat,
            s_rate,
            s_bytes,
            c_rate,
            c_mean,
            c_std,
            s_mgmt / s_rate,
            s_churn,
        )

    def transform_rows(self, raw_rows: list[dict]) -> np.ndarray:
        out = np.empty((len(raw_rows), len(FLOW_FEATURE_COLUMNS)), dtype=np.float32)
        fallback_t = (self._global_last_ts or 0.0)
        for i, row in enumerate(raw_rows):
            ts = _safe_float(row.get("frame.time_epoch"), default=-1.0)
            if ts < 0.0:
                fallback_t += 0.01
                ts = math.floor(fallback_t)
            else:
                ts = math.floor(ts)
            flen = _safe_float(row.get("frame.len"), default=60.0)
            fc_type = _clean_str(row.get("wlan.fc.type"))
            src = (
                _clean_str(row.get("ip.src"))
                or _clean_str(row.get("wlan.ta"))
                or _clean_str(row.get("wlan.sa"))
                or _clean_str(row.get("eth.src"))
            )
            dst = (
                _clean_str(row.get("ip.dst"))
                or _clean_str(row.get("wlan.ra"))
                or _clean_str(row.get("wlan.da"))
                or _clean_str(row.get("eth.dst"))
            )
            dport = _clean_str(row.get("tcp.dstport")) or _clean_str(row.get("udp.dstport"))
            out[i] = self.step(ts, flen, fc_type, src, dst, dport)
        return out


def compute_flow_features_from_parquet(parquet_path: str | Path, batch_size: int = 250_000) -> np.ndarray:
    """Compute causal flow features across the full chronological Parquet stream before any row subsampling."""
    import pyarrow.parquet as pq

    pf = pq.ParquetFile(parquet_path)
    total_rows = pf.metadata.num_rows
    available = set(pf.schema_arrow.names)

    needed = [
        c for c in (
            "frame.time_epoch", "frame.len", "wlan.fc.type",
            "ip.src", "ip.dst", "wlan.ta", "wlan.sa", "wlan.ra", "wlan.da",
            "tcp.dstport", "udp.dstport",
        )
        if c in available
    ]

    extractor = CausalFlowExtractor()
    out = np.empty((total_rows, len(FLOW_FEATURE_COLUMNS)), dtype=np.float32)
    offset = 0
    fallback_t = 0.0

    for batch in pf.iter_batches(batch_size=batch_size, columns=needed):
        cols = {name: batch.column(name).to_pylist() for name in needed}
        n = batch.num_rows

        ts_col = cols.get("frame.time_epoch", [None] * n)
        len_col = cols.get("frame.len", [None] * n)
        fct_col = cols.get("wlan.fc.type", [None] * n)
        ips_col = cols.get("ip.src", [None] * n)
        ipd_col = cols.get("ip.dst", [None] * n)
        ta_col = cols.get("wlan.ta", [None] * n)
        sa_col = cols.get("wlan.sa", [None] * n)
        ra_col = cols.get("wlan.ra", [None] * n)
        da_col = cols.get("wlan.da", [None] * n)
        tdp_col = cols.get("tcp.dstport", [None] * n)
        udp_col = cols.get("udp.dstport", [None] * n)

        for i in range(n):
            ts = _safe_float(ts_col[i], default=-1.0)
            if ts < 0.0:
                fallback_t += 0.01
                ts = fallback_t
            flen = _safe_float(len_col[i], default=60.0)
            fc_type = _clean_str(fct_col[i])
            src = _clean_str(ips_col[i]) or _clean_str(ta_col[i]) or _clean_str(sa_col[i])
            dst = _clean_str(ipd_col[i]) or _clean_str(ra_col[i]) or _clean_str(da_col[i])
            dport = _clean_str(tdp_col[i]) or _clean_str(udp_col[i])
            out[offset + i] = extractor.step(ts, flen, fc_type, src, dst, dport)
        offset += n

    return out
