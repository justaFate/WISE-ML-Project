"""Đường ống chuẩn hóa đặc trưng dùng chung cho huấn luyện và suy luận thời gian thực (CSV / PCAP / Live tshark)."""

import math
import numpy as np

FLOAT32_LIMIT = 1e30

# Các trường đồng hồ phiên đo dễ gây trôi phân phối (Timestamp Drift) khi bắt gói thực tế năm 2026 so với AWID3 (2020)
SESSION_CLOCK_COLUMNS = frozenset({
    "frame.time",
    "frame.time_relative",
    "radiotap.mactime",
    "radiotap.timestamp.ts",
    "wlan.fixed.timestamp",
    "wlan_radio.end_tsf",
    "wlan_radio.start_tsf",
    "wlan_radio.timestamp",
    "tcp.time_relative",
})


def _clamp_float32(val: float) -> float:
    if not math.isfinite(val):
        return 0.0
    if val > FLOAT32_LIMIT:
        return FLOAT32_LIMIT
    if val < -FLOAT32_LIMIT:
        return -FLOAT32_LIMIT
    return val


def convert_dataframe_to_float32(
    df,
    feature_cols: list[str],
    cat_maps: dict,
    fit_cats: bool = False,
) -> np.ndarray:
    """Chuyển đổi DataFrame đặc trưng sang ma trận float32 (hỗ trợ số, hex 0x..., boolean, text)."""
    import pandas as pd

    n_rows = len(df)
    n_cols = len(feature_cols)
    out = np.full((n_rows, n_cols), np.nan, dtype=np.float32)

    for i, col_name in enumerate(feature_cols):
        s = df[col_name]
        if pd.api.types.is_bool_dtype(s):
            out[:, i] = s.to_numpy(dtype=np.float32)
            continue
        if pd.api.types.is_numeric_dtype(s):
            arr = s.to_numpy(dtype=np.float64, na_value=np.nan)
            arr = np.clip(arr, -FLOAT32_LIMIT, FLOAT32_LIMIT)
            out[:, i] = arr.astype(np.float32)
            continue

        num = pd.to_numeric(s, errors="coerce")
        rem_mask = s.notna() & num.isna()

        if rem_mask.any():
            rem = s[rem_mask].astype(str).str.strip()
            has_comma = rem.str.contains(",", regex=False)
            if has_comma.any():
                rem = rem.where(~has_comma, rem.str.split(",").str[0].str.strip())
                num_split = pd.to_numeric(rem, errors="coerce")
                valid_split = num_split.notna()
                if valid_split.any():
                    num.loc[rem[valid_split].index] = num_split[valid_split]

            is_hex = rem.str.startswith(("0x", "0X"))
            if is_hex.any():
                hex_vals = rem[is_hex].apply(
                    lambda x: _clamp_float32(float(int(x, 16)))
                    if len(x) > 2 and all(c in "0123456789abcdefABCDEF" for c in x[2:])
                    else np.nan
                )
                num.loc[rem[is_hex].index] = hex_vals

            still_mask = s.notna() & num.isna()
            if still_mask.any():
                rem2 = s[still_mask].astype(str).str.strip()
                low = rem2.str.lower()
                num.loc[rem2[low == "true"].index] = 1.0
                num.loc[rem2[low == "false"].index] = 0.0

                cat_mask = s.notna() & num.isna()
                if cat_mask.any():
                    rem3 = s[cat_mask].astype(str).str.strip()
                    cmap = cat_maps.setdefault(col_name, {})
                    if fit_cats:
                        for v in rem3.unique():
                            if v and v.lower() not in ("nan", "none", "?") and v not in cmap:
                                cmap[v] = float(len(cmap) + 1)
                    num.loc[rem3.index] = rem3.map(cmap)

        arr = np.clip(num.to_numpy(dtype=np.float64, na_value=np.nan), -FLOAT32_LIMIT, FLOAT32_LIMIT)
        out[:, i] = arr.astype(np.float32)
    return out


class LiveFeatureProcessor:
    """Bộ tiền xử lý thời gian thực cho các gói tin đọc từ CSV, PCAP hoặc luồng trực tiếp tshark."""

    def __init__(
        self,
        feature_columns: list[str],
        col_defaults: dict,
        category_maps: dict | None = None,
        zeroed_columns: set[str] | frozenset[str] | None = None,
    ):
        self.feature_columns = feature_columns
        self.col_defaults = col_defaults
        self.category_maps = category_maps or {}
        self.zeroed_columns = set(zeroed_columns) if zeroed_columns else set()

    def _parse_val(self, val: object, col_name: str) -> float:
        default_v = float(self.col_defaults.get(col_name, 0.0))
        if val is None:
            return default_v
        if isinstance(val, bool):
            return 1.0 if val else 0.0
        if isinstance(val, (int, float)):
            if not math.isfinite(val):
                return default_v
            return _clamp_float32(float(val))
        s = str(val).strip()
        if not s or s.lower() in ("nan", "none", "?"):
            return default_v
        if "," in s:
            s = s.split(",", 1)[0].strip()
        if s.startswith(("0x", "0X")):
            try:
                return _clamp_float32(float(int(s, 16)))
            except (ValueError, OverflowError):
                return default_v
        low = s.lower()
        if low == "true":
            return 1.0
        if low == "false":
            return 0.0
        try:
            return _clamp_float32(float(s))
        except (ValueError, OverflowError):
            cmap = self.category_maps.get(col_name)
            if cmap:
                mapped = cmap.get(s)
                if mapped is not None:
                    return float(mapped)
                # Đối với cột giao thức mức cờ (như ssdp, dns, arp...) khi tshark xuất tên giao thức
                return 1.0 if default_v == 0.0 and col_name in ("ssdp", "arp", "dns", "dhcp", "mdns", "nbns", "llc") else default_v
            return default_v

    def transform_batch(
        self,
        raw_rows: list[dict],
        suppress_session_clocks: bool = False,
    ) -> np.ndarray:
        n_rows = len(raw_rows)
        n_cols = len(self.feature_columns)
        X = np.empty((n_rows, n_cols), dtype=np.float32)

        for c_idx, col_name in enumerate(self.feature_columns):
            if col_name in self.zeroed_columns:
                X[:, c_idx] = 0.0
                continue
            default_v = float(self.col_defaults.get(col_name, 0.0))
            if suppress_session_clocks and col_name in SESSION_CLOCK_COLUMNS:
                X[:, c_idx] = default_v
                continue
            for r_idx, row in enumerate(raw_rows):
                raw_val = row.get(col_name)
                # Tương thích chéo giữa radiotap.dbm_antsignal và wlan_radio.signal_dbm khi bắt gói qua card thực
                if (raw_val is None or raw_val == "") and col_name == "wlan_radio.signal_dbm":
                    raw_val = row.get("radiotap.dbm_antsignal")
                if raw_val is None or raw_val == "":
                    X[r_idx, c_idx] = default_v
                else:
                    X[r_idx, c_idx] = self._parse_val(raw_val, col_name)
        return X
