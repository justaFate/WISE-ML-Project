"""Feature normalization pipeline for batch DataFrames and streaming packet dictionaries."""

import math
import numpy as np

from shared.flow_features import FLOW_FEATURE_COLUMNS, CausalFlowExtractor

FLOAT32_LIMIT = 1e30
FLOW_FEATURE_SET = frozenset(FLOW_FEATURE_COLUMNS)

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

PROTOCOL_PRESENCE_COLUMNS = frozenset({
    "ssdp", "arp", "dns", "dhcp", "mdns", "nbns", "llc", "eapol", "http",
})


def _clamp_float32(val: float) -> float:
    if not math.isfinite(val):
        return 0.0
    if val > FLOAT32_LIMIT:
        return FLOAT32_LIMIT
    if val < -FLOAT32_LIMIT:
        return -FLOAT32_LIMIT
    return val


def log_compress_features(X: np.ndarray) -> np.ndarray:
    """Signed log1p compression for wide-range protocol counters prior to linear standardization."""
    return np.sign(X) * np.log1p(np.abs(np.clip(X, -1e20, 1e20)))


def parse_ie_length_sum(raw: str) -> float:
    total = 0.0
    found = False
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        try:
            total += float(p)
            found = True
        except ValueError:
            continue
    return _clamp_float32(total) if found else math.nan


def adapt_ethernet_row_if_needed(row: dict) -> dict:
    """Normalize decrypted Ethernet or Open-WLAN L3 Data frames to match WPA2-decrypted training headers."""
    has_l3 = bool(row.get("ip.src") or row.get("ipv6.src") or row.get("arp.src.proto_ipv4"))
    if row.get("wlan.fc.type") not in (None, ""):
        if str(row.get("wlan.fc.type")).strip() == "2" and has_l3:
            if str(row.get("wlan.fc.protected", "")).strip().lower() in ("0", "false", ""):
                adapted = dict(row)
                adapted["wlan.fc.protected"] = "1"
                return adapted
        return row
    if not (row.get("eth.src") or has_l3):
        return row
    adapted = dict(row)
    adapted.setdefault("frame.encap_type", "23")
    adapted["wlan.fc.type"] = "2"
    adapted["wlan.fc.subtype"] = "8"
    adapted["wlan.fc.ds"] = "0x01"
    adapted["wlan.fc.protected"] = "1"
    adapted["llc"] = "llc"
    if adapted.get("eth.src") and not adapted.get("wlan.sa"):
        adapted["wlan.sa"] = adapted["eth.src"]
    if adapted.get("eth.dst") and not adapted.get("wlan.da"):
        adapted["wlan.da"] = adapted["eth.dst"]
    return adapted


def convert_dataframe_to_float32(
    df,
    feature_cols: list[str],
    cat_maps: dict,
    fit_cats: bool = False,
) -> np.ndarray:
    """Convert a feature DataFrame (numeric, hex, boolean, IE lists, categorical) into a float32 matrix."""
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
            arr = np.clip(s.to_numpy(dtype=np.float64, na_value=np.nan), -FLOAT32_LIMIT, FLOAT32_LIMIT)
            out[:, i] = arr.astype(np.float32)
            continue

        num = pd.to_numeric(s, errors="coerce")
        rem_mask = s.notna() & num.isna()

        if rem_mask.any():
            rem = s[rem_mask].astype(str).str.strip()
            if col_name == "wlan.tag.length":
                num.loc[rem.index] = rem.apply(parse_ie_length_sum)
            elif col_name != "wlan.tag":
                has_comma = rem.str.contains(",", regex=False)
                if has_comma.any():
                    rem = rem.where(~has_comma, rem.str.split(",").str[0].str.strip())
                    num_split = pd.to_numeric(rem, errors="coerce")
                    valid_split = num_split.notna()
                    if valid_split.any():
                        num.loc[rem[valid_split].index] = num_split[valid_split]

            still_hex = s.notna() & num.isna()
            if still_hex.any():
                rem_h = s[still_hex].astype(str).str.strip()
                if col_name != "wlan.tag":
                    rem_h = rem_h.str.split(",").str[0].str.strip()
                is_hex = rem_h.str.startswith(("0x", "0X"))
                if is_hex.any():
                    hex_vals = rem_h[is_hex].apply(
                        lambda x: _clamp_float32(float(int(x, 16)))
                        if len(x) > 2 and all(c in "0123456789abcdefABCDEF" for c in x[2:])
                        else np.nan
                    )
                    num.loc[rem_h[is_hex].index] = hex_vals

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
    """Real-time feature encoder converting packet dictionaries into model-ready float32 arrays."""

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
        self.has_flow_features = any(c in FLOW_FEATURE_SET for c in feature_columns)
        self.flow_extractor = CausalFlowExtractor() if self.has_flow_features else None
        self._flow_col_to_idx = {name: idx for idx, name in enumerate(FLOW_FEATURE_COLUMNS)}

    def reset_stream_state(self) -> None:
        if self.flow_extractor is not None:
            self.flow_extractor.reset()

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

        if col_name == "wlan.tag.length" and "," in s:
            s_sum = parse_ie_length_sum(s)
            return s_sum if math.isfinite(s_sum) else default_v

        if col_name == "wlan.tag":
            cmap = self.category_maps.get(col_name)
            if cmap and s in cmap:
                return float(cmap[s])
            if "," in s:
                s = s.split(",", 1)[0].strip()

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
                if col_name in PROTOCOL_PRESENCE_COLUMNS and cmap:
                    return float(next(iter(cmap.values())))
            elif col_name in PROTOCOL_PRESENCE_COLUMNS:
                return 1.0
            return default_v

    def transform_batch(
        self,
        raw_rows: list[dict],
        suppress_session_clocks: bool = False,
    ) -> np.ndarray:
        prepared = [adapt_ethernet_row_if_needed(r) for r in raw_rows] if suppress_session_clocks else raw_rows
        n_rows = len(prepared)
        n_cols = len(self.feature_columns)
        X = np.empty((n_rows, n_cols), dtype=np.float32)

        flow_matrix = self.flow_extractor.transform_rows(prepared) if self.flow_extractor is not None else None

        for c_idx, col_name in enumerate(self.feature_columns):
            if flow_matrix is not None and col_name in self._flow_col_to_idx:
                X[:, c_idx] = flow_matrix[:, self._flow_col_to_idx[col_name]]
                continue
            if col_name in self.zeroed_columns:
                X[:, c_idx] = 0.0
                continue
            default_v = float(self.col_defaults.get(col_name, 0.0))
            if suppress_session_clocks and col_name in SESSION_CLOCK_COLUMNS:
                X[:, c_idx] = default_v
                continue
            for r_idx, row in enumerate(prepared):
                raw_val = row.get(col_name)
                if (raw_val is None or raw_val == "") and col_name == "wlan_radio.signal_dbm":
                    raw_val = row.get("radiotap.dbm_antsignal")
                if raw_val is None or raw_val == "":
                    X[r_idx, c_idx] = default_v
                else:
                    X[r_idx, c_idx] = self._parse_val(raw_val, col_name)
        return X
