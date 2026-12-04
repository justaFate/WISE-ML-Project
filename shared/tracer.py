"""Multi-layer attack source attribution, session-level incident grouping, and stateful live alert deduplication."""

from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import time

import numpy as np

from shared.config import (
    IMPERSONATION_LABELS,
    LABELS,
    NETWORK_LAYER_LABELS,
    NORMAL_INDEX,
    TIME_COLUMN,
    freq_to_channel,
)
from shared.oui import (
    estimate_proximity_from_dbm,
    is_broadcast_or_multicast_mac,
    lookup_mac_vendor,
    normalize_mac,
    normalize_token,
)

ATTACK_SEVERITY: dict[str, str] = {
    "Krack": "CRITICAL",
    "Kr00k": "CRITICAL",
    "Evil_Twin": "CRITICAL",
    "RogueAP": "CRITICAL",
    "Malware": "CRITICAL",
    "Botnet": "HIGH",
    "SQL_Injection": "HIGH",
    "Website_spoofing": "HIGH",
    "SSH": "HIGH",
    "SSDP": "HIGH",
    "Deauth": "MEDIUM",
    "Disas": "MEDIUM",
    "(Re)Assoc": "MEDIUM",
}


def _parse_float(val: object) -> float | None:
    tok = normalize_token(val)
    if tok is None:
        return None
    try:
        num = float(tok)
        return num if math.isfinite(num) else None
    except ValueError:
        return None


def _to_iso_utc(epoch_sec: float | None) -> str:
    if epoch_sec is None or not math.isfinite(epoch_sec):
        return datetime.now(tz=timezone.utc).isoformat(timespec="milliseconds")
    try:
        return datetime.fromtimestamp(float(epoch_sec), tz=timezone.utc).isoformat(timespec="milliseconds")
    except (OSError, OverflowError, ValueError):
        return datetime.now(tz=timezone.utc).isoformat(timespec="milliseconds")


def _top_valid_values(
    rows: list[dict],
    columns: list[str],
    is_mac: bool = False,
    allow_broadcast_mac: bool = False,
) -> tuple[str | None, str | None, float]:
    n_total = max(len(rows), 1)
    for col in columns:
        counts: Counter[str] = Counter()
        for r in rows:
            raw = r.get(col)
            if is_mac:
                val = normalize_mac(raw)
                if not val:
                    continue
                if not allow_broadcast_mac and is_broadcast_or_multicast_mac(val):
                    continue
            else:
                val = normalize_token(raw)
                if not val or val in ("0.0.0.0", "255.255.255.255", "::"):
                    continue
            counts[val] += 1
        if counts:
            best_val, best_cnt = counts.most_common(1)[0]
            return col, best_val, round(best_cnt / n_total, 3)
    return None, None, 0.0


def _most_common_port(rows: list[dict], cols: list[str]) -> int | None:
    counts: Counter[int] = Counter()
    for r in rows:
        for c in cols:
            v = _parse_float(r.get(c))
            if v is not None and 0 < int(v) <= 65535:
                counts[int(v)] += 1
                break
    return counts.most_common(1)[0][0] if counts else None


def _session_anchor(row: dict, label: str) -> str:
    bssid = normalize_mac(row.get("wlan.bssid"))
    if label in NETWORK_LAYER_LABELS:
        src_ip = (
            normalize_token(row.get("ip.src"))
            or normalize_token(row.get("ipv6.src"))
            or normalize_token(row.get("arp.src.proto_ipv4"))
        )
        if src_ip:
            return src_ip
        src_mac = normalize_mac(row.get("wlan.sa")) or normalize_mac(row.get("eth.src"))
        return src_mac or bssid or "l3_session"
    if bssid and not is_broadcast_or_multicast_mac(bssid):
        return bssid
    src_mac = normalize_mac(row.get("wlan.ta")) or normalize_mac(row.get("wlan.sa"))
    return src_mac or "l2_session"


def attribute_incident_frames(
    rows: list[dict],
    attack_label: str,
    extra_notes: list[str] | None = None,
) -> dict:
    """Extract primary attacker source, victim target, and RF context for an incident session."""
    _, bssid_val, _ = _top_valid_values(rows, ["wlan.bssid"], is_mac=True, allow_broadcast_mac=False)
    _, ssid_val, _ = _top_valid_values(rows, ["wlan.ssid"], is_mac=False)

    channels: Counter[int] = Counter()
    for r in rows:
        ch = _parse_float(r.get("wlan_radio.channel"))
        if ch is not None and 1 <= int(ch) <= 233:
            channels[int(ch)] += 1
        else:
            freq = _parse_float(r.get("wlan_radio.frequency")) or _parse_float(r.get("radiotap.channel.freq"))
            conv = freq_to_channel(freq)
            if conv is not None:
                channels[conv] += 1
    channel = channels.most_common(1)[0][0] if channels else None

    dbm_vals = []
    for r in rows:
        v = _parse_float(r.get("wlan_radio.signal_dbm"))
        if v is None:
            v = _parse_float(r.get("radiotap.dbm_antsignal"))
        if v is not None and -130.0 <= v <= 0.0:
            dbm_vals.append(v)
    dbm_median = round(float(np.median(dbm_vals)), 1) if dbm_vals else None
    dbm_std = round(float(np.std(dbm_vals)), 2) if len(dbm_vals) >= 2 else 0.0

    src_port = _most_common_port(rows, ["tcp.srcport", "udp.srcport"])
    dst_port = _most_common_port(rows, ["tcp.dstport", "udp.dstport"])

    if attack_label in NETWORK_LAYER_LABELS:
        src_col, src_val, src_share = _top_valid_values(
            rows, ["ip.src", "ipv6.src", "arp.src.proto_ipv4"], is_mac=False
        )
        src_mac_col, src_mac, mac_share = _top_valid_values(
            rows, ["wlan.sa", "wlan.ta", "eth.src", "arp.src.hw_mac"], is_mac=True, allow_broadcast_mac=False
        )
        if src_val is None and src_mac is not None:
            src_col, src_val, src_share = src_mac_col, src_mac, mac_share

        dst_col, dst_val, _ = _top_valid_values(
            rows, ["ip.dst", "ipv6.dst", "arp.dst.proto_ipv4"], is_mac=False
        )
        dst_mac_col, dst_mac, _ = _top_valid_values(
            rows, ["wlan.da", "wlan.ra", "eth.dst", "arp.dst.hw_mac"], is_mac=True, allow_broadcast_mac=True
        )
        if dst_val is None and dst_mac is not None:
            dst_col, dst_val = dst_mac_col, dst_mac
    elif attack_label in IMPERSONATION_LABELS:
        src_col, src_val, src_share = _top_valid_values(
            rows, ["wlan.ta", "wlan.sa", "wlan.bssid"], is_mac=True, allow_broadcast_mac=False
        )
        src_mac = src_val
        dst_col, dst_val, _ = _top_valid_values(
            rows, ["wlan.da", "wlan.ra"], is_mac=True, allow_broadcast_mac=True
        )
        dst_mac = normalize_mac(dst_val)
    else:
        src_col, src_val, src_share = _top_valid_values(
            rows, ["wlan.sa", "wlan.ta", "eth.src", "ip.src"], is_mac=False
        )
        src_mac = normalize_mac(src_val)
        if not src_mac:
            _, src_mac, _ = _top_valid_values(
                rows, ["wlan.sa", "wlan.ta", "eth.src"], is_mac=True, allow_broadcast_mac=False
            )
        dst_col, dst_val, _ = _top_valid_values(
            rows, ["wlan.da", "wlan.ra", "eth.dst", "ip.dst"], is_mac=False
        )
        dst_mac = normalize_mac(dst_val)

    src_vendor = lookup_mac_vendor(src_mac) if src_mac else None
    dst_vendor = lookup_mac_vendor(dst_mac) if dst_mac else None
    bssid_vendor = lookup_mac_vendor(bssid_val) if bssid_val else None

    impersonation = attack_label in IMPERSONATION_LABELS
    note = extra_notes[0] if extra_notes else None
    if note is None:
        if attack_label in ("Deauth", "Disas", "Kr00k"):
            if src_mac and bssid_val and src_mac == bssid_val:
                note = (
                    f"Mạo danh MAC của AP ({bssid_val}) để phát khung ngắt kết nối "
                    f"(cự ly ước lượng: {estimate_proximity_from_dbm(dbm_median) or 'N/A'}, RSSI={dbm_median} dBm)."
                )
            else:
                note = "Khung quản trị 802.11 không xác thực; địa chỉ MAC nguồn có thể bị giả mạo (MAC Spoofing)."
        elif attack_label in ("Evil_Twin", "RogueAP"):
            note = (
                f"Điểm truy cập giả mạo / trái phép phát BSSID={bssid_val or src_mac or 'N/A'}"
                + (f" nhái SSID='{ssid_val}'" if ssid_val else "")
                + (f" trên kênh {channel}." if channel else ".")
            )

    return {
        "source": {
            "column": src_col,
            "value": src_val,
            "share": src_share,
            "mac": src_mac,
            "vendor": src_vendor,
            "port": src_port,
        } if src_val else None,
        "target": {
            "column": dst_col,
            "value": dst_val,
            "mac": dst_mac,
            "vendor": dst_vendor,
            "port": dst_port,
        } if dst_val else None,
        "bssid": bssid_val,
        "bssid_vendor": bssid_vendor,
        "ssid": ssid_val,
        "channel": channel,
        "signal_strength_dbm_median": dbm_median,
        "signal_strength_dbm_std": dbm_std,
        "estimated_proximity": estimate_proximity_from_dbm(dbm_median),
        "impersonation": impersonation,
        "attribution_note": note,
    }


def build_incidents_from_predictions(
    raw_rows: list[dict],
    predicted_indices: np.ndarray,
    confidences: np.ndarray,
    minimum_confidence: float = 0.55,
    gap_seconds: float = 30.0,
    min_frames: int = 1,
    context_notes: dict[int, str] | None = None,
) -> list[dict]:
    """Aggregate attack frames into session-level security incidents keyed by attack type and network/source anchor."""
    notes_map = context_notes or {}
    attack_records: list[tuple[float, int, int, float, dict, str | None]] = []
    fallback_clock = 0.0

    for idx, (cls_idx, conf) in enumerate(zip(predicted_indices, confidences)):
        cls_id = int(cls_idx)
        conf_f = float(conf)
        if cls_id == NORMAL_INDEX or conf_f < minimum_confidence:
            continue
        row = raw_rows[idx]
        ts = _parse_float(row.get(TIME_COLUMN))
        if ts is None:
            fallback_clock += 0.01
            ts = fallback_clock
        attack_records.append((ts, idx, cls_id, conf_f, row, notes_map.get(idx)))

    if not attack_records:
        return []

    attack_records.sort(key=lambda item: (item[0], item[1]))

    by_session: dict[tuple[int, str], list[tuple[float, int, int, float, dict, str | None]]] = {}
    for rec in attack_records:
        label = LABELS[rec[2]]
        anchor = _session_anchor(rec[4], label)
        by_session.setdefault((rec[2], anchor), []).append(rec)

    raw_incidents: list[dict] = []
    for (cls_id, _), items in by_session.items():
        clusters: list[list[tuple[float, int, int, float, dict, str | None]]] = [[items[0]]]
        for rec in items[1:]:
            if rec[0] - clusters[-1][-1][0] > gap_seconds:
                clusters.append([rec])
            else:
                clusters[-1].append(rec)

        label = LABELS[cls_id]
        for cluster in clusters:
            if len(cluster) < min_frames:
                continue
            t_start = cluster[0][0]
            t_end = cluster[-1][0]
            confs = [c[3] for c in cluster]
            cluster_rows = [c[4] for c in cluster]
            cluster_notes = [c[5] for c in cluster if c[5]]
            attr = attribute_incident_frames(cluster_rows, label, extra_notes=cluster_notes)
            raw_incidents.append({
                "_sort_ts": t_start,
                "time_start": _to_iso_utc(t_start),
                "time_end": _to_iso_utc(t_end),
                "duration_seconds": round(max(0.0, t_end - t_start), 3),
                "attack": label,
                "severity": ATTACK_SEVERITY.get(label, "MEDIUM"),
                "frames": len(cluster),
                "confidence": round(float(np.mean(confs)), 4),
                "confidence_max": round(float(np.max(confs)), 4),
                **attr,
            })

    raw_incidents.sort(key=lambda inc: inc["_sort_ts"])
    for idx, inc in enumerate(raw_incidents, start=1):
        inc.pop("_sort_ts", None)
        inc["incident_id"] = f"INC-{idx:04d}"
    return raw_incidents


class LiveIncidentMerger:
    """Deduplicates and merges ongoing attacks across streaming batches with configurable alert cooldown."""

    def __init__(self, gap_seconds: float = 30.0, cooldown_seconds: float = 10.0, min_frames: int = 2):
        self.gap_seconds = gap_seconds
        self.cooldown_seconds = cooldown_seconds
        self.min_frames = min_frames
        self._sessions: dict[tuple[str, str], dict] = {}
        self._completed: list[dict] = []
        self._counter = 0

    def ingest_batch(
        self,
        raw_rows: list[dict],
        predicted_indices: np.ndarray,
        confidences: np.ndarray,
        minimum_confidence: float = 0.55,
        context_notes: dict[int, str] | None = None,
    ) -> list[tuple[str, dict]]:
        batch_incs = build_incidents_from_predictions(
            raw_rows,
            predicted_indices,
            confidences,
            minimum_confidence=minimum_confidence,
            gap_seconds=self.gap_seconds,
            min_frames=1,
            context_notes=context_notes,
        )
        now_wall = time.monotonic()
        emitted: list[tuple[str, dict]] = []

        for inc in batch_incs:
            src_val = (inc.get("source") or {}).get("value") or inc.get("bssid") or "unknown"
            key = (inc["attack"], src_val)
            existing = self._sessions.get(key)

            if existing is not None and (now_wall - existing["_last_wall"]) <= self.gap_seconds:
                prev_frames = existing["frames"]
                new_total = prev_frames + inc["frames"]
                existing["confidence"] = round(
                    (existing["confidence"] * prev_frames + inc["confidence"] * inc["frames"]) / new_total, 4
                )
                existing["confidence_max"] = max(existing["confidence_max"], inc["confidence_max"])
                existing["frames"] = new_total
                existing["time_end"] = inc["time_end"]
                existing["_last_wall"] = now_wall
                if not existing.get("ssid") and inc.get("ssid"):
                    existing["ssid"] = inc["ssid"]

                if not existing["_alerted"] and existing["frames"] >= self.min_frames:
                    self._counter += 1
                    existing["incident_id"] = f"LIVE-{self._counter:04d}"
                    existing["_alerted"] = True
                    existing["_last_alert_wall"] = now_wall
                    emitted.append(("MỚI", dict(existing)))
                elif existing["_alerted"] and (now_wall - existing["_last_alert_wall"]) >= self.cooldown_seconds:
                    existing["_last_alert_wall"] = now_wall
                    emitted.append(("TIẾP DIỄN", dict(existing)))
            else:
                if existing is not None and existing["_alerted"]:
                    self._completed.append(existing)
                state = dict(inc)
                state["_last_wall"] = now_wall
                state["_alerted"] = state["frames"] >= self.min_frames
                state["_last_alert_wall"] = now_wall
                if state["_alerted"]:
                    self._counter += 1
                    state["incident_id"] = f"LIVE-{self._counter:04d}"
                    emitted.append(("MỚI", dict(state)))
                self._sessions[key] = state

        return [(status, {k: v for k, v in item.items() if not k.startswith("_")}) for status, item in emitted]

    def finalize_incidents(self) -> list[dict]:
        all_items = list(self._completed) + [s for s in self._sessions.values() if s.get("_alerted")]
        cleaned = [{k: v for k, v in item.items() if not k.startswith("_")} for item in all_items]
        cleaned.sort(key=lambda x: x.get("incident_id", ""))
        return cleaned


def format_source_summary(incident: dict) -> str:
    src = incident.get("source")
    if not src or not src.get("value"):
        return "Không xác định"
    val = src["value"]
    port = f":{src['port']}" if src.get("port") and not normalize_mac(val) else ""
    mac_extra = f" [{src['mac']}]" if not normalize_mac(val) and src.get("mac") else ""
    vendor = f" ({src['vendor']})" if src.get("vendor") and src["vendor"] != "Unknown Vendor" else ""
    tag = " [Mạo danh AP]" if incident.get("impersonation") else ""
    return f"{src['column']}={val}{port}{mac_extra}{vendor}{tag}"


def format_target_summary(incident: dict) -> str:
    tgt = incident.get("target")
    if not tgt or not tgt.get("value"):
        return incident.get("bssid") or "N/A"
    val = tgt["value"]
    if normalize_mac(val) == "ff:ff:ff:ff:ff:ff":
        return "ff:ff:ff:ff:ff:ff (Broadcast)"
    port = f":{tgt['port']}" if tgt.get("port") and not normalize_mac(val) else ""
    vendor = f" ({tgt['vendor']})" if tgt.get("vendor") and tgt["vendor"] not in ("Unknown Vendor", "Broadcast") else ""
    return f"{val}{port}{vendor}"


def save_incidents_json(incidents: list[dict], path: str | Path) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(incidents, ensure_ascii=False, indent=2), encoding="utf-8")
