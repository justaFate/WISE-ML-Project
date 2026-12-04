"""Phân hệ Truy vết Nguồn gốc Tấn công (Source Attribution) và Gom cụm Sự cố An ninh (Incident Aggregation)."""

from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path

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

# Phân mức độ nghiêm trọng theo bản chất cuộc tấn công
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
    """Tìm giá trị xuất hiện nhiều nhất trên danh sách cột ưu tiên; lọc bỏ địa chỉ Broadcast/Null khi tìm nguồn MAC."""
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
                if not val:
                    continue
                if val in ("0.0.0.0", "255.255.255.255", "::"):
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


def attribute_incident_frames(rows: list[dict], attack_label: str) -> dict:
    """Quy kết nguồn gốc, mục tiêu và ngữ cảnh vô tuyến cho một cụm khung tin tấn công."""
    bssid_col, bssid_val, _ = _top_valid_values(rows, ["wlan.bssid"], is_mac=True, allow_broadcast_mac=False)
    _, ssid_val, _ = _top_valid_values(rows, ["wlan.ssid"], is_mac=False)

    # Kênh vô tuyến: lấy trực tiếp wlan_radio.channel hoặc quy đổi từ tần số MHz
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

    # Cường độ sóng RSSI (dBm): hỗ trợ cả trường AWID3 và trường radiotap trực tiếp từ tshark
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

    # Quy tắc chọn nguồn & đích theo tầng giao thức của cuộc tấn công
    if attack_label in NETWORK_LAYER_LABELS:
        src_col, src_val, src_share = _top_valid_values(
            rows, ["ip.src", "ipv6.src", "arp.src.proto_ipv4"], is_mac=False
        )
        src_mac_col, src_mac, mac_share = _top_valid_values(
            rows, ["wlan.sa", "wlan.ta", "arp.src.hw_mac"], is_mac=True, allow_broadcast_mac=False
        )
        if src_val is None and src_mac is not None:
            src_col, src_val, src_share = src_mac_col, src_mac, mac_share

        dst_col, dst_val, _ = _top_valid_values(
            rows, ["ip.dst", "ipv6.dst", "arp.dst.proto_ipv4"], is_mac=False
        )
        dst_mac_col, dst_mac, _ = _top_valid_values(
            rows, ["wlan.da", "wlan.ra", "arp.dst.hw_mac"], is_mac=True, allow_broadcast_mac=True
        )
        if dst_val is None and dst_mac is not None:
            dst_col, dst_val = dst_mac_col, dst_mac
    elif attack_label in IMPERSONATION_LABELS:
        src_col, src_val, src_share = _top_valid_values(
            rows, ["wlan.ta", "wlan.sa"], is_mac=True, allow_broadcast_mac=False
        )
        src_mac = src_val
        dst_col, dst_val, _ = _top_valid_values(
            rows, ["wlan.da", "wlan.ra"], is_mac=True, allow_broadcast_mac=True
        )
        dst_mac = normalize_mac(dst_val)
    else:
        src_col, src_val, src_share = _top_valid_values(
            rows, ["wlan.sa", "wlan.ta", "ip.src"], is_mac=False
        )
        src_mac = normalize_mac(src_val)
        if not src_mac:
            _, src_mac, _ = _top_valid_values(
                rows, ["wlan.sa", "wlan.ta"], is_mac=True, allow_broadcast_mac=False
            )
        dst_col, dst_val, _ = _top_valid_values(
            rows, ["wlan.da", "wlan.ra", "ip.dst"], is_mac=False
        )
        dst_mac = normalize_mac(dst_val)

    src_vendor = lookup_mac_vendor(src_mac) if src_mac else None
    dst_vendor = lookup_mac_vendor(dst_mac) if dst_mac else None
    bssid_vendor = lookup_mac_vendor(bssid_val) if bssid_val else None

    impersonation = attack_label in IMPERSONATION_LABELS
    note = None
    if attack_label in ("Deauth", "Disas", "Kr00k"):
        if src_mac and bssid_val and src_mac == bssid_val:
            note = (
                f"Mạo danh địa chỉ MAC của AP ({bssid_val}) để phát khung ngắt kết nối "
                f"(kiểm tra thiết bị phát sóng lạ ở cự ly '{estimate_proximity_from_dbm(dbm_median) or 'N/A'}', RSSI={dbm_median} dBm)."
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
    gap_seconds: float = 2.0,
) -> list[dict]:
    """Gom nhóm các khung tin tấn công vượt ngưỡng tin cậy thành danh sách Sự cố (Incidents) theo trình tự thời gian."""
    attack_records: list[tuple[float, int, int, float, dict]] = []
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
        attack_records.append((ts, idx, cls_id, conf_f, row))

    if not attack_records:
        return []

    attack_records.sort(key=lambda item: (item[0], item[1]))

    # Gom cụm riêng theo từng loại tấn công dựa trên khoảng nghỉ gap_seconds
    by_class: dict[int, list[tuple[float, int, int, float, dict]]] = {}
    for rec in attack_records:
        by_class.setdefault(rec[2], []).append(rec)

    raw_incidents: list[dict] = []
    for cls_id, items in by_class.items():
        clusters: list[list[tuple[float, int, int, float, dict]]] = [[items[0]]]
        for rec in items[1:]:
            if rec[0] - clusters[-1][-1][0] > gap_seconds:
                clusters.append([rec])
            else:
                clusters[-1].append(rec)

        label = LABELS[cls_id]
        for cluster in clusters:
            t_start = cluster[0][0]
            t_end = cluster[-1][0]
            confs = [c[3] for c in cluster]
            cluster_rows = [c[4] for c in cluster]
            attr = attribute_incident_frames(cluster_rows, label)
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


def format_source_summary(incident: dict) -> str:
    """Định dạng ngắn gọn nguồn tấn công để hiển thị trên bảng CLI và tệp log."""
    src = incident.get("source")
    if not src or not src.get("value"):
        return "Không xác định"
    val = src["value"]
    port = f":{src['port']}" if src.get("port") and not normalize_mac(val) else ""
    mac_extra = ""
    if not normalize_mac(val) and src.get("mac"):
        mac_extra = f" [{src['mac']}]"
    vendor = f" ({src['vendor']})" if src.get("vendor") and src["vendor"] != "Unknown Vendor" else ""
    tag = " [Mạo danh AP]" if incident.get("impersonation") else ""
    return f"{src['column']}={val}{port}{mac_extra}{vendor}{tag}"


def format_target_summary(incident: dict) -> str:
    """Định dạng ngắn gọn đích bị nhắm tới để hiển thị trên bảng CLI."""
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
