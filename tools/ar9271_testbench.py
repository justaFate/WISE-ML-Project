#!/usr/bin/env python3
"""Hardware readiness diagnostic, ath9k_htc Radiotap compatibility verifier, and passive live smoke test for Atheros AR9271."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

import numpy as np
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from shared.config import LABELS, NORMAL_INDEX, freq_to_channel
from shared.oui import estimate_proximity_from_dbm, lookup_mac_vendor, normalize_mac
from shared.predictor import DEFAULT_MODEL, SUPPORTED_MODELS, load_predictor
from shared.tracer import LiveIncidentMerger, build_incidents_from_predictions
from shared.wireless_context import WirelessContextInspector
from tests.pcap_factory import (
    DLT_IEEE802_11_RADIO,
    _arp_reply_payload,
    _beacon,
    _ccmp_protected_data_frame,
    _dot11_qos_llc,
    _eapol_m3_payload,
    _ipv4_tcp,
    _ipv4_udp,
    _mgmt_reason_frame,
    _reassoc_req_frame,
    _write_pcap,
)
from tools.sniffer import AircrackMonitorManager, WirelessSniffer, extract_pcap_rows

console = Console(width=None if sys.stdout.isatty() else 148)

FIRMWARE_SEARCH_DIRS = (
    Path("/lib/firmware/ath9k_htc"),
    Path("/lib/firmware"),
    Path("/usr/lib/firmware/ath9k_htc"),
    Path("/usr/lib/firmware"),
)


def ath9k_htc_radiotap(freq_mhz: int = 2437, dbm: int = -48, rate_half_mbps: int = 108, tsft_us: int = 1_000_000) -> bytes:
    """Build an authentic 26-byte Linux ath9k_htc Radiotap header (2.4 GHz + FCS flag 0x10)."""
    present = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 11) | (1 << 14)
    flags = 0x10  # RADIOTAP_F_FCS (4-byte FCS appended at end of 802.11 MPDU)
    chan_flags = 0x00A0 if rate_half_mbps <= 22 else 0x00C0  # 2.4 GHz CCK or dynamic CCK-OFDM
    # Layout: ver(1), pad(1), len(2)=26, present(4), tsft(8), flags(1), rate(1), freq(2), chan_flags(2), dbm(1), ant(1), rx_flags(2)
    return struct.pack(
        "<BBHIQBBHHbBH",
        0,
        0,
        26,
        present,
        tsft_us & 0xFFFFFFFFFFFFFFFF,
        flags,
        rate_half_mbps & 0xFF,
        freq_mhz,
        chan_flags,
        dbm,
        0,
        0,
    )


def append_fcs(dot11_mpdu: bytes) -> bytes:
    """Append standard IEEE 802.11 4-byte little-endian CRC-32 FCS trailer."""
    crc = zlib.crc32(dot11_mpdu) & 0xFFFFFFFF
    return dot11_mpdu + struct.pack("<I", crc)


def build_ar9271_capture_profile(out_dir: str | Path) -> Path:
    """Synthesize a 2.4 GHz ath9k_htc (26-byte Radiotap + FCS) capture covering Normal + all 13 AWID3 classes."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    cap_path = target / "ar9271_24ghz_validation.cap"

    ap_bssid = "0c:9d:92:54:fe:34"       # ASUSTek Lab AP (2.4 GHz Ch 6)
    sta_victim = "24:f5:a2:ea:86:c3"     # Belkin Client STA
    ar9271_tp = "50:3e:aa:e3:1f:be"      # TP-Link TL-WN722N v1 (AR9271)
    ar9271_alfa = "00:c0:ca:a8:26:3e"    # ALFA AWUS036NHA (AR9271)
    bot_sta = "04:ed:33:e0:24:82"        # Intel Client
    srv_mac = "00:0c:29:cf:08:aa"        # Lab Server VM
    evil_bssid = "24:0a:c4:99:11:22"     # Espressif Evil Twin BSSID
    rogue_bssid = "04:f0:21:bb:cc:dd"    # Qualcomm Atheros Rogue AP

    packets: list[tuple[float, bytes]] = []
    t0 = 1733400000.0

    def _pkt(ts: float, freq: int, dbm: int, mpdu: bytes) -> tuple[float, bytes]:
        tsft = int((ts - t0) * 1_000_000) + 500_000
        return (ts, ath9k_htc_radiotap(freq_mhz=freq, dbm=dbm, tsft_us=tsft) + append_fcs(mpdu))

    # 0. Normal Beacons + single benign Deauth (reason=3, must NOT trigger false alarm)
    for i in range(6):
        packets.append(_pkt(t0 + i * 0.1, 2437, -50, _beacon(ap_bssid, "WISE-Lab-24G", 6, i + 1, wpa2_rsn=True)))
    packets.append(_pkt(t0 + 2.0, 2437, -51, _mgmt_reason_frame(12, sta_victim, ap_bssid, ap_bssid, 20, 3)))

    # 1. Deauth flood (spoofing AP BSSID at closer RSSI -37 dBm)
    for i in range(20):
        packets.append(_pkt(t0 + 10.0 + i * 0.02, 2437, -37, _mgmt_reason_frame(12, sta_victim, ap_bssid, ap_bssid, 100 + i, 7)))

    # 2 & 3. Disas flood + Kr00k zero-TK leaked CCMP data frames right after disassociation
    for i in range(16):
        packets.append(_pkt(t0 + 18.0 + i * 0.03, 2437, -40, _mgmt_reason_frame(10, sta_victim, ar9271_tp, ap_bssid, 200 + i, 8)))
    for i in range(6):
        packets.append(_pkt(t0 + 18.55 + i * 0.02, 2437, -50, _ccmp_protected_data_frame(ap_bssid, sta_victim, ap_bssid, 240 + i)))

    # 4. (Re)Assoc flood
    for i in range(15):
        packets.append(_pkt(t0 + 26.0 + i * 0.03, 2437, -42, _reassoc_req_frame(ar9271_alfa, ap_bssid, "WISE-Lab-24G", 300 + i)))

    # 5. Evil_Twin (cloning WISE-Lab-24G on Ch 6)
    for i in range(6):
        packets.append(_pkt(t0 + 34.0 + i * 0.1, 2437, -35, _beacon(evil_bssid, "WISE-Lab-24G", 6, 400 + i, wpa2_rsn=False)))

    # 6. RogueAP (unauthorized AP on Ch 11 - 2462 MHz)
    for i in range(6):
        packets.append(_pkt(t0 + 42.0 + i * 0.1, 2462, -47, _beacon(rogue_bssid, "Unauthorized-Lab-AP", 11, 450 + i, wpa2_rsn=False)))

    # 7. Krack (replayed EAPOL M3 handshake frames)
    for i in range(6):
        eapol_f = _dot11_qos_llc(ap_bssid, sta_victim, ap_bssid, 0x888E, _eapol_m3_payload(replay_counter=9), 500 + i, from_ds=True)
        packets.append(_pkt(t0 + 50.0 + i * 0.05, 2437, -48, eapol_f))

    # 8. Website_spoofing (ARP gateway impersonation burst)
    legit_arp = _dot11_qos_llc(ap_bssid, sta_victim, ap_bssid, 0x0806, _arp_reply_payload(ap_bssid, "192.168.1.1", sta_victim, "192.168.1.50"), 600, from_ds=True)
    packets.append(_pkt(t0 + 58.0, 2437, -50, legit_arp))
    for i in range(28):
        spoof_arp = _dot11_qos_llc(ar9271_tp, sta_victim, ap_bssid, 0x0806, _arp_reply_payload(ar9271_tp, "192.168.1.1", sta_victim, "192.168.1.50"), 601 + i)
        packets.append(_pkt(t0 + 58.2 + i * 0.001, 2437, -39, spoof_arp))

    # 9. SQL_Injection
    sqli_req = b"GET /items.php?id=1%20UNION%20SELECT%201,2-- HTTP/1.1\r\nHost: 198.51.100.10\r\n\r\n"
    sqli_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + (b"A" * 1021)
    for i in range(18):
        req_ip = _ipv4_tcp("192.168.2.50", "198.51.100.10", 34652, 443, sqli_req, seq_num=500 + i * len(sqli_req), ack_num=10000 + i * len(sqli_resp), ttl=64, flags=0x18)
        f_req = _dot11_qos_llc(ar9271_alfa, ap_bssid, ap_bssid, 0x0800, req_ip, 700 + i * 2, from_ds=False)
        packets.append(_pkt(t0 + 66.0 + i * 0.002, 2437, -44, f_req))
        resp_ip = _ipv4_tcp("198.51.100.10", "192.168.2.50", 443, 34652, sqli_resp, seq_num=10000 + i * len(sqli_resp), ack_num=500 + (i + 1) * len(sqli_req), ttl=244, flags=0x18)
        f_resp = _dot11_qos_llc(ap_bssid, ar9271_alfa, ap_bssid, 0x0800, resp_ip, 701 + i * 2, from_ds=True)
        packets.append(_pkt(t0 + 66.001 + i * 0.002, 2437, -44, f_resp))

    # 10. SSDP amplification burst
    ssdp_payload = (
        b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
        b"MAN: ssdp:discover\r\nMX: 2\r\nST: ssdp:all\r\n\r\n  "
    )[:94]
    for i in range(45):
        ip_pkt = _ipv4_udp("20.50.64.3", "239.255.255.250", 42914 + (i % 3), 1900, ssdp_payload, ttl=255, ident=800 + i)
        f = _dot11_qos_llc(ar9271_alfa, "01:00:5e:7f:ff:fa", ap_bssid, 0x0800, ip_pkt, 3215 + i)
        packets.append(_pkt(t0 + 74.0 + i * 0.0005, 2437, -45, f))

    # 11. SSH high-rate session
    for i in range(30):
        ip_pkt = _ipv4_tcp("192.168.2.50", "192.168.2.120", 46948, 22, b"\x00" * 8, seq_num=5000 + i * 8, ack_num=2000 + i * 32, ttl=64, flags=0x10)
        f = _dot11_qos_llc(ar9271_tp, srv_mac, ap_bssid, 0x0800, ip_pkt, 900 + i, from_ds=False)
        packets.append(_pkt(t0 + 82.0 + i * 0.001, 2437, -36, f))

    # 12. Botnet C2 polling flow
    for i in range(30):
        ip_pkt = _ipv4_tcp("192.168.2.248", "192.168.2.42", 8080, 63655, b"", seq_num=604441 + i * 96, ack_num=1200 + i * 40, ttl=64, flags=0x10)
        f = _dot11_qos_llc(bot_sta, sta_victim, ap_bssid, 0x0800, ip_pkt, 950 + i, from_ds=False)
        packets.append(_pkt(t0 + 90.0 + i * 0.001, 2437, -33, f))

    # 13. Malware SMB lateral transfer flow
    init_m1 = _ipv4_tcp("192.168.2.73", "192.168.2.130", 59563, 445, b"", seq_num=1550248451, ack_num=2660758180, ttl=128, flags=0x10)
    packets.append(_pkt(t0 + 97.99, 2437, -34, _dot11_qos_llc(sta_victim, srv_mac, ap_bssid, 0x0800, init_m1, 1498, from_ds=False, duration=73)))
    init_m2 = _ipv4_tcp("192.168.2.130", "192.168.2.73", 445, 59563, b"", seq_num=2660758180, ack_num=1550248451, ttl=64, flags=0x10)
    packets.append(_pkt(t0 + 97.995, 2437, -34, _dot11_qos_llc(srv_mac, sta_victim, ap_bssid, 0x0800, init_m2, 1499, from_ds=True, duration=48)))
    smb2_hdr = b"\x00\x00\x05\xaa\xfeSMB\x40\x00\x01\x00\x00\x00\x00\x00\x09\x00\x01\x00\x00\x00\x00\x00\x00\x00" + (b"\x00" * 44)
    smb2_body = smb2_hdr + (b"\x00" * (1454 - len(smb2_hdr)))
    for i in range(320):
        if i % 8 == 0:
            ip_pkt = _ipv4_tcp("192.168.2.73", "192.168.2.130", 59563, 445, smb2_body, seq_num=1552460672 + (i // 8) * 1454, ack_num=2683160320 + i * 6, ttl=128, flags=0x18)
            f = _dot11_qos_llc(sta_victim, srv_mac, ap_bssid, 0x0800, ip_pkt, 1500 + i, from_ds=False, duration=73)
        else:
            ip_pkt = _ipv4_tcp("192.168.2.130", "192.168.2.73", 445, 59563, b"\x00" * 6, seq_num=2683160320 + i * 6, ack_num=1552460672 + ((i // 8) + 1) * 1454, ttl=64, flags=0x10)
            f = _dot11_qos_llc(srv_mac, sta_victim, ap_bssid, 0x0800, ip_pkt, 1500 + i, from_ds=True, duration=48)
        packets.append(_pkt(t0 + 98.0 + i * 0.0001, 2437, -34, f))

    return _write_pcap(cap_path, DLT_IEEE802_11_RADIO, packets)


def audit_host_environment() -> dict:
    """Audit Linux system tools, ath9k_htc firmware, USB bus, and wireless interfaces for AR9271."""
    required_bins = ("tshark", "airmon-ng", "airodump-ng", "iw", "ip", "lsusb")
    binaries = {b: shutil.which(b) for b in required_bins}

    firmware_files: list[str] = []
    for fw_dir in FIRMWARE_SEARCH_DIRS:
        if fw_dir.is_dir():
            for f in sorted(fw_dir.glob("*9271*")):
                s = str(f)
                if s not in firmware_files:
                    firmware_files.append(s)

    usb_ar9271: list[str] = []
    if binaries["lsusb"]:
        try:
            out = subprocess.check_output(["lsusb"], stderr=subprocess.DEVNULL, text=True)
            for line in out.splitlines():
                low = line.lower()
                if "0cf3:9271" in low or "0cf3:1006" in low or "ar9271" in low:
                    usb_ar9271.append(line.strip())
        except (subprocess.SubprocessError, OSError):
            pass

    ifaces = AircrackMonitorManager.list_wireless_interfaces()
    ar9271_ifaces = [i for i in ifaces if i.get("is_ar9271")]

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "binaries": binaries,
        "all_binaries_ready": all(binaries.get(k) for k in ("tshark", "airmon-ng", "iw", "ip")),
        "firmware_files": firmware_files,
        "firmware_ready": len(firmware_files) > 0,
        "usb_ar9271_devices": usb_ar9271,
        "interfaces": ifaces,
        "ar9271_interfaces": ar9271_ifaces,
        "hardware_plugged": bool(usb_ar9271 or ar9271_ifaces),
    }


def render_env_audit(audit: dict) -> None:
    tbl = Table(title="Kiểm toán Môi trường Phần cứng & Hệ điều hành cho Atheros AR9271", box=box.ROUNDED, header_style="bold cyan")
    tbl.add_column("Hạng mục kiểm tra", style="bold")
    tbl.add_column("Trạng thái", justify="center")
    tbl.add_column("Chi tiết kỹ thuật")

    for name in ("tshark", "airmon-ng", "airodump-ng", "iw", "ip"):
        p = audit["binaries"].get(name)
        tbl.add_row(
            f"Công cụ `{name}`",
            "[bold green]SẴN SÀNG[/bold green]" if p else "[bold red]THIẾU[/bold red]",
            p or "Chưa cài đặt (cần cài tshark / aircrack-ng / iw / iproute2)",
        )

    fw_ok = audit["firmware_ready"]
    tbl.add_row(
        "Firmware `ath9k_htc` (`htc_9271`)",
        "[bold green]SẴN SÀNG[/bold green]" if fw_ok else "[bold red]THIẾU[/bold red]",
        ", ".join(audit["firmware_files"]) if fw_ok else "Thiếu gói linux-firmware / firmware-atheros",
    )

    hw_ok = audit["hardware_plugged"]
    hw_detail = (
        "; ".join(audit["usb_ar9271_devices"])
        or ", ".join(f"{i['interface']} ({i.get('addr')})" for i in audit["ar9271_interfaces"])
        or "Chưa cắm USB Atheros AR9271 (VID:PID 0cf3:9271) hoặc đang chạy trong container tách namespace mạng"
    )
    tbl.add_row(
        "Thiết bị USB Atheros AR9271",
        "[bold green]ĐÃ KẾT NỐI[/bold green]" if hw_ok else "[yellow]CHỜ CẮM CARD[/yellow]",
        hw_detail,
    )
    console.print(tbl)

    if audit["interfaces"]:
        itbl = Table(title="Danh sách Giao diện Mạng Phát hiện", box=box.SIMPLE_HEAVY, header_style="bold green")
        itbl.add_column("Interface", style="bold")
        itbl.add_column("Mode")
        itbl.add_column("MAC")
        itbl.add_column("Vendor (IEEE OUI)")
        itbl.add_column("Driver / Chipset")
        for info in audit["interfaces"]:
            mac = info.get("addr")
            vendor = lookup_mac_vendor(mac) or "-"
            itbl.add_row(
                info["interface"],
                info["type"],
                mac or "N/A",
                vendor,
                info.get("chipset") or info.get("driver") or "-",
            )
        console.print(itbl)


def run_ar9271_profile_verification(output_json: Path | None = None) -> dict:
    """Verify all 3 ML models against a realistic 26-byte Radiotap + FCS 2.4 GHz ath9k_htc capture."""
    with tempfile.TemporaryDirectory(prefix="ar9271_verify_") as tmp:
        cap_path = build_ar9271_capture_profile(tmp)
        default_pred = load_predictor(DEFAULT_MODEL, root_dir=PROJECT_ROOT)
        raw_rows = extract_pcap_rows(cap_path, default_pred.feature_columns)

        rtap_lengths = sorted({int(float(r.get("radiotap.length") or 0)) for r in raw_rows if r.get("radiotap.length")})
        channels = sorted({
            freq_to_channel(r.get("radiotap.channel.freq") or r.get("wlan_radio.frequency"))
            for r in raw_rows
            if freq_to_channel(r.get("radiotap.channel.freq") or r.get("wlan_radio.frequency")) is not None
        })

        model_summaries = []
        comp_table = Table(
            title="Kết quả Kiểm chuẩn Tương thích Khung 802.11 Radiotap (ath9k_htc 26-byte + FCS, 2.4 GHz)",
            box=box.ROUNDED,
            header_style="bold magenta",
        )
        comp_table.add_column("Mô hình", style="bold")
        comp_table.add_column("Tổng gói", justify="right")
        comp_table.add_column("Khung cảnh báo", justify="right")
        comp_table.add_column("Số sự cố", justify="right")
        comp_table.add_column("Độ phủ lớp AWID3", justify="center")
        comp_table.add_column("Báo giả Deauth đơn lẻ", justify="center")
        comp_table.add_column("Độ trễ (ms/gói)", justify="right")

        for m_name in SUPPORTED_MODELS:
            pred = load_predictor(m_name, root_dir=PROJECT_ROOT)
            inspector = WirelessContextInspector(trusted_aps=["0c:9d:92:54:fe:34=WISE-Lab-24G"])
            t0 = time.perf_counter()
            p_idx, p_conf, p_notes = pred.predict_rows(raw_rows, live_or_pcap=True, context_inspector=inspector)
            latency_ms = (time.perf_counter() - t0) * 1000.0 / max(len(raw_rows), 1)

            incidents = build_incidents_from_predictions(
                raw_rows, p_idx, p_conf, minimum_confidence=0.55, gap_seconds=30.0, min_frames=2, context_notes=p_notes
            )
            detected_classes = sorted({inc["attack"] for inc in incidents})
            benign_single_deauth_fp = bool(p_idx[6] != NORMAL_INDEX)
            atk_frames = int(np.sum((p_idx != NORMAL_INDEX) & (p_conf >= 0.55)))

            rec = {
                "model": m_name,
                "total_packets": len(raw_rows),
                "attack_frames": atk_frames,
                "incidents_count": len(incidents),
                "detected_attack_classes": detected_classes,
                "coverage_count": len(detected_classes),
                "target_classes_count": len(LABELS) - 1,
                "single_benign_deauth_false_positive": benign_single_deauth_fp,
                "latency_ms_per_packet": round(latency_ms, 4),
            }
            if m_name == DEFAULT_MODEL:
                rec["incidents"] = incidents
            model_summaries.append(rec)

            cov_str = f"{len(detected_classes)}/{len(LABELS) - 1}"
            cov_style = "bold green" if len(detected_classes) == len(LABELS) - 1 else "bold yellow"
            comp_table.add_row(
                f"{m_name.upper()} {'(Default)' if m_name == DEFAULT_MODEL else ''}".strip(),
                f"{len(raw_rows):,}",
                f"{atk_frames:,}",
                str(len(incidents)),
                f"[{cov_style}]{cov_str}[/{cov_style}]",
                "[bold green]0 (An toàn)[/bold green]" if not benign_single_deauth_fp else "[bold red]Có báo giả[/bold red]",
                f"{latency_ms:.4f}",
            )

        console.print(comp_table)

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "profile": "Qualcomm Atheros AR9271 (ath9k_htc, 2.4 GHz, 26-byte Radiotap + 4-byte FCS)",
        "observed_radiotap_lengths": rtap_lengths,
        "observed_24ghz_channels": channels,
        "models": model_summaries,
    }
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"[bold green][✓] Đã lưu báo cáo kiểm chuẩn tương thích AR9271 tại:[/bold green] {output_json}")
    return report


def run_live_smoke_test(
    iface: str,
    channel: int = 6,
    duration: int = 20,
    trusted_aps: list[str] | None = None,
    wpa_keys: list[str] | None = None,
    output_json: Path | None = None,
) -> dict:
    """Run a non-destructive passive live Monitor Mode check on a connected AR9271 interface."""
    if channel > 14:
        raise ValueError(f"Atheros AR9271 chỉ hỗ trợ băng tần 2.4 GHz (kênh 1-14); kênh {channel} không hợp lệ.")

    AircrackMonitorManager.set_channel(iface, channel)
    predictor = load_predictor(DEFAULT_MODEL, root_dir=PROJECT_ROOT)
    inspector = WirelessContextInspector(trusted_aps=trusted_aps)
    merger = LiveIncidentMerger(gap_seconds=30.0, cooldown_seconds=10.0, min_frames=2)
    sniffer = WirelessSniffer(iface, predictor.feature_columns, wpa_keys=wpa_keys)

    console.print(
        Panel(
            f"[bold]Giao diện thu:[/bold] {iface} | [bold]Kênh 2.4 GHz:[/bold] {channel} | "
            f"[bold]Thời lượng:[/bold] {duration}s | [bold]Mô hình:[/bold] {DEFAULT_MODEL.upper()}",
            title="[bold cyan]Kiểm thử Thu Sóng Thụ động Thực tế (Passive Live Smoke Test)[/bold cyan]",
            border_style="cyan",
        )
    )

    captured_rows: list[dict] = []
    rssi_values: list[float] = []
    bssid_ssid: dict[str, str] = {}
    type_counts: Counter[str] = Counter()
    latencies_ms: list[float] = []

    batch: list[dict] = []
    for row in sniffer.stream_packets(duration_sec=duration):
        captured_rows.append(row)
        fc_t = str(row.get("wlan.fc.type") or "").strip()
        type_counts[{"0": "Management", "1": "Control", "2": "Data"}.get(fc_t, "Other/LAN")] += 1

        bssid = normalize_mac(row.get("wlan.bssid"))
        ssid = (row.get("wlan.ssid") or "").strip()
        if bssid and (ssid or bssid not in bssid_ssid):
            bssid_ssid[bssid] = ssid or bssid_ssid.get(bssid, "<Hidden/Data>")

        sig = row.get("radiotap.dbm_antsignal") or row.get("wlan_radio.signal_dbm")
        if sig:
            try:
                rssi_values.append(float(str(sig).split(",")[0]))
            except ValueError:
                pass

        batch.append(row)
        if len(batch) >= 25:
            t0 = time.perf_counter()
            p_idx, p_conf, p_notes = predictor.predict_rows(batch, live_or_pcap=True, context_inspector=inspector)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0 / len(batch))
            merger.ingest_batch(batch, p_idx, p_conf, context_notes=p_notes)
            batch.clear()

    if batch:
        t0 = time.perf_counter()
        p_idx, p_conf, p_notes = predictor.predict_rows(batch, live_or_pcap=True, context_inspector=inspector)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0 / len(batch))
        merger.ingest_batch(batch, p_idx, p_conf, context_notes=p_notes)

    incidents = merger.finalize_incidents()
    median_rssi = round(float(np.median(rssi_values)), 1) if rssi_values else None
    rtap_lens = sorted({int(float(r.get("radiotap.length") or 0)) for r in captured_rows if r.get("radiotap.length")})

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "interface": iface,
        "channel": channel,
        "duration_seconds": duration,
        "total_frames_captured": len(captured_rows),
        "frame_type_breakdown": dict(type_counts),
        "observed_radiotap_lengths": rtap_lens,
        "median_rssi_dbm": median_rssi,
        "estimated_proximity": estimate_proximity_from_dbm(median_rssi) if median_rssi is not None else None,
        "observed_aps_count": len(bssid_ssid),
        "observed_aps": [
            {"bssid": b, "ssid": s, "vendor": lookup_mac_vendor(b) or "Unknown Vendor"}
            for b, s in list(bssid_ssid.items())[:25]
        ],
        "mean_inference_latency_ms": round(float(np.mean(latencies_ms)), 4) if latencies_ms else 0.0,
        "incidents_count": len(incidents),
        "incidents": incidents,
    }

    stbl = Table(title="Thống kê Phiên Thu Sóng Thực địa AR9271", box=box.ROUNDED, header_style="bold green")
    stbl.add_column("Chỉ số đo kiểm", style="bold")
    stbl.add_column("Giá trị ghi nhận")
    stbl.add_row("Tổng số khung thu thập", f"{len(captured_rows):,} khung / {duration}s")
    stbl.add_row("Phân bố loại khung 802.11", ", ".join(f"{k}: {v}" for k, v in type_counts.items()) or "Không có khung")
    stbl.add_row("Kích thước Radiotap Header", ", ".join(f"{x} bytes" for x in rtap_lens) or "N/A")
    stbl.add_row("Cường độ sóng trung vị (RSSI)", f"{median_rssi} dBm ({summary['estimated_proximity']})" if median_rssi is not None else "N/A")
    stbl.add_row("Số BSSID quan sát được", str(len(bssid_ssid)))
    stbl.add_row("Độ trễ suy luận LightGBM", f"{summary['mean_inference_latency_ms']:.4f} ms/gói")
    stbl.add_row("Số sự cố cảnh báo phát hiện", str(len(incidents)))
    console.print(stbl)

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"[bold green][✓] Đã xuất nhật ký phiên đo thực địa AR9271 tại:[/bold green] {output_json}")
    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ar9271_testbench",
        description="Công cụ kiểm toán phần cứng, xác thực khung ath9k_htc 2.4GHz và đo kiểm trực tiếp cho Atheros AR9271",
    )
    p.add_argument("--check-env", action="store_true", help="Kiểm tra driver ath9k_htc, firmware htc_9271, công cụ hệ thống và USB Wi-Fi")
    p.add_argument("--verify-profile", action="store_true", help="Kiểm chuẩn tương thích khung Radiotap 26-byte + FCS (2.4 GHz) của AR9271 trên cả 3 mô hình")
    p.add_argument("--live-smoke", action="store_true", help="Chạy kiểm thử thu sóng thụ động thực tế trên giao diện Monitor Mode của AR9271")
    p.add_argument("-i", "--iface", default="wlan0mon", help="Giao diện Monitor Mode khi chạy --live-smoke (mặc định: wlan0mon)")
    p.add_argument("-c", "--channel", type=int, default=6, help="Kênh 2.4 GHz (1-13) khi chạy --live-smoke (mặc định: 6)")
    p.add_argument("--duration", type=int, default=20, help="Thời lượng thu sóng --live-smoke tính bằng giây (mặc định: 20)")
    p.add_argument("--trusted-ap", action="append", metavar="BSSID[=SSID]", help="Khai báo AP phòng Lab hợp pháp (ví dụ: 0c:9d:92:54:fe:34=WISE-Lab-24G)")
    p.add_argument("--wpa-key", action="append", metavar="PSK[:SSID]", help="Khóa giải mã WPA2 của AP phòng Lab để kiểm tra lưu lượng L3-L7")
    p.add_argument("-o", "--output", help="Đường dẫn xuất báo cáo JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.check_env or args.verify_profile or args.live_smoke):
        args.check_env = True
        args.verify_profile = True

    out_path = Path(args.output) if args.output else None
    if args.check_env:
        audit = audit_host_environment()
        render_env_audit(audit)
        if out_path and not (args.verify_profile or args.live_smoke):
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.verify_profile:
        run_ar9271_profile_verification(output_json=out_path if not args.live_smoke else None)

    if args.live_smoke:
        run_live_smoke_test(
            iface=args.iface,
            channel=args.channel,
            duration=args.duration,
            trusted_aps=args.trusted_ap,
            wpa_keys=args.wpa_key,
            output_json=out_path,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
