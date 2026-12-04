"""Phân hệ thu thập khung tin không dây qua TShark (Live Monitor Mode & PCAP/CAP) và tích hợp bộ công cụ Aircrack-ng."""

import csv
from functools import lru_cache
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
from typing import Iterator

from shared.config import METADATA_COLUMNS
from shared.oui import normalize_mac


@lru_cache(maxsize=1)
def _supported_tshark_fields() -> set[str]:
    """Lấy tập toàn bộ trường (F) và giao thức (P) hợp lệ của phiên bản tshark trên hệ thống."""
    if not shutil.which("tshark"):
        raise RuntimeError("Chưa cài đặt 'tshark'. Vui lòng cài gói wireshark/tshark trước.")
    output = subprocess.check_output(["tshark", "-G", "fields"], stderr=subprocess.DEVNULL, text=True)
    supported = set()
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] in ("F", "P"):
            supported.add(parts[2].strip())
    return supported


def get_valid_tshark_fields(requested_fields: list[str], include_metadata: bool = True) -> list[str]:
    """Kết hợp các trường đặc trưng ML và các trường truy vết nguồn gốc (MAC/IP/BSSID/Channel/RSSI) không trùng lặp."""
    supported = _supported_tshark_fields()
    combined: list[str] = []
    seen: set[str] = set()
    candidates = list(requested_fields) + (list(METADATA_COLUMNS) if include_metadata else [])
    for field in candidates:
        if field not in seen and field in supported:
            seen.add(field)
            combined.append(field)
    return combined


class BssidSsidCache:
    """Bộ nhớ đệm ánh xạ thụ động BSSID -> SSID từ khung Beacon/Probe hoặc từ tệp CSV của airodump-ng."""

    def __init__(self):
        self._map: dict[str, str] = {}

    @staticmethod
    def _decode_ssid(raw_ssid: str) -> str:
        s = raw_ssid.strip()
        if not s or s.lower() in ("<missing>", "nan", "none"):
            return ""
        # TShark 4.x xuất wlan.ssid dạng chuỗi bytes thập lục phân (FT_BYTES), ví dụ '436f7270...' -> 'Corp...'
        if len(s) >= 4 and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
            try:
                decoded = bytes.fromhex(s).decode("utf-8")
                if all(32 <= ord(ch) < 127 or ch.isprintable() for ch in decoded):
                    return decoded
            except (ValueError, UnicodeDecodeError):
                pass
        return s

    def load_airodump_csv(self, csv_path: str | Path) -> int:
        """Đọc phần bảng Access Point từ tệp *-01.csv do 'airodump-ng -w' sinh ra."""
        path = Path(csv_path)
        if not path.is_file():
            return 0
        added = 0
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("Station MAC"):
                    if s.startswith("Station MAC"):
                        break
                    continue
                if s.startswith("BSSID"):
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 14:
                    bssid = normalize_mac(parts[0])
                    essid = parts[13].strip()
                    if bssid and essid:
                        self._map[bssid] = essid
                        added += 1
        return added

    def observe_and_enrich(self, row: dict) -> dict:
        """Ghi nhận SSID nếu có trong gói Beacon/Assoc và tự động điền SSID cho các gói Deauth/Data cùng BSSID."""
        bssid = normalize_mac(row.get("wlan.bssid"))
        ssid = self._decode_ssid(row.get("wlan.ssid") or "")
        if ssid:
            row["wlan.ssid"] = ssid
            if bssid:
                self._map[bssid] = ssid
        elif bssid and bssid in self._map:
            row["wlan.ssid"] = self._map[bssid]
        return row


def extract_pcap_rows(
    pcap_path: str | Path,
    feature_columns: list[str],
    airodump_csv: str | Path | None = None,
    display_filter: str | None = None,
    max_packets: int | None = None,
) -> list[dict]:
    """Trích xuất danh sách gói tin kèm đầy đủ trường ML & Truy vết từ tệp .pcap / .pcapng / .cap (airodump-ng)."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy tệp bắt gói: {path}")

    valid_fields = get_valid_tshark_fields(feature_columns, include_metadata=True)
    if not valid_fields:
        raise RuntimeError("Không tìm thấy trường tshark hợp lệ nào.")

    # Truyền luồng byte qua stdin ('-r -') để tránh lỗi phân quyền thư mục / AppArmor của dumpcap/tshark trên Ubuntu/Kali
    cmd = [
        "tshark",
        "-r", "-",
        "-n",
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "occurrence=f",
    ]
    if display_filter:
        cmd.extend(["-Y", display_filter])
    if max_packets and max_packets > 0:
        cmd.extend(["-c", str(int(max_packets))])
    for field in valid_fields:
        cmd.extend(["-e", field])

    ssid_cache = BssidSsidCache()
    if airodump_csv:
        ssid_cache.load_airodump_csv(airodump_csv)
    else:
        # Tự động tìm tệp <prefix>.csv cùng tên nếu người dùng truyền tệp <prefix>.cap từ airodump-ng
        sibling_csv = path.with_suffix(".csv")
        if sibling_csv.is_file():
            ssid_cache.load_airodump_csv(sibling_csv)

    rows: list[dict] = []
    with path.open("rb") as pcap_stream:
        proc = subprocess.Popen(
            cmd,
            stdin=pcap_stream,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            vals = line.rstrip("\r\n").split("\t")
            if len(vals) == len(valid_fields):
                row = dict(zip(valid_fields, vals))
                rows.append(ssid_cache.observe_and_enrich(row))
        _, stderr_text = proc.communicate()
    if proc.returncode != 0 and not rows:
        raise RuntimeError(f"Lỗi khi đọc tệp PCAP qua tshark: {stderr_text.strip()}")
    return rows


class AircrackMonitorManager:
    """Tiện ích kiểm tra và điều khiển card Wi-Fi Monitor Mode tích hợp với airmon-ng và iw."""

    CHANNELS_24GHZ = (1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13)
    CHANNELS_5GHZ = (36, 40, 44, 48, 149, 153, 157, 161, 165)

    @staticmethod
    def list_wireless_interfaces() -> list[dict]:
        """Liệt kê các card mạng không dây hiện có trên hệ thống cùng chế độ (managed / monitor) và kênh."""
        if not shutil.which("iw"):
            return []
        try:
            out = subprocess.check_output(["iw", "dev"], stderr=subprocess.DEVNULL, text=True)
        except (subprocess.SubprocessError, OSError):
            return []

        interfaces: list[dict] = []
        current: dict | None = None
        for raw_line in out.splitlines():
            line = raw_line.strip()
            if line.startswith("Interface "):
                if current:
                    interfaces.append(current)
                current = {"interface": line.split()[1], "type": "unknown", "channel": None, "addr": None}
            elif current is not None:
                if line.startswith("type "):
                    current["type"] = line.split()[1]
                elif line.startswith("addr "):
                    current["addr"] = line.split()[1]
                elif line.startswith("channel "):
                    m = re.match(r"channel\s+(\d+)", line)
                    if m:
                        current["channel"] = int(m.group(1))
        if current:
            interfaces.append(current)
        return interfaces

    @classmethod
    def get_interface_mode(cls, interface: str) -> str | None:
        for info in cls.list_wireless_interfaces():
            if info["interface"] == interface:
                return info["type"]
        return None

    @staticmethod
    def start_monitor_mode(interface: str, channel: int | None = None, kill_conflicting: bool = False) -> str:
        """Kích hoạt chế độ Monitor Mode bằng airmon-ng (yêu cầu quyền root/sudo)."""
        if not shutil.which("airmon-ng"):
            raise RuntimeError("Chưa cài đặt bộ công cụ 'aircrack-ng' (thiếu lệnh airmon-ng).")
        if kill_conflicting:
            subprocess.run(["airmon-ng", "check", "kill"], check=False)
        cmd = ["airmon-ng", "start", interface]
        if channel is not None:
            cmd.append(str(int(channel)))
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"airmon-ng start thất bại (hãy chạy với sudo): {res.stderr.strip() or res.stdout.strip()}")

        # Nhận diện tên giao diện mới (ví dụ wlan0 -> wlan0mon)
        for info in AircrackMonitorManager.list_wireless_interfaces():
            if info["type"] == "monitor" and (info["interface"] == interface or info["interface"].startswith(interface)):
                return info["interface"]
        if AircrackMonitorManager.get_interface_mode(f"{interface}mon") == "monitor":
            return f"{interface}mon"
        return interface

    @staticmethod
    def stop_monitor_mode(interface: str) -> None:
        if not shutil.which("airmon-ng"):
            raise RuntimeError("Chưa cài đặt 'airmon-ng'.")
        res = subprocess.run(["airmon-ng", "stop", interface], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"airmon-ng stop thất bại: {res.stderr.strip() or res.stdout.strip()}")

    @staticmethod
    def set_channel(interface: str, channel: int) -> bool:
        if not shutil.which("iw"):
            return False
        res = subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(int(channel))],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0

    @classmethod
    def start_channel_hopper(
        cls,
        interface: str,
        channels: tuple[int, ...] | list[int] | None = None,
        interval_sec: float = 0.8,
    ) -> tuple[threading.Event, threading.Thread]:
        """Khởi chạy luồng nhảy kênh tự động (tương tự airodump-ng) khi giám sát đa kênh."""
        hop_list = tuple(channels) if channels else cls.CHANNELS_24GHZ
        stop_event = threading.Event()

        def _worker():
            idx = 0
            while not stop_event.is_set():
                ch = hop_list[idx % len(hop_list)]
                cls.set_channel(interface, ch)
                idx += 1
                stop_event.wait(interval_sec)

        thread = threading.Thread(target=_worker, daemon=True, name=f"hopper-{interface}")
        thread.start()
        return stop_event, thread


class WirelessSniffer:
    """Bộ bắt gói trực tiếp thời gian thực trên card Wi-Fi Monitor Mode qua tshark."""

    def __init__(self, interface: str, feature_columns: list[str], display_filter: str | None = None):
        self.interface = interface
        self.display_filter = display_filter
        self.valid_fields = get_valid_tshark_fields(feature_columns, include_metadata=True)
        if not self.valid_fields:
            raise RuntimeError("Không tìm thấy trường tshark hợp lệ nào khớp với metadata.json!")
        self.ssid_cache = BssidSsidCache()

    def stream_packets(self, duration_sec: int | None = None, max_packets: int | None = None) -> Iterator[dict]:
        cmd = [
            "tshark",
            "-i", self.interface,
            "-l",
            "-n",
            "-T", "fields",
            "-E", "separator=\t",
            "-E", "occurrence=f",
        ]
        if self.display_filter:
            cmd.extend(["-Y", self.display_filter])
        if duration_sec and duration_sec > 0:
            cmd.extend(["-a", f"duration:{int(duration_sec)}"])
        if max_packets and max_packets > 0:
            cmd.extend(["-c", str(int(max_packets))])
        for field in self.valid_fields:
            cmd.extend(["-e", field])

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1, errors="replace")
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                vals = line.rstrip("\r\n").split("\t")
                if len(vals) == len(self.valid_fields):
                    row = dict(zip(self.valid_fields, vals))
                    if not row.get("frame.time_epoch"):
                        row["frame.time_epoch"] = f"{time.time():.6f}"
                    yield self.ssid_cache.observe_and_enrich(row)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
