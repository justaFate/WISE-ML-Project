"""TShark packet extraction (live interfaces & PCAP/CAP files) and Aircrack-ng Monitor Mode management."""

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
    if not shutil.which("tshark"):
        raise RuntimeError("'tshark' is not installed. Please install wireshark-cli / tshark.")
    output = subprocess.check_output(["tshark", "-G", "fields"], stderr=subprocess.DEVNULL, text=True)
    supported = set()
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] in ("F", "P"):
            supported.add(parts[2].strip())
    return supported


def get_valid_tshark_fields(requested_fields: list[str], include_metadata: bool = True) -> list[str]:
    supported = _supported_tshark_fields()
    combined: list[str] = []
    seen: set[str] = set()
    candidates = list(requested_fields) + (list(METADATA_COLUMNS) if include_metadata else [])
    for field in candidates:
        if field not in seen and field in supported:
            seen.add(field)
            combined.append(field)
    return combined


def _wpa_decryption_args(wpa_keys: list[str] | None) -> list[str]:
    if not wpa_keys:
        return []
    args = ["-o", "wlan.enable_decryption:TRUE"]
    for key_spec in wpa_keys:
        cleaned = key_spec.strip()
        if cleaned:
            args.extend(["-o", f'uat:80211_keys:"wpa-pwd","{cleaned}"'])
    return args


class BssidSsidCache:
    """Passively maps BSSID -> SSID from 802.11 Beacon/Probe frames or airodump-ng CSV tables."""

    def __init__(self):
        self._map: dict[str, str] = {}

    @staticmethod
    def _decode_ssid(raw_ssid: str) -> str:
        s = raw_ssid.strip()
        if not s or s.lower() in ("<missing>", "nan", "none"):
            return ""
        if len(s) >= 4 and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
            try:
                decoded = bytes.fromhex(s).decode("utf-8")
                if all(32 <= ord(ch) < 127 or ch.isprintable() for ch in decoded):
                    return decoded
            except (ValueError, UnicodeDecodeError):
                pass
        return s

    def load_airodump_csv(self, csv_path: str | Path) -> int:
        path = Path(csv_path)
        if not path.is_file():
            return 0
        added = 0
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if s.startswith("Station MAC"):
                    break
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
    wpa_keys: list[str] | None = None,
) -> list[dict]:
    """Extract feature and attribution dictionaries from .pcap / .pcapng / .cap capture files."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"Capture file not found: {path}")

    valid_fields = get_valid_tshark_fields(feature_columns, include_metadata=True)
    if not valid_fields:
        raise RuntimeError("No valid tshark fields matched model schema.")

    cmd = [
        "tshark",
        "-r", "-",
        "-n",
        *_wpa_decryption_args(wpa_keys),
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "occurrence=a",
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
        raise RuntimeError(f"Failed to read PCAP via tshark: {stderr_text.strip()}")
    return rows


class AircrackMonitorManager:
    """Inspects network interfaces and manages IEEE 802.11 Monitor Mode via airmon-ng and iw."""

    CHANNELS_24GHZ = (1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13)
    CHANNELS_5GHZ = (36, 40, 44, 48, 149, 153, 157, 161, 165)
    AR9271_USB_IDS = frozenset({"0cf3:9271", "0cf3:1006"})

    @classmethod
    def inspect_interface_hardware(cls, interface: str, sys_net: Path = Path("/sys/class/net")) -> dict:
        """Read kernel driver and USB chipset metadata from sysfs for a network interface."""
        info = {"driver": None, "usb_id": None, "chipset": None, "is_ar9271": False}
        dev_dir = sys_net / interface / "device"
        if not dev_dir.exists():
            return info
        drv_link = dev_dir / "driver"
        if drv_link.exists():
            try:
                info["driver"] = drv_link.resolve().name
            except OSError:
                pass
        try:
            cur = dev_dir.resolve()
            for parent in (cur, *cur.parents):
                vid_f = parent / "idVendor"
                pid_f = parent / "idProduct"
                if vid_f.is_file() and pid_f.is_file():
                    vid = vid_f.read_text(encoding="utf-8").strip().lower()
                    pid = pid_f.read_text(encoding="utf-8").strip().lower()
                    info["usb_id"] = f"{vid}:{pid}"
                    break
                if str(parent) in ("/sys/devices", "/sys", "/"):
                    break
        except OSError:
            pass

        if info["usb_id"] in cls.AR9271_USB_IDS or info["driver"] == "ath9k_htc":
            info["is_ar9271"] = True
            info["chipset"] = "Qualcomm Atheros AR9271 (2.4 GHz)"
        elif info["driver"]:
            info["chipset"] = info["driver"]
        return info

    @classmethod
    def list_wireless_interfaces(cls, sys_net: Path = Path("/sys/class/net")) -> list[dict]:
        interfaces: list[dict] = []
        seen_names: set[str] = set()
        if shutil.which("iw") and sys_net == Path("/sys/class/net"):
            try:
                out = subprocess.check_output(["iw", "dev"], stderr=subprocess.DEVNULL, text=True)
                current: dict | None = None
                for raw_line in out.splitlines():
                    line = raw_line.strip()
                    if line.startswith("Interface "):
                        if current:
                            current.update(cls.inspect_interface_hardware(current["interface"], sys_net=sys_net))
                            interfaces.append(current)
                            seen_names.add(current["interface"])
                        current = {"interface": line.split()[1], "type": "wireless", "channel": None, "addr": None}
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
                    current.update(cls.inspect_interface_hardware(current["interface"], sys_net=sys_net))
                    interfaces.append(current)
                    seen_names.add(current["interface"])
            except (subprocess.SubprocessError, OSError):
                pass

        if sys_net.is_dir():
            for dev in sorted(sys_net.iterdir()):
                if dev.name == "lo" or dev.name in seen_names:
                    continue
                addr_file = dev / "address"
                mac = addr_file.read_text(encoding="utf-8").strip() if addr_file.is_file() else None
                is_wlan = (dev / "wireless").exists() or (dev / "phy80211").exists()
                entry = {
                    "interface": dev.name,
                    "type": "wireless" if is_wlan else "ethernet/lan",
                    "channel": None,
                    "addr": mac,
                }
                entry.update(cls.inspect_interface_hardware(dev.name, sys_net=sys_net))
                interfaces.append(entry)
        return interfaces

    @classmethod
    def get_interface_mode(cls, interface: str) -> str | None:
        for info in cls.list_wireless_interfaces():
            if info["interface"] == interface:
                return info["type"]
        return None

    @classmethod
    def start_monitor_mode(cls, interface: str, channel: int | None = None, kill_conflicting: bool = False) -> str:
        hw = cls.inspect_interface_hardware(interface)
        if hw.get("is_ar9271") and channel is not None and channel > 14:
            raise ValueError(
                f"Card Atheros AR9271 ({interface}) chỉ hỗ trợ băng tần 2.4 GHz (kênh 1-14); không thể đặt kênh 5 GHz ({channel})."
            )

        pre_ifaces = cls.list_wireless_interfaces()
        pre_monitors = {i["interface"] for i in pre_ifaces if i["type"] == "monitor"}
        orig_mac = next(
            (normalize_mac(i["addr"]) for i in pre_ifaces if i["interface"] == interface and i.get("addr")),
            None,
        )

        if not shutil.which("airmon-ng"):
            raise RuntimeError("'airmon-ng' not found. Please install aircrack-ng.")
        if kill_conflicting:
            subprocess.run(["airmon-ng", "check", "kill"], check=False)
        cmd = ["airmon-ng", "start", interface]
        if channel is not None:
            cmd.append(str(int(channel)))
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"airmon-ng start failed (run with sudo): {res.stderr.strip() or res.stdout.strip()}")

        post_ifaces = cls.list_wireless_interfaces()
        for info in post_ifaces:
            if info["type"] == "monitor" and info["interface"] not in pre_monitors:
                return info["interface"]
        if orig_mac:
            for info in post_ifaces:
                cand_mac = normalize_mac(info.get("addr"))
                if info["type"] == "monitor" and cand_mac and cand_mac[:14] == orig_mac[:14]:
                    return info["interface"]
        for info in post_ifaces:
            if info["type"] == "monitor" and (info["interface"] == interface or info["interface"].startswith(interface)):
                return info["interface"]
        if cls.get_interface_mode(f"{interface}mon") == "monitor":
            return f"{interface}mon"
        return interface

    @staticmethod
    def stop_monitor_mode(interface: str) -> None:
        if not shutil.which("airmon-ng"):
            raise RuntimeError("'airmon-ng' not found.")
        res = subprocess.run(["airmon-ng", "stop", interface], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"airmon-ng stop failed: {res.stderr.strip() or res.stdout.strip()}")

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
        hop_list = tuple(channels) if channels else cls.CHANNELS_24GHZ
        stop_event = threading.Event()

        def _worker():
            idx = 0
            while not stop_event.is_set():
                cls.set_channel(interface, hop_list[idx % len(hop_list)])
                idx += 1
                stop_event.wait(interval_sec)

        thread = threading.Thread(target=_worker, daemon=True, name=f"hopper-{interface}")
        thread.start()
        return stop_event, thread


class WirelessSniffer:
    """Streams live packets from a Monitor Mode or Managed/LAN interface via tshark."""

    def __init__(
        self,
        interface: str,
        feature_columns: list[str],
        display_filter: str | None = None,
        wpa_keys: list[str] | None = None,
    ):
        self.interface = interface
        self.display_filter = display_filter
        self.wpa_keys = wpa_keys
        self.valid_fields = get_valid_tshark_fields(feature_columns, include_metadata=True)
        if not self.valid_fields:
            raise RuntimeError("No valid tshark fields matched model metadata.")
        self.ssid_cache = BssidSsidCache()

    def stream_packets(self, duration_sec: int | None = None, max_packets: int | None = None) -> Iterator[dict]:
        cmd = [
            "tshark",
            "-i", self.interface,
            "-l",
            "-n",
            *_wpa_decryption_args(self.wpa_keys),
            "-T", "fields",
            "-E", "separator=\t",
            "-E", "occurrence=a",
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
                if len(vals) == len(valid_fields := self.valid_fields):
                    row = dict(zip(valid_fields, vals))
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
