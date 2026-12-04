"""Tra cứu nhà sản xuất thiết bị mạng theo tiền tố MAC (IEEE OUI) và phân tích thuộc tính địa chỉ lớp liên kết."""

from functools import lru_cache
from pathlib import Path
import re

# Bảng OUI tích hợp sẵn cho các hãng thiết bị Wi-Fi, Pentest (Alfa, Espressif...) và Lab AWID3
BUILTIN_OUI: dict[str, str] = {
    "00C0CA": "Alfa Network Inc.",
    "0C9D92": "ASUSTek Computer Inc.",
    "708BCD": "ASUSTek Computer Inc.",
    "04D4C4": "ASUSTek Computer Inc.",
    "24F5A2": "Belkin International Inc.",
    "503EAA": "TP-Link Technologies",
    "14CC20": "TP-Link Technologies",
    "EC086B": "TP-Link Technologies",
    "F81A67": "TP-Link Technologies",
    "F4F26D": "TP-Link Technologies",
    "000C29": "VMware, Inc.",
    "005056": "VMware, Inc.",
    "080027": "PCS Systemtechnik (VirtualBox)",
    "94E979": "Liteon Technology Corp.",
    "A408EA": "Murata Manufacturing Co.",
    "240AC4": "Espressif Inc. (ESP32/ESP8266)",
    "30AEA4": "Espressif Inc. (ESP32/ESP8266)",
    "A4CF12": "Espressif Inc. (ESP32/ESP8266)",
    "84F3EB": "Espressif Inc. (ESP32/ESP8266)",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading Ltd",
    "E45F01": "Raspberry Pi Trading Ltd",
    "00E04C": "Realtek Semiconductor",
    "0013EF": "Kingjon Digital / Realtek",
    "00904C": "Epigram / Broadcom",
    "9CEBE8": "BizLink / Dell",
    "3C970E": "Wistron InfoComm",
    "00259C": "Cisco-Linksys",
    "C83A35": "Tenda Technology",
    "001A2B": "Ayecom Technology",
    "DCFB02": "Intel Corporate",
    "8C8D28": "Intel Corporate",
    "340286": "Intel Corporate",
    "A0C589": "Intel Corporate",
    "BC8385": "Microsoft Corporation",
}

SYSTEM_OUI_PATHS = (
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/var/lib/ieee-data/oui.txt"),
)

MAC_REGEX = re.compile(r"^[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2}){5}$")


def normalize_token(raw: object) -> str | None:
    """Làm sạch giá trị địa chỉ từ CSV hoặc tshark (loại bỏ chuỗi rỗng, nan, tách đa giá trị)."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.lower() in ("nan", "none", "?", "<missing>"):
        return None
    if "," in s:
        s = s.split(",", 1)[0].strip()
    # Trong AWID3 CSV, gói tin ICMP bọc IP trong IP thường nối dạng '192.168.2.130-192.168.2.130'
    if "-" in s and not MAC_REGEX.match(s):
        parts = s.split("-")
        if len(parts) == 2 and parts[0].count(".") == 3:
            s = parts[0].strip()
    return s or None


def normalize_mac(raw: object) -> str | None:
    """Chuẩn hóa địa chỉ MAC về dạng chữ thường 'xx:xx:xx:xx:xx:xx'."""
    tok = normalize_token(raw)
    if not tok:
        return None
    tok = tok.replace("-", ":").lower()
    if MAC_REGEX.match(tok):
        return tok
    return None


def is_broadcast_or_multicast_mac(mac: str | None) -> bool:
    """Kiểm tra địa chỉ MAC có phải Broadcast (ff:ff:..), Null (00:00:..) hoặc Multicast (bit I/G = 1) không."""
    norm = normalize_mac(mac)
    if not norm:
        return True
    if norm in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return True
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x01)


def is_locally_administered_mac(mac: str | None) -> bool:
    """Kiểm tra bit U/L = 1 (MAC ngẫu nhiên hóa hoặc đổi bằng macchanger/aireplay-ng)."""
    norm = normalize_mac(mac)
    if not norm or is_broadcast_or_multicast_mac(norm):
        return False
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x02)


@lru_cache(maxsize=1)
def _load_system_oui() -> dict[str, str]:
    table = dict(BUILTIN_OUI)
    line_re = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$")
    for p in SYSTEM_OUI_PATHS:
        if p.is_file():
            try:
                with p.open("r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if "(base 16)" in line:
                            m = line_re.match(line.strip())
                            if m:
                                prefix = m.group(1).upper()
                                table.setdefault(prefix, m.group(2).strip())
                break
            except OSError:
                continue
    return table


def lookup_mac_vendor(mac: str | None) -> str | None:
    """Tra cứu tên hãng sản xuất từ địa chỉ MAC."""
    norm = normalize_mac(mac)
    if not norm:
        return None
    if norm == "ff:ff:ff:ff:ff:ff":
        return "Broadcast"
    if norm == "00:00:00:00:00:00":
        return "Unspecified"
    prefix = norm.replace(":", "")[:6].upper()
    vendor = _load_system_oui().get(prefix)
    if vendor:
        return vendor
    if is_locally_administered_mac(norm):
        return "Locally Administered / Randomized MAC"
    return "Unknown Vendor"


def estimate_proximity_from_dbm(dbm: float | None) -> str | None:
    """Ước lượng cự ly tương đối của nguồn phát sóng dựa trên cường độ RSSI (dBm)."""
    if dbm is None:
        return None
    try:
        val = float(dbm)
    except (TypeError, ValueError):
        return None
    if val >= -45:
        return "Rất gần (< 3m)"
    if val >= -60:
        return "Gần (3 - 10m)"
    if val >= -75:
        return "Trung bình (10 - 25m)"
    return "Xa (> 25m)"
