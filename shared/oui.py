"""IEEE OUI MAC vendor lookup and RSSI proximity estimation."""

from functools import lru_cache
from pathlib import Path
import re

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
    "647002": "TP-Link Technologies",
    "90F652": "TP-Link Technologies",
    "A0F3C1": "TP-Link Technologies",
    "C04A00": "TP-Link Technologies",
    "E8DE27": "TP-Link Technologies",
    "00037F": "Qualcomm Atheros",
    "001374": "Qualcomm Atheros",
    "04F021": "Qualcomm Atheros",
    "40E230": "Qualcomm Atheros",
    "000C29": "VMware, Inc.",
    "005056": "VMware, Inc.",
    "080027": "PCS Systemtechnik (VirtualBox)",
    "94E979": "Liteon Technology Corp.",
    "A408EA": "Murata Manufacturing Co.",
    "240AC4": "Espressif Inc.",
    "30AEA4": "Espressif Inc.",
    "A4CF12": "Espressif Inc.",
    "84F3EB": "Espressif Inc.",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading Ltd",
    "E45F01": "Raspberry Pi Trading Ltd",
    "00E04C": "Realtek Semiconductor",
    "0013EF": "Realtek Semiconductor",
    "00904C": "Broadcom Inc.",
    "00259C": "Cisco-Linksys",
    "C83A35": "Tenda Technology",
    "DCFB02": "Intel Corporate",
    "8C8D28": "Intel Corporate",
    "340286": "Intel Corporate",
    "A0C589": "Intel Corporate",
    "04ED33": "Intel Corporate",
    "BC8385": "Microsoft Corporation",
}

SYSTEM_OUI_PATHS = (
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/var/lib/ieee-data/oui.txt"),
)

MAC_REGEX = re.compile(r"^[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2}){5}$")


def normalize_token(raw: object) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.lower() in ("nan", "none", "?", "<missing>"):
        return None
    if "," in s:
        s = s.split(",", 1)[0].strip()
    if "-" in s and not MAC_REGEX.match(s):
        parts = s.split("-")
        if len(parts) == 2 and parts[0].count(".") == 3:
            s = parts[0].strip()
    return s or None


def normalize_mac(raw: object) -> str | None:
    tok = normalize_token(raw)
    if not tok:
        return None
    tok = tok.replace("-", ":").lower()
    if MAC_REGEX.match(tok):
        return tok
    return None


def is_broadcast_or_multicast_mac(mac: str | None) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return True
    if norm in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return True
    return bool(int(norm[:2], 16) & 0x01)


def is_locally_administered_mac(mac: str | None) -> bool:
    norm = normalize_mac(mac)
    if not norm or is_broadcast_or_multicast_mac(norm):
        return False
    return bool(int(norm[:2], 16) & 0x02)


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
                                table.setdefault(m.group(1).upper(), m.group(2).strip())
                break
            except OSError:
                continue
    return table


def lookup_mac_vendor(mac: str | None) -> str | None:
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
