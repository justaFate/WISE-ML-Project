import os
from pathlib import Path

SEED = 42

LABELS = [
    "Normal", "Deauth", "Disas", "(Re)Assoc", "RogueAP", "Krack", "Kr00k",
    "SSH", "Botnet", "Malware", "SQL_Injection", "SSDP", "Evil_Twin",
    "Website_spoofing",
]
LABEL_TO_INDEX = {name: idx for idx, name in enumerate(LABELS)}
INDEX_TO_LABEL = {idx: name for idx, name in enumerate(LABELS)}
NORMAL_INDEX = LABEL_TO_INDEX["Normal"]

LABEL_COLUMN = "Label"
TIME_COLUMN = "frame.time_epoch"
GROUP_COLUMN = "source_file"

# Các trường định danh nguồn/đích dùng cho phân hệ Truy vết nguồn gốc (Attribution Path)
SOURCE_METADATA_COLUMNS = [
    "wlan.sa",
    "wlan.ta",
    "wlan.ra",
    "wlan.da",
    "wlan.bssid",
    "wlan.ssid",
    "ip.src",
    "ip.dst",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.hw_mac",
    "arp.dst.proto_ipv4",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
]

# Toàn bộ các trường siêu dữ liệu trích xuất song song khi bắt gói (tshark / PCAP / CSV)
METADATA_COLUMNS = [
    "wlan.sa",
    "wlan.ta",
    "wlan.ra",
    "wlan.da",
    "wlan.bssid",
    "wlan.ssid",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.hw_mac",
    "arp.dst.proto_ipv4",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    TIME_COLUMN,
    "frame.number",
    "wlan_radio.channel",
    "wlan_radio.frequency",
    "radiotap.channel.freq",
    "wlan_radio.signal_dbm",
    "radiotap.dbm_antsignal",
    "wlan.seq",
]

# Loại bỏ địa chỉ MAC/IP và metadata thời gian khỏi vector đặc trưng ML để tránh Data Leakage
DROP_COLUMNS = [
    "wlan.sa", "wlan.ta", "wlan.ra", "wlan.da", "wlan.bssid", "wlan.ssid",
    "ip.src", "ip.dst", "frame.time_epoch", "frame.number",
    "wlan_radio.channel", "wlan_radio.frequency", "source_file",
]

# Các trường đồng hồ phiên thu thập và tham số vật lý phụ thuộc card mạng (dùng ở LightGBM / Pipeline v2)
EXCLUDED_HARDWARE_FEATURES = frozenset({
    "frame.len",
    "frame.time",
    "frame.time_relative",
    "radiotap.channel.flags.cck",
    "radiotap.channel.flags.ofdm",
    "radiotap.channel.freq",
    "radiotap.datarate",
    "radiotap.dbm_antsignal",
    "radiotap.length",
    "radiotap.mactime",
    "radiotap.present.tsft",
    "radiotap.rxflags",
    "radiotap.timestamp.ts",
    "radiotap.vendor_oui",
    "wlan.fixed.timestamp",
    "wlan_radio.data_rate",
    "wlan_radio.duration",
    "wlan_radio.end_tsf",
    "wlan_radio.phy",
    "wlan_radio.start_tsf",
    "wlan_radio.timestamp",
})

# Phân nhóm nhãn phục vụ quy kết nguồn gốc tấn công theo ngữ cảnh giao thức
IMPERSONATION_LABELS = {"Deauth", "Disas", "Kr00k", "RogueAP", "Evil_Twin"}
NETWORK_LAYER_LABELS = {"SSH", "Botnet", "Malware", "SQL_Injection", "SSDP", "Website_spoofing"}
LINK_AUTH_LABELS = {"(Re)Assoc", "Krack"}


def freq_to_channel(freq_mhz: float | int | None) -> int | None:
    """Chuyển đổi tần số vô tuyến (MHz) sang kênh IEEE 802.11 (2.4 GHz / 5 GHz / 6 GHz)."""
    if freq_mhz is None:
        return None
    try:
        f = int(round(float(freq_mhz)))
    except (TypeError, ValueError):
        return None
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 <= f <= 5895:
        return (f - 5000) // 5
    if 5955 <= f <= 7115:
        return (f - 5950) // 5
    return None


def find_dataset_dir() -> Path:
    if "AWID3_DATA" in os.environ:
        return Path(os.environ["AWID3_DATA"])
    kaggle_input = Path("/kaggle/input")
    if kaggle_input.exists():
        found = next(kaggle_input.rglob("train.parquet"), None)
        if found:
            return found.parent
    return Path("data")
