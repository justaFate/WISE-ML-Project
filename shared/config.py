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

SOURCE_METADATA_COLUMNS = [
    "wlan.sa",
    "wlan.ta",
    "wlan.ra",
    "wlan.da",
    "wlan.bssid",
    "wlan.ssid",
    "eth.src",
    "eth.dst",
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
]

METADATA_COLUMNS = SOURCE_METADATA_COLUMNS + [
    TIME_COLUMN,
    "frame.number",
    "frame.len",
    "frame.encap_type",
    "wlan_radio.channel",
    "wlan_radio.frequency",
    "radiotap.channel.freq",
    "radiotap.length",
    "radiotap.flags.fcs",
    "wlan_radio.signal_dbm",
    "radiotap.dbm_antsignal",
    "wlan.seq",
    "wlan.fc.protected",
    "wlan.rsn.akms.type",
    "wlan.fc.type",
    "wlan.fc.subtype",
    "eapol",
    "eapol.keydes.replay_counter",
    "wlan_rsna_eapol.keydes.msgnr",
    "wlan.analysis.tk",
    "http.request.method",
    "http.request.uri",
    "dns.qry.name",
]

DROP_COLUMNS = [
    "wlan.sa", "wlan.ta", "wlan.ra", "wlan.da", "wlan.bssid", "wlan.ssid",
    "ip.src", "ip.dst", "frame.time_epoch", "frame.number",
    "wlan_radio.channel", "wlan_radio.frequency", "source_file",
]

EXCLUDED_HARDWARE_FEATURES = frozenset({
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
    "wlan_radio.signal_dbm",
    "wlan_radio.start_tsf",
    "wlan_radio.timestamp",
    "tcp.time_relative",
    "arp.src.hw_mac",
    "arp.dst.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
})

IMPERSONATION_LABELS = {"Deauth", "Disas", "Kr00k", "RogueAP", "Evil_Twin"}
NETWORK_LAYER_LABELS = {"SSH", "Botnet", "Malware", "SQL_Injection", "SSDP", "Website_spoofing"}
LINK_AUTH_LABELS = {"(Re)Assoc", "Krack"}

ATTACK_PROFILES: dict[str, dict[str, str]] = {
    "Deauth": {
        "layer": "L2 - 802.11 Management",
        "capture_mode": "Monitor Mode / PCAP",
        "mechanism": "Unauthenticated Deauthentication frame flood (type=0, subtype=12)",
        "primary_source": "wlan.ta / wlan.sa (check AP MAC spoofing via RSSI)",
    },
    "Disas": {
        "layer": "L2 - 802.11 Management",
        "capture_mode": "Monitor Mode / PCAP",
        "mechanism": "Unauthenticated Disassociation frame flood (type=0, subtype=10)",
        "primary_source": "wlan.ta / wlan.sa (check AP MAC spoofing via RSSI)",
    },
    "(Re)Assoc": {
        "layer": "L2 - 802.11 Management",
        "capture_mode": "Monitor Mode / PCAP",
        "mechanism": "Association / Reassociation request flood exhausting AP state table",
        "primary_source": "wlan.sa -> wlan.bssid",
    },
    "RogueAP": {
        "layer": "L2 - 802.11 Beacon/Probe",
        "capture_mode": "Monitor Mode / PCAP",
        "mechanism": "Unauthorized Access Point advertising rogue BSSID / open RSN",
        "primary_source": "wlan.bssid / wlan.ta + Channel & OUI",
    },
    "Evil_Twin": {
        "layer": "L2 - 802.11 Beacon/Probe",
        "capture_mode": "Monitor Mode / PCAP",
        "mechanism": "Spoofed AP cloning legitimate SSID on rogue BSSID / channel",
        "primary_source": "wlan.bssid / wlan.sa + cloned wlan.ssid",
    },
    "Krack": {
        "layer": "L2 - WPA2 EAPOL Handshake",
        "capture_mode": "Monitor Mode / PCAP",
        "mechanism": "Key Reinstallation via replayed 4-way handshake Message 3",
        "primary_source": "wlan.sa -> wlan.da (EAPOL replay)",
    },
    "Kr00k": {
        "layer": "L2 - WPA2 CCMP Crypto",
        "capture_mode": "Monitor Mode (+ WPA2 key) / CSV",
        "mechanism": "All-zero Temporal Key encryption on buffered frames after disassociation",
        "primary_source": "wlan.ta / wlan.sa + wlan.bssid",
    },
    "SSH": {
        "layer": "L4/L7 - TCP Application",
        "capture_mode": "Monitor (+ --wpa-key) / Managed LAN",
        "mechanism": "High-rate SSH authentication brute-force over TCP port 22",
        "primary_source": "ip.src:srcport + wlan.sa / eth.src",
    },
    "Botnet": {
        "layer": "L3-L7 - C2 Traffic",
        "capture_mode": "Monitor (+ --wpa-key) / Managed LAN",
        "mechanism": "Command-and-Control polling and botnet propagation flows",
        "primary_source": "ip.src:srcport + wlan.sa / eth.src",
    },
    "Malware": {
        "layer": "L3-L7 - Payload Delivery",
        "capture_mode": "Monitor (+ --wpa-key) / Managed LAN",
        "mechanism": "Malicious binary transfer and lateral SMB/HTTP sessions",
        "primary_source": "ip.src:srcport + wlan.sa / eth.src",
    },
    "SQL_Injection": {
        "layer": "L7 - Web Application",
        "capture_mode": "Monitor (+ --wpa-key) / Managed LAN",
        "mechanism": "Malicious SQL payloads injected into HTTP URI/body parameters",
        "primary_source": "ip.src:srcport -> ip.dst:http_port",
    },
    "SSDP": {
        "layer": "L3/L7 - UDP Amplification",
        "capture_mode": "Monitor (+ --wpa-key) / Managed LAN",
        "mechanism": "UPnP M-SEARCH discovery flood / reflection over UDP 1900",
        "primary_source": "ip.src:srcport -> 239.255.255.250:1900",
    },
    "Website_spoofing": {
        "layer": "L2/L7 - ARP & DNS Spoofing",
        "capture_mode": "Monitor (+ --wpa-key) / Managed LAN",
        "mechanism": "ARP cache poisoning and forged DNS/HTTP redirection",
        "primary_source": "arp.src.proto_ipv4 / ip.src + wlan.sa / eth.src",
    },
}


def freq_to_channel(freq_mhz: float | int | None) -> int | None:
    """Convert radio frequency (MHz) to IEEE 802.11 channel number."""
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
