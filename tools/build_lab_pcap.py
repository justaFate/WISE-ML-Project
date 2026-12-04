"""Sinh tệp bắt gói 802.11 chuẩn .cap / .pcap và bảng airodump-ng .csv phục vụ kiểm thử tự động luồng PCAP & Aircrack-ng."""

from pathlib import Path
import struct

DLT_IEEE802_11_RADIO = 127


def _radiotap_with_channel_and_dbm(freq_mhz: int, dbm: int) -> bytes:
    """Đóng gói Radiotap header chuẩn có trường Channel (bit 3) và Antenna Signal dBm (bit 5)."""
    # it_present: bit 3 (Channel: 2B freq + 2B flags, align 2) | bit 5 (dBm AntsSignal: 1B signed)
    # Sau it_present (offset 8): Channel ở offset 8..12, dBm ở offset 12, pad 1B lên 14 bytes
    present = (1 << 3) | (1 << 5)
    chan_flags = 0x00A0 if freq_mhz < 3000 else 0x0140
    body = struct.pack("<BBHIHHbB", 0, 0, 14, present, freq_mhz, chan_flags, dbm, 0)
    return body


def _mac_bytes(mac_str: str) -> bytes:
    return bytes.fromhex(mac_str.replace(":", ""))


def _beacon_frame(bssid: str, ssid: str, channel: int, seq: int) -> bytes:
    fc = 0x0080  # Management (0), Subtype Beacon (8)
    hdr = struct.pack(
        "<HH6s6s6sH",
        fc,
        0,
        _mac_bytes("ff:ff:ff:ff:ff:ff"),
        _mac_bytes(bssid),
        _mac_bytes(bssid),
        (seq << 4),
    )
    fixed = struct.pack("<QHH", 100000 + seq * 1024, 100, 0x0431)
    ssid_bytes = ssid.encode("utf-8")
    ie_ssid = struct.pack("<BB", 0, len(ssid_bytes)) + ssid_bytes
    ie_ds = struct.pack("<BBB", 3, 1, channel)
    return hdr + fixed + ie_ssid + ie_ds


def _deauth_frame(da: str, sa: str, bssid: str, seq: int, reason: int = 7) -> bytes:
    fc = 0x00C0  # Management (0), Subtype Deauth (12)
    hdr = struct.pack(
        "<HH6s6s6sH",
        fc,
        314,
        _mac_bytes(da),
        _mac_bytes(sa),
        _mac_bytes(bssid),
        (seq << 4),
    )
    return hdr + struct.pack("<H", reason)


def _disas_frame(da: str, sa: str, bssid: str, seq: int, reason: int = 8) -> bytes:
    fc = 0x00A0  # Management (0), Subtype Disassoc (10)
    hdr = struct.pack(
        "<HH6s6s6sH",
        fc,
        314,
        _mac_bytes(da),
        _mac_bytes(sa),
        _mac_bytes(bssid),
        (seq << 4),
    )
    return hdr + struct.pack("<H", reason)


def _data_udp_ssdp_frame(
    sta_mac: str,
    bssid: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    seq: int,
) -> bytes:
    # 802.11 Data frame (To DS = 1: fc = 0x0108), Addr1=BSSID, Addr2=SA(STA), Addr3=DA
    fc = 0x0108
    dot11 = struct.pack(
        "<HH6s6s6sH",
        fc,
        44,
        _mac_bytes(bssid),
        _mac_bytes(sta_mac),
        _mac_bytes("01:00:5e:7f:ff:fa"),
        (seq << 4),
    )
    llc_snap = bytes.fromhex("aaaa030000000800")
    udp_len = 8 + len(payload)
    ip_total = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0x1234 + seq,
        0,
        254,  # TTL cao đặc trưng trong SSDP flood
        17,   # UDP
        0,
        bytes(int(x) for x in src_ip.split(".")),
        bytes(int(x) for x in dst_ip.split(".")),
    )
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return dot11 + llc_snap + ip_hdr + udp_hdr + payload


def build_sample_lab_capture(out_dir: str | Path) -> tuple[Path, Path]:
    """Tạo cặp tệp lab_aireplay-01.cap và lab_aireplay-01.csv chuẩn định dạng airodump-ng."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    cap_path = target / "lab_aireplay-01.cap"
    csv_path = target / "lab_aireplay-01.csv"

    ap_bssid = "0c:9d:92:54:fe:34"      # ASUSTek Enterprise AP
    victim_mac = "24:f5:a2:ea:86:c3"    # Belkin Client
    alfa_attacker = "00:c0:ca:a8:26:3e" # Alfa Network Pentest Card

    packets: list[tuple[float, bytes]] = []
    t = 1733300000.0

    # 1. Khung Beacon bình thường của mạng 'Corp-WPA2-Lab' trên Kênh 6 (2437 MHz)
    for i in range(5):
        pkt = _radiotap_with_channel_and_dbm(2437, -52) + _beacon_frame(ap_bssid, "Corp-WPA2-Lab", 6, i + 1)
        packets.append((t + i * 0.1, pkt))

    # 2. Đợt tấn công aireplay-ng -0 (Deauthentication Flood) mạo danh BSSID của AP ở khoảng cách rất gần (-38 dBm)
    t_deauth = t + 5.0
    for i in range(30):
        pkt = _radiotap_with_channel_and_dbm(2437, -38) + _deauth_frame(victim_mac, ap_bssid, ap_bssid, 200 + i, reason=7)
        packets.append((t_deauth + i * 0.02, pkt))

    # 3. Đợt tấn công Disassociation Flood từ card Alfa Network
    t_disas = t + 12.0
    for i in range(20):
        pkt = _radiotap_with_channel_and_dbm(2437, -41) + _disas_frame(victim_mac, alfa_attacker, ap_bssid, 400 + i, reason=8)
        packets.append((t_disas + i * 0.03, pkt))

    # 4. Đợt tấn công tầng mạng SSDP Amplification qua Wi-Fi
    t_ssdp = t + 20.0
    ssdp_payload = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b"MAN: \"ssdp:discover\"\r\n"
        b"MX: 2\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    for i in range(25):
        pkt = _radiotap_with_channel_and_dbm(2437, -47) + _data_udp_ssdp_frame(
            alfa_attacker, ap_bssid, "192.168.1.77", "239.255.255.250", 54123, 1900, ssdp_payload, 700 + i
        )
        packets.append((t_ssdp + i * 0.02, pkt))

    pcap_global = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, DLT_IEEE802_11_RADIO)
    chunks = [pcap_global]
    for ts, frame in packets:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    cap_path.write_bytes(b"".join(chunks))

    airodump_text = (
        "\nBSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
        f"{ap_bssid.upper()}, 2026-12-04 13:30:00, 2026-12-04 13:30:30,  6,  54, WPA2, CCMP, MGT, -52,       25,        0,   0.  0.  0.  0,  13, Corp-WPA2-Lab, \n"
        "\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n"
        f"{victim_mac.upper()}, 2026-12-04 13:30:01, 2026-12-04 13:30:30, -58,       42, {ap_bssid.upper()}, Corp-WPA2-Lab\n"
    )
    csv_path.write_text(airodump_text, encoding="utf-8")
    return cap_path, csv_path


if __name__ == "__main__":
    cap, csv_f = build_sample_lab_capture(Path(__file__).resolve().parent.parent / "shared" / "sample_captures")
    print(f"[+] Đã tạo tệp mẫu kiểm thử: {cap} & {csv_f}")
