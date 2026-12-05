"""Synthetic IEEE 802.11 Radiotap (.cap) and Ethernet II (.pcap) packet builders for automated testing."""

from pathlib import Path
import struct

DLT_EN10MB = 1
DLT_IEEE802_11_RADIO = 127


def _radiotap(freq_mhz: int, dbm: int) -> bytes:
    present = (1 << 3) | (1 << 5)
    chan_flags = 0x00A0 if freq_mhz < 3000 else 0x0140
    return struct.pack("<BBHIHHbB", 0, 0, 14, present, freq_mhz, chan_flags, dbm, 0)


def _mac(mac_str: str) -> bytes:
    return bytes.fromhex(mac_str.replace(":", ""))


def _ip(ip_str: str) -> bytes:
    return bytes(int(x) for x in ip_str.split("."))


def _beacon(bssid: str, ssid: str, channel: int, seq: int, wpa2_rsn: bool = True) -> bytes:
    hdr = struct.pack(
        "<HH6s6s6sH",
        0x0080,
        0,
        _mac("ff:ff:ff:ff:ff:ff"),
        _mac(bssid),
        _mac(bssid),
        (seq << 4),
    )
    cap_info = 0x0431 if wpa2_rsn else 0x0421
    fixed = struct.pack("<QHH", 100000 + seq * 1024, 100, cap_info)
    ssid_b = ssid.encode("utf-8")
    ies = struct.pack("<BB", 0, len(ssid_b)) + ssid_b + struct.pack("<BBB", 3, 1, channel)
    if wpa2_rsn:
        rsn_body = bytes.fromhex("0100000fac040100000fac040100000fac020000")
        ies += struct.pack("<BB", 48, len(rsn_body)) + rsn_body
    return hdr + fixed + ies


def _mgmt_reason_frame(subtype: int, da: str, sa: str, bssid: str, seq: int, reason: int) -> bytes:
    fc = (subtype << 4)
    hdr = struct.pack("<HH6s6s6sH", fc, 314, _mac(da), _mac(sa), _mac(bssid), (seq << 4))
    return hdr + struct.pack("<H", reason)


def _reassoc_req_frame(sta: str, bssid: str, ssid: str, seq: int) -> bytes:
    hdr = struct.pack("<HH6s6s6sH", 0x0020, 314, _mac(bssid), _mac(sta), _mac(bssid), (seq << 4))
    fixed = struct.pack("<HH6s", 0x0431, 10, _mac(bssid))
    ssid_b = ssid.encode("utf-8")
    ie_ssid = struct.pack("<BB", 0, len(ssid_b)) + ssid_b
    ie_rates = bytes.fromhex("010482848b96")
    return hdr + fixed + ie_ssid + ie_rates


def _ccmp_protected_data_frame(src_mac: str, dst_mac: str, bssid: str, seq: int) -> bytes:
    fc = 0x4208
    dot11 = struct.pack("<HH6s6s6sH", fc, 48, _mac(dst_mac), _mac(bssid), _mac(src_mac), (seq << 4))
    ccmp_hdr = struct.pack("<BBBBBBBB", seq & 0xFF, 0, 0, 0x20, 0, 0, 0, 0)
    ciphertext_and_mic = b"\x00" * 40
    return dot11 + ccmp_hdr + ciphertext_and_mic


def _dot11_qos_llc(
    src_mac: str,
    dst_mac: str,
    bssid: str,
    ethertype: int,
    payload: bytes,
    seq: int,
    from_ds: bool = False,
    duration: int = 48,
) -> bytes:
    if from_ds:
        fc = 0x0288
        a1, a2, a3 = _mac(dst_mac), _mac(bssid), _mac(src_mac)
    else:
        fc = 0x0188
        a1, a2, a3 = _mac(bssid), _mac(src_mac), _mac(dst_mac)
    dot11_qos = struct.pack("<HH6s6s6sHH", fc, duration, a1, a2, a3, (seq << 4), 0)
    llc = bytes.fromhex("aaaa03000000") + struct.pack("!H", ethertype)
    return dot11_qos + llc + payload


def _eapol_m3_payload(replay_counter: int) -> bytes:
    key_info = 0x01CA
    key_data = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
    body = (
        struct.pack("!BHHQ", 2, key_info, 16, replay_counter)
        + (b"\x11" * 32) + (b"\x00" * 32) + (b"\x22" * 16)
        + struct.pack("!H", len(key_data)) + key_data
    )
    return struct.pack("!BBH", 2, 3, len(body)) + body


def _arp_reply_payload(sender_mac: str, sender_ip: str, target_mac: str, target_ip: str) -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 2,
        _mac(sender_mac), _ip(sender_ip),
        _mac(target_mac), _ip(target_ip),
    ) + (b"\x00" * 18)


def _ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes, ttl: int = 254, ident: int = 0x1000) -> bytes:
    udp_len = 8 + len(payload)
    src_b, dst_b = _ip(src_ip), _ip(dst_ip)
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, ident & 0xFFFF, 0, ttl, 17, 0, src_b, dst_b)
    ip_csum = _ones_complement_checksum(ip_zero)
    ip_hdr = ip_zero[:10] + struct.pack("!H", ip_csum) + ip_zero[12:]
    udp_zero = struct.pack("!HHHH", sport, dport, udp_len, 0)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, 17, udp_len)
    udp_csum = _ones_complement_checksum(pseudo + udp_zero + payload) or 0xFFFF
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, udp_csum)
    return ip_hdr + udp_hdr + payload


def _ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    seq_num: int = 1000,
    ack_num: int = 1,
    ttl: int = 64,
    flags: int = 0x18,
) -> bytes:
    src_b, dst_b = _ip(src_ip), _ip(dst_ip)
    tcp_zero = struct.pack("!HHIIBBHHH", sport, dport, seq_num & 0xFFFFFFFF, ack_num & 0xFFFFFFFF, (5 << 4), flags, 64240, 0, 0)
    tcp_len = len(tcp_zero) + len(payload)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, 6, tcp_len)
    tcp_csum = _ones_complement_checksum(pseudo + tcp_zero + payload)
    tcp_hdr = tcp_zero[:16] + struct.pack("!H", tcp_csum) + tcp_zero[18:]
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + tcp_len, 0x2200, 0, ttl, 6, 0, src_b, dst_b)
    ip_csum = _ones_complement_checksum(ip_zero)
    ip_hdr = ip_zero[:10] + struct.pack("!H", ip_csum) + ip_zero[12:]
    return ip_hdr + tcp_hdr + payload


def _write_pcap(path: Path, linktype: int, packets: list[tuple[float, bytes]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    chunks = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for ts, frame in packets:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))
    return path


def build_multi_attack_wireless_capture(out_dir: str | Path) -> tuple[Path, Path]:
    """Generate an 802.11 Radiotap .cap + airodump-ng .csv covering all 13 AWID3 attack classes."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    cap_path = target / "lab_multi_attacks-01.cap"
    csv_path = target / "lab_multi_attacks-01.csv"

    ap_bssid = "0c:9d:92:54:fe:34"
    victim_mac = "24:f5:a2:ea:86:c3"
    alfa_mac = "00:c0:ca:a8:26:3e"
    bot_mac = "04:ed:33:e0:24:82"
    vmware_mac = "00:0c:29:cf:08:aa"
    esp_twin_bssid = "24:0a:c4:99:11:22"
    rogue_bssid = "50:3e:aa:bb:cc:dd"

    packets: list[tuple[float, bytes]] = []
    t0 = 1733300000.0

    for i in range(6):
        packets.append((t0 + i * 0.1, _radiotap(2437, -52) + _beacon(ap_bssid, "Corp-WPA2-Lab", 6, i + 1, wpa2_rsn=True)))

    packets.append((t0 + 2.0, _radiotap(2437, -53) + _mgmt_reason_frame(12, victim_mac, ap_bssid, ap_bssid, 20, 3)))

    for i in range(20):
        packets.append((t0 + 10.0 + i * 0.02, _radiotap(2437, -38) + _mgmt_reason_frame(12, victim_mac, ap_bssid, ap_bssid, 100 + i, 7)))

    for i in range(16):
        packets.append((t0 + 18.0 + i * 0.03, _radiotap(2437, -41) + _mgmt_reason_frame(10, victim_mac, alfa_mac, ap_bssid, 200 + i, 8)))

    for i in range(6):
        packets.append((t0 + 18.55 + i * 0.02, _radiotap(2437, -51) + _ccmp_protected_data_frame(ap_bssid, victim_mac, ap_bssid, 240 + i)))

    for i in range(15):
        packets.append((t0 + 26.0 + i * 0.03, _radiotap(2437, -43) + _reassoc_req_frame(alfa_mac, ap_bssid, "Corp-WPA2-Lab", 300 + i)))

    for i in range(6):
        packets.append((t0 + 34.0 + i * 0.1, _radiotap(2437, -36) + _beacon(esp_twin_bssid, "Corp-WPA2-Lab", 6, 400 + i, wpa2_rsn=False)))

    for i in range(6):
        packets.append((t0 + 42.0 + i * 0.1, _radiotap(2462, -49) + _beacon(rogue_bssid, "Rogue-Open-AP", 11, 450 + i, wpa2_rsn=False)))

    for i in range(6):
        eapol_frame = _dot11_qos_llc(ap_bssid, victim_mac, ap_bssid, 0x888E, _eapol_m3_payload(replay_counter=7), 500 + i, from_ds=True)
        packets.append((t0 + 50.0 + i * 0.05, _radiotap(2437, -48) + eapol_frame))

    legit_arp = _dot11_qos_llc(ap_bssid, victim_mac, ap_bssid, 0x0806, _arp_reply_payload(ap_bssid, "192.168.1.1", victim_mac, "192.168.1.50"), 600, from_ds=True)
    packets.append((t0 + 58.0, _radiotap(2437, -52) + legit_arp))
    for i in range(28):
        spoof_arp = _dot11_qos_llc(alfa_mac, victim_mac, ap_bssid, 0x0806, _arp_reply_payload(alfa_mac, "192.168.1.1", victim_mac, "192.168.1.50"), 601 + i)
        packets.append((t0 + 58.2 + i * 0.001, _radiotap(2437, -40) + spoof_arp))

    sqli_req = b"GET /items.php?id=1%20UNION%20SELECT%201,2-- HTTP/1.1\r\nHost: 198.51.100.10\r\n\r\n"
    sqli_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + (b"A" * 1021)
    for i in range(18):
        req_ip = _ipv4_tcp("192.168.2.50", "198.51.100.10", 34652, 443, sqli_req, seq_num=500 + i * len(sqli_req), ack_num=10000 + i * len(sqli_resp), ttl=64, flags=0x18)
        f_req = _dot11_qos_llc(alfa_mac, ap_bssid, ap_bssid, 0x0800, req_ip, 700 + i * 2, from_ds=False)
        packets.append((t0 + 66.0 + i * 0.002, _radiotap(2437, -44) + f_req))
        resp_ip = _ipv4_tcp("198.51.100.10", "192.168.2.50", 443, 34652, sqli_resp, seq_num=10000 + i * len(sqli_resp), ack_num=500 + (i + 1) * len(sqli_req), ttl=244, flags=0x18)
        f_resp = _dot11_qos_llc(ap_bssid, alfa_mac, ap_bssid, 0x0800, resp_ip, 701 + i * 2, from_ds=True)
        packets.append((t0 + 66.001 + i * 0.002, _radiotap(2437, -44) + f_resp))

    ssdp_payload = (
        b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
        b"MAN: ssdp:discover\r\nMX: 2\r\nST: ssdp:all\r\n\r\n  "
    )[:94]
    for i in range(45):
        ip_pkt = _ipv4_udp("20.50.64.3", "239.255.255.250", 42914 + (i % 3), 1900, ssdp_payload, ttl=255, ident=800 + i)
        f = _dot11_qos_llc(alfa_mac, "01:00:5e:7f:ff:fa", ap_bssid, 0x0800, ip_pkt, 3215 + i)
        packets.append((t0 + 74.0 + i * 0.0005, _radiotap(2437, -46) + f))

    for i in range(30):
        ip_pkt = _ipv4_tcp("192.168.2.50", "192.168.2.120", 46948, 22, b"\x00" * 8, seq_num=5000 + i * 8, ack_num=2000 + i * 32, ttl=64, flags=0x10)
        f = _dot11_qos_llc(alfa_mac, vmware_mac, ap_bssid, 0x0800, ip_pkt, 900 + i, from_ds=False)
        packets.append((t0 + 82.0 + i * 0.001, _radiotap(2437, -35) + f))

    for i in range(30):
        ip_pkt = _ipv4_tcp("192.168.2.248", "192.168.2.42", 8080, 63655, b"", seq_num=604441 + i * 96, ack_num=1200 + i * 40, ttl=64, flags=0x10)
        f = _dot11_qos_llc(bot_mac, victim_mac, ap_bssid, 0x0800, ip_pkt, 950 + i, from_ds=False)
        packets.append((t0 + 90.0 + i * 0.001, _radiotap(2437, -31) + f))

    init_m1 = _ipv4_tcp("192.168.2.73", "192.168.2.130", 59563, 445, b"", seq_num=1550248451, ack_num=2660758180, ttl=128, flags=0x10)
    packets.append((t0 + 97.99, _radiotap(2437, -34) + _dot11_qos_llc(victim_mac, vmware_mac, ap_bssid, 0x0800, init_m1, 1498, from_ds=False, duration=73)))
    init_m2 = _ipv4_tcp("192.168.2.130", "192.168.2.73", 445, 59563, b"", seq_num=2660758180, ack_num=1550248451, ttl=64, flags=0x10)
    packets.append((t0 + 97.995, _radiotap(2437, -34) + _dot11_qos_llc(vmware_mac, victim_mac, ap_bssid, 0x0800, init_m2, 1499, from_ds=True, duration=48)))
    smb2_hdr = b"\x00\x00\x05\xaa\xfeSMB\x40\x00\x01\x00\x00\x00\x00\x00\x09\x00\x01\x00\x00\x00\x00\x00\x00\x00" + (b"\x00" * 44)
    smb2_body = smb2_hdr + (b"\x00" * (1454 - len(smb2_hdr)))
    for i in range(320):
        if i % 8 == 0:
            ip_pkt = _ipv4_tcp("192.168.2.73", "192.168.2.130", 59563, 445, smb2_body, seq_num=1552460672 + (i // 8) * 1454, ack_num=2683160320 + i * 6, ttl=128, flags=0x18)
            f = _dot11_qos_llc(victim_mac, vmware_mac, ap_bssid, 0x0800, ip_pkt, 1500 + i, from_ds=False, duration=73)
        else:
            ip_pkt = _ipv4_tcp("192.168.2.130", "192.168.2.73", 445, 59563, b"\x00" * 6, seq_num=2683160320 + i * 6, ack_num=1552460672 + ((i // 8) + 1) * 1454, ttl=64, flags=0x10)
            f = _dot11_qos_llc(vmware_mac, victim_mac, ap_bssid, 0x0800, ip_pkt, 1500 + i, from_ds=True, duration=48)
        packets.append((t0 + 98.0 + i * 0.0001, _radiotap(2437, -34) + f))

    _write_pcap(cap_path, DLT_IEEE802_11_RADIO, packets)

    airodump_text = (
        "\nBSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
        f"{ap_bssid.upper()}, 2026-12-04 13:30:00, 2026-12-04 13:31:50,  6,  54, WPA2, CCMP, MGT, -52,       30,        0,   0.  0.  0.  0,  13, Corp-WPA2-Lab, \n"
        "\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n"
        f"{victim_mac.upper()}, 2026-12-04 13:30:01, 2026-12-04 13:31:50, -58,       60, {ap_bssid.upper()}, Corp-WPA2-Lab\n"
    )
    csv_path.write_text(airodump_text, encoding="utf-8")
    return cap_path, csv_path


def build_ethernet_lan_pcap(out_path: str | Path) -> Path:
    """Generate an Ethernet II (.pcap) capture simulating Managed/LAN L7 SQLi traffic."""
    src_mac = _mac("00:c0:ca:a8:26:3e")
    dst_mac = _mac("0c:9d:92:54:fe:34")
    eth_ip = dst_mac + src_mac + struct.pack("!H", 0x0800)

    sqli_req = b"GET /items.php?id=1%20UNION%20SELECT%201,2-- HTTP/1.1\r\nHost: 198.51.100.10\r\n\r\n"
    sqli_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + (b"A" * 1071)
    packets: list[tuple[float, bytes]] = []
    t0 = 1733300500.0
    for i in range(18):
        packets.append((t0 + i * 0.002, eth_ip + _ipv4_tcp("10.0.0.5", "198.51.100.10", 34652, 443, sqli_req, seq_num=500 + i * len(sqli_req), ack_num=10000 + i * len(sqli_resp), ttl=64, flags=0x18)))
        packets.append((t0 + 0.001 + i * 0.002, src_mac + dst_mac + struct.pack("!H", 0x0800) + _ipv4_tcp("198.51.100.10", "10.0.0.5", 443, 34652, sqli_resp, seq_num=10000 + i * len(sqli_resp), ack_num=500 + (i + 1) * len(sqli_req), ttl=244, flags=0x18)))
    return _write_pcap(Path(out_path), DLT_EN10MB, packets)
