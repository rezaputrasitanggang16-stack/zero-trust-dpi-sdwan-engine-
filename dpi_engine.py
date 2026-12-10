import math
import random
import struct
import socket
from collections import Counter
from datetime import datetime


def calculate_shannon_entropy(data: bytes) -> float:
    """Menghitung entropi Shannon (0.0 - 8.0) untuk mendeteksi enkripsi liar / DNS tunneling."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def craft_raw_ipv4_tcp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, flags: int, payload: bytes) -> bytes:
    """Merakit paket biner IPv4 (20 byte) + TCP (20 byte) + L7 Payload layaknya raw socket."""
    ver_ihl = (4 << 4) + 5
    tos = 0
    total_len = 40 + len(payload)
    pkt_id = random.randint(1000, 65535)
    frag_off = 0
    ttl = 64
    proto = socket.IPPROTO_TCP
    checksum = 0
    saddr = socket.inet_aton(src_ip)
    daddr = socket.inet_aton(dst_ip)

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl, tos, total_len, pkt_id, frag_off, ttl, proto, checksum, saddr, daddr
    )

    seq = random.randint(100000, 9999999)
    ack_seq = 0
    doff_res = (5 << 4) + 0
    window = socket.htons(5840)
    tcp_check = 0
    urg_ptr = 0

    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, seq, ack_seq, doff_res, flags, window, tcp_check, urg_ptr
    )
    return ip_header + tcp_header + payload


def decode_tcp_flags(flag_byte: int) -> str:
    flag_map = [(0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"), (0x20, "URG")]
    active = [name for bit, name in flag_map if flag_byte & bit]
    return "|".join(active) if active else "NONE"


def inspect_raw_packet(raw_bytes: bytes) -> dict:
    """Deep Packet Inspection (DPI): membedah header biner L3/L4 dan menganalisis anomali L7."""
    ip_hdr = struct.unpack("!BBHHHBBH4s4s", raw_bytes[:20])
    ttl = ip_hdr[5]
    src_ip = socket.inet_ntoa(ip_hdr[8])
    dst_ip = socket.inet_ntoa(ip_hdr[9])

    tcp_hdr = struct.unpack("!HHLLBBHHH", raw_bytes[20:40])
    src_port = tcp_hdr[0]
    dst_port = tcp_hdr[1]
    flags_str = decode_tcp_flags(tcp_hdr[5])

    payload = raw_bytes[40:]
    entropy = calculate_shannon_entropy(payload)
    payload_ascii = payload.decode("utf-8", errors="replace")
    hex_preview = " ".join(f"{b:02X}" for b in raw_bytes[:32])

    verdict = "CLEAN"
    threat_signature = "Normal Enterprise Traffic"
    severity = "INFO"

    # Deteksi 1: DNS / Covert Tunneling (Entropi tinggi pada port 53/853)
    if dst_port in (53, 853) and entropy > 4.6:
        verdict = "DROP & QUARANTINE"
        threat_signature = f"DNS Covert Data Exfiltration (High Entropy={entropy})"
        severity = "CRITICAL"
    # Deteksi 2: XMAS / NULL Stealth Scan pada TCP Flags
    elif flags_str in ("FIN|PSH|URG", "NONE", "SYN|FIN"):
        verdict = "DROP & BLACKLIST"
        threat_signature = f"Stealth TCP Reconnaissance ({flags_str} Scan)"
        severity = "HIGH"
    # Deteksi 3: L7 SQLi / RCE Injection
    elif any(sig in payload_ascii.upper() for sig in ("UNION SELECT", "DROP TABLE", "/BIN/SH", "CMD.EXE", "../..")):
        verdict = "WAF BLOCK"
        threat_signature = "L7 Payload Injection (SQLi / Path Traversal)"
        severity = "CRITICAL"
    # Deteksi 4: Unauthorized RTSP Stream Hijack ke CCTV Hikvision
    elif dst_port == 554 and not src_ip.startswith("192.168.30."):
        verdict = "ISOLATE VLAN"
        threat_signature = "Unauthorized RTSP Camera Stream Access (VLAN Violation)"
        severity = "HIGH"

    return {
        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "src": f"{src_ip}:{src_port}",
        "dst": f"{dst_ip}:{dst_port}",
        "ttl": ttl,
        "flags": flags_str,
        "bytes": len(raw_bytes),
        "entropy": entropy,
        "verdict": verdict,
        "signature": threat_signature,
        "severity": severity,
        "hex_dump": hex_preview,
        "payload_preview": payload_ascii[:64]
    }


def generate_live_packet_burst(attack_mode: bool = False) -> list:
    """Mensimulasikan aliran paket biner campuran antara trafik normal dan serangan canggih."""
    scenarios = [
        ("192.168.10.24", "10.10.1.5", 51422, 443, 0x18, b"GET /api/v2/telemetry HTTP/1.1\r\nHost: internal.corp\r\n"),
        ("192.168.40.15", "203.0.113.50", 49152, 443, 0x18, b"POLY_VC_RTP_KEEPALIVE_SESSION_ID_99812"),
        ("192.168.30.12", "192.168.30.10", 38910, 554, 0x18, b"DESCRIBE rtsp://192.168.30.10:554/Streaming/Channels/101 RTSP/1.0"),
    ]

    if attack_mode:
        random_b64 = "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=", k=72)).encode()
        scenarios.extend([
            ("192.168.10.89", "8.8.4.4", 61204, 53, 0x18, random_b64 + b".exfil.attacker-c2.net"),
            ("185.220.101.19", "192.168.10.1", 44120, 8443, 0x29, b"\x00\x01\x02\x03"),  # XMAS Scan (FIN|PSH|URG)
            ("10.40.15.77", "192.168.30.10", 55310, 554, 0x18, b"SETUP rtsp://192.168.30.10:554/h264Preview_01_main RTSP/1.0"),
            ("45.155.205.40", "192.168.10.50", 33912, 80, 0x18, b"POST /login HTTP/1.1\r\nuser=admin' UNION SELECT password FROM users--")
        ])

    results = []
    for s in scenarios:
        raw = craft_raw_ipv4_tcp_packet(*s)
        results.append(inspect_raw_packet(raw))
    random.shuffle(results)
    return results
