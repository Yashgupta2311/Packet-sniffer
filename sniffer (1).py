#!/usr/bin/env python3
"""
Basic Network Sniffer - CodeAlpha Cybersecurity Internship (Task 1)

Captures live packets using raw sockets (standard library only) and shows:
Ethernet -> IPv4 -> TCP / UDP / ICMP, DNS queries, and a payload preview.

Run as Administrator (Windows) or root (Linux).
Use ONLY on networks you own or have permission to monitor.
"""

import argparse
import socket
import struct
import sys
import time
from collections import Counter
from datetime import datetime

IS_WINDOWS = sys.platform.startswith("win")

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
ETHER_TYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
             (0x10, "ACK"), (0x20, "URG")]
WELL_KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 8080: "HTTP-alt",
}


# ---------------------------------------------------------------- parsers
def fmt_mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet(data):
    dst, src, eth_type = struct.unpack("!6s6sH", data[:14])
    return fmt_mac(dst), fmt_mac(src), eth_type, data[14:]


def parse_ipv4(data):
    (ver_ihl, _tos, total_len, _ident, _frag,
     ttl, proto, _chk, src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])
    ihl = (ver_ihl & 0x0F) * 4
    return {
        "version": ver_ihl >> 4,
        "ttl": ttl,
        "proto": proto,
        "src": socket.inet_ntoa(src),
        "dst": socket.inet_ntoa(dst),
        "total_len": total_len,
    }, data[ihl:]


def parse_tcp(data):
    src, dst, seq, ack, off_flags = struct.unpack("!HHLLH", data[:14])
    offset = (off_flags >> 12) * 4
    flags = [name for bit, name in TCP_FLAGS if off_flags & bit]
    return {"sport": src, "dport": dst, "seq": seq, "ack": ack,
            "flags": ",".join(flags) or "-"}, data[offset:]


def parse_udp(data):
    src, dst, length, _chk = struct.unpack("!HHHH", data[:8])
    return {"sport": src, "dport": dst, "len": length}, data[8:]


def parse_icmp(data):
    icmp_type, code, _chk = struct.unpack("!BBH", data[:4])
    return {"type": icmp_type, "code": code}, data[4:]


def parse_dns_query(payload):
    """Return the first queried domain name from a DNS packet, or None."""
    try:
        if len(payload) < 13:
            return None
        if struct.unpack("!H", payload[4:6])[0] < 1:
            return None
        i, labels = 12, []
        while i < len(payload):
            length = payload[i]
            if length == 0:
                break
            if length & 0xC0:  # compression pointer, not expected in queries
                return None
            labels.append(payload[i + 1:i + 1 + length].decode("ascii", "replace"))
            i += 1 + length
        return ".".join(labels) or None
    except Exception:
        return None


def preview(payload, limit):
    chunk = payload[:limit]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


def service(port):
    return WELL_KNOWN_PORTS.get(port, str(port))


# ----------------------------------------------------------------- sockets
def open_socket(iface_ip=None):
    if IS_WINDOWS:
        host = iface_ip or socket.gethostbyname(socket.gethostname())
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind((host, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(f"[*] Listening on {host} (Windows raw socket)")
    else:
        # 0x0003 = ETH_P_ALL (all protocols)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        print("[*] Listening on all interfaces (Linux AF_PACKET)")
    s.settimeout(1.0)
    return s


def close_socket(s):
    if IS_WINDOWS:
        try:
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        except OSError:
            pass
    s.close()


# ------------------------------------------------------------ packet logic
def handle_packet(raw, args, stats, log):
    eth = None
    ip_data = raw
    if not IS_WINDOWS:
        dst_mac, src_mac, eth_type, ip_data = parse_ethernet(raw)
        eth = (src_mac, dst_mac)
        if eth_type != 0x0800:
            name = ETHER_TYPES.get(eth_type, hex(eth_type))
            stats["proto"][name] += 1
            if args.proto == "all":
                emit(f"[{now()}] {name}  {src_mac} -> {dst_mac}", log)
            return False

    if len(ip_data) < 20:
        return False
    ip, transport = parse_ipv4(ip_data)
    proto_name = PROTOCOLS.get(ip["proto"], f"proto-{ip['proto']}")
    stats["proto"][proto_name] += 1
    if args.proto != "all" and args.proto.upper() != proto_name:
        return False

    lines = []
    payload = b""
    summary = f"[{now()}] {proto_name:<4} {ip['src']} -> {ip['dst']}  ttl={ip['ttl']} len={ip['total_len']}"

    if proto_name == "TCP" and len(transport) >= 20:
        t, payload = parse_tcp(transport)
        summary = (f"[{now()}] TCP  {ip['src']}:{t['sport']} -> {ip['dst']}:{t['dport']} "
                   f"[{t['flags']}] ({service(t['dport'])})")
        lines.append(f"    seq={t['seq']} ack={t['ack']} ttl={ip['ttl']} len={ip['total_len']}")
        stats["talkers"][ip["src"]] += 1
    elif proto_name == "UDP" and len(transport) >= 8:
        u, payload = parse_udp(transport)
        summary = (f"[{now()}] UDP  {ip['src']}:{u['sport']} -> {ip['dst']}:{u['dport']} "
                   f"({service(u['dport'])}) len={u['len']}")
        if 53 in (u["sport"], u["dport"]):
            q = parse_dns_query(payload)
            if q:
                lines.append(f"    DNS query: {q}")
        stats["talkers"][ip["src"]] += 1
    elif proto_name == "ICMP" and len(transport) >= 4:
        i, payload = parse_icmp(transport)
        kind = {0: "echo reply", 8: "echo request"}.get(i["type"], f"type {i['type']}")
        summary = f"[{now()}] ICMP {ip['src']} -> {ip['dst']} ({kind}) ttl={ip['ttl']}"
        stats["talkers"][ip["src"]] += 1

    emit(summary, log)
    if eth and args.verbose:
        emit(f"    MAC {eth[0]} -> {eth[1]}", log)
    for line in lines:
        emit(line, log)
    if args.payload and payload:
        emit(f"    payload ({len(payload)} bytes): {preview(payload, args.payload_len)}", log)
    return True


def now():
    return datetime.now().strftime("%H:%M:%S")


def emit(text, log):
    print(text)
    if log:
        log.write(text + "\n")


def print_summary(stats, shown, started):
    secs = max(time.time() - started, 0.001)
    print("\n" + "=" * 50)
    print(f"Captured {sum(stats['proto'].values())} packets "
          f"({shown} shown) in {secs:.1f}s")
    print("By protocol:", dict(stats["proto"]))
    print("Top sources:")
    for ip, n in stats["talkers"].most_common(5):
        print(f"  {ip:<16} {n} packets")


# -------------------------------------------------------------------- main
def main():
    p = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N shown packets (0 = unlimited)")
    p.add_argument("-p", "--proto", default="all", choices=["all", "tcp", "udp", "icmp"],
                   help="filter by protocol")
    p.add_argument("--payload", action="store_true", help="show payload preview")
    p.add_argument("--payload-len", type=int, default=64, help="payload preview length in bytes")
    p.add_argument("-v", "--verbose", action="store_true", help="show MAC addresses (Linux)")
    p.add_argument("-o", "--output", help="also save output to a text file")
    p.add_argument("--iface-ip", help="Windows only: local IP of the interface to listen on")
    args = p.parse_args()

    try:
        sock = open_socket(args.iface_ip)
    except PermissionError:
        sys.exit("[!] Permission denied. Run as Administrator (Windows) or with sudo (Linux).")
    except OSError as e:
        sys.exit(f"[!] Could not open raw socket: {e}")

    log = open(args.output, "a", encoding="utf-8") if args.output else None
    stats = {"proto": Counter(), "talkers": Counter()}
    shown, started = 0, time.time()
    print("[*] Press Ctrl+C to stop\n")

    try:
        while not args.count or shown < args.count:
            try:
                raw, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            try:
                if handle_packet(raw, args, stats, log):
                    shown += 1
            except (struct.error, IndexError):
                continue  # malformed or truncated packet, skip it
    except KeyboardInterrupt:
        pass
    finally:
        close_socket(sock)
        print_summary(stats, shown, started)
        if log:
            log.close()


if __name__ == "__main__":
    main()
