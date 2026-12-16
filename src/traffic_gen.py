import argparse
import os
import socket
import struct
import time


def icmp_checksum(data):
    """Compute RFC 1071 Internet checksum for an ICMP packet."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def build_icmp_echo(ident, seq, payload):
    """Build an ICMP Echo Request packet (type=8, code=0)."""
    header = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    chk = icmp_checksum(header + payload)
    header = struct.pack("!BBHHH", 8, 0, chk, ident & 0xFFFF, seq & 0xFFFF)
    return header + payload


def match_decision(k, permille):
    """Bresenham: k. mesajın hedefe (eşleşen) gidip gitmeyeceği.

    Tamsayı aritmetiği ile, ilk n mesajın içinde tam olarak floor(n * permille / 1000)
    eşleşen vardır (kayan nokta yuvarlama hatası yok, rastgelelik yok).
    """
    return ((k + 1) * permille) // 1000 > (k * permille) // 1000


def create_tcp_client(ip, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.connect((ip, port))
    return sock


def main():
    parser = argparse.ArgumentParser(
        description="Multi-protocol (UDP/TCP/ICMP) traffic generator"
    )
    parser.add_argument("--ip", default="127.0.0.1", help="Target IP")
    parser.add_argument("--protocol", choices=["udp", "tcp", "icmp", "mixed", "udp_tcp"],
                        default="udp")
    parser.add_argument("--match-fraction", type=float, default=0.5,
                        help="udp_tcp: mesajların hedef porta giden oranı (seçicilik)")
    parser.add_argument("--target-port", type=int, default=9999)
    parser.add_argument("--other-port", type=int, default=8888)
    parser.add_argument("--pps", type=int, default=1000, help="Target packets per second")
    parser.add_argument("--size", type=int, default=64, help="Payload size in bytes")
    parser.add_argument("--duration", type=float, default=10.0)
    args = parser.parse_args()

    payload = b"x" * max(1, args.size)
    interval = 1.0 / args.pps if args.pps > 0 else 0.0
    ident = os.getpid() & 0xFFFF
    if not 0.0 <= args.match_fraction <= 1.0:
        parser.error("--match-fraction 0 ile 1 arasında olmalı")
    permille = round(args.match_fraction * 1000)

    udp_sock = None
    icmp_sock = None
    tcp_target = None
    tcp_other = None

    try:
        if args.protocol in ("udp", "mixed", "udp_tcp"):
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        if args.protocol in ("tcp", "mixed", "udp_tcp"):
            tcp_target = create_tcp_client(args.ip, args.target_port)
            tcp_other = create_tcp_client(args.ip, args.other_port)

        if args.protocol in ("icmp", "mixed"):
            icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)

        sent = 0
        counts = {"udp": 0, "tcp": 0, "icmp": 0}
        start = time.perf_counter()
        next_send = start

        while True:
            now = time.perf_counter()
            if now - start >= args.duration:
                break

            if args.protocol == "udp":
                port = args.target_port if (sent % 2 == 0) else args.other_port
                udp_sock.sendto(payload, (args.ip, port))
                counts["udp"] += 1

            elif args.protocol == "tcp":
                sock = tcp_target if (sent % 2 == 0) else tcp_other
                sock.sendall(payload)
                counts["tcp"] += 1

            elif args.protocol == "icmp":
                pkt = build_icmp_echo(ident, sent, payload)
                icmp_sock.sendto(pkt, (args.ip, 0))
                counts["icmp"] += 1

            elif args.protocol == "udp_tcp":
                proto = "udp" if sent % 2 == 0 else "tcp"
                hit = match_decision(counts[proto], permille)
                port = args.target_port if hit else args.other_port
                if proto == "udp":
                    udp_sock.sendto(payload, (args.ip, port))
                else:
                    (tcp_target if hit else tcp_other).sendall(payload)
                counts[proto] += 1

            elif args.protocol == "mixed":
                slot = sent % 5
                if slot == 0:
                    udp_sock.sendto(payload, (args.ip, args.target_port))
                    counts["udp"] += 1
                elif slot == 1:
                    udp_sock.sendto(payload, (args.ip, args.other_port))
                    counts["udp"] += 1
                elif slot == 2:
                    tcp_target.sendall(payload)
                    counts["tcp"] += 1
                elif slot == 3:
                    tcp_other.sendall(payload)
                    counts["tcp"] += 1
                else:
                    pkt = build_icmp_echo(ident, sent, payload)
                    icmp_sock.sendto(pkt, (args.ip, 0))
                    counts["icmp"] += 1

            sent += 1

            if interval > 0:
                next_send += interval
                sleep_time = next_send - time.perf_counter()
                if sleep_time > 0:
                    time.sleep(sleep_time)

        actual_elapsed = time.perf_counter() - start
        print(
            f"Sent={sent} messages in {actual_elapsed:.2f}s "
            f"({sent / max(actual_elapsed, 1e-6):.1f} pps) | "
            f"UDP={counts['udp']} TCP={counts['tcp']} ICMP={counts['icmp']}"
        )

    finally:
        for sock in (udp_sock, icmp_sock, tcp_target, tcp_other):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


if __name__ == "__main__":
    main()
