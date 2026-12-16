import argparse
import ctypes
import os
import socket
import time
import uuid

import psutil

from packet_utils import (
    ETH_P_ALL,
    ETH_P_IP,
    IPPROTO_ICMP,
    IPPROTO_TCP,
    IPPROTO_UDP,
    PcapWriter,
    ResourceMeter,
    TrafficAnalyzer,
    append_csv_result,
    packet_type_allowed,
    parse_ipv4_packet,
    read_packet_statistics,
    resolve_packet_scope,
)

SO_ATTACH_FILTER = 26

# Classic BPF komut kodları
BPF_RET = 0x06
BPF_LD = 0x00
BPF_H = 0x08
BPF_B = 0x10
BPF_ABS = 0x20
BPF_IND = 0x40
BPF_ALU = 0x04
BPF_AND = 0x50
BPF_LSH = 0x60
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_MISC_TAX = 0x07


class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


def build_bpf_program(
    protocol="all",
    port=0,
    port_mode="dst",
    include_icmp=False,
):
    """Build Classic BPF instructions for IPv4 TCP/UDP/ICMP filtering."""
    ops = [
        # 1. Ethernet IPv4 (0x0800) kontrolü
        ("LD_H_ABS", 12),
        ("JEQ", ETH_P_IP, None, "reject"),
        # 2. IPv4 sürüm (4) kontrolü
        ("LD_B_ABS", 14),
        ("AND_K", 0xF0),
        ("JEQ", 0x40, None, "reject"),
        # 3. İlk parça olmayan IP fragmentlerini ele
        ("LD_H_ABS", 20),
        ("AND_K", 0x1FFF),
        ("JEQ", 0, None, "reject"),
        # 4. IPv4 protokol kontrolü (TCP=6, UDP=17, ICMP=1)
        ("LD_B_ABS", 23),
    ]

    l4_target = "accept" if port <= 0 else "check_port"

    if protocol == "icmp":
        ops.append(("JEQ", IPPROTO_ICMP, "accept", "reject"))
    elif protocol == "udp":
        ops.append(("JEQ", IPPROTO_UDP, l4_target, "reject"))
    elif protocol == "tcp":
        ops.append(("JEQ", IPPROTO_TCP, l4_target, "reject"))
    elif protocol == "all":
        ops.append(("JEQ", IPPROTO_UDP, l4_target, None))
        ops.append(("JEQ", IPPROTO_TCP, l4_target, None))
        if port <= 0 or include_icmp:
            ops.append(("JEQ", IPPROTO_ICMP, "accept", "reject"))
        else:
            ops.append(("RET", 0))
    else:
        raise ValueError(f"Desteklenmeyen protokol filtresi: {protocol}")

    if port > 0 and protocol != "icmp":
        ops.extend([
            ("LABEL", "check_port"),
            ("LD_B_ABS", 14),
            ("AND_K", 0x0F),
            ("LSH_K", 2),
            ("TAX",),
        ])
        if port_mode == "dst":
            ops.extend([
                ("LD_H_IND", 16),
                ("JEQ", port, "accept", "reject"),
            ])
        elif port_mode == "src":
            ops.extend([
                ("LD_H_IND", 14),
                ("JEQ", port, "accept", "reject"),
            ])
        elif port_mode == "both":
            ops.extend([
                ("LD_H_IND", 14),
                ("JEQ", port, "accept", None),
                ("LD_H_IND", 16),
                ("JEQ", port, "accept", "reject"),
            ])
        else:
            raise ValueError(f"Desteklenmeyen port modu: {port_mode}")

    ops.extend([
        ("LABEL", "accept"),
        ("RET", 0xFFFFFFFF),
        ("LABEL", "reject"),
        ("RET", 0),
    ])

    return assemble_bpf(ops)


def assemble_bpf(ops):
    """Resolve symbolic labels into SockFilter bytecode instructions."""
    labels = {}
    concrete = []

    for op in ops:
        if op[0] == "LABEL":
            labels[op[1]] = len(concrete)
        else:
            concrete.append(op)

    instructions = []
    for idx, op in enumerate(concrete):
        kind = op[0]
        if kind == "LD_H_ABS":
            instructions.append(SockFilter(BPF_LD | BPF_H | BPF_ABS, 0, 0, op[1]))
        elif kind == "LD_B_ABS":
            instructions.append(SockFilter(BPF_LD | BPF_B | BPF_ABS, 0, 0, op[1]))
        elif kind == "LD_H_IND":
            instructions.append(SockFilter(BPF_LD | BPF_H | BPF_IND, 0, 0, op[1]))
        elif kind == "AND_K":
            instructions.append(SockFilter(BPF_ALU | BPF_AND | BPF_K, 0, 0, op[1]))
        elif kind == "LSH_K":
            instructions.append(SockFilter(BPF_ALU | BPF_LSH | BPF_K, 0, 0, op[1]))
        elif kind == "TAX":
            instructions.append(SockFilter(BPF_MISC_TAX, 0, 0, 0))
        elif kind == "RET":
            instructions.append(SockFilter(BPF_RET | BPF_K, 0, 0, op[1]))
        elif kind == "JEQ":
            _, val, jt_lbl, jf_lbl = op
            jt = 0 if jt_lbl is None else labels[jt_lbl] - (idx + 1)
            jf = 0 if jf_lbl is None else labels[jf_lbl] - (idx + 1)
            if not (0 <= jt <= 255 and 0 <= jf <= 255):
                raise ValueError("BPF atlama mesafesi 0-255 aralığı dışında.")
            instructions.append(SockFilter(BPF_JMP | BPF_JEQ | BPF_K, jt, jf, val))
        else:
            raise ValueError(f"Bilinmeyen BPF komutu: {kind}")

    return instructions


def attach_bpf_filter(sock, protocol="all", port=0, port_mode="dst", include_icmp=False):
    instructions = build_bpf_program(
        protocol=protocol,
        port=port,
        port_mode=port_mode,
        include_icmp=include_icmp,
    )

    filter_array = (SockFilter * len(instructions))(*instructions)
    program = SockFprog(
        len(instructions),
        ctypes.cast(filter_array, ctypes.POINTER(SockFilter)),
    )

    sock.setsockopt(
        socket.SOL_SOCKET,
        SO_ATTACH_FILTER,
        ctypes.string_at(ctypes.addressof(program), ctypes.sizeof(program)),
    )


def main():
    parser = argparse.ArgumentParser(
        description="Kernel BPF multi-protocol (TCP/UDP/ICMP) traffic filtering"
    )
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--protocol", choices=["all", "udp", "tcp", "icmp"], default="all")
    parser.add_argument("--port", type=int, default=0, help="0 = tüm portlar")
    parser.add_argument("--port-mode", choices=["dst", "src", "both"], default="dst")
    parser.add_argument("--include-icmp", action="store_true")
    parser.add_argument("--packet-scope", choices=["auto", "outgoing", "incoming", "both"], default="auto")
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--run-id", default="1")
    parser.add_argument("--batch-id", default="manual")
    parser.add_argument("--experiment-id", default="")
    parser.add_argument("--target-pps", type=int, default=1000)
    parser.add_argument("--payload-bytes", type=int, default=64)
    parser.add_argument("--csv-out", default="captures/bpf_test.csv")
    parser.add_argument("--pcap-out", default="", help="Wireshark için .pcap çıktı yolu (opsiyonel)")

    args = parser.parse_args()

    if not 0 <= args.port <= 65535:
        parser.error("Port 0 ile 65535 arasında olmalıdır.")

    experiment_id = args.experiment_id or uuid.uuid4().hex[:12]
    resolved_scope = resolve_packet_scope(args.iface, args.packet_scope)

    sock = socket.socket(
        socket.AF_PACKET,
        socket.SOCK_RAW,
        socket.htons(ETH_P_ALL),
    )

    analyzer = TrafficAnalyzer()
    pcap_writer = PcapWriter(args.pcap_out) if args.pcap_out else None
    matched_packets = 0
    received_frames = 0
    rcvbuf_bytes = 0

    try:
        attach_bpf_filter(
            sock,
            protocol=args.protocol,
            port=args.port,
            port_mode=args.port_mode,
            include_icmp=args.include_icmp,
        )

        sock.bind((args.iface, 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        rcvbuf_bytes = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        sock.settimeout(0.05)

        meter = ResourceMeter(psutil.Process(os.getpid()))

        print("\nBPF çekirdek filtresi aktif.")
        print(f"Arayüz       : {args.iface} (kapsam: {resolved_scope})")
        print(f"Protokol     : {args.protocol}")
        print(f"Hedef port   : {args.port if args.port > 0 else 'Tümü'} ({args.port_mode})")
        print(f"Süre         : {args.duration} saniye\n")

        meter.start()
        # Çalıştırıcı bu satırı bekler; trafik ölçüm penceresi AÇILDIKTAN sonra başlar.
        print("READY", flush=True)
        start = time.perf_counter()

        while time.perf_counter() - start < args.duration:
            try:
                frame, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue

            received_frames += 1

            if not packet_type_allowed(addr[2], resolved_scope):
                continue

            matched_packets += 1
            if pcap_writer is not None:
                pcap_writer.write_packet(frame)
            parsed = parse_ipv4_packet(frame)
            if parsed is not None:
                analyzer.record(parsed, len(frame))

        elapsed = time.perf_counter() - start
        usage = meter.stop()
        socket_packets, dropped_packets = read_packet_statistics(sock)

    finally:
        if pcap_writer is not None:
            pcap_writer.close()
        sock.close()

    matched_pps = matched_packets / max(elapsed, 0.000001)

    append_csv_result(
        csv_out=args.csv_out,
        run_id=args.run_id,
        method="bpf_kernel",
        protocol_filter=args.protocol,
        target_pps=args.target_pps,
        payload_bytes=args.payload_bytes,
        elapsed=elapsed,
        # BPF yönteminde elenen paketler Python'a hiç ulaşmaz; bu yüzden
        # seen_packets burada "kullanıcı alanında işlenen paket" anlamındadır.
        seen_packets=matched_packets,
        matched_packets=matched_packets,
        socket_packets=socket_packets,
        dropped_packets=dropped_packets,
        matched_pps=matched_pps,
        usage=usage,
        received_frames=received_frames,
        analyzer=analyzer,
        meta={
            "batch_id": args.batch_id,
            "experiment_id": experiment_id,
            "port": args.port,
            "port_mode": args.port_mode,
            "include_icmp": args.include_icmp,
            "packet_scope": resolved_scope,
            "rcvbuf_bytes": rcvbuf_bytes,
        },
    )

    print("\n========== BPF SONUÇLARI ==========")
    print(f"Eşleşen paket         : {matched_packets}")
    print(f"Soket paket sayacı    : {socket_packets}")
    print(f"Düşürülen paket       : {dropped_packets}")
    print(f"Paket/saniye          : {matched_pps:.2f}")
    print(f"CPU kullanımı         : %{usage['cpu_percent']:.2f}")
    print(f"CPU süresi (user+sys) : {usage['user_cpu_sec'] + usage['system_cpu_sec']:.3f} s")
    print(f"Deney süresi          : {elapsed:.2f} saniye")
    analyzer.print_summary()
    print("===================================")


if __name__ == "__main__":
    main()
