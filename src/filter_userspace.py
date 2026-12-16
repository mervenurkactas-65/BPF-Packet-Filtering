import argparse
import os
import socket
import time
import uuid

import psutil

from packet_utils import (
    ETH_P_ALL,
    PcapWriter,
    ResourceMeter,
    TrafficAnalyzer,
    append_csv_result,
    matches_filter,
    packet_type_allowed,
    parse_ipv4_packet,
    read_packet_statistics,
    resolve_packet_scope,
)


def main():
    parser = argparse.ArgumentParser(
        description="Python User-Space multi-protocol (TCP/UDP/ICMP) packet filtering"
    )
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--protocol", choices=["all", "udp", "tcp", "icmp"], default="all")
    parser.add_argument("--port", type=int, default=0, help="0 = tüm portlar")
    parser.add_argument("--port-mode", choices=["dst", "src", "both"], default="dst")
    parser.add_argument("--include-icmp", action="store_true")
    parser.add_argument("--packet-scope", choices=["auto", "outgoing", "incoming", "both"], default="auto")
    parser.add_argument("--duration", type=float, default=15.0)
    parser.add_argument("--run-id", default="1")
    parser.add_argument("--batch-id", default="manual")
    parser.add_argument("--experiment-id", default="")
    parser.add_argument("--target-pps", type=int, default=1000)
    parser.add_argument("--payload-bytes", type=int, default=64)
    parser.add_argument("--csv-out", default="captures/userspace_test.csv")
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

    sock.bind((args.iface, 0))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    rcvbuf_bytes = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    sock.settimeout(0.05)

    meter = ResourceMeter(psutil.Process(os.getpid()))

    seen_packets = 0
    matched_packets = 0
    received_frames = 0
    packet_type_counts = {}
    analyzer = TrafficAnalyzer()
    pcap_writer = PcapWriter(args.pcap_out) if args.pcap_out else None

    print("\nUSER-SPACE FİLTRELEME BAŞLADI")
    print(f"Arayüz       : {args.iface} (kapsam: {resolved_scope})")
    print(f"Protokol     : {args.protocol}")
    print(f"Hedef port   : {args.port if args.port > 0 else 'Tümü'} ({args.port_mode})")
    print(f"Süre         : {args.duration} saniye")
    print("Filtreleme   : Python kullanıcı alanı")
    print("------------------------------------")

    meter.start()
    # Çalıştırıcı bu satırı bekler; trafik ölçüm penceresi AÇILDIKTAN sonra başlar.
    print("READY", flush=True)
    start = time.perf_counter()
    end_time = start + args.duration

    try:
        while time.perf_counter() < end_time:
            try:
                frame, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue

            received_frames += 1
            packet_type = addr[2]
            packet_type_counts[packet_type] = packet_type_counts.get(packet_type, 0) + 1

            if not packet_type_allowed(packet_type, resolved_scope):
                continue

            seen_packets += 1
            parsed = parse_ipv4_packet(frame)

            if matches_filter(
                parsed,
                protocol=args.protocol,
                port=args.port,
                port_mode=args.port_mode,
                include_icmp=args.include_icmp,
            ):
                matched_packets += 1
                if pcap_writer is not None:
                    pcap_writer.write_packet(frame)
                analyzer.record(parsed, len(frame))

    except KeyboardInterrupt:
        print("\nDeney durduruldu.")

    finally:
        if pcap_writer is not None:
            pcap_writer.close()

    elapsed = time.perf_counter() - start
    usage = meter.stop()
    socket_packets, dropped_packets = read_packet_statistics(sock)
    sock.close()

    matched_pps = matched_packets / max(elapsed, 0.000001)

    append_csv_result(
        csv_out=args.csv_out,
        run_id=args.run_id,
        method="user_space",
        protocol_filter=args.protocol,
        target_pps=args.target_pps,
        payload_bytes=args.payload_bytes,
        elapsed=elapsed,
        seen_packets=seen_packets,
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

    print("\n========== USER-SPACE SONUÇLARI ==========")
    print(f"İncelenen paket       : {seen_packets}")
    print(f"Eşleşen paket         : {matched_packets}")
    print(f"Soket paket sayacı    : {socket_packets}")
    print(f"Düşürülen paket       : {dropped_packets}")
    print(f"Eşleşen paket/saniye  : {matched_pps:.2f}")
    print(f"CPU kullanımı         : %{usage['cpu_percent']:.2f}")
    print(f"CPU süresi (user+sys) : {usage['user_cpu_sec'] + usage['system_cpu_sec']:.3f} s")
    print(f"Deney süresi          : {elapsed:.2f} saniye")
    print(f"Paket türü dağılımı   : {packet_type_counts}")
    analyzer.print_summary()
    print(f"CSV kaydı             : {args.csv_out}")
    print("==========================================")


if __name__ == "__main__":
    main()
