"""C kullanıcı alanı filtresinin sarmalayıcısı.

C programı (bin/filter_c) ölçümü kendisi yapar ve tek bir "RESULT {json}" satırı
basar; bu betik satırı okuyup CSV'ye diğer yöntemlerle AYNI işlevle (append_csv_result)
yazar. Böylece CSV şeması tek kaynaktan gelir. Çalıştırıcının beklediği "READY"
satırı C programından anında iletilir.
"""
import argparse
import json
import os
import struct
import subprocess
import sys
import uuid
from types import SimpleNamespace

from packet_utils import append_csv_result, resolve_packet_scope

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BINARY = os.path.join(ROOT, "bin", "filter_c")


def program_hex(protocol, port, port_mode, include_icmp):
    """filter_bpf.py'nin kurduğu cBPF programını sock_filter dizisi (hex) olarak verir."""
    from filter_bpf import build_bpf_program
    prog = build_bpf_program(protocol=protocol, port=port, port_mode=port_mode,
                             include_icmp=include_icmp)
    return b"".join(struct.pack("=HBBI", i.code, i.jt, i.jf, i.k) for i in prog).hex()


def main():
    parser = argparse.ArgumentParser(description="C user-space packet filter (sarmalayıcı)")
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--protocol", choices=["all", "udp", "tcp", "icmp"], default="all")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-mode", choices=["dst", "src", "both"], default="dst")
    parser.add_argument("--include-icmp", action="store_true")
    parser.add_argument("--packet-scope", choices=["auto", "outgoing", "incoming", "both"],
                        default="auto")
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--run-id", default="1")
    parser.add_argument("--batch-id", default="manual")
    parser.add_argument("--experiment-id", default="")
    parser.add_argument("--target-pps", type=int, default=1000)
    parser.add_argument("--payload-bytes", type=int, default=64)
    parser.add_argument("--csv-out", default="captures/c_test.csv")
    parser.add_argument("--pcap-out", default="", help="C sürümünde desteklenmez")
    parser.add_argument("--recv-mode", choices=["poll", "timeout"], default="poll")
    parser.add_argument("--binary", default=DEFAULT_BINARY)
    parser.add_argument("--bpf", action="store_true",
                        help="Çekirdek BPF filtresi ekle ('c_bpf' yöntemi)")
    args = parser.parse_args()

    if args.pcap_out:
        parser.error("PCAP çıktısı C sürümünde yok; karşılaştırmada hiçbir yöntemde kullanılmaz.")
    if not os.path.exists(args.binary):
        sys.exit(f"HATA: {args.binary} yok. Önce 'make' çalıştırın.")

    experiment_id = args.experiment_id or uuid.uuid4().hex[:12]
    scope = resolve_packet_scope(args.iface, args.packet_scope)
    cmd = [args.binary, "--iface", args.iface, "--protocol", args.protocol,
           "--port", str(args.port), "--port-mode", args.port_mode,
           "--packet-scope", scope, "--duration", str(args.duration),
           "--recv-mode", args.recv_mode]
    if args.include_icmp:
        cmd.append("--include-icmp")
    method = "c_bpf" if args.bpf else "c_user"
    if args.bpf:
        cmd += ["--bpf-hex", program_hex(args.protocol, args.port, args.port_mode,
                                         args.include_icmp)]

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    result = None
    for line in proc.stdout:
        if line.startswith("RESULT "):
            result = json.loads(line[len("RESULT "):])
        else:
            print(line, end="", flush=True)
    rc = proc.wait()
    if rc != 0 or result is None:
        sys.exit(rc or 1)

    analyzer = SimpleNamespace(
        protocol_counts={"TCP": result["tcp_packets"], "UDP": result["udp_packets"],
                         "ICMP": result["icmp_packets"]},
        total_bytes=result["total_bytes"])
    append_csv_result(
        csv_out=args.csv_out, run_id=args.run_id, method=method,
        protocol_filter=args.protocol, target_pps=args.target_pps,
        payload_bytes=args.payload_bytes, elapsed=result["elapsed"],
        seen_packets=result["seen"], matched_packets=result["matched"],
        socket_packets=result["socket_packets"], dropped_packets=result["dropped_packets"],
        matched_pps=result["matched_pps"], usage=result,
        received_frames=result["received_frames"], analyzer=analyzer,
        meta={"batch_id": args.batch_id, "experiment_id": experiment_id, "port": args.port,
              "port_mode": args.port_mode, "include_icmp": args.include_icmp,
              "packet_scope": scope, "rcvbuf_bytes": result["rcvbuf_bytes"]})
    print(f"CSV kaydı             : {args.csv_out}")


if __name__ == "__main__":
    main()
