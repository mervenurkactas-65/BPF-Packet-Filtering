import csv
import os
import resource
import socket
import struct
import time
from collections import Counter

import psutil

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17

SOL_PACKET = 263
PACKET_STATISTICS = 6

PACKET_HOST = 0
PACKET_BROADCAST = 1
PACKET_MULTICAST = 2
PACKET_OTHERHOST = 3
PACKET_OUTGOING = 4

TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
)

# Ham sonuç dosyasının sütunları. Sıra değişirse eski dosya yedeklenir
# (bkz. scripts/run_experiments.py -> prepare_csv).
CSV_COLUMNS = [
    "run_id",
    "method",
    "protocol_filter",
    "target_pps",
    "payload_bytes",
    "duration_sec",
    "seen_packets",
    "matched_packets",
    "socket_packets",
    "dropped_packets",
    "matched_pps",
    "cpu_percent",
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "total_bytes",
    # --- yeni sütunlar ---
    "batch_id",
    "experiment_id",
    "timestamp_utc",
    "port",
    "port_mode",
    "include_icmp",
    "packet_scope",
    "received_frames",      # recvfrom ile okunan tüm çerçeveler (gelen+giden kopyalar dahil)
    "user_cpu_sec",         # sürecin user CPU süresi (ölçüm penceresinde)
    "system_cpu_sec",       # sürecin system (çekirdek) CPU süresi
    "ctx_voluntary",
    "ctx_involuntary",
    # --- sistem geneli ölçümler (tüm çekirdekler; üretici + sink + yakalama) ---
    "rcvbuf_bytes",         # getsockopt(SO_RCVBUF): istenen değil, GERÇEK tampon
    "sys_cpu_percent",      # sistem geneli meşgul CPU yüzdesi (tüm çekirdekler)
    "sys_busy_sec",         # user+nice+system+irq+softirq farkı (CPU-saniye)
    "sys_softirq_sec",      # softirq payı (loopback'te filtre maliyeti burada görünür)
    "sys_total_sec",        # pencerede toplam CPU-saniye (çekirdek sayısı x süre)
]
# Sistem sütunları eklenmeden önceki (eski) düzen; taşıma scripti kullanır.
LEGACY_COLUMNS = CSV_COLUMNS[:28]


def resolve_packet_scope(iface, scope):
    """Resolve 'auto' packet scope to 'outgoing' on loopback or 'both' on NICs."""
    if scope == "auto":
        return "outgoing" if iface == "lo" else "both"
    return scope


def packet_type_allowed(packet_type, resolved_scope):
    """Check whether an AF_PACKET pkttype matches the configured capture scope."""
    if resolved_scope == "outgoing":
        return packet_type == PACKET_OUTGOING
    if resolved_scope == "incoming":
        return packet_type != PACKET_OUTGOING
    return True


def read_packet_statistics(sock):
    """Read kernel packet and drop counters from an AF_PACKET socket."""
    try:
        data = sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 64)
        if len(data) >= 8:
            packets, drops = struct.unpack("II", data[:8])
            return packets, drops
    except OSError:
        pass
    return 0, 0


def system_cpu_sample():
    """Sistem geneli CPU sayaçları (saniye). guest alanları user'a dahil olduğundan sayılmaz."""
    t = psutil.cpu_times()

    def g(name):
        return float(getattr(t, name, 0.0))

    busy = g("user") + g("nice") + g("system") + g("irq") + g("softirq")
    total = busy + g("idle") + g("iowait") + g("steal")
    return {"busy": busy, "total": total, "softirq": g("softirq")}


class ResourceMeter:
    """Süreç CPU süresi, context switch ve sistem geneli CPU farkı.

    Süreç ölçümü getrusage(RUSAGE_SELF) ile yapılır (µs çözünürlük); C filtresi
    aynı sistem çağrısını kullanır, böylece üç yöntem aynı yöntemle ölçülür.
    cpu_percent = (user+system) / duvar süresi x 100 (psutil tanımıyla aynı).
    """

    def __init__(self, proc=None):
        self._r0 = None
        self._w0 = None
        self._s0 = None

    def start(self):
        self._r0 = resource.getrusage(resource.RUSAGE_SELF)
        self._s0 = system_cpu_sample()
        self._w0 = time.perf_counter()

    def stop(self):
        wall = time.perf_counter() - self._w0
        r1 = resource.getrusage(resource.RUSAGE_SELF)
        s1 = system_cpu_sample()
        user = r1.ru_utime - self._r0.ru_utime
        system = r1.ru_stime - self._r0.ru_stime
        total = s1["total"] - self._s0["total"]
        busy = s1["busy"] - self._s0["busy"]
        return {
            "cpu_percent": (user + system) / wall * 100.0 if wall > 0 else 0.0,
            "user_cpu_sec": user,
            "system_cpu_sec": system,
            "ctx_voluntary": r1.ru_nvcsw - self._r0.ru_nvcsw,
            "ctx_involuntary": r1.ru_nivcsw - self._r0.ru_nivcsw,
            "sys_busy_sec": busy,
            "sys_softirq_sec": s1["softirq"] - self._s0["softirq"],
            "sys_total_sec": total,
            "sys_cpu_percent": (busy / total * 100.0) if total > 0 else float("nan"),
        }


def parse_ipv4_packet(frame):
    """Parse Ethernet/IPv4 and L4 (TCP/UDP/ICMP) headers from a raw frame."""
    if len(frame) < 34:
        return None

    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != ETH_P_IP:
        return None

    version_ihl = frame[14]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    if version != 4 or ihl < 20 or len(frame) < 14 + ihl:
        return None

    total_len = struct.unpack("!H", frame[16:18])[0]
    flags_fragment = struct.unpack("!H", frame[20:22])[0]
    frag_offset = flags_fragment & 0x1FFF
    ttl = frame[22]
    proto = frame[23]
    src_ip = socket.inet_ntoa(frame[26:30])
    dst_ip = socket.inet_ntoa(frame[30:34])

    parsed = {
        "proto": proto,
        "proto_name": {
            IPPROTO_ICMP: "ICMP",
            IPPROTO_TCP: "TCP",
            IPPROTO_UDP: "UDP",
        }.get(proto, f"IP_{proto}"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ttl": ttl,
        "total_len": total_len,
        "ihl": ihl,
        "is_fragment": frag_offset != 0,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": [],
        "icmp_type": None,
        "icmp_code": None,
    }

    if parsed["is_fragment"]:
        return parsed

    l4_offset = 14 + ihl

    if proto == IPPROTO_UDP:
        if len(frame) < l4_offset + 8:
            return None
        src_port, dst_port = struct.unpack("!HH", frame[l4_offset:l4_offset + 4])
        parsed["src_port"] = src_port
        parsed["dst_port"] = dst_port

    elif proto == IPPROTO_TCP:
        if len(frame) < l4_offset + 20:
            return None
        src_port, dst_port = struct.unpack("!HH", frame[l4_offset:l4_offset + 4])
        flags_byte = frame[l4_offset + 13]
        parsed["src_port"] = src_port
        parsed["dst_port"] = dst_port
        parsed["tcp_flags"] = [
            name for mask, name in TCP_FLAG_NAMES if flags_byte & mask
        ]

    elif proto == IPPROTO_ICMP:
        if len(frame) < l4_offset + 4:
            return None
        icmp_type, icmp_code = struct.unpack("!BB", frame[l4_offset:l4_offset + 2])
        parsed["icmp_type"] = icmp_type
        parsed["icmp_code"] = icmp_code

    return parsed


def matches_filter(
    parsed,
    protocol="all",
    port=0,
    port_mode="dst",
    include_icmp=False,
):
    """Evaluate the exact same filter predicate as the kernel BPF program."""
    if parsed is None or parsed["is_fragment"]:
        return False

    proto = parsed["proto"]

    if protocol == "udp" and proto != IPPROTO_UDP:
        return False
    if protocol == "tcp" and proto != IPPROTO_TCP:
        return False
    if protocol == "icmp" and proto != IPPROTO_ICMP:
        return False
    if protocol == "all" and proto not in (IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP):
        return False

    if proto == IPPROTO_ICMP:
        return protocol == "icmp" or port == 0 or include_icmp

    if port <= 0:
        return True

    if port_mode == "dst":
        return parsed["dst_port"] == port
    if port_mode == "src":
        return parsed["src_port"] == port
    return parsed["src_port"] == port or parsed["dst_port"] == port


class TrafficAnalyzer:
    """Collects protocol, port, IP, and TCP flag statistics for matched packets."""

    def __init__(self):
        self.protocol_counts = Counter()
        self.tcp_flag_counts = Counter()
        self.dst_port_counts = Counter()
        self.src_ip_counts = Counter()
        self.dst_ip_counts = Counter()
        self.total_bytes = 0

    def record(self, parsed, frame_len):
        self.total_bytes += frame_len
        self.protocol_counts[parsed["proto_name"]] += 1
        self.src_ip_counts[parsed["src_ip"]] += 1
        self.dst_ip_counts[parsed["dst_ip"]] += 1

        if parsed["dst_port"] is not None:
            self.dst_port_counts[parsed["dst_port"]] += 1

        for flag in parsed["tcp_flags"]:
            self.tcp_flag_counts[flag] += 1

    def print_summary(self, top_n=5):
        print(
            f"Protokol dağılımı     : "
            f"TCP={self.protocol_counts.get('TCP', 0)}, "
            f"UDP={self.protocol_counts.get('UDP', 0)}, "
            f"ICMP={self.protocol_counts.get('ICMP', 0)}"
        )
        print(f"Toplam veri hacmi     : {self.total_bytes} bayt")
        if self.tcp_flag_counts:
            print(f"TCP bayrak dağılımı   : {dict(self.tcp_flag_counts)}")
        if self.dst_port_counts:
            print(f"En sık hedef portlar  : {self.dst_port_counts.most_common(top_n)}")
        if self.src_ip_counts:
            print(f"En sık kaynak IP'ler  : {self.src_ip_counts.most_common(top_n)}")


class PcapWriter:
    """Minimal libpcap (.pcap) writer for inspecting captured Ethernet frames in Wireshark."""

    LINKTYPE_ETHERNET = 1

    def __init__(self, path):
        output_dir = os.path.dirname(path)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        self.path = path
        self._file = open(path, "wb")
        self._file.write(
            struct.pack(
                "<IHHiIII",
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                self.LINKTYPE_ETHERNET,
            )
        )

    def write_packet(self, frame, timestamp=None):
        ts = time.time() if timestamp is None else timestamp
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        length = len(frame)
        self._file.write(struct.pack("<IIII", ts_sec, ts_usec, length, length))
        self._file.write(frame)

    def close(self):
        if self._file is not None:
            self._file.close()
            self._file = None


def append_csv_result(
    csv_out,
    run_id,
    method,
    protocol_filter,
    target_pps,
    payload_bytes,
    elapsed,
    seen_packets,
    matched_packets,
    socket_packets,
    dropped_packets,
    matched_pps,
    usage,
    received_frames,
    analyzer,
    meta,
):
    """Tek bir deney satırını CSV'ye EKLER (dosyayı asla silmez/kısaltmaz)."""
    output_dir = os.path.dirname(csv_out)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    file_exists = os.path.isfile(csv_out) and os.path.getsize(csv_out) > 0

    with open(csv_out, "a", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        if not file_exists:
            writer.writerow(CSV_COLUMNS)

        writer.writerow([
            run_id,
            method,
            protocol_filter,
            target_pps,
            payload_bytes,
            round(elapsed, 4),
            seen_packets,
            matched_packets,
            socket_packets,
            dropped_packets,
            round(matched_pps, 2),
            round(usage["cpu_percent"], 2),
            analyzer.protocol_counts.get("TCP", 0),
            analyzer.protocol_counts.get("UDP", 0),
            analyzer.protocol_counts.get("ICMP", 0),
            analyzer.total_bytes,
            meta["batch_id"],
            meta["experiment_id"],
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            meta["port"],
            meta["port_mode"],
            int(bool(meta["include_icmp"])),
            meta["packet_scope"],
            received_frames,
            round(usage["user_cpu_sec"], 4),
            round(usage["system_cpu_sec"], 4),
            usage["ctx_voluntary"],
            usage["ctx_involuntary"],
            meta["rcvbuf_bytes"],
            round(usage["sys_cpu_percent"], 3),
            round(usage["sys_busy_sec"], 3),
            round(usage["sys_softirq_sec"], 3),
            round(usage["sys_total_sec"], 3),
        ])
