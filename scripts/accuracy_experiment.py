#!/usr/bin/env python3
"""Etiketli referans paket kümesiyle filtre doğruluğu deneyi.

Her çerçevenin "olması gereken" etiketi (eşleşmeli / eşleşmemeli) uygulamalardan BAĞIMSIZ,
yapım gereği ve filtre şartnamesine göre verilir (expected_label). Dört karar verici
aynı çerçeveler üzerinde karşılaştırılır:

  kernel_cbpf : gerçek Linux çekirdeği (SO_ATTACH_FILTER; root + AF_PACKET gerekir)
  cbpf_interp : aynı cBPF programının Python yorumlayıcısı (çekirdek yoksa yedek/çapraz kontrol)
  python      : packet_utils.matches_filter
  c           : bin/filter_c --classify

Çıktılar (captures/accuracy/<zaman>/): frames.csv, metrics.csv, per_category.csv,
disagreements.csv, reference_frames.pcap, accuracy_report.md, environment.json

Şartname (etiket tanımı): Ethernet II + IPv4 (VLAN etiketsiz). Parça offset'i 0 olan ve L4
başlığı eksiksiz taşıyan TCP/UDP paketleri portuna göre; ICMP yalnızca port filtresi
yokken (veya include_icmp) eşleşir; ilk olmayan parçalar, IPv4 olmayan çerçeveler, diğer
IP protokolleri, geçersiz IP başlıkları ve eksik (kesik) başlıklar eşleşmez.
"""
import argparse
import csv
import json
import os
import platform
import random
import socket
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from filter_bpf import build_bpf_program, attach_bpf_filter  # noqa: E402
from helpers import eth_ipv4, icmp_echo, run_cbpf, tcp, udp  # noqa: E402
from packet_utils import PcapWriter, matches_filter, parse_ipv4_packet  # noqa: E402

PORT = 9999
SCENARIOS = {
    "S1_all_dst9999": dict(protocol="all", port=PORT, port_mode="dst", include_icmp=False),
    "S2_all_noport": dict(protocol="all", port=0, port_mode="dst", include_icmp=False),
    "S3_udp_dst9999": dict(protocol="udp", port=PORT, port_mode="dst", include_icmp=False),
}
METHODS = ["kernel_cbpf", "cbpf_interp", "python", "c"]


# ---------------------------------------------------------------- referans küme
def other_port(rng):
    while True:
        p = rng.randint(1024, 65000)
        if p != PORT:
            return p


def payload(rng):
    return bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 1, 16, 64, 512, 1400])))


def build_reference(n_per_cat, seed):
    """[(kategori, çerçeve, ayrıntı)] — her kategori n_per_cat çerçeve."""
    rng = random.Random(seed)
    cats = {}

    def add(cat, frame):
        cats.setdefault(cat, []).append(frame)

    for _ in range(n_per_cat):
        sp, op = other_port(rng), other_port(rng)
        add("udp_dport_9999", eth_ipv4(17, udp(sp, PORT, payload(rng))))
        add("tcp_dport_9999", eth_ipv4(6, tcp(sp, PORT, payload(rng), flags=rng.choice([0x02, 0x10, 0x18, 0x11]))))
        add("udp_other_port", eth_ipv4(17, udp(sp, op, payload(rng))))
        add("tcp_other_port", eth_ipv4(6, tcp(sp, op, payload(rng))))
        add("udp_sport_9999_only", eth_ipv4(17, udp(PORT, op, payload(rng))))
        add("icmp_echo", eth_ipv4(1, icmp_echo(payload(rng))))
        ihl = rng.randint(6, 15)
        add("udp_ip_options_9999", eth_ipv4(17, udp(sp, PORT, payload(rng)), ihl_words=ihl,
                                            ip_options=bytes(rng.getrandbits(8) for _ in range(40))))
        add("tcp_ip_options_other", eth_ipv4(6, tcp(sp, op, payload(rng)), ihl_words=rng.randint(6, 15)))
        add("udp_first_fragment_9999", eth_ipv4(17, udp(sp, PORT, payload(rng)), flags_frag=0x2000))
        # ilk olmayan parça: yük baytları "port 9999" gibi görünür (tuzak)
        off = rng.randint(1, 1000)
        trap = struct.pack("!HHHH", sp, PORT, 16, 0) + payload(rng)
        add("fragment_non_first_trap", eth_ipv4(17, trap, flags_frag=(off & 0x1FFF) | rng.choice([0, 0x2000])))
        add("non_ip_arp", eth_ipv4(17, udp(sp, PORT), ethertype=0x0806))
        add("non_ip_ipv6", eth_ipv4(17, udp(sp, PORT, payload(rng)), ethertype=0x86DD))
        add("vlan_tagged_udp_9999", (b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HH", 0x8100, 5)
                                     + eth_ipv4(17, udp(sp, PORT))[12:]))
        add("other_ip_proto", eth_ipv4(rng.choice([2, 47, 50, 132]), payload(rng) + b"\x00" * 24))
        add("invalid_ip_version", eth_ipv4(17, udp(sp, PORT, payload(rng)), version=rng.choice([0, 5, 6, 15])))
        # IHL=4 (<5): L4 başlığı "yanlış" konumda aranır; hedef IP'nin son 2 baytı 9999 (tuzak)
        raw = bytearray(eth_ipv4(17, udp(sp, PORT, payload(rng)), dst="10.0.39.15"))
        raw[14] = (4 << 4) | 4
        add("ihl_below_5_trap", bytes(raw))
        # IHL çerçeveden uzun
        raw = bytearray(eth_ipv4(17, udp(sp, PORT)))
        raw[14] = (4 << 4) | 15
        add("ihl_beyond_frame", bytes(raw))
        full = eth_ipv4(17, udp(sp, PORT, b"abcdefgh"))
        add("truncated_before_ip_header", full[: rng.randint(14, 33)])
        add("truncated_udp_header_9999", full[: 34 + rng.randint(0, 7)])
        fullt = eth_ipv4(6, tcp(sp, PORT, b""))
        add("truncated_tcp_header_9999", fullt[: 34 + rng.randint(0, 19)])
        add("udp_empty_payload_9999", eth_ipv4(17, udp(sp, PORT, b"")))
    out = []
    for cat, frames in cats.items():
        for f in frames:
            out.append((cat, f))
    return out


# kategori -> (S1, S2, S3) etiketleri; şartnameden elle türetilmiştir, uygulamaları çağırmaz
EXPECTED = {
    "udp_dport_9999": (1, 1, 1),
    "tcp_dport_9999": (1, 1, 0),
    "udp_other_port": (0, 1, 0),
    "tcp_other_port": (0, 1, 0),
    "udp_sport_9999_only": (0, 1, 0),
    "icmp_echo": (0, 1, 0),
    "udp_ip_options_9999": (1, 1, 1),
    "tcp_ip_options_other": (0, 1, 0),
    "udp_first_fragment_9999": (1, 1, 1),
    "fragment_non_first_trap": (0, 0, 0),
    "non_ip_arp": (0, 0, 0),
    "non_ip_ipv6": (0, 0, 0),
    "vlan_tagged_udp_9999": (0, 0, 0),
    "other_ip_proto": (0, 0, 0),
    "invalid_ip_version": (0, 0, 0),
    "ihl_below_5_trap": (0, 0, 0),
    "ihl_beyond_frame": (0, 0, 0),
    "truncated_before_ip_header": (0, 0, 0),
    "truncated_udp_header_9999": (0, 0, 0),
    "truncated_tcp_header_9999": (0, 0, 0),
    "udp_empty_payload_9999": (1, 1, 1),
}


def expected_label(cat, scenario):
    return EXPECTED[cat][list(SCENARIOS).index(scenario)]


# ---------------------------------------------------------------- karar vericiler
def decide_python(cfg, frames):
    return [int(matches_filter(parse_ipv4_packet(f), **cfg)) for f in frames]


def decide_interp(cfg, frames):
    prog = build_bpf_program(**cfg)
    return [int(run_cbpf(prog, f) != 0) for f in frames]


def decide_c(cfg, frames, binary):
    cmd = [binary, "--classify", "--protocol", cfg["protocol"], "--port", str(cfg["port"]),
           "--port-mode", cfg["port_mode"]]
    if cfg["include_icmp"]:
        cmd.append("--include-icmp")
    out = subprocess.run(cmd, input="\n".join(f.hex() for f in frames) + "\n",
                         capture_output=True, text=True, check=True).stdout.split()
    return [int(x) for x in out]


def decide_kernel(cfg, frames, iface="lo"):
    """Gerçek çekirdek cBPF: AF_PACKET ile gönder, filtreli soketin kuyruğunda aynı baytları ara.

    Gönderim sırasında giden kopya (PACKET_OUTGOING) alıcı soketin kuyruğuna eşzamanlı
    düşer; yalnızca bu kopya ve birebir aynı baytlar sayılır (çekirdeğin ürettiği ICMP
    hata cevapları vb. yok sayılır).
    """
    ETH_P_ALL = 3
    rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    attach_bpf_filter(rx, **cfg)
    rx.bind((iface, 0))
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    rx.setblocking(False)
    tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    tx.bind((iface, 0))
    out = []
    try:
        for f in frames:
            # önceki artıkları boşalt
            while True:
                try:
                    rx.recvfrom(65535)
                except BlockingIOError:
                    break
            tx.send(f)
            time.sleep(0.0005)
            got = 0
            while True:
                try:
                    data, addr = rx.recvfrom(65535)
                except BlockingIOError:
                    break
                if addr[2] == socket.PACKET_OUTGOING and data == f:
                    got = 1
            out.append(got)
    finally:
        rx.close()
        tx.close()
    return out


# ---------------------------------------------------------------- metrikler
def confusion(y, p):
    tp = sum(1 for a, b in zip(y, p) if a and b)
    tn = sum(1 for a, b in zip(y, p) if not a and not b)
    fp = sum(1 for a, b in zip(y, p) if not a and b)
    fn = sum(1 for a, b in zip(y, p) if a and not b)
    return tp, tn, fp, fn


def prf(tp, tn, fp, fn):
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if prec == prec and rec == rec and prec + rec else float("nan")
    acc = (tp + tn) / (tp + tn + fp + fn)
    return prec, rec, f1, acc


def wilson(k, n, z=1.96):
    """Wilson %95 güven aralığı (oran için)."""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return (c - h) / d, (c + h) / d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--per-category", type=int, default=25)
    ap.add_argument("--seed", type=int, default=20261214)
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--binary", default=os.path.join(ROOT, "bin", "filter_c"))
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--no-kernel", action="store_true", help="gerçek çekirdek testini atla")
    args = ap.parse_args()

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = args.out_dir or os.path.join(ROOT, "captures", "accuracy", stamp)
    os.makedirs(out, exist_ok=True)

    ref = build_reference(args.per_category, args.seed)
    cats = [c for c, _ in ref]
    frames = [f for _, f in ref]
    for c in set(cats):
        assert c in EXPECTED, c

    methods = list(METHODS)
    notes = []
    if args.no_kernel or not hasattr(os, "geteuid") or os.geteuid() != 0:
        methods.remove("kernel_cbpf")
        notes.append("kernel_cbpf ATLANDI: root yetkisi yok veya --no-kernel verildi "
                     "(sudo ile yeniden çalıştırın).")
    if not os.path.exists(args.binary):
        methods.remove("c")
        notes.append(f"c ATLANDI: {args.binary} yok (önce `make`).")

    pcap = PcapWriter(os.path.join(out, "reference_frames.pcap"))
    for i, f in enumerate(frames):
        pcap.write_packet(f, timestamp=1_700_000_000 + i * 0.001)
    pcap._file.close()

    decisions = {}  # (scenario, method) -> list
    for sc, cfg in SCENARIOS.items():
        for m in methods:
            if m == "kernel_cbpf":
                try:
                    d = decide_kernel(cfg, frames, args.iface)
                except OSError as e:
                    notes.append(f"kernel_cbpf hata ({sc}): {e}")
                    continue
            elif m == "cbpf_interp":
                d = decide_interp(cfg, frames)
            elif m == "python":
                d = decide_python(cfg, frames)
            else:
                d = decide_c(cfg, frames, args.binary)
            decisions[(sc, m)] = d
    methods = [m for m in methods if all((sc, m) in decisions for sc in SCENARIOS)]

    # frames.csv
    with open(os.path.join(out, "frames.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["frame_index", "category", "length", "scenario", "expected"] + methods)
        for i, (cat, f) in enumerate(ref):
            for sc in SCENARIOS:
                w.writerow([i, cat, len(f), sc, expected_label(cat, sc)]
                           + [decisions[(sc, m)][i] for m in methods])

    # metrics.csv
    rows, pc_rows, dis_rows = [], [], []
    for sc in SCENARIOS:
        y = [expected_label(c, sc) for c in cats]
        for m in methods:
            p = decisions[(sc, m)]
            tp, tn, fp, fn = confusion(y, p)
            prec, rec, f1, acc = prf(tp, tn, fp, fn)
            alo, ahi = wilson(tp + tn, len(y))
            rows.append(dict(scenario=sc, method=m, n=len(y), positives=sum(y), TP=tp, TN=tn, FP=fp, FN=fn,
                             precision=round(prec, 4), recall=round(rec, 4), f1=round(f1, 4),
                             accuracy=round(acc, 4), acc_ci_lo=round(alo, 4), acc_ci_hi=round(ahi, 4)))
            for cat in sorted(set(cats)):
                idx = [i for i, c in enumerate(cats) if c == cat]
                wrong = sum(1 for i in idx if p[i] != y[i])
                if wrong:
                    pc_rows.append(dict(scenario=sc, method=m, category=cat, n=len(idx),
                                        errors=wrong, expected=expected_label(cat, sc),
                                        error_type="FP" if expected_label(cat, sc) == 0 else "FN"))
        for i in range(len(frames)):
            votes = {m: decisions[(sc, m)][i] for m in methods}
            if len(set(votes.values())) > 1:
                dis_rows.append(dict(scenario=sc, frame_index=i, category=cats[i], length=len(frames[i]),
                                     expected=y[i], **votes))

    def dump(name, rs, cols=None):
        cols = cols or (list(rs[0].keys()) if rs else [])
        with open(os.path.join(out, name), "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(rs)

    dump("metrics.csv", rows)
    dump("per_category.csv", pc_rows, ["scenario", "method", "category", "n", "errors", "expected", "error_type"])
    dump("disagreements.csv", dis_rows,
         ["scenario", "frame_index", "category", "length", "expected"] + methods)

    env = dict(time=stamp, platform=platform.platform(), kernel=platform.release(),
               python=sys.version.split()[0], seed=args.seed, per_category=args.per_category,
               n_frames=len(frames), methods=methods, notes=notes, iface=args.iface,
               categories=sorted(set(cats)))
    with open(os.path.join(out, "environment.json"), "w") as fh:
        json.dump(env, fh, indent=2, ensure_ascii=False)

    # rapor
    L = ["# Etiketli doğruluk deneyi", "",
         f"Çerçeve sayısı: {len(frames)} ({len(set(cats))} kategori × {args.per_category}); "
         f"tohum {args.seed}; yöntemler: {', '.join(methods)}.", ""]
    for n in notes:
        L.append(f"> **Not:** {n}")
    L += ["", "Etiketler uygulamalardan bağımsız, şartnameden elle türetilmiştir (`EXPECTED` tablosu). "
          "Pozitif = filtrenin kabul etmesi gereken çerçeve.", "",
          "## Karışıklık matrisi ve metrikler", "",
          "| senaryo | yöntem | TP | TN | FP | FN | precision | recall | F1 | doğruluk (%95 GA) |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['scenario']} | {r['method']} | {r['TP']} | {r['TN']} | {r['FP']} | {r['FN']} | "
                 f"{r['precision']} | {r['recall']} | {r['f1']} | {r['accuracy']} "
                 f"({r['acc_ci_lo']}–{r['acc_ci_hi']}) |")
    L += ["", "## Hata veren kategoriler", ""]
    if pc_rows:
        L += ["| senaryo | yöntem | kategori | hata/n | tür |", "|---|---|---|---|---|"]
        for r in pc_rows:
            L.append(f"| {r['scenario']} | {r['method']} | {r['category']} | {r['errors']}/{r['n']} | {r['error_type']} |")
    else:
        L.append("Hiçbir yöntem hata yapmadı.")
    L += ["", f"Yöntemler arası ayrışan çerçeve sayısı (senaryo×çerçeve): {len(dis_rows)} "
          "(ayrıntı: `disagreements.csv`).", "",
          "## Yorum notları", "",
          "- Kategoriler bilinçli olarak sınır durumlarını ve tuzakları içerir (kesik başlık, IHL<5, ilk olmayan "
          "parça); gerçek trafikteki oranı temsil etmez. Metrikler bu kümeye aittir.",
          "- `kernel_cbpf` ile `cbpf_interp` aynı kararı veriyorsa, testlerde kullanılan Python yorumlayıcısı "
          "çekirdek davranışıyla tutarlıdır.",
          "- Kesik L4 başlıklarında ve IHL<5 tuzağında cBPF'in karar farkı bir hata değil, program yapısının "
          "sonucudur (cBPF yalnızca okuduğu baytları kontrol eder); bu fark FP olarak raporlanır."]
    with open(os.path.join(out, "accuracy_report.md"), "w") as fh:
        fh.write("\n".join(L) + "\n")

    print("Çıktı:", out)
    for n in notes:
        print("NOT:", n)
    print()
    hdr = f"{'senaryo':<16}{'yöntem':<13}{'TP':>5}{'TN':>5}{'FP':>5}{'FN':>5}{'prec':>8}{'rec':>8}{'F1':>8}"
    print(hdr)
    for r in rows:
        print(f"{r['scenario']:<16}{r['method']:<13}{r['TP']:>5}{r['TN']:>5}{r['FP']:>5}{r['FN']:>5}"
              f"{r['precision']:>8}{r['recall']:>8}{r['f1']:>8}")
    if pc_rows:
        print("\nHata veren kategoriler:")
        for r in pc_rows:
            print(f"  {r['scenario']} {r['method']:<12} {r['category']:<28} {r['errors']}/{r['n']} {r['error_type']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
