"""BPF vs User-Space otomatik deney sistemi (veri güvenli sürüm).

Önceki sürümden farkları:
  * Ham sonuçlar captures/batches/<batch_id>/results.csv içindedir; batch
    klasörü ortam, ayar, üretici günlüğü, özet ve SHA-256 manifest ile birlikte
    tek bir izlenebilir pakettir. Hiçbir dosya silinmez.
  * Her koşuya benzersiz experiment_id, her çalıştırmaya batch_id verilir.
  * Koşu sırası rastgeledir (seed kayıt altındadır); ısınma koşusu atılır.
  * Ortam bilgisi (environment.json) ve ayarlar (config.json) kaydedilir.
  * Trafik üretici çıktısı (generator_log.csv) ve sink sayaçları kaydedilir.
  * Başarısız koşu kaydedilir ve devam edilir; sonda beklenen/tamamlanan sayısı
    karşılaştırılır, uyuşmazlıkta çıkış kodu 1 olur.
"""
import argparse
import csv
import hashlib
import json
import os
import platform
import random
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from packet_utils import CSV_COLUMNS  # noqa: E402

DEFAULT_PPS_LEVELS = [500, 2000, 5000, 10000]
PAYLOAD_BYTES = 64
DEFAULT_CAPTURE_DURATION = 12
DEFAULT_TRAFFIC_DURATION = 10
DEFAULT_REPEATS = 3

SCRIPTS = {"bpf_kernel": "src/filter_bpf.py", "user_space": "src/filter_userspace.py",
           "c_user": "src/filter_c.py", "c_bpf": "src/filter_c.py"}
SCRIPT_EXTRA_ARGS = {"c_bpf": ["--bpf"]}
C_METHODS = ("c_user", "c_bpf")

# Deney matrisi (geri bildirim, Öncelik 2). Referans profil her üç grupta ortaktır.
MATRIX_PPS = [500, 2000, 5000, 10000, 20000]
MATRIX_PAYLOADS = [64, 512, 1400]
MATRIX_SELECTIVITIES = [10, 25, 50, 75, 90, 100]  # yüzde (mesaj bazlı)
REF_PPS, REF_PAYLOAD, REF_SELECTIVITY = 5000, 64, 50
MATRIX_TRAFFIC_PROTOCOL = "udp_tcp"
C_BINARY = os.path.join(PROJECT_ROOT, "bin", "filter_c")

DEFAULT_IFACE = "lo"
DEFAULT_PORT = 9999
DEFAULT_OTHER_PORT = 8888
RESULTS_NAME = "results.csv"  # her batch klasörünün içinde
PYTHON = sys.executable

GEN_COLUMNS = [
    "batch_id", "experiment_id", "method", "target_pps", "repeat",
    "sent_messages", "gen_elapsed_sec", "gen_udp", "gen_tcp", "gen_icmp",
    "sink_udp_datagrams", "sink_tcp_bytes", "status",
    "profile_id", "groups", "target_selectivity", "payload_bytes",
]
GEN_RE = re.compile(
    r"Sent=(\d+) messages in ([\d.]+)s.*UDP=(\d+) TCP=(\d+) ICMP=(\d+)"
)


class TrafficSinks:
    """UDP ve TCP dinleyicileri; test trafiğini temiz tüketir ve sayar."""

    def __init__(self, target_port, other_port):
        self.ports = [target_port, other_port]
        self.udp_sockets = []
        self.tcp_servers = []
        self.tcp_clients = []
        self.udp_datagrams = 0
        self.tcp_bytes = 0
        self.stop_event = threading.Event()
        self.thread = None

    def reset_counters(self):
        self.udp_datagrams = 0
        self.tcp_bytes = 0

    def start(self):
        for port in self.ports:
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            udp_sock.bind(("127.0.0.1", port))
            udp_sock.setblocking(False)
            self.udp_sockets.append(udp_sock)

            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            tcp_sock.bind(("127.0.0.1", port))
            tcp_sock.listen(16)
            tcp_sock.setblocking(False)
            self.tcp_servers.append(tcp_sock)

        self.thread = threading.Thread(target=self._receive, daemon=True)
        self.thread.start()
        print("UDP ve TCP dinleyicileri başlatıldı.")

    def _receive(self):
        while not self.stop_event.is_set():
            monitored = self.udp_sockets + self.tcp_servers + self.tcp_clients
            if not monitored:
                break
            try:
                ready, _, _ = select.select(monitored, [], [], 0.1)
                for sock in ready:
                    if sock in self.udp_sockets:
                        try:
                            sock.recvfrom(65535)
                            self.udp_datagrams += 1
                        except BlockingIOError:
                            pass
                    elif sock in self.tcp_servers:
                        try:
                            conn, _ = sock.accept()
                            conn.setblocking(False)
                            self.tcp_clients.append(conn)
                        except BlockingIOError:
                            pass
                    else:
                        try:
                            data = sock.recv(65535)
                            if not data:
                                self.tcp_clients.remove(sock)
                                sock.close()
                            else:
                                self.tcp_bytes += len(data)
                        except (BlockingIOError, ConnectionResetError):
                            pass
            except (OSError, ValueError):
                break

    def close(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=1)
        for sock in self.udp_sockets + self.tcp_servers + self.tcp_clients:
            try:
                sock.close()
            except OSError:
                pass
        print("UDP ve TCP dinleyicileri kapatıldı.")


def prepare_csv(csv_path):
    """Ham CSV'yi HİÇBİR ZAMAN silmez. Başlık uyuşmuyorsa yedekler."""
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    if os.path.exists(csv_path) and os.path.getsize(csv_path) > 0:
        with open(csv_path, newline="", encoding="utf-8") as f:
            header = next(csv.reader(f), [])
        if header != CSV_COLUMNS:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup = f"{csv_path}.{stamp}.bak"
            shutil.move(csv_path, backup)
            print(f"UYARI: Eski CSV başlığı farklı; dosya yedeklendi: {backup}")
    if not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(CSV_COLUMNS)
    return csv_path


def write_manifest(batch_dir):
    """Batch klasöründeki dosyaların SHA-256 özetini yazar (bütünlük kanıtı)."""
    files = {}
    for name in sorted(os.listdir(batch_dir)):
        path = os.path.join(batch_dir, name)
        if name == "manifest.json" or not os.path.isfile(path):
            continue
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        files[name] = {"sha256": h.hexdigest(), "bytes": os.path.getsize(path)}
    with open(os.path.join(batch_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"files": files}, f, indent=2)


def build_matrix(pps_levels=None, payloads=None, selectivities=None,
                 ref_pps=REF_PPS, ref_payload=REF_PAYLOAD, ref_sel=REF_SELECTIVITY):
    """A (hız), B (yük), C (seçicilik) gruplarının BİRLEŞİMİ; ortak referans bir kez sayılır."""
    pps_levels = MATRIX_PPS if pps_levels is None else pps_levels
    payloads = MATRIX_PAYLOADS if payloads is None else payloads
    selectivities = MATRIX_SELECTIVITIES if selectivities is None else selectivities
    profiles = {}

    def add(group, pps, payload, sel):
        pid = f"pps{pps}_b{payload}_sel{sel}"
        p = profiles.setdefault(pid, {"profile_id": pid, "pps": pps, "payload": payload,
                                      "selectivity": sel, "groups": []})
        if group not in p["groups"]:
            p["groups"].append(group)

    for pps in pps_levels:
        add("A", pps, ref_payload, ref_sel)
    for b in payloads:
        add("B", ref_pps, b, ref_sel)
    for s in selectivities:
        add("C", ref_pps, ref_payload, s)
    return list(profiles.values())


def build_legacy_profiles(pps_levels):
    """Eski kullanım: yalnızca hız seviyeleri; trafik --traffic-protocol ile belirlenir."""
    return [{"profile_id": f"pps{pps}", "pps": pps, "payload": PAYLOAD_BYTES,
             "selectivity": None, "groups": ["A"]} for pps in pps_levels]


RESUME_KEYS = ("iface", "traffic_protocol", "filter_protocol", "port", "other_port",
               "port_mode", "include_icmp", "pps_levels", "repeats", "traffic_duration",
               "capture_duration", "methods", "matrix", "no_shuffle")


def completed_keys(batch_dir):
    """Hem üretici günlüğünde 'ok' hem results.csv'de kaydı olan koşular.

    Döner: ({(profile_id, method, repeat)}, yetim_experiment_id_kümesi). Yetim: results.csv'de
    olup üretici kanıtı olmayan kayıt (koşu, günlük yazılmadan kesilmiş) — tekrar ölçülür,
    analizde plot_results.py bunları dışarıda bırakır.
    """
    ok = {}
    gen_path = os.path.join(batch_dir, "generator_log.csv")
    if os.path.exists(gen_path):
        with open(gen_path, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r.get("status") == "ok" and r.get("profile_id"):
                    ok[r["experiment_id"]] = (r["profile_id"], r["method"], int(r["repeat"]))
    ids = set()
    res_path = os.path.join(batch_dir, RESULTS_NAME)
    if os.path.exists(res_path):
        with open(res_path, newline="", encoding="utf-8") as f:
            ids = {r["experiment_id"] for r in csv.DictReader(f)}
    done = {key for eid, key in ok.items() if eid in ids}
    return done, ids - set(ok)


def wait_ready(proc, timeout=15.0):
    """Yakalama süreci 'READY' satırını basana kadar bekler.

    Döner: (hazır_mı, o ana kadar okunan çıktı). os.read kullanılır; tamponlu
    readline + select birleşimi satırları kaçırıp zaman aşımına yol açabilir.
    """
    fd = proc.stdout.fileno()
    buf = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            chunk = os.read(fd, 4096)
            if not chunk:
                return False, buf.decode(errors="replace")
            buf += chunk
            if b"READY\n" in buf:
                return True, buf.decode(errors="replace")
        elif proc.poll() is not None:
            return False, buf.decode(errors="replace")
    return False, buf.decode(errors="replace")


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def read_cpu_model():
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "bilinmiyor"


def collect_environment(args, seed):
    try:
        import psutil
        psutil_version = psutil.__version__
        ram_gb = round(psutil.virtual_memory().total / 2**30, 2)
        logical = psutil.cpu_count(logical=True)
        physical = psutil.cpu_count(logical=False)
    except Exception:
        psutil_version, ram_gb, logical, physical = None, None, None, None
    uname = platform.uname()
    is_wsl = "microsoft" in uname.release.lower() or "wsl" in uname.release.lower()
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "system": uname.system,
        "kernel_release": uname.release,
        "kernel_version": uname.version,
        "machine": uname.machine,
        "is_wsl": is_wsl,
        "cpu_model": read_cpu_model(),
        "cpu_logical_cores": logical,
        "cpu_physical_cores": physical,
        "ram_gb": ram_gb,
        "python_version": platform.python_version(),
        "psutil_version": psutil_version,
        "bpf_jit_enable": read_text("/proc/sys/net/core/bpf_jit_enable"),
        "net_core_rmem_max": read_text("/proc/sys/net/core/rmem_max"),
        "cpu_governor": read_text("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "proc_version": read_text("/proc/version"),
        "c_build": read_json(os.path.join(PROJECT_ROOT, "bin", "build_info.json")),
        "random_seed": seed,
        "args": vars(args),
    }


def parse_generator_output(text):
    m = GEN_RE.search(text or "")
    if not m:
        return None
    return {
        "sent": int(m.group(1)),
        "elapsed": float(m.group(2)),
        "udp": int(m.group(3)),
        "tcp": int(m.group(4)),
        "icmp": int(m.group(5)),
    }


def append_gen_log(path, row):
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=GEN_COLUMNS)
        if new:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in GEN_COLUMNS})


def run_single_experiment(ctx, method, profile, repeat, warmup=False):
    """Tek koşu. Başarıda True, başarısızlıkta False döner (istisna yutulur)."""
    args = ctx["args"]
    sinks = ctx["sinks"]
    experiment_id = uuid.uuid4().hex[:12]
    label = "ISINMA" if warmup else f"{repeat}/{args.repeats}"
    pps, payload = profile["pps"], profile["payload"]
    sel = profile["selectivity"]
    traffic_protocol = MATRIX_TRAFFIC_PROTOCOL if sel is not None else args.traffic_protocol

    script = SCRIPTS[method]
    csv_path = os.devnull if warmup else ctx["csv_path"]

    print("\n" + "=" * 55)
    print(f"YÖNTEM : {method} | PROFİL: {profile['profile_id']} | TEKRAR: {label} | ID: {experiment_id}")
    print("=" * 55)

    command = [
        PYTHON, os.path.join(PROJECT_ROOT, script),
        "--iface", args.iface,
        "--protocol", args.filter_protocol,
        "--port", str(args.port),
        "--port-mode", args.port_mode,
        "--duration", str(args.capture_duration),
        "--run-id", str(repeat),
        "--batch-id", ctx["batch_id"],
        "--experiment-id", experiment_id,
        "--target-pps", str(pps),
        "--payload-bytes", str(payload),
        "--csv-out", csv_path,
    ] + SCRIPT_EXTRA_ARGS.get(method, [])
    if args.include_icmp:
        command.append("--include-icmp")

    status = "ok"
    gen = None
    capture = subprocess.Popen(command, cwd=PROJECT_ROOT, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    try:
        ready, prelude = wait_ready(capture)
        if not ready:
            capture.kill()
            out, _ = capture.communicate()
            print("YAKALAMA PROGRAMI HATASI:\n" + prelude + out)
            status = "capture_start_failed"
            return False

        sinks.reset_counters()
        traffic = subprocess.run(
            [PYTHON, os.path.join(PROJECT_ROOT, "src", "traffic_gen.py"),
             "--ip", "127.0.0.1", "--protocol", traffic_protocol,
             "--target-port", str(args.port), "--other-port", str(args.other_port),
             "--pps", str(pps), "--size", str(payload),
             "--match-fraction", str((sel if sel is not None else 50) / 100),
             "--duration", str(args.traffic_duration)],
            cwd=PROJECT_ROOT, capture_output=True, text=True)
        print("TRAFİK ÜRETİCİ:", traffic.stdout.strip())
        gen = parse_generator_output(traffic.stdout)
        if traffic.returncode != 0 or gen is None:
            print(traffic.stderr)
            status = "generator_failed"
            capture.terminate()
            capture.communicate()
            return False

        try:
            out, _ = capture.communicate(timeout=args.capture_duration + 10)
        except subprocess.TimeoutExpired:
            capture.kill()
            capture.communicate()
            status = "capture_timeout"
            return False
        print(prelude + out)
        if capture.returncode != 0:
            status = "capture_failed"
            return False
        return True
    finally:
        if capture.poll() is None:
            capture.kill()
            capture.communicate()
        if not warmup:
            row = {
                "batch_id": ctx["batch_id"], "experiment_id": experiment_id,
                "method": method, "target_pps": pps, "repeat": repeat,
                "sink_udp_datagrams": sinks.udp_datagrams,
                "sink_tcp_bytes": sinks.tcp_bytes, "status": status,
                "profile_id": profile["profile_id"], "groups": "|".join(profile["groups"]),
                "target_selectivity": "" if sel is None else sel, "payload_bytes": payload,
            }
            if gen:
                row.update({
                    "sent_messages": gen["sent"], "gen_elapsed_sec": gen["elapsed"],
                    "gen_udp": gen["udp"], "gen_tcp": gen["tcp"], "gen_icmp": gen["icmp"],
                })
            append_gen_log(ctx["gen_log"], row)
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(
        description="BPF vs User-Space multi-protocol automated benchmark")
    parser.add_argument("--iface", default=DEFAULT_IFACE)
    parser.add_argument("--traffic-protocol", choices=["udp", "tcp", "icmp", "mixed"], default="mixed")
    parser.add_argument("--filter-protocol", choices=["all", "udp", "tcp", "icmp"], default="all")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--other-port", type=int, default=DEFAULT_OTHER_PORT)
    parser.add_argument("--port-mode", choices=["dst", "src", "both"], default="dst")
    parser.add_argument("--include-icmp", action="store_true",
                        help="Port filtresi varken ICMP paketlerini de kabul et")
    parser.add_argument("--pps-levels", type=int, nargs="+", default=DEFAULT_PPS_LEVELS)
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--traffic-duration", type=float, default=DEFAULT_TRAFFIC_DURATION)
    parser.add_argument("--capture-duration", type=float, default=DEFAULT_CAPTURE_DURATION)
    parser.add_argument("--methods", nargs="+", choices=list(SCRIPTS),
                        default=["bpf_kernel", "user_space"],
                        help="Karşılaştırılacak yöntemler (c_user/c_bpf için önce 'make')")
    parser.add_argument("--matrix", action="store_true",
                        help="Tam deney matrisi (A hız, B yük, C seçicilik; 12 profil). "
                             "Trafik udp_tcp'dir; --pps-levels yok sayılır.")
    parser.add_argument("--only", nargs="+", default=None, metavar="PROFIL_ID",
                        help="Yalnızca bu profiller (örn. pps20000_b64_sel50) — pilot için")
    parser.add_argument("--resume", default=None, metavar="BATCH_KLASÖRÜ",
                        help="Yarım kalmış batch'e devam et: aynı ayar, tohum ve sıra; yalnızca "
                             "eksik koşular ölçülür")
    parser.add_argument("--list-profiles", action="store_true",
                        help="Profilleri ve beklenen ölçüm sayısını yazdır, çık (root gerekmez)")
    parser.add_argument("--seed", type=int, default=None, help="Koşu sırası için tohum")
    parser.add_argument("--no-warmup", action="store_true", help="Isınma koşusunu atla")
    parser.add_argument("--no-shuffle", action="store_true", help="Sırayı karıştırma")
    args = parser.parse_args()
    resume_cfg = resume_env = None
    if args.resume:
        rdir = os.path.abspath(args.resume)
        try:
            with open(os.path.join(rdir, "config.json"), encoding="utf-8") as f:
                resume_cfg = json.load(f)
            with open(os.path.join(rdir, "environment.json"), encoding="utf-8") as f:
                resume_env = json.load(f)
        except (OSError, ValueError) as error:
            parser.error(f"--resume: {rdir} içinde config.json/environment.json okunamadı: {error}")
        if os.path.exists(os.path.join(rdir, "run_summary.json")):
            parser.error("Bu batch zaten tamamlanmış (run_summary.json var); devam edilecek bir şey yok.")
        for k in RESUME_KEYS:
            if k in resume_cfg:
                setattr(args, k, resume_cfg[k])
        args.seed = resume_env["random_seed"]
        args.resume = rdir
    if args.capture_duration < args.traffic_duration + 1:
        parser.error("--capture-duration, --traffic-duration değerinden en az 1 s büyük olmalı "
                     "(trafik READY sonrası başlar; yakalama bitmeden trafik bitmelidir).")

    profiles = build_matrix() if args.matrix else build_legacy_profiles(args.pps_levels)
    if resume_cfg:
        profiles = resume_cfg["profiles"]  # --only uygulanmış hâliyle kayıtlıdır
    elif args.only:
        known = {p["profile_id"] for p in profiles}
        unknown = [x for x in args.only if x not in known]
        if unknown:
            parser.error(f"Bilinmeyen profil: {unknown}. Geçerli: {sorted(known)}")
        profiles = [p for p in profiles if p["profile_id"] in args.only]

    if args.list_profiles:
        for p in profiles:
            print(f"{p['profile_id']:24s} grup={'|'.join(p['groups']):6s} pps={p['pps']:<6d} "
                  f"yük={p['payload']:<5d} seçicilik={p['selectivity']}")
        n = len(profiles) * len(args.methods) * args.repeats
        print(f"\n{len(profiles)} profil x {len(args.methods)} yöntem x {args.repeats} tekrar "
              f"= {n} ölçüm (~{n * (args.capture_duration + 3) / 60:.0f} dk)")
        return 0

    print("\nBPF vs USER-SPACE OTOMATİK DENEY SİSTEMİ")

    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("\nHATA: Linux üzerinde root yetkisi gerekli.")
        print("sudo python3 scripts/run_experiments.py --include-icmp")
        return 2

    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**31)
    rng = random.Random(seed)
    if resume_cfg:
        batch_id = resume_cfg["batch_id"]
        batch_dir = args.resume
    else:
        batch_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:4]
        batch_dir = os.path.join(PROJECT_ROOT, "captures", "batches", batch_id)
    os.makedirs(batch_dir, exist_ok=True)
    # Ham sonuçlar batch klasörünün İÇİNDE tutulur: veri, ortam ve ayar dosyaları
    # her zaman aynı batch_id ile birlikte yaşar (izlenebilirlik).
    csv_path = prepare_csv(os.path.join(batch_dir, RESULTS_NAME))
    gen_log = os.path.join(batch_dir, "generator_log.csv")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if resume_cfg:
        # Orijinal environment.json/config.json korunur; yeniden başlatma ortamı ayrıca kaydedilir.
        with open(os.path.join(batch_dir, f"environment_resume_{stamp}.json"), "w",
                  encoding="utf-8") as f:
            json.dump(collect_environment(args, seed), f, indent=2, ensure_ascii=False)
    else:
        with open(os.path.join(batch_dir, "environment.json"), "w", encoding="utf-8") as f:
            json.dump(collect_environment(args, seed), f, indent=2, ensure_ascii=False)
        with open(os.path.join(batch_dir, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"batch_id": batch_id, "payload_bytes": PAYLOAD_BYTES,
                       "profiles": profiles, **vars(args)}, f, indent=2, ensure_ascii=False)

    methods = list(args.methods)
    if any(m in C_METHODS for m in methods) and not os.path.exists(C_BINARY):
        print("HATA: bin/filter_c yok. Önce 'make' çalıştırın.")
        return 2
    plan = [(prof, rep, m) for prof in profiles
            for rep in range(1, args.repeats + 1) for m in methods]
    if not args.no_shuffle:
        rng.shuffle(plan)
    expected = len(plan)
    done_keys = set()
    if resume_cfg:
        done_keys, orphans = completed_keys(batch_dir)
        plan_keys = {(pr["profile_id"], m, rep) for pr, rep, m in plan}
        done_keys &= plan_keys
        print(f"DEVAM: {len(done_keys)}/{expected} koşu zaten tamam; {expected - len(done_keys)} kaldı.")
        if orphans:
            print(f"NOT: {len(orphans)} kayıt üretici kanıtı olmadan results.csv'de; yeniden "
                  "ölçülecek, analizde dışarıda bırakılacak.")
        log_path = os.path.join(batch_dir, "resume_log.json")
        history = []
        if os.path.exists(log_path):
            with open(log_path, encoding="utf-8") as f:
                history = json.load(f)
        history.append({"timestamp": stamp, "already_completed": len(done_keys),
                        "orphans": sorted(orphans)})
        with open(log_path, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)

    print(f"batch_id : {batch_id}")
    print(f"seed     : {seed}")
    print(f"Beklenen koşu sayısı: {expected}")

    sinks = TrafficSinks(args.port, args.other_port)
    ctx = {"args": args, "sinks": sinks, "csv_path": csv_path,
           "gen_log": gen_log, "batch_id": batch_id}
    completed, failed = len(done_keys), []

    try:
        sinks.start()
        if not args.no_warmup:
            print("\nIsınma koşusu (kayda alınmaz)...")
            run_single_experiment(ctx, "user_space", profiles[0], 0, warmup=True)
        for i, (prof, rep, method) in enumerate(plan, 1):
            if (prof["profile_id"], method, rep) in done_keys:
                continue
            ok = False
            try:
                ok = run_single_experiment(ctx, method, prof, rep)
            except Exception as error:  # koşu hatası tüm deneyi durdurmasın
                print(f"KOŞU HATASI: {error}")
            if ok:
                completed += 1
            else:
                failed.append((method, prof["profile_id"], rep))
            print(f"\nGENEL İLERLEME: {i}/{expected} (başarılı: {completed})")
    except KeyboardInterrupt:
        print("\nDeneyler kullanıcı tarafından durduruldu.")
    finally:
        sinks.close()

    summary = {"batch_id": batch_id, "expected": expected, "completed": completed,
               "failed": [list(x) for x in failed]}
    with open(os.path.join(batch_dir, "run_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    write_manifest(batch_dir)

    print("\n" + "=" * 55)
    print(f"Beklenen: {expected} | Tamamlanan: {completed} | Başarısız: {len(failed)}")
    print(f"Ham veri : {csv_path}")
    print(f"Batch    : {batch_dir}")
    if completed != expected:
        print("UYARI: Tamamlanan koşu sayısı beklenenle aynı değil; sonuçları kullanmadan önce kontrol edin.")
        return 1
    print(f"Sıradaki adım: python3 scripts/plot_results.py --batch-dir {batch_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
