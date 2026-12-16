"""Ham results.csv -> summary.csv + grafikler (tek kaynaktan).

Girdi: bir batch klasörü (captures/batches/<batch_id>/results.csv). Varsayılan
olarak run_summary.json'a göre TAMAMLANMIŞ (completed == expected) en son batch
seçilir; çıktılar (summary.csv, grafikler) aynı batch klasörüne yazılır.
"""
import argparse
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from batch_data import load_batch

try:
    from scipy import stats
except ImportError:  # scipy yoksa t değeri için yaklaşık sabit kullanılır
    stats = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BATCHES_DIR = os.path.join(ROOT, "captures", "batches")
LABELS = {"bpf_kernel": "Kernel BPF (Python)", "user_space": "User-Space (Python)",
          "c_user": "User-Space (C)", "c_bpf": "Kernel BPF (C)"}
METHOD_ORDER = ("bpf_kernel", "user_space", "c_user", "c_bpf")
# Her deney grubunun yatay ekseni (A hız, B yük boyutu, C seçicilik)
GROUP_AXES = {"A": ("target_pps", "Hedef gönderim hızı (mesaj/s)"),
              "B": ("payload_bytes", "Yük boyutu (bayt)"),
              "C": ("target_selectivity", "Seçicilik (% mesaj eşleşir)")}



def t_crit(n):
    if n < 2:
        return float("nan")
    if stats is not None:
        return float(stats.t.ppf(0.975, n - 1))
    table = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447,
             8: 2.365, 9: 2.306, 10: 2.262}
    return table.get(n, 1.96)


def ci95(x):
    x = np.asarray(x, dtype=float)
    n = len(x)
    if n < 2:
        return float("nan")
    return t_crit(n) * x.std(ddof=1) / np.sqrt(n)


def latest_complete_batch():
    """completed == expected olan en son batch klasörünü döndürür."""
    if not os.path.isdir(BATCHES_DIR):
        return None
    for name in sorted(os.listdir(BATCHES_DIR), reverse=True):
        path = os.path.join(BATCHES_DIR, name)
        try:
            with open(os.path.join(path, "run_summary.json"), encoding="utf-8") as f:
                rs = json.load(f)
        except (OSError, ValueError):
            continue
        if rs.get("expected") and rs.get("completed") == rs.get("expected") \
                and os.path.exists(os.path.join(path, "results.csv")):
            return path
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--batch-dir", default=None,
                    help="Analiz edilecek batch klasörü (varsayılan: son tamamlanmış batch)")
    ap.add_argument("--expected-n", type=int, default=None,
                    help="Her (pps, yöntem) için beklenen tekrar sayısı")
    args = ap.parse_args()

    batch_dir = args.batch_dir or latest_complete_batch()
    if not batch_dir:
        sys.exit("HATA: Tamamlanmış batch bulunamadı; --batch-dir verin.")
    csv_path = os.path.join(batch_dir, "results.csv")
    if not os.path.exists(csv_path):
        sys.exit(f"HATA: {csv_path} yok.")
    global OUTPUT_DIR, SUMMARY_FILE
    OUTPUT_DIR = os.path.join(batch_dir, "plots")
    SUMMARY_FILE = os.path.join(batch_dir, "summary.csv")
    print(f"Batch: {batch_dir}")

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    df = load_batch(batch_dir, expected_n=args.expected_n)

    # --- özet (tek kaynaktan) ---
    def opt_mean(g, col):
        return g[col].mean() if col in g and g[col].notna().any() else float("nan")

    rows = []
    for (pid, m), g in df.groupby(["profile_id", "method"]):
        rows.append({
            "profile_id": pid, "groups": g["groups"].iloc[0],
            "target_pps": g["target_pps"].iloc[0], "payload_bytes": g["payload_bytes"].iloc[0],
            "target_selectivity": g["target_selectivity"].iloc[0],
            "method": m, "n": len(g),
            "cpu_mean": g.cpu_percent.mean(), "cpu_sd": g.cpu_percent.std(ddof=1),
            "cpu_ci95": ci95(g.cpu_percent),
            "matched_pps_mean": g.matched_pps.mean(),
            "matched_pps_sd": g.matched_pps.std(ddof=1),
            "matched_packets_mean": g.matched_packets.mean(),
            "seen_packets_mean": g.seen_packets.mean(),
            "socket_packets_mean": g.socket_packets.mean(),
            "dropped_total": g.dropped_packets.sum(),
            "cpu_us_per_seen_mean": g.cpu_us_per_seen.mean(),
            "cpu_us_per_matched_mean": g.cpu_us_per_matched.mean(),
            "realised_pps_mean": opt_mean(g, "realised_pps"),
            "matched_pps_active_mean": opt_mean(g, "matched_pps_active"),
            "cpu_pct_active_mean": opt_mean(g, "cpu_pct_active"),
            "selectivity_msg_mean": opt_mean(g, "selectivity_msg"),
            "udp_delivery_min": g["udp_delivery"].min() if "udp_delivery" in g else float("nan"),
            "tcp_delivery_min": g["tcp_delivery"].min() if "tcp_delivery" in g else float("nan"),
            "sys_cpu_percent_mean": opt_mean(g, "sys_cpu_percent"),
            "sys_cpu_percent_sd": g["sys_cpu_percent"].std(ddof=1) if "sys_cpu_percent" in g else float("nan"),
            "sys_busy_sec_mean": opt_mean(g, "sys_busy_sec"),
            "sys_softirq_sec_mean": opt_mean(g, "sys_softirq_sec"),
            "rcvbuf_bytes_min": g["rcvbuf_bytes"].min() if "rcvbuf_bytes" in g else float("nan"),
        })
    summary = pd.DataFrame(rows)
    summary["_m"] = summary["method"].map({m: i for i, m in enumerate(METHOD_ORDER)})
    summary = summary.sort_values(["target_pps", "payload_bytes", "target_selectivity", "_m"]
                                  ).drop(columns="_m")
    summary.to_csv(SUMMARY_FILE, index=False, encoding="utf-8-sig")
    print("\nÖZET (summary.csv):")
    core = [c for c in summary.columns if c not in (
        "realised_pps_mean", "matched_pps_active_mean", "cpu_pct_active_mean",
        "selectivity_msg_mean", "udp_delivery_min", "tcp_delivery_min",
        "sys_cpu_percent_mean", "sys_cpu_percent_sd", "sys_busy_sec_mean",
        "sys_softirq_sec_mean", "rcvbuf_bytes_min")]
    print(summary[core].round(3).to_string(index=False))
    extra = [c for c in ("profile_id", "method", "realised_pps_mean", "matched_pps_active_mean",
                         "cpu_pct_active_mean", "selectivity_msg_mean", "udp_delivery_min",
                         "tcp_delivery_min", "sys_cpu_percent_mean", "sys_softirq_sec_mean",
                         "rcvbuf_bytes_min") if summary[c].notna().any() or c in ("profile_id", "method")]
    if len(extra) > 2:
        print("\nÖLÇÜM KALİTESİ VE SİSTEM CPU (aktif trafik süresine göre):")
        print(summary[extra].round(3).to_string(index=False))

    # --- eşleştirilmiş CPU azalması (aynı pps + tekrar) ---
    piv = df.pivot_table(index=["profile_id", "run_id"], columns="method",
                         values="cpu_percent", aggfunc="mean")
    if {"bpf_kernel", "user_space"} <= set(piv.columns):
        piv = piv.dropna()
        piv["reduction_pct"] = (1 - piv["bpf_kernel"] / piv["user_space"]) * 100
        red = piv.groupby("profile_id")["reduction_pct"].agg(["mean", "std", "count"])
        print("\nCPU AZALMASI (%) [BPF(Python) / User-Space(Python), run_id ile eşleştirilmiş; her profil]:")
        print(red.round(2).to_string())
        print(f"Genel ortalama azalma: {piv['reduction_pct'].mean():.2f}%  "
              f"(n={len(piv)} çift)")

    # --- regresyon: CPU = C0 + c * matched_pps ---
    print("\nREGRESYON  CPU = C0 + c * (eşleşen paket/s)  [yalnızca A grubu: hız değişir]:")
    df_a = df[df["groups"].str.split("|").apply(lambda gs: "A" in gs)]
    for m in [m for m in METHOD_ORDER if m in set(df_a.method)]:
        g = df_a[df_a.method == m]
        if len(g) >= 3 and g.matched_pps.nunique() > 1:
            slope, icpt = np.polyfit(g.matched_pps, g.cpu_percent, 1)
            pred = icpt + slope * g.matched_pps
            ss_res = ((g.cpu_percent - pred) ** 2).sum()
            ss_tot = ((g.cpu_percent - g.cpu_percent.mean()) ** 2).sum()
            r2 = 1 - ss_res / ss_tot if ss_tot > 0 else float("nan")
            print(f"  {LABELS[m]:11s}: C0={icpt:.3f}  c={slope:.5f} (%/pps)  "
                  f"c*1000={slope*1000:.3f}  R2={r2:.4f}  n={len(g)}")

    # --- grafikler (hata çubuklu); her deney grubu için ayrı dosya (_A, _B, _C) ---
    def chart(col, err, title, ylabel, fname):
        for grp, (xcol, xlabel) in GROUP_AXES.items():
            sub = summary[summary["groups"].str.split("|").apply(lambda gs: grp in gs)]
            if sub.empty or sub[xcol].isna().all():
                continue
            fig, ax = plt.subplots(figsize=(9, 5.5))
            levels = sorted(sub[xcol].unique())
            x = np.arange(len(levels))
            present = [m for m in METHOD_ORDER if m in set(sub.method)]
            w = 0.8 / len(present)
            for k, m in enumerate(present):
                s = sub[sub.method == m].set_index(xcol).reindex(levels)
                e = s[err].fillna(0) if err else None
                ax.bar(x + (k - (len(present) - 1) / 2) * w, s[col], w, yerr=e, capsize=3,
                       label=LABELS[m])
            ax.set_xticks(x)
            ax.set_xticklabels([f"{l:g}" for l in levels])
            ax.set_xlabel(xlabel)
            ax.set_ylabel(ylabel)
            ax.set_title(f"{title} — grup {grp}")
            ax.grid(axis="y", linestyle="--", alpha=0.4)
            ax.legend()
            fig.tight_layout()
            out = fname.replace(".png", f"_{grp}.png")
            fig.savefig(os.path.join(OUTPUT_DIR, out), dpi=300)
            plt.close(fig)
            print(f"Grafik: {os.path.join(OUTPUT_DIR, out)}")

    chart("cpu_mean", "cpu_ci95", "Alıcı süreç CPU kullanımı (ort. ± %95 GA)",
          "CPU (%)", "cpu_comparison.png")
    chart("matched_pps_mean", "matched_pps_sd", "Eşleşen paket hızı (ort. ± SD)",
          "Eşleşen paket/s", "matched_pps_comparison.png")
    chart("seen_packets_mean", None, "Kullanıcı alanında işlenen paket sayısı",
          "Paket", "seen_packets_comparison.png")
    chart("cpu_us_per_seen_mean", None, "Paket başına CPU süresi (işlenen paket başına)",
          "µs / işlenen paket", "cpu_per_seen_packet.png")
    chart("cpu_us_per_matched_mean", None, "Paket başına CPU süresi (eşleşen paket başına)",
          "µs / eşleşen paket", "cpu_per_matched_packet.png")

    print(f"\nÖzet dosyası: {SUMMARY_FILE}")
    print("NOT: CPU değerleri yalnızca alıcı (yakalama) sürecine aittir.")


if __name__ == "__main__":
    main()
