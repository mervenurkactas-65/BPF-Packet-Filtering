#!/usr/bin/env python3
"""Hücre bazlı özet (ort, SS, %95 t-GA) ve yeniden başlatma öncesi/sonrası kontrolü.

Çıktı: <batch>/stats/cell_stats.csv, resume_check.csv, anomalies.csv
Kullanım: python3 scripts/cell_stats.py --batch-dir captures/batches/<id> [--exclude-experiment ID ...]
"""
import argparse, os, sys
import numpy as np, pandas as pd
from scipy import stats
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from batch_data import load_batch

ap = argparse.ArgumentParser()
ap.add_argument("--batch-dir", required=True)
ap.add_argument("--exclude-experiment", nargs="*", default=[])
ap.add_argument("--resume-after", type=int, default=None,
                help="Kesinti öncesi tamamlanan koşu sayısı (varsayılan: resume_log.json)")
a = ap.parse_args()
df = load_batch(a.batch_dir, verbose=False).sort_values("timestamp_utc").reset_index(drop=True)
sfx = "_excl" if a.exclude_experiment else ""
out = os.path.join(a.batch_dir, "stats")
os.makedirs(out, exist_ok=True)
n_pre = a.resume_after
if n_pre is None:
    import json
    p = os.path.join(a.batch_dir, "resume_log.json")
    n_pre = json.load(open(p))[0]["already_completed"] if os.path.exists(p) else 0
df["pre_resume"] = df.index < n_pre
if a.exclude_experiment:
    df = df[~df.experiment_id.isin(a.exclude_experiment)].copy()
cell = ["profile_id", "method"]
rows = []
for (p, m), g in df.groupby(cell):
    for metric in ("cpu_pct_active", "sys_cpu_percent", "cpu_us_per_seen", "cpu_us_per_matched"):
        x = g[metric].dropna().to_numpy()
        sd = x.std(ddof=1)
        ci = stats.t.ppf(.975, len(x) - 1) * sd / np.sqrt(len(x))
        rows.append(dict(profile_id=p, method=m, metric=metric, n=len(x), mean=x.mean(), sd=sd, ci95=ci))
pd.DataFrame(rows).to_csv(os.path.join(out, f"cell_stats{sfx}.csv"), index=False, encoding="utf-8-sig")
# yeniden başlatma kontrolü: hücre ortalamasına göre göreli CPU
df["rel"] = df.cpu_pct_active / df.groupby(cell).cpu_pct_active.transform("mean")
res = []
for m, s in list(df.groupby("method")) + [("hepsi", df)]:
    x, y = s[s.pre_resume].rel, s[~s.pre_resume].rel
    res.append(dict(method=m, n_pre=len(x), n_post=len(y), rel_pre=x.mean(), rel_post=y.mean(),
                    welch_p=stats.ttest_ind(x, y, equal_var=False).pvalue,
                    mannwhitney_p=stats.mannwhitneyu(x, y).pvalue))
pd.DataFrame(res).to_csv(os.path.join(out, f"resume_check{sfx}.csv"), index=False, encoding="utf-8-sig")
# anormal koşular: görülen paket sayısı hücre medyanının %99'undan az
df["seen_rel"] = df.seen_packets / df.groupby(cell).seen_packets.transform("median")
an = df[df.seen_rel < 0.99][["experiment_id", "profile_id", "method", "seen_packets", "dropped_packets",
                             "udp_delivery", "tcp_delivery", "cpu_pct_active", "sys_cpu_percent", "ctx_involuntary"]]
an.to_csv(os.path.join(out, f"anomalies{sfx}.csv"), index=False, encoding="utf-8-sig")
print(pd.DataFrame(res).round(3).to_string(index=False))
print("\nAnormal koşular (görülen paket < %99 medyan):"); print(an.to_string(index=False) if len(an) else "yok")
