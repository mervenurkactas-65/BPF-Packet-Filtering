"""Çıkarımsal istatistik analizi (hakem geri bildirimi, Öncelik 3).

Girdi: tamamlanmış bir batch klasörü. Çıktı: <batch>/stats/ altında CSV, grafik ve rapor.

Tasarım notu: koşu sırası rastgeledir ve her koşu bağımsız bir yakalamadır; bu yüzden
karşılaştırmalar BAĞIMSIZ örneklemlidir (eşleştirme yapılmaz).

  H1  Aynı trafik profilinde yöntemler arasında CPU farkı:
      Welch t-testi + Mann-Whitney, Hedges g (GA ile), ortalama fark GA'sı,
      yüzde azalma (bootstrap GA). 4 planlı karşılaştırma x profil; Holm düzeltmesi.
  H2  Eşleşen paket sayısında eşdeğerlik: TOST, göreli marj (varsayılan ±%1), Holm.
  +   2x2 etkileşim (filtre yeri x dil), regresyon (eğim/kesişim GA, R², artık grafikleri).
"""
import argparse
import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from batch_data import load_batch  # noqa: E402
from plot_results import LABELS, latest_complete_batch  # noqa: E402
from stats_lib import (hedges_g, holm, linreg, mann_whitney, pooled_reduction_ci,  # noqa: E402
                       ratio_of_ratios_ci, reduction_ci, tost_welch, welch)

# (işlem gören yöntem, referans yöntem, açıklama): azalma = 1 - ort(a)/ort(b)
CONTRASTS = [
    ("bpf_kernel", "user_space", "Çekirdek BPF etkisi (Python alıcı)"),
    ("c_bpf", "c_user", "Çekirdek BPF etkisi (C alıcı)"),
    ("c_user", "user_space", "Dil etkisi, kullanıcı alanı (C / Python)"),
    ("c_bpf", "bpf_kernel", "Dil etkisi, çekirdek BPF (C / Python)"),
]


def profile_order(df):
    cols = ["target_pps", "payload_bytes", "target_selectivity"]
    p = df.drop_duplicates("profile_id")[["profile_id", "groups"] + cols]
    return p.sort_values(cols).reset_index(drop=True)


def values(df, pid, method, col):
    return df[(df.profile_id == pid) & (df.method == method)][col].to_numpy(dtype=float)


def contrast_table(df, metric, n_boot, seed):
    rows = []
    k = 0
    for _, pr in profile_order(df).iterrows():
        for a_m, b_m, label in CONTRASTS:
            a, b = values(df, pr.profile_id, a_m, metric), values(df, pr.profile_id, b_m, metric)
            if len(a) < 2 or len(b) < 2:
                continue
            k += 1
            w = welch(a, b)
            g, g_lo, g_hi = hedges_g(a, b)
            red, r_lo, r_hi = reduction_ci(a, b, n_boot=n_boot, seed=seed + k)
            rows.append(dict(
                profile_id=pr.profile_id, groups=pr.groups, contrast=f"{a_m} / {b_m}",
                description=label, metric=metric, n_a=w["n_a"], n_b=w["n_b"],
                mean_a=w["mean_a"], mean_b=w["mean_b"], diff=w["diff"],
                diff_ci_lo=w["ci_lo"], diff_ci_hi=w["ci_hi"], welch_t=w["t"], welch_df=w["df"],
                welch_p=w["p"], mannwhitney_p=mann_whitney(a, b),
                hedges_g=g, g_ci_lo=g_lo, g_ci_hi=g_hi,
                reduction_pct=red, reduction_ci_lo=r_lo, reduction_ci_hi=r_hi))
    t = pd.DataFrame(rows)
    if not t.empty:
        t["welch_p_holm"] = holm(t["welch_p"])
        t["mannwhitney_p_holm"] = holm(t["mannwhitney_p"])
        t["significant_holm"] = t["welch_p_holm"] < 0.05
    return t


def interaction_table(df, metric, n_boot, seed):
    rows = []
    for i, (_, pr) in enumerate(profile_order(df).iterrows()):
        v = {m: values(df, pr.profile_id, m, metric)
             for m in ("user_space", "c_user", "bpf_kernel", "c_bpf")}
        if any(len(x) < 2 for x in v.values()):
            continue
        r_user = v["user_space"].mean() / v["c_user"].mean()
        r_kernel = v["bpf_kernel"].mean() / v["c_bpf"].mean()
        pt, lo, hi = ratio_of_ratios_ci(v["user_space"], v["c_user"], v["bpf_kernel"], v["c_bpf"],
                                        n_boot=n_boot, seed=seed + 1000 + i)
        rows.append(dict(profile_id=pr.profile_id, groups=pr.groups,
                         lang_ratio_userspace=r_user, lang_ratio_kernel=r_kernel,
                         interaction_ratio=pt, ci_lo=lo, ci_hi=hi,
                         ci_includes_1=bool(lo <= 1 <= hi)))
    return pd.DataFrame(rows)


def tost_table(df, margin_pct, ref="user_space", col="matched_packets"):
    rows = []
    for _, pr in profile_order(df).iterrows():
        r = values(df, pr.profile_id, ref, col)
        for m in ("bpf_kernel", "c_user", "c_bpf"):
            x = values(df, pr.profile_id, m, col)
            if len(r) < 2 or len(x) < 2 or r.mean() == 0:
                continue
            row = dict(profile_id=pr.profile_id, groups=pr.groups, method=m, reference=ref,
                       n=len(x), mean=x.mean(), ref_mean=r.mean(),
                       rel_diff_pct=(x.mean() - r.mean()) / r.mean() * 100,
                       cv_pct=x.std(ddof=1) / x.mean() * 100 if x.mean() else np.nan)
            for mp in sorted({0.5, margin_pct, 2.0}):
                p, _ = tost_welch(x, r, margin_abs=mp / 100 * r.mean())
                row[f"tost_p_margin_{mp:g}pct"] = p
            row["tost_p_main"] = row[f"tost_p_margin_{margin_pct:g}pct"]
            rows.append(row)
    t = pd.DataFrame(rows)
    if not t.empty:
        t["tost_p_main_holm"] = holm(t["tost_p_main"])
        t["equivalent_holm"] = t["tost_p_main_holm"] < 0.05
    return t


def regression_table(df, group, xcol, ycol, outdir, tag):
    sub = df[df["groups"].str.split("|").apply(lambda g: group in g)]
    methods = [m for m in LABELS if m in set(sub.method)]
    rows, fits = [], {}
    for m in methods:
        g = sub[sub.method == m]
        fit = linreg(g[xcol], g[ycol])
        if fit is None:
            continue
        fits[m] = fit
        rows.append(dict(group=group, method=m, x=xcol, y=ycol, n=fit["n"], slope=fit["slope"],
                         slope_ci_lo=fit["slope_lo"], slope_ci_hi=fit["slope_hi"],
                         intercept=fit["intercept"], intercept_ci_lo=fit["intercept_lo"],
                         intercept_ci_hi=fit["intercept_hi"], r2=fit["r2"], p=fit["p"]))
    if fits:
        fig, axes = plt.subplots(1, len(fits), figsize=(4.2 * len(fits), 3.8), squeeze=False)
        for ax, (m, fit) in zip(axes[0], fits.items()):
            ax.scatter(fit["fitted"], fit["resid"], s=12, alpha=0.6)
            ax.axhline(0, color="k", lw=0.8)
            ax.set_title(f"{LABELS[m]}\nR²={fit['r2']:.3f}", fontsize=9)
            ax.set_xlabel("Tahmin (CPU %)")
            ax.set_ylabel("Artık")
            ax.grid(alpha=0.3, linestyle="--")
        fig.suptitle(f"Artık grafikleri — grup {group}, x = {xcol}", fontsize=10)
        fig.tight_layout()
        fig.savefig(os.path.join(outdir, f"residuals_{tag}.png"), dpi=200)
        plt.close(fig)
    return pd.DataFrame(rows)


def forest_plot(t, outdir):
    if t.empty:
        return
    profiles = list(dict.fromkeys(t.profile_id))
    fig, ax = plt.subplots(figsize=(9, 0.55 * len(profiles) * len(CONTRASTS) / 2 + 2))
    colors = ["#1b6ca8", "#d1495b", "#2a9d8f", "#e9a23b"]
    for k, (a_m, b_m, label) in enumerate(CONTRASTS):
        s = t[t.contrast == f"{a_m} / {b_m}"].set_index("profile_id").reindex(profiles)
        y = np.arange(len(profiles)) + (k - 1.5) * 0.18
        ax.errorbar(s.reduction_pct, y,
                    xerr=[s.reduction_pct - s.reduction_ci_lo, s.reduction_ci_hi - s.reduction_pct],
                    fmt="o", ms=4, capsize=2, color=colors[k], label=label)
    ax.axvline(0, color="k", lw=0.8)
    ax.set_yticks(np.arange(len(profiles)))
    ax.set_yticklabels(profiles, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("CPU azalması (%), ort. ve %95 bootstrap GA")
    ax.grid(axis="x", alpha=0.3, linestyle="--")
    ax.legend(fontsize=7, loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "forest_cpu_reduction.png"), dpi=200)
    plt.close(fig)


def md_table(df, cols, fmt):
    if df.empty:
        return "_(veri yok)_\n"
    head = "| " + " | ".join(cols) + " |\n|" + "---|" * len(cols) + "\n"
    body = ""
    for _, r in df.iterrows():
        body += "| " + " | ".join(fmt.get(c, str)(r[c]) if c in fmt else str(r[c]) for c in cols) + " |\n"
    return head + body


def main(argv=None):
    ap = argparse.ArgumentParser(description="Çıkarımsal istatistik analizi")
    ap.add_argument("--batch-dir", default=None)
    ap.add_argument("--metric", default=None,
                    help="Birincil CPU metriği (varsayılan: cpu_pct_active, yoksa cpu_percent)")
    ap.add_argument("--margin-pct", type=float, default=1.0, help="TOST göreli marjı (%%)")
    ap.add_argument("--n-boot", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=20261213)
    ap.add_argument("--expected-n", type=int, default=None)
    ap.add_argument("--exclude-experiment", nargs="*", default=[],
                    help="Duyarlılık analizi: bu experiment_id koşuları dışlanır (çıktı stats_excl/ altına yazılır)")
    args = ap.parse_args(argv)

    batch_dir = args.batch_dir or latest_complete_batch()
    if not batch_dir:
        sys.exit("HATA: Tamamlanmış batch bulunamadı; --batch-dir verin.")
    outdir = os.path.join(batch_dir, "stats_excl" if args.exclude_experiment else "stats")
    os.makedirs(outdir, exist_ok=True)
    print(f"Batch: {batch_dir}")
    df = load_batch(batch_dir, expected_n=args.expected_n)
    if args.exclude_experiment:
        n0 = len(df)
        df = df[~df["experiment_id"].isin(args.exclude_experiment)].copy()
        print(f"DUYARLILIK ANALİZİ: {n0 - len(df)} koşu dışlandı: {args.exclude_experiment}")
        with open(os.path.join(outdir, "excluded.txt"), "w") as fh:
            fh.write("\n".join(args.exclude_experiment) + "\n")

    metric = args.metric or ("cpu_pct_active" if "cpu_pct_active" in df.columns else "cpu_percent")
    print(f"\nBirincil metrik: {metric}")
    seed = args.seed

    # ---------------- H1: CPU karşılaştırmaları ----------------
    t1 = contrast_table(df, metric, args.n_boot, seed)
    t1.to_csv(os.path.join(outdir, f"contrasts_{metric}.csv"), index=False, encoding="utf-8-sig")
    secondary = []
    if "sys_cpu_percent" in df.columns and df["sys_cpu_percent"].notna().any():
        t_sys = contrast_table(df, "sys_cpu_percent", args.n_boot, seed + 50000)
        t_sys.to_csv(os.path.join(outdir, "contrasts_sys_cpu_percent.csv"), index=False,
                     encoding="utf-8-sig")
        secondary.append(t_sys)

    print("\nH1 — CPU AZALMASI (bağımsız örneklem; Holm düzeltmeli):")
    show = t1[["profile_id", "contrast", "reduction_pct", "reduction_ci_lo", "reduction_ci_hi",
               "hedges_g", "welch_p_holm", "mannwhitney_p_holm"]].copy()
    print(show.round(4).to_string(index=False))
    if not t1.empty:
        print(f"\nHolm sonrası anlamlı: {int(t1.significant_holm.sum())}/{len(t1)} karşılaştırma")

    # Grup A profil ortalaması (eski %42,2 / %44,4 ayrımının karşılığı)
    pooled_rows = []
    ga = df[df["groups"].str.split("|").apply(lambda g: "A" in g)]
    for k, (a_m, b_m, label) in enumerate(CONTRASTS):
        pairs = [(values(ga, p, a_m, metric), values(ga, p, b_m, metric))
                 for p in ga.profile_id.unique()]
        pt, lo, hi = pooled_reduction_ci(pairs, n_boot=args.n_boot, seed=seed + 7000 + k)
        pooled_rows.append(dict(contrast=f"{a_m} / {b_m}", description=label,
                                profiles=len(pairs), mean_reduction_pct=pt, ci_lo=lo, ci_hi=hi))
    pooled = pd.DataFrame(pooled_rows)
    pooled.to_csv(os.path.join(outdir, "pooled_reduction_groupA.csv"), index=False,
                  encoding="utf-8-sig")
    print("\nGRUP A (hız profilleri) — profil ortalamalı CPU azalması [grup ortalamaları oranı]:")
    print(pooled.round(2).to_string(index=False))

    inter = interaction_table(df, metric, args.n_boot, seed)
    inter.to_csv(os.path.join(outdir, "interaction_2x2.csv"), index=False, encoding="utf-8-sig")
    if not inter.empty:
        print(f"\n2x2 ETKİLEŞİM (1 = etkileşim yok): GA'sı 1'i kapsayan profil: "
              f"{int(inter.ci_includes_1.sum())}/{len(inter)}")

    # ---------------- H2: eşdeğerlik ----------------
    t2 = tost_table(df, args.margin_pct)
    t2.to_csv(os.path.join(outdir, "tost_matched_packets.csv"), index=False, encoding="utf-8-sig")
    if not t2.empty:
        print(f"\nH2 — EŞLEŞEN PAKET EŞDEĞERLİĞİ (TOST, ±%{args.margin_pct:g}, Holm): "
              f"{int(t2.equivalent_holm.sum())}/{len(t2)} eşdeğer; "
              f"en büyük |göreli fark|: %{t2.rel_diff_pct.abs().max():.3f}; "
              f"en büyük CV: %{t2.cv_pct.max():.3f}")

    # ---------------- Regresyon ----------------
    xa = "matched_pps_active" if "matched_pps_active" in df.columns else "matched_pps"
    reg = [regression_table(df, "A", xa, metric, outdir, "A"),
           regression_table(df, "C", "target_selectivity", metric, outdir, "C")]
    reg = pd.concat([r for r in reg if not r.empty], ignore_index=True) if any(
        not r.empty for r in reg) else pd.DataFrame()
    reg.to_csv(os.path.join(outdir, "regression.csv"), index=False, encoding="utf-8-sig")
    if not reg.empty:
        print("\nREGRESYON (eğim ve kesişim %95 GA, R²):")
        print(reg[["group", "method", "x", "n", "slope", "slope_ci_lo", "slope_ci_hi",
                   "intercept", "r2"]].round(5).to_string(index=False))

    forest_plot(t1, outdir)

    # ---------------- rapor ----------------
    resume_note = ""
    rl = os.path.join(batch_dir, "resume_log.json")
    if os.path.exists(rl):
        with open(rl, encoding="utf-8") as f:
            h = json.load(f)
        resume_note = (f"\n> **Not:** Bu batch {len(h)} kez yeniden başlatıldı "
                       f"(`resume_log.json`; kesintiden önce tamamlanan koşular: "
                       f"{', '.join(str(x['already_completed']) for x in h)}). "
                       "Yeniden başlatma sonrası ortam koşulları (soğuk başlangıç, arka plan yükü) "
                       "değişmiş olabilir.\n")
    cv = f"%{t2.cv_pct.max():.3f}" if not t2.empty else "n/a"
    rep = f"""# İstatistik raporu — {os.path.basename(batch_dir)}
{resume_note}
**Birincil metrik:** `{metric}` (alıcı süreç CPU süresi / üreticinin bildirdiği aktif trafik süresi).
Hücre başına n: {df.groupby(['profile_id', 'method']).size().min()}–{df.groupby(['profile_id', 'method']).size().max()}.

## Yöntemler
- **Tasarım:** Koşu sırası global olarak rastgele; her koşu bağımsız. Bu yüzden eşleştirilmiş test kullanılmadı.
- **H1 (CPU):** Her profilde 4 planlı karşılaştırma. Welch t-testi (eşit varyans varsayımsız), Mann-Whitney U (dağılım varsayımsız), Hedges g (%95 GA), ortalama fark GA'sı ve yüzde azalma = (1 − ort_a/ort_b) × 100 için %95 bootstrap GA ({args.n_boot} yeniden örnekleme, tohum {seed}).
- **İşaret kuralı:** Karşılaştırma "a / b" biçimindedir. Yüzde azalma = (1 − ort_a/ort_b) × 100 (pozitif = a daha az CPU kullanır); Hedges g ve ortalama fark a − b'dir (negatif = a daha az CPU kullanır).
- **Çoklu karşılaştırma:** Birincil metrik için tüm (profil × karşılaştırma) p-değerleri tek ailede **Holm** düzeltmesine tabi.
- **H2 (eşdeğerlik):** Eşleşen paket sayısında TOST (Welch df). Marj: referans (user_space) ortalamasının **±%{args.margin_pct:g}**'i. Gerekçe: marj, ölçüm penceresi sınırlarından ve protokol el sıkışma paketlerinden kaynaklanan beklenen sapmanın üzerinde, pratikte "aynı yakalama oranı" sayılabilecek bir eşiktir; gözlenen en büyük koşular arası değişim katsayısı {cv}. Marjın seçimi araştırmacı kararıdır; duyarlılık için ±%0,5 ve ±%2 sonuçları `tost_matched_packets.csv` içindedir.
- **Etkileşim (2×2):** Dil etkisinin (Python/C) filtre yerine (çekirdek/kullanıcı alanı) bağlı olup olmadığı: oran-oranı ve bootstrap GA (1 = etkileşim yok).
- **Regresyon:** Grup A'da CPU ~ eşleşen paket/s; grup C'de CPU ~ seçicilik. Eğim/kesişim %95 GA, R² ve artık grafikleri.

## Önemli yorum notları
- Sonuçlar **alıcı süreç CPU'su** içindir; toplam sistem tasarrufu olarak sunulmamalıdır. Sistem geneli CPU için `contrasts_sys_cpu_percent.csv` (gürültüye duyarlı) ayrıca verilmiştir.
- Ölçümler tek ortamda (WSL2, loopback) alınmıştır; native Linux ve gerçek ağ arayüzü ile genellenemez.
- Yüzde azalma, grup ortalamaları oranıdır; önceki "tekrar bazlı eşleştirilmiş" hesaptan (%42,2) farklıdır, ilkeli olan budur.

## Grup A: profil ortalamalı CPU azalması
{md_table(pooled, ['description', 'profiles', 'mean_reduction_pct', 'ci_lo', 'ci_hi'],
          {'mean_reduction_pct': lambda v: f'{v:.1f}', 'ci_lo': lambda v: f'{v:.1f}',
           'ci_hi': lambda v: f'{v:.1f}'})}
## H1 özeti (Holm sonrası anlamlı: {int(t1.significant_holm.sum()) if not t1.empty else 0}/{len(t1)})
{md_table(t1, ['profile_id', 'description', 'reduction_pct', 'reduction_ci_lo', 'reduction_ci_hi', 'hedges_g', 'welch_p_holm'],
          {'reduction_pct': lambda v: f'{v:.1f}', 'reduction_ci_lo': lambda v: f'{v:.1f}',
           'reduction_ci_hi': lambda v: f'{v:.1f}', 'hedges_g': lambda v: f'{v:.2f}',
           'welch_p_holm': lambda v: f'{v:.4f}'})}
"""
    with open(os.path.join(outdir, "stats_report.md"), "w", encoding="utf-8") as f:
        f.write(rep)
    print(f"\nÇıktılar: {outdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
