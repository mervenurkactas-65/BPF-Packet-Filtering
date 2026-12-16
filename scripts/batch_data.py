"""Bir batch klasörünü doğrulayıp analiz için tek bir tabloya yükler.

plot_results.py ve analyze_stats.py aynı yükleyiciyi kullanır; böylece iki betik
aynı kayıtları, aynı türetilmiş metriklerle görür.
"""
import os
import sys

import numpy as np
import pandas as pd

REQUIRED = ["method", "target_pps", "cpu_percent", "matched_pps",
            "seen_packets", "matched_packets", "socket_packets",
            "dropped_packets", "batch_id", "experiment_id", "run_id"]


def load_batch(batch_dir, expected_n=None, verbose=True):
    log = print if verbose else (lambda *a, **k: None)
    csv_path = os.path.join(batch_dir, "results.csv")
    if not os.path.exists(csv_path):
        sys.exit(f"HATA: {csv_path} yok.")
    df = pd.read_csv(csv_path)
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        sys.exit(f"HATA: CSV'de eksik sütunlar: {missing}")
    if df.empty:
        sys.exit("HATA: CSV boş.")
    if df["experiment_id"].duplicated().any():
        sys.exit("HATA: experiment_id tekrar ediyor; veri bozuk olabilir.")
    if df["batch_id"].astype(str).nunique() != 1:
        sys.exit("HATA: Tek batch klasöründe birden çok batch_id var; veri karışmış.")
    if df["batch_id"].astype(str).iloc[0] != os.path.basename(os.path.normpath(batch_dir)):
        sys.exit("HATA: CSV'deki batch_id klasör adıyla uyuşmuyor.")

    # --- üretici günlüğü ile birleştir (gerçekleşen hız, teslim oranı) ---
    gen_path = os.path.join(batch_dir, "generator_log.csv")
    has_gen = False
    if os.path.exists(gen_path):
        gen = pd.read_csv(gen_path)
        keep = ["experiment_id", "sent_messages", "gen_elapsed_sec", "gen_udp", "gen_tcp",
                "gen_icmp", "sink_udp_datagrams", "sink_tcp_bytes"]
        keep += [c for c in ("profile_id", "groups", "target_selectivity") if c in gen.columns]
        gen = gen[gen["status"] == "ok"][keep]
        df = df.merge(gen, on="experiment_id", how="left")
        has_gen = df["gen_elapsed_sec"].notna().any()
        if has_gen:
            orphan = df["gen_elapsed_sec"].isna()
            if orphan.any():
                log(f"UYARI: {int(orphan.sum())} kayıt üretici günlüğünde 'ok' kanıtı olmadığı için "
                    "analiz dışı bırakıldı (yarım kalmış koşu olabilir).")
                df = df[~orphan].copy()
    else:
        log("NOT: generator_log.csv yok; gerçekleşen hız ve teslim oranı hesaplanamaz.")

    # --- profil kimliği (eski batch'lerde yalnızca hız vardır) ---
    default_pid = "pps" + df["target_pps"].astype(str)
    df["profile_id"] = df["profile_id"].fillna(default_pid) if "profile_id" in df else default_pid
    df["groups"] = df["groups"].fillna("A") if "groups" in df else "A"
    if "target_selectivity" not in df:
        df["target_selectivity"] = np.nan

    # --- tekrar sayısı kontrolü ---
    counts = df.groupby(["profile_id", "method"]).size()
    expected = expected_n or int(counts.max())
    bad = counts[counts != expected]
    log(f"\nKayıt: {len(df)} | Beklenen n (her hücre): {expected}")
    if len(bad):
        log("UYARI: Bazı hücrelerde n beklenenden farklı:")
        log(bad.to_string())

    # --- türetilmiş metrikler ---
    df["cpu_sec"] = df.get("user_cpu_sec", 0) + df.get("system_cpu_sec", 0)
    df["cpu_us_per_seen"] = df["cpu_sec"] / df["seen_packets"].replace(0, np.nan) * 1e6
    df["cpu_us_per_matched"] = df["cpu_sec"] / df["matched_packets"].replace(0, np.nan) * 1e6

    if has_gen:
        # Ölçüm penceresi (capture_duration) trafik süresinden uzundur; hızlar ve
        # CPU, üreticinin bildirdiği AKTİF süreye göre yeniden ifade edilir.
        el = df["gen_elapsed_sec"].replace(0, np.nan)
        df["realised_pps"] = df["sent_messages"] / el
        df["matched_pps_active"] = df["matched_packets"] / el
        df["cpu_pct_active"] = df["cpu_sec"] / el * 100
        df["selectivity_msg"] = df["matched_packets"] / df["sent_messages"].replace(0, np.nan)
        df["udp_delivery"] = df["sink_udp_datagrams"] / df["gen_udp"].replace(0, np.nan)
        df["tcp_delivery"] = df["sink_tcp_bytes"] / (
            df["gen_tcp"] * df["payload_bytes"]).replace(0, np.nan)
        slow = df[df["realised_pps"] < 0.95 * df["target_pps"]]
        if len(slow):
            log(f"UYARI: {len(slow)} koşuda gerçekleşen hız hedefin %95'inin altında:")
            log(slow.groupby(["profile_id", "method"]).size().to_string())
        lossy = df[(df["udp_delivery"] < 0.99) | (df["tcp_delivery"] < 0.99)]
        if len(lossy):
            log(f"UYARI: {len(lossy)} koşuda sink teslim oranı %99'un altında (kayıp olabilir).")
    return df
