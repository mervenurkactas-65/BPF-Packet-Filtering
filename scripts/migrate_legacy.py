"""Eski düzeni (captures/results.csv, tek dosya) batch klasörlerine taşır.

Orijinal dosyaya DOKUNMAZ; yalnızca kopya üretir. Mevcut bir batch klasöründeki
results.csv'nin üzerine ASLA yazmaz. Eksik eşlik dosyalarını (environment.json,
config.json, generator_log.csv, run_summary.json) uydurmaz, yalnızca raporlar.

Kullanım:
  python3 scripts/migrate_legacy.py                       # tüm batch'ler
  python3 scripts/migrate_legacy.py --batch-id 20261207_134751_ccfb
"""
import argparse
import json
import os
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from packet_utils import CSV_COLUMNS, LEGACY_COLUMNS  # noqa: E402
from run_experiments import write_manifest  # noqa: E402

COMPANIONS = ["environment.json", "config.json", "generator_log.csv", "run_summary.json"]


def migrate(captures, batch_id=None):
    src = os.path.join(captures, "results.csv")
    if not os.path.exists(src):
        raise SystemExit(f"HATA: {src} yok.")
    df = pd.read_csv(src, dtype={"batch_id": str})
    missing = [c for c in LEGACY_COLUMNS if c not in df.columns]
    if missing:
        raise SystemExit(f"HATA: CSV'de eksik sütunlar: {missing}")
    if df["experiment_id"].duplicated().any():
        raise SystemExit("HATA: experiment_id tekrar ediyor; veri bozuk olabilir.")

    ids = [batch_id] if batch_id else sorted(df["batch_id"].unique())
    report = []
    for bid in ids:
        part = df[df["batch_id"] == bid]
        if part.empty:
            report.append((bid, "KAYIT YOK", 0, []))
            continue
        bdir = os.path.join(captures, "batches", bid)
        os.makedirs(bdir, exist_ok=True)
        dst = os.path.join(bdir, "results.csv")
        if os.path.exists(dst):
            report.append((bid, "ATLANDI (results.csv zaten var)", len(part), []))
            continue
        part.reindex(columns=CSV_COLUMNS).to_csv(dst, index=False)  # yeni sütunlar boş kalır
        with open(os.path.join(bdir, "migration_note.json"), "w", encoding="utf-8") as f:
            json.dump({"source": os.path.abspath(src), "rows": int(len(part)),
                       "note": "Eski tek-dosya düzeninden süzülerek kopyalandı."}, f, indent=2)
        absent = [c for c in COMPANIONS if not os.path.exists(os.path.join(bdir, c))]
        write_manifest(bdir)
        report.append((bid, "TAŞINDI", len(part), absent))
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default=os.path.join(ROOT, "captures"))
    ap.add_argument("--batch-id", default=None)
    args = ap.parse_args()
    for bid, status, n, absent in migrate(args.captures, args.batch_id):
        print(f"{bid}: {status} | satır: {n}")
        if absent:
            print(f"   eksik eşlik dosyaları: {', '.join(absent)}")


if __name__ == "__main__":
    main()
