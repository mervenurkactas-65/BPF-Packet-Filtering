> **Hafif teslim paketi.** Bu pakette birim testleri (tests/) ve makale uretim dosyalari yoktur; yalnizca kaynak kod, betikler, makale, analiz ciktilari ve rapor vardir. Ham veri captures/ altina YERLESTIR.txt'teki listeye gore konur.

# Klasik BPF ve Kullanıcı Alanı Paket Filtreleme — Performans Karşılaştırması

## Kurulum
```
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
```

## Testler (root gerekmez)
```
python3 -m pytest -q
```
Testler cBPF programını küçük bir yorumlayıcıyla Python süzgecine karşı sınar;
canlı soket veya root gerekmez.

## C filtresini derleme
```
make          # bin/filter_c ve bin/build_info.json üretir (gcc gerekir)
```

## Deney (Linux + root, yalnızca yetkili ve izole laboratuvarda)
```
sudo python3 scripts/run_experiments.py --repeats 10 --include-icmp \
     --methods bpf_kernel user_space c_user
python3 scripts/plot_results.py            # son TAMAMLANMIŞ batch'i analiz eder
python3 scripts/plot_results.py --batch-dir captures/batches/<batch_id>
```

## Veri düzeni (izlenebilirlik)
Her deney `captures/batches/<batch_id>/` klasörüne yazılır:

| Dosya | İçerik |
|---|---|
| `results.csv` | Ham ölçümler (append-only, benzersiz `experiment_id`) |
| `generator_log.csv` | Üretici ve sink sayaçları (`experiment_id` ile birleştirilir) |
| `environment.json`, `config.json` | Ortam ve komut satırı ayarları, rastgele tohum |
| `run_summary.json` | Beklenen / tamamlanan / başarısız koşular |
| `manifest.json` | Dosyaların SHA-256 özetleri |
| `summary.csv`, `plots/` | `plot_results.py` çıktıları |

Farklı batch'lerin kayıtları asla aynı dosyada karışmaz. `plot_results.py`
`batch_id` ile klasör adı uyuşmuyorsa durur.

## Ölçüm penceresi
Yakalama programı ölçümü başlatınca `READY` basar; çalıştırıcı trafiği ancak
ondan sonra başlatır. `--capture-duration`, `--traffic-duration`'dan en az 1 s
büyük olmalıdır. Hızlar ve CPU, üreticinin bildirdiği aktif süreye göre de
hesaplanır (`*_active` sütunları).

## Deney matrisi (geri bildirim Öncelik 2)
Yöntemler: `bpf_kernel`, `user_space`, `c_user`, `c_bpf` (c_* için önce `make`).

```
# 1) Planı kontrol et (root gerekmez): 12 profil, ölçüm sayısı, tahmini süre
python3 scripts/run_experiments.py --matrix --methods bpf_kernel user_space c_user c_bpf --repeats 10 --list-profiles

# 2) Pilot: 20.000 mesaj/s gerçekten üretilebiliyor mu?
sudo ./venv/bin/python scripts/run_experiments.py --matrix --only pps20000_b64_sel50 \
     --methods bpf_kernel user_space c_user c_bpf --repeats 2 --traffic-duration 3 --capture-duration 5 --no-warmup

# 3) Tam matris (480 ölçüm, ~2 saat; bilgisayar uyumasın, prize takılı olsun)
sudo ./venv/bin/python scripts/run_experiments.py --matrix --methods bpf_kernel user_space c_user c_bpf --repeats 10
```
Pilot sonrası `plot_results.py` çıktısında `realised_pps_mean` hedefin %95'inin
altındaysa üretici hıza yetişmiyor demektir; matrise geçmeyin.

## İstatistik analizi
```
python3 scripts/plot_results.py       # betimsel özet ve grafikler
python3 scripts/analyze_stats.py      # Welch, Mann-Whitney, Hedges g, TOST, Holm, regresyon
```
Çıktılar `captures/batches/<batch_id>/stats/` altına yazılır (`stats_report.md` dahil).

## Kesintiye uğrayan deneyi sürdürme
`run_summary.json` yoksa batch yarım kalmıştır. Kaldığı yerden devam:
```
sudo ./venv/bin/python scripts/run_experiments.py --resume captures/batches/<batch_id>
```

## Eski veriyi taşıma
```
python3 scripts/migrate_legacy.py --batch-id <batch_id>
```

## Kapsam notu
CPU değerleri yalnızca alıcı (yakalama) sürecine aittir; toplam sistem
tasarrufu olarak yorumlanmamalıdır.

## Etiketli doğruluk deneyi (Adım 7)

```
make
sudo venv/bin/python3 scripts/accuracy_experiment.py      # gerçek çekirdek cBPF için root gerekir
python3 scripts/accuracy_experiment.py --no-kernel        # root olmadan (yorumlayıcı + Python + C)
```
Çıktı: `captures/accuracy/<zaman>/` (metrics.csv, per_category.csv, disagreements.csv, frames.csv,
reference_frames.pcap, accuracy_report.md, environment.json). Etiketler şartnameden elle türetilir.
