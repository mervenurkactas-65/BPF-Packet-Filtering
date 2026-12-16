# BPF ve Kullanıcı Alanı Paket Filtreleme – Performans Karşılaştırması

## Proje Hakkında

Bu proje, çekirdek (kernel) ve kullanıcı alanı (user-space) tabanlı paket filtreleme yöntemlerinin performansını deneysel olarak karşılaştırmak amacıyla geliştirilmiştir.

Çalışmada farklı trafik yoğunlukları, paket boyutları ve filtre seçicilik oranları altında filtreleme yöntemlerinin performansı incelenmektedir.

Projenin temel amacı, paket filtreleme işlemlerinde kullanılan farklı yaklaşımların alıcı süreç CPU kullanımı ve paket işleme performansı üzerindeki etkilerini değerlendirmektir.

## Karşılaştırılan Yöntemler

Projede dört farklı filtreleme yöntemi kullanılmaktadır:

- **bpf_kernel:** Çekirdek seviyesinde cBPF filtreleme ve Python alıcı süreç.
- **user_space:** Python kullanıcı alanı paket filtreleme.
- **c_user:** C dili ile kullanıcı alanında paket filtreleme.
- **c_bpf:** Çekirdek seviyesinde cBPF filtreleme ve C alıcı süreç.

## Kullanılan Teknolojiler

- Python
- C
- Classic Berkeley Packet Filter (cBPF)
- Linux Socket API
- GCC
- Make
- Pandas
- Matplotlib
- Scapy

## Proje Klasör Yapısı

```text
BPF-Packet-Filtering/
│
├── src/
│   ├── filter_bpf.py
│   ├── filter_c.c
│   ├── filter_c.py
│   ├── filter_userspace.py
│   ├── packet_utils.py
│   └── traffic_gen.py
│
├── scripts/
│   ├── accuracy_experiment.py
│   ├── analyze_stats.py
│   ├── batch_data.py
│   ├── cell_stats.py
│   ├── migrate_legacy.py
│   ├── plot_results.py
│   ├── run_experiments.py
│   └── stats_lib.py
│
├── README.md
├── requirements.txt
├── Makefile
├── .gitignore
└── DEGISIKLIK_RAPORU.md
```

## Kurulum

Projeyi çalıştırmak için Python sanal ortamı oluşturulması önerilir.

```bash
python3 -m venv venv
source venv/bin/activate
```

Gerekli Python kütüphanelerini yüklemek için:

```bash
pip install -r requirements.txt
```

## C Filtresini Derleme

C tabanlı filtreleme programını derlemek için GCC ve Make gereklidir.

```bash
make
```

## Deneylerin Çalıştırılması

Deneyler Linux tabanlı bir ortamda, gerekli ağ soketi izinleri sağlanarak çalıştırılmalıdır.

Örnek deney komutu:

```bash
sudo python3 scripts/run_experiments.py \
    --repeats 10 \
    --include-icmp \
    --methods bpf_kernel user_space c_user
```

Dört yöntemi içeren deney matrisi için:

```bash
sudo python3 scripts/run_experiments.py \
    --matrix \
    --methods bpf_kernel user_space c_user c_bpf \
    --repeats 10
```

Not: C tabanlı yöntemler için deneylerden önce `make` komutu çalıştırılmalıdır.

## İstatistiksel Analiz

Deney sonuçlarını incelemek ve grafikler oluşturmak için:

```bash
python3 scripts/plot_results.py
```

İstatistiksel karşılaştırmalar için:

```bash
python3 scripts/analyze_stats.py
```

Bu analizlerde kullanılan yöntemler arasında şunlar bulunmaktadır:

- Welch t-testi
- Mann–Whitney U testi
- Hedges g etki büyüklüğü
- TOST eşdeğerlik testi
- Holm çoklu karşılaştırma düzeltmesi
- Regresyon analizi

## Deney Ortamı

Deneyler Windows işletim sistemi üzerinde WSL2 aracılığıyla çalıştırılan Ubuntu ortamında gerçekleştirilmiştir.

Bu nedenle elde edilen sonuçlar doğrudan Native Linux veya fiziksel ağ arayüzü performansını temsil etmemektedir.

## Ölçüm Kapsamı

Çalışmada CPU kullanımı, alıcı (receiver) sürecinin CPU süresi üzerinden değerlendirilmektedir.

Bu ölçüm toplam sistem CPU kullanımını veya çekirdek seviyesindeki filtreleme maliyetinin tamamını doğrudan ifade etmez.

## Çalışmanın Kapsamı

Deneysel karşılaştırmalarda aşağıdaki değişkenler ele alınmaktadır:

- Trafik yoğunluğu
- Paket boyutu
- Filtre seçicilik oranı
- Filtreleme yöntemi
- Alıcı süreç CPU kullanımı

## Sorumluluk ve Kullanım

Bu proje akademik araştırma ve eğitim amacıyla geliştirilmiştir. Deneylerin yalnızca yetkili ve kontrollü laboratuvar ortamlarında gerçekleştirilmesi önerilir.