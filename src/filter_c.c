/*
 * C kullanıcı alanı paket filtresi (Python user-space ile AYNI yaklaşım).
 *
 * Aynı olanlar: AF_PACKET/SOCK_RAW/ETH_P_ALL soketi, 4 MiB SO_RCVBUF isteği,
 * 50 ms'lik zaman aşımı, paket yönü (pkttype) kapsamı, ayrıştırma kuralları ve
 * filtre koşulu (packet_utils.parse_ipv4_packet / matches_filter'ın aynısı),
 * eşleşen pakette yapılan iş (protokol, bayt, TCP bayrağı, hedef port, kaynak/
 * hedef IP sayaçları) ve ölçüm penceresi (READY ile başlar).
 *
 * --recv-mode poll   : poll(50 ms) + recvfrom  (CPython'un zaman aşımlı soketiyle
 *                      aynı sistem çağrısı deseni; varsayılan, adil karşılaştırma)
 * --recv-mode timeout: SO_RCVTIMEO + recvfrom  (tek sistem çağrısı; duyarlılık analizi)
 *
 * Çıktı: insan okur satırlar + tek bir "RESULT {json}" satırı (CSV'yi Python
 * sarmalayıcısı yazar; şema tek kaynaktan gelir).
 *
 * --bpf-hex <hex>: aynı cBPF programını (Python'un kurduğu) SO_ATTACH_FILTER ile
 * ekler; çekirdek süzer, C yalnızca eşleşenleri alır ("c_bpf" yöntemi). Böylece
 * "filtrenin yeri" ile "dil" etkisi ayrışır.
 *
 * --classify: stdin'den satır başına bir hex çerçeve okur, her biri için 1/0 basar
 * (soket açmaz; doğruluk testleri içindir).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17

enum { P_ALL = 0, P_UDP, P_TCP, P_ICMP };
enum { M_DST = 0, M_SRC, M_BOTH };
enum { S_OUTGOING = 0, S_INCOMING, S_BOTH };

typedef struct {
    int protocol;
    int port;
    int port_mode;
    int include_icmp;
    int scope;
} config_t;

typedef struct {
    uint8_t proto;
    int is_fragment;
    int has_ports;
    uint16_t src_port, dst_port;
    uint8_t tcp_flags;
    uint32_t src_ip, dst_ip;
} parsed_t;

/* ---------- ayrıştırma: packet_utils.parse_ipv4_packet ile birebir ---------- */
static int parse_ipv4(const uint8_t *f, size_t len, parsed_t *p)
{
    memset(p, 0, sizeof(*p));
    if (len < 34) return 0;
    if ((uint16_t)((f[12] << 8) | f[13]) != 0x0800) return 0;
    uint8_t vihl = f[14];
    unsigned version = vihl >> 4;
    unsigned ihl = (vihl & 0x0F) * 4u;
    if (version != 4 || ihl < 20 || len < 14u + ihl) return 0;
    unsigned frag = ((f[20] << 8) | f[21]) & 0x1FFF;
    p->proto = f[23];
    memcpy(&p->src_ip, f + 26, 4);
    memcpy(&p->dst_ip, f + 30, 4);
    p->is_fragment = frag != 0;
    if (p->is_fragment) return 1;
    size_t l4 = 14u + ihl;
    if (p->proto == PROTO_UDP) {
        if (len < l4 + 8) return 0;
        p->has_ports = 1;
        p->src_port = (uint16_t)((f[l4] << 8) | f[l4 + 1]);
        p->dst_port = (uint16_t)((f[l4 + 2] << 8) | f[l4 + 3]);
    } else if (p->proto == PROTO_TCP) {
        if (len < l4 + 20) return 0;
        p->has_ports = 1;
        p->src_port = (uint16_t)((f[l4] << 8) | f[l4 + 1]);
        p->dst_port = (uint16_t)((f[l4 + 2] << 8) | f[l4 + 3]);
        p->tcp_flags = f[l4 + 13];
    } else if (p->proto == PROTO_ICMP) {
        if (len < l4 + 4) return 0;
    }
    return 1;
}

/* ---------- filtre koşulu: packet_utils.matches_filter ile birebir ---------- */
static int matches(int valid, const parsed_t *p, const config_t *c)
{
    if (!valid || p->is_fragment) return 0;
    uint8_t proto = p->proto;
    if (c->protocol == P_UDP && proto != PROTO_UDP) return 0;
    if (c->protocol == P_TCP && proto != PROTO_TCP) return 0;
    if (c->protocol == P_ICMP && proto != PROTO_ICMP) return 0;
    if (c->protocol == P_ALL && proto != PROTO_ICMP && proto != PROTO_TCP && proto != PROTO_UDP)
        return 0;
    if (proto == PROTO_ICMP)
        return c->protocol == P_ICMP || c->port == 0 || c->include_icmp;
    if (c->port <= 0) return 1;
    if (c->port_mode == M_DST) return p->has_ports && p->dst_port == c->port;
    if (c->port_mode == M_SRC) return p->has_ports && p->src_port == c->port;
    return p->has_ports && (p->src_port == c->port || p->dst_port == c->port);
}

/* ---------- eşleşen pakette yapılan iş: TrafficAnalyzer.record ---------- */
#define IP_SLOTS 4096
typedef struct { uint32_t ip; uint64_t count; int used; } ip_slot_t;

typedef struct {
    uint64_t proto_tcp, proto_udp, proto_icmp, proto_other, total_bytes;
    uint64_t flags[6];
    uint64_t *dst_ports;
    ip_slot_t *src_ips, *dst_ips;
} analyzer_t;

static void ip_count(ip_slot_t *t, uint32_t ip)
{
    uint32_t h = (ip * 2654435761u) % IP_SLOTS;
    for (int i = 0; i < IP_SLOTS; i++) {
        ip_slot_t *s = &t[(h + i) % IP_SLOTS];
        if (!s->used) { s->used = 1; s->ip = ip; s->count = 1; return; }
        if (s->ip == ip) { s->count++; return; }
    }
}

static void analyzer_record(analyzer_t *a, const parsed_t *p, size_t frame_len)
{
    a->total_bytes += frame_len;
    if (p->proto == PROTO_TCP) a->proto_tcp++;
    else if (p->proto == PROTO_UDP) a->proto_udp++;
    else if (p->proto == PROTO_ICMP) a->proto_icmp++;
    else a->proto_other++;
    ip_count(a->src_ips, p->src_ip);
    ip_count(a->dst_ips, p->dst_ip);
    if (p->has_ports) a->dst_ports[p->dst_port]++;
    if (p->proto == PROTO_TCP)
        for (int i = 0; i < 6; i++)
            if (p->tcp_flags & (1u << i)) a->flags[i]++;
}

/* ---------- ölçüm: Python ResourceMeter ile aynı tanımlar ---------- */
typedef struct {
    double wall, user, sys, sys_busy, sys_total, sys_softirq;
    long nvcsw, nivcsw;
} sample_t;

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static sample_t take_sample(void)
{
    sample_t s;
    memset(&s, 0, sizeof(s));
    s.wall = now_sec();
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    s.user = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec * 1e-6;
    s.sys = ru.ru_stime.tv_sec + ru.ru_stime.tv_usec * 1e-6;
    s.nvcsw = ru.ru_nvcsw;
    s.nivcsw = ru.ru_nivcsw;
    FILE *f = fopen("/proc/stat", "r");
    if (f) {
        double u = 0, n = 0, sy = 0, idle = 0, iow = 0, irq = 0, sirq = 0, steal = 0;
        if (fscanf(f, "cpu %lf %lf %lf %lf %lf %lf %lf %lf", &u, &n, &sy, &idle, &iow, &irq,
                   &sirq, &steal) >= 4) {
            double hz = (double)sysconf(_SC_CLK_TCK);
            double busy = u + n + sy + irq + sirq;
            s.sys_busy = busy / hz;
            s.sys_total = (busy + idle + iow + steal) / hz;
            s.sys_softirq = sirq / hz;
        }
        fclose(f);
    }
    return s;
}

/* ---------- yardımcılar ---------- */
static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int classify_mode(const config_t *c)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    static uint8_t frame[70000];
    while ((n = getline(&line, &cap, stdin)) > 0) {
        size_t len = 0;
        for (ssize_t i = 0; i + 1 < n && len < sizeof(frame); i += 2) {
            int hi = hexval(line[i]), lo = hexval(line[i + 1]);
            if (hi < 0 || lo < 0) break;
            frame[len++] = (uint8_t)(hi * 16 + lo);
        }
        parsed_t p;
        int valid = parse_ipv4(frame, len, &p);
        puts(matches(valid, &p, c) ? "1" : "0");
    }
    free(line);
    return 0;
}

static int scope_allows(int pkttype, int scope)
{
    if (scope == S_OUTGOING) return pkttype == PACKET_OUTGOING;
    if (scope == S_INCOMING) return pkttype != PACKET_OUTGOING;
    return 1;
}

int main(int argc, char **argv)
{
    config_t cfg = {P_ALL, 0, M_DST, 0, -1};
    const char *iface = "lo";
    const char *scope_arg = "auto";
    const char *recv_mode = "poll";
    double duration = 10.0;
    int classify = 0;
    const char *bpf_hex = NULL;

    static struct option opts[] = {
        {"iface", 1, 0, 'i'}, {"protocol", 1, 0, 'p'}, {"port", 1, 0, 'P'},
        {"port-mode", 1, 0, 'm'}, {"include-icmp", 0, 0, 'I'}, {"packet-scope", 1, 0, 's'},
        {"duration", 1, 0, 'd'}, {"recv-mode", 1, 0, 'r'}, {"classify", 0, 0, 'c'},
        {"bpf-hex", 1, 0, 'b'}, {0, 0, 0, 0}};
    int o;
    while ((o = getopt_long(argc, argv, "", opts, NULL)) != -1) {
        switch (o) {
        case 'i': iface = optarg; break;
        case 'p':
            if (!strcmp(optarg, "all")) cfg.protocol = P_ALL;
            else if (!strcmp(optarg, "udp")) cfg.protocol = P_UDP;
            else if (!strcmp(optarg, "tcp")) cfg.protocol = P_TCP;
            else if (!strcmp(optarg, "icmp")) cfg.protocol = P_ICMP;
            else { fprintf(stderr, "bilinmeyen protokol\n"); return 2; }
            break;
        case 'P': cfg.port = atoi(optarg); break;
        case 'm':
            if (!strcmp(optarg, "dst")) cfg.port_mode = M_DST;
            else if (!strcmp(optarg, "src")) cfg.port_mode = M_SRC;
            else if (!strcmp(optarg, "both")) cfg.port_mode = M_BOTH;
            else { fprintf(stderr, "bilinmeyen port modu\n"); return 2; }
            break;
        case 'I': cfg.include_icmp = 1; break;
        case 's': scope_arg = optarg; break;
        case 'd': duration = atof(optarg); break;
        case 'r': recv_mode = optarg; break;
        case 'c': classify = 1; break;
        case 'b': bpf_hex = optarg; break;
        default: return 2;
        }
    }
    if (cfg.port < 0 || cfg.port > 65535) { fprintf(stderr, "port 0-65535 olmalı\n"); return 2; }
    if (strcmp(recv_mode, "poll") && strcmp(recv_mode, "timeout")) {
        fprintf(stderr, "recv-mode poll|timeout olmalı\n");
        return 2;
    }
    if (!strcmp(scope_arg, "auto")) cfg.scope = strcmp(iface, "lo") == 0 ? S_OUTGOING : S_BOTH;
    else if (!strcmp(scope_arg, "outgoing")) cfg.scope = S_OUTGOING;
    else if (!strcmp(scope_arg, "incoming")) cfg.scope = S_INCOMING;
    else if (!strcmp(scope_arg, "both")) cfg.scope = S_BOTH;
    else { fprintf(stderr, "bilinmeyen kapsam\n"); return 2; }

    if (classify) return classify_mode(&cfg);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket"); return 1; }
    if (bpf_hex) {
        size_t hl = strlen(bpf_hex);
        if (hl == 0 || hl % 16 != 0) { fprintf(stderr, "bpf-hex uzunluğu 16'nın katı olmalı\n"); return 2; }
        size_t ninsn = hl / 16;
        struct sock_filter *prog = calloc(ninsn, sizeof(struct sock_filter));
        for (size_t i = 0; i < ninsn * 8; i++) {
            int hi = hexval(bpf_hex[2 * i]), lo = hexval(bpf_hex[2 * i + 1]);
            if (hi < 0 || lo < 0) { fprintf(stderr, "bpf-hex geçersiz\n"); return 2; }
            ((uint8_t *)prog)[i] = (uint8_t)(hi * 16 + lo);
        }
        struct sock_fprog fprog = {(unsigned short)ninsn, prog};
        if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog)) < 0) {
            perror("SO_ATTACH_FILTER");
            return 1;
        }
        free(prog);
    }
    struct sockaddr_ll bindaddr;
    memset(&bindaddr, 0, sizeof(bindaddr));
    bindaddr.sll_family = AF_PACKET;
    bindaddr.sll_ifindex = (int)if_nametoindex(iface);
    if (bindaddr.sll_ifindex == 0) { perror("if_nametoindex"); return 1; }
    if (bind(fd, (struct sockaddr *)&bindaddr, sizeof(bindaddr)) < 0) { perror("bind"); return 1; }
    int want = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want));
    int rcvbuf = 0;
    socklen_t optlen = sizeof(rcvbuf);
    getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &optlen);
    if (!strcmp(recv_mode, "timeout")) {
        struct timeval tv = {0, 50000};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    analyzer_t an;
    memset(&an, 0, sizeof(an));
    an.dst_ports = calloc(65536, sizeof(uint64_t));
    an.src_ips = calloc(IP_SLOTS, sizeof(ip_slot_t));
    an.dst_ips = calloc(IP_SLOTS, sizeof(ip_slot_t));
    static uint8_t buf[65535];

    printf(bpf_hex ? "\nC + ÇEKİRDEK BPF FİLTRESİ AKTİF\n" : "\nC KULLANICI ALANI FİLTRELEME BAŞLADI\n");
    printf("Arayüz       : %s (kapsam: %s)\n", iface,
           cfg.scope == S_OUTGOING ? "outgoing" : cfg.scope == S_INCOMING ? "incoming" : "both");
    printf("Süre         : %.1f saniye | alma modu: %s | SO_RCVBUF: %d\n", duration, recv_mode,
           rcvbuf);
    printf("------------------------------------\n");

    uint64_t received = 0, seen = 0, matched = 0;
    sample_t s0 = take_sample();
    printf("READY\n");
    fflush(stdout);
    double end = s0.wall + duration;

    while (now_sec() < end) {
        if (!strcmp(recv_mode, "poll")) {
            struct pollfd pfd = {fd, POLLIN, 0};
            int r = poll(&pfd, 1, 50);
            if (r <= 0) continue;
        }
        struct sockaddr_ll from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
            perror("recvfrom");
            break;
        }
        received++;
        if (!scope_allows(from.sll_pkttype, cfg.scope)) continue;
        seen++;
        parsed_t p;
        int valid = parse_ipv4(buf, (size_t)n, &p);
        if (bpf_hex) {
            /* Çekirdek zaten süzdü: filter_bpf.py ile aynı (eşleşen = ulaşan) */
            matched++;
            if (valid) analyzer_record(&an, &p, (size_t)n);
        } else if (matches(valid, &p, &cfg)) {
            matched++;
            analyzer_record(&an, &p, (size_t)n);
        }
    }

    sample_t s1 = take_sample();
    struct tpacket_stats st;
    socklen_t sl = sizeof(st);
    memset(&st, 0, sizeof(st));
    getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &st, &sl);
    close(fd);

    double elapsed = s1.wall - s0.wall;
    double cpu_sec = (s1.user - s0.user) + (s1.sys - s0.sys);
    double sys_total = s1.sys_total - s0.sys_total;
    double sys_busy = s1.sys_busy - s0.sys_busy;
    double matched_pps = matched / (elapsed > 1e-6 ? elapsed : 1e-6);

    printf("\n========== C USER-SPACE SONUÇLARI ==========\n");
    printf("İncelenen paket       : %llu\n", (unsigned long long)seen);
    printf("Eşleşen paket         : %llu\n", (unsigned long long)matched);
    printf("Soket paket sayacı    : %u\n", st.tp_packets);
    printf("Düşürülen paket       : %u\n", st.tp_drops);
    printf("Eşleşen paket/saniye  : %.2f\n", matched_pps);
    printf("CPU kullanımı         : %%%.2f\n", cpu_sec / elapsed * 100.0);
    printf("CPU süresi (user+sys) : %.3f s\n", cpu_sec);
    printf("Deney süresi          : %.2f saniye\n", elapsed);
    printf("============================================\n");
    printf("RESULT {\"elapsed\":%.6f,\"seen\":%llu,\"matched\":%llu,\"received_frames\":%llu,"
           "\"socket_packets\":%u,\"dropped_packets\":%u,\"matched_pps\":%.4f,"
           "\"cpu_percent\":%.4f,\"user_cpu_sec\":%.6f,\"system_cpu_sec\":%.6f,"
           "\"ctx_voluntary\":%ld,\"ctx_involuntary\":%ld,"
           "\"sys_busy_sec\":%.4f,\"sys_softirq_sec\":%.4f,\"sys_total_sec\":%.4f,"
           "\"sys_cpu_percent\":%.4f,\"rcvbuf_bytes\":%d,"
           "\"tcp_packets\":%llu,\"udp_packets\":%llu,\"icmp_packets\":%llu,"
           "\"total_bytes\":%llu,\"recv_mode\":\"%s\"}\n",
           elapsed, (unsigned long long)seen, (unsigned long long)matched,
           (unsigned long long)received, st.tp_packets, st.tp_drops, matched_pps,
           cpu_sec / elapsed * 100.0, s1.user - s0.user, s1.sys - s0.sys, s1.nvcsw - s0.nvcsw,
           s1.nivcsw - s0.nivcsw, sys_busy, s1.sys_softirq - s0.sys_softirq, sys_total,
           sys_total > 0 ? sys_busy / sys_total * 100.0 : 0.0, rcvbuf,
           (unsigned long long)an.proto_tcp, (unsigned long long)an.proto_udp,
           (unsigned long long)an.proto_icmp, (unsigned long long)an.total_bytes, recv_mode);
    return 0;
}
