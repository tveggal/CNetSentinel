/*
 * CNetSentinel C edition: defensive network telemetry and heuristic IDS.
 * Supports classic Ethernet PCAP files and Linux AF_PACKET live capture.
 * No third-party C dependencies are required.
 *
 * This is an educational monitoring tool. It does not block traffic, exploit
 * systems, or prove that an alert is malicious. Capture only networks/devices
 * you own or are explicitly authorized to monitor.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>
#include <sys/time.h>
#ifdef __linux__
#include <unistd.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#endif

#define CNS_VERSION "1.0.0"
#define MAX_PACKET_SIZE 65536U
#define MAX_PORTS_PER_SOURCE 128U
#define SOURCE_TABLE_CAP 8192U
#define DEFAULT_MAX_FLOWS 65536U
#define DEFAULT_PORT_SCAN_THRESHOLD 10U
#define DEFAULT_RATE_THRESHOLD 10.0
#define DEFAULT_BYTE_THRESHOLD 5000000ULL

typedef struct {
    uint8_t family;             /* 4 or 6 */
    uint8_t addr[16];
    uint16_t port;              /* host byte order */
} Endpoint;

typedef struct {
    Endpoint initiator;
    Endpoint responder;
    uint8_t protocol;           /* 6 TCP, 17 UDP */
} FlowKey;

typedef struct {
    Endpoint src;
    Endpoint dst;
    uint8_t protocol;
    uint8_t tcp_flags;
    uint32_t ip_length;
    double timestamp;
} PacketInfo;

typedef struct {
    bool used;
    FlowKey key;
    uint64_t packets;
    uint64_t bytes;
    uint64_t forward_packets;
    uint64_t reverse_packets;
    uint64_t tcp_syn;
    uint64_t tcp_synack;
    uint64_t tcp_rst;
    double first_ts;
    double last_ts;
} Flow;

typedef struct {
    bool used;
    uint8_t family;
    uint8_t addr[16];
    uint64_t new_flows;
    double first_ts;
    double last_ts;
    uint16_t ports[MAX_PORTS_PER_SOURCE];
    uint16_t port_count;
} SourceStats;

typedef struct {
    Flow *flows;
    size_t flow_capacity;
    size_t flow_count;
    size_t max_flows;
    SourceStats sources[SOURCE_TABLE_CAP];
    size_t source_count;
    uint64_t packets_seen;
    uint64_t packets_parsed;
    uint64_t packets_ignored;
    uint64_t bytes_seen;
    uint64_t port_scan_threshold;
    double rate_threshold;
    uint64_t byte_threshold;
} Engine;

typedef struct {
    const char *read_file;
    const char *interface_name;
    const char *output_file;
    uint64_t max_packets;
    uint64_t duration_seconds;
    size_t max_flows;
    uint64_t port_scan_threshold;
    double rate_threshold;
    uint64_t byte_threshold;
    bool list_interfaces;
    bool help;
} Options;

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t fnv1a(const uint8_t *p, size_t n) {
    uint64_t h = UINT64_C(1469598103934665603);
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= UINT64_C(1099511628211); }
    return h;
}
static int endpoint_cmp(const Endpoint *a, const Endpoint *b) {
    if (a->family != b->family) return a->family < b->family ? -1 : 1;
    size_t n = a->family == 4 ? 4U : 16U;
    int c = memcmp(a->addr, b->addr, n);
    if (c != 0) return c;
    if (a->port != b->port) return a->port < b->port ? -1 : 1;
    return 0;
}
static void canonical_key(const PacketInfo *p, FlowKey *key) {
    if (endpoint_cmp(&p->src, &p->dst) <= 0) {
        key->initiator = p->src; key->responder = p->dst;
    } else {
        key->initiator = p->dst; key->responder = p->src;
    }
    key->protocol = p->protocol;
}
static uint64_t flow_hash(const FlowKey *k) {
    uint64_t h = UINT64_C(1469598103934665603);
    const Endpoint *e[2] = {&k->initiator, &k->responder};
    for (int j = 0; j < 2; ++j) {
        h ^= e[j]->family; h *= UINT64_C(1099511628211);
        size_t n = e[j]->family == 4 ? 4U : 16U;
        for (size_t i = 0; i < n; ++i) { h ^= e[j]->addr[i]; h *= UINT64_C(1099511628211); }
        h ^= (uint8_t)(e[j]->port >> 8); h *= UINT64_C(1099511628211);
        h ^= (uint8_t)e[j]->port; h *= UINT64_C(1099511628211);
    }
    h ^= k->protocol; h *= UINT64_C(1099511628211);
    return h;
}
static bool flow_key_equal(const FlowKey *a, const FlowKey *b) {
    return a->protocol == b->protocol &&
           endpoint_cmp(&a->initiator, &b->initiator) == 0 &&
           endpoint_cmp(&a->responder, &b->responder) == 0;
}
static size_t next_pow2(size_t n) {
    size_t p = 1;
    while (p < n && p <= SIZE_MAX / 2) p <<= 1;
    return p;
}

/* Parse Ethernet, up to two VLAN tags, IPv4/IPv6, TCP/UDP. */
static bool parse_ethernet(const uint8_t *buf, size_t len, double ts, PacketInfo *out) {
    if (!buf || !out || len < 14) return false;
    size_t off = 14;
    uint16_t et = read_be16(buf + 12);
    unsigned vlan_depth = 0;
    while ((et == 0x8100 || et == 0x88a8 || et == 0x9100) && vlan_depth < 2) {
        if (len < off + 4) return false;
        et = read_be16(buf + off + 2);
        off += 4; vlan_depth++;
    }

    uint8_t proto = 0;
    size_t l4 = 0;
    size_t ip_end = 0;
    Endpoint src, dst;
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst));

    if (et == 0x0800) { /* IPv4 */
        if (len < off + 20 || (buf[off] >> 4) != 4) return false;
        size_t ihl = (size_t)(buf[off] & 0x0fU) * 4U;
        if (ihl < 20 || len < off + ihl) return false;
        uint16_t total = read_be16(buf + off + 2);
        if (total < ihl) return false;
        uint16_t frag = read_be16(buf + off + 6);
        if ((frag & 0x1fffU) != 0) return false; /* non-first fragment */
        proto = buf[off + 9];
        src.family = dst.family = 4;
        memcpy(src.addr, buf + off + 12, 4);
        memcpy(dst.addr, buf + off + 16, 4);
        l4 = off + ihl;
        ip_end = off + total;
        if (ip_end > len) ip_end = len;
    } else if (et == 0x86dd) { /* IPv6 */
        if (len < off + 40 || (buf[off] >> 4) != 6) return false;
        uint16_t payload = read_be16(buf + off + 4);
        proto = buf[off + 6];
        src.family = dst.family = 6;
        memcpy(src.addr, buf + off + 8, 16);
        memcpy(dst.addr, buf + off + 24, 16);
        l4 = off + 40;
        ip_end = l4 + payload;
        if (ip_end > len) ip_end = len;
        unsigned ext_count = 0;
        for (;;) {
            if (proto != 0 && proto != 43 && proto != 60 && proto != 44 && proto != 51) break;
            if (ext_count >= 8) return false;
            ext_count++;
            if (proto == 0 || proto == 43 || proto == 60) { /* hop/routing/dest */
                if (l4 + 2 > ip_end) return false;
                uint8_t next = buf[l4];
                size_t ext_len = ((size_t)buf[l4 + 1] + 1U) * 8U;
                if (l4 + ext_len > ip_end) return false;
                proto = next; l4 += ext_len;
            } else if (proto == 44) { /* fragment */
                if (l4 + 8 > ip_end) return false;
                uint8_t next = buf[l4];
                uint16_t frag = read_be16(buf + l4 + 2);
                if ((frag & 0xfff8U) != 0) return false;
                proto = next; l4 += 8;
            } else if (proto == 51) { /* AH */
                if (l4 + 2 > ip_end) return false;
                uint8_t next = buf[l4];
                size_t ext_len = ((size_t)buf[l4 + 1] + 2U) * 4U;
                if (l4 + ext_len > ip_end) return false;
                proto = next; l4 += ext_len;
            }
        }
    } else {
        return false;
    }

    if (proto != 6 && proto != 17) return false;
    if (l4 > ip_end) return false;
    if (proto == 6) {
        if (l4 + 20 > ip_end) return false;
        size_t tcp_hlen = (size_t)(buf[l4 + 12] >> 4) * 4U;
        if (tcp_hlen < 20 || l4 + tcp_hlen > ip_end) return false;
        src.port = read_be16(buf + l4);
        dst.port = read_be16(buf + l4 + 2);
        out->tcp_flags = buf[l4 + 13];
    } else {
        if (l4 + 8 > ip_end) return false;
        src.port = read_be16(buf + l4);
        dst.port = read_be16(buf + l4 + 2);
        out->tcp_flags = 0;
    }
    out->src = src; out->dst = dst; out->protocol = proto;
    out->ip_length = (uint32_t)(ip_end - off);
    out->timestamp = ts;
    return true;
}

static SourceStats *source_get(Engine *e, const Endpoint *src, double ts) {
    uint64_t h = fnv1a(&src->family, 1);
    h ^= fnv1a(src->addr, src->family == 4 ? 4U : 16U);
    size_t idx = (size_t)(h % SOURCE_TABLE_CAP);
    for (size_t probe = 0; probe < SOURCE_TABLE_CAP; ++probe) {
        SourceStats *s = &e->sources[(idx + probe) % SOURCE_TABLE_CAP];
        if (!s->used) {
            s->used = true; s->family = src->family; memcpy(s->addr, src->addr, 16);
            s->new_flows = 0; s->first_ts = ts; s->last_ts = ts; s->port_count = 0;
            e->source_count++; return s;
        }
        if (s->family == src->family && memcmp(s->addr, src->addr, src->family == 4 ? 4U : 16U) == 0) return s;
    }
    return NULL;
}
static void source_record_flow(Engine *e, const Endpoint *src, uint16_t dst_port, double ts) {
    SourceStats *s = source_get(e, src, ts);
    if (!s) return;
    if (s->new_flows == 0) s->first_ts = ts;
    s->new_flows++; s->last_ts = ts;
    bool found = false;
    for (uint16_t i = 0; i < s->port_count; ++i) if (s->ports[i] == dst_port) { found = true; break; }
    if (!found && s->port_count < MAX_PORTS_PER_SOURCE) s->ports[s->port_count++] = dst_port;
}

static bool engine_init(Engine *e, size_t max_flows, uint64_t port_threshold,
                        double rate_threshold, uint64_t byte_threshold) {
    memset(e, 0, sizeof(*e));
    e->max_flows = max_flows;
    e->flow_capacity = next_pow2(max_flows * 2U);
    if (e->flow_capacity < max_flows || e->flow_capacity > SIZE_MAX / sizeof(Flow)) return false;
    e->flows = (Flow *)calloc(e->flow_capacity, sizeof(Flow));
    if (!e->flows) return false;
    e->port_scan_threshold = port_threshold;
    e->rate_threshold = rate_threshold;
    e->byte_threshold = byte_threshold;
    return true;
}
static void engine_free(Engine *e) { free(e->flows); e->flows = NULL; }

static bool engine_process(Engine *e, const uint8_t *data, size_t len, double ts) {
    PacketInfo p;
    e->packets_seen++;
    if (!parse_ethernet(data, len, ts, &p)) { e->packets_ignored++; return false; }
    e->packets_parsed++;
    e->bytes_seen += p.ip_length;

    FlowKey key; canonical_key(&p, &key);
    size_t idx = (size_t)(flow_hash(&key) & (e->flow_capacity - 1U));
    Flow *f = NULL;
    for (size_t probe = 0; probe < e->flow_capacity; ++probe) {
        Flow *candidate = &e->flows[(idx + probe) & (e->flow_capacity - 1U)];
        if (!candidate->used) {
            if (e->flow_count >= e->max_flows) return false;
            candidate->used = true; candidate->key.initiator = p.src;
            candidate->key.responder = p.dst; candidate->key.protocol = p.protocol;
            candidate->first_ts = candidate->last_ts = ts;
            candidate->packets = candidate->bytes = 0;
            candidate->forward_packets = candidate->reverse_packets = 0;
            candidate->tcp_syn = candidate->tcp_synack = candidate->tcp_rst = 0;
            e->flow_count++; f = candidate;
            source_record_flow(e, &p.src, p.dst.port, ts);
            break;
        }
        FlowKey existing; canonical_key(&(PacketInfo){.src=candidate->key.initiator,.dst=candidate->key.responder,.protocol=candidate->key.protocol}, &existing);
        if (flow_key_equal(&existing, &key)) { f = candidate; break; }
    }
    if (!f) return false;
    bool forward = endpoint_cmp(&p.src, &f->key.initiator) == 0;
    f->packets++;
    f->bytes += p.ip_length;
    if (forward) f->forward_packets++; else f->reverse_packets++;
    if (p.timestamp < f->first_ts) f->first_ts = p.timestamp;
    if (p.timestamp > f->last_ts) f->last_ts = p.timestamp;
    if (p.protocol == 6) {
        if ((p.tcp_flags & 0x02U) && !(p.tcp_flags & 0x10U)) f->tcp_syn++;
        if ((p.tcp_flags & 0x12U) == 0x12U) f->tcp_synack++;
        if (p.tcp_flags & 0x04U) f->tcp_rst++;
    }
    return true;
}

static void endpoint_to_text(const Endpoint *ep, char *out, size_t n) {
    int af = ep->family == 4 ? AF_INET : AF_INET6;
    if (!inet_ntop(af, ep->addr, out, (socklen_t)n)) snprintf(out, n, "unknown");
}
static const char *proto_name(uint8_t p) { return p == 6 ? "TCP" : (p == 17 ? "UDP" : "OTHER"); }
static void write_flow_json(FILE *out, const Engine *e, const Flow *f) {
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    endpoint_to_text(&f->key.initiator, src, sizeof(src));
    endpoint_to_text(&f->key.responder, dst, sizeof(dst));
    const SourceStats *ss = NULL;
    for (size_t i = 0; i < SOURCE_TABLE_CAP; ++i) {
        const SourceStats *s = &e->sources[i];
        if (s->used && s->family == f->key.initiator.family &&
            memcmp(s->addr, f->key.initiator.addr, s->family == 4 ? 4U : 16U) == 0) { ss = s; break; }
    }
    uint64_t src_flows = ss ? ss->new_flows : 0;
    uint64_t src_ports = ss ? ss->port_count : 0;
    double span = ss ? ss->last_ts - ss->first_ts : 0.0;
    double rate = span > 0.0 ? (double)src_flows / span : (double)src_flows;
    double duration = f->last_ts - f->first_ts;

    fprintf(out, "{\"type\":\"flow\",\"src_ip\":\"%s\",\"src_port\":%u,\"dst_ip\":\"%s\",\"dst_port\":%u,\"protocol\":\"%s\",",
            src, f->key.initiator.port, dst, f->key.responder.port, proto_name(f->key.protocol));
    fprintf(out, "\"duration_seconds\":%.6f,\"forward_packets\":%" PRIu64 ",\"reverse_packets\":%" PRIu64 ",\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",",
            duration, f->forward_packets, f->reverse_packets, f->packets, f->bytes);
    fprintf(out, "\"tcp_syn\":%" PRIu64 ",\"tcp_synack\":%" PRIu64 ",\"tcp_rst\":%" PRIu64 ",\"source_new_flows\":%" PRIu64 ",\"source_unique_dst_ports\":%" PRIu64 ",\"source_flows_per_second\":%.6f,\"alerts\":[",
            f->tcp_syn, f->tcp_synack, f->tcp_rst, src_flows, src_ports, rate);
    bool comma = false;
#define ALERT(name) do { if (comma) fputc(',', out); fprintf(out, "\"%s\"", name); comma = true; } while (0)
    if (f->bytes >= e->byte_threshold) ALERT("HIGH_BYTE_VOLUME");
    if (ss && ss->port_count >= e->port_scan_threshold) ALERT("PORT_SCAN_CANDIDATE");
    if (ss && src_flows >= e->port_scan_threshold && rate >= e->rate_threshold) ALERT("HIGH_CONNECTION_RATE");
    if (f->key.protocol == 6 && f->tcp_syn > 0 && f->tcp_synack == 0 && f->reverse_packets == 0) ALERT("UNANSWERED_SYN_CANDIDATE");
    if (f->tcp_rst >= 3) ALERT("REPEATED_TCP_RESETS");
#undef ALERT
    fprintf(out, "]}\n");
}
static int engine_write_report(FILE *out, const Engine *e) {
    if (!out) return -1;
    for (size_t i = 0; i < e->flow_capacity; ++i) if (e->flows[i].used) write_flow_json(out, e, &e->flows[i]);
    return ferror(out) ? -1 : 0;
}

static uint32_t decode_u32(const uint8_t *p, bool little) {
    if (little) return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return read_be32(p);
}
static double wall_time_seconds(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) return (double)time(NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;
}
static int process_pcap_file(const char *path, Engine *e, uint64_t max_packets) {
    FILE *fp = fopen(path, "rb");
    if (!fp) { fprintf(stderr, "error: cannot open PCAP '%s': %s\n", path, strerror(errno)); return 1; }
    uint8_t gh[24];
    if (fread(gh, 1, sizeof(gh), fp) != sizeof(gh)) { fprintf(stderr, "error: truncated PCAP global header\n"); fclose(fp); return 1; }
    bool little = false, nano = false;
    if (memcmp(gh, "\xd4\xc3\xb2\xa1", 4) == 0) { little = true; nano = false; }
    else if (memcmp(gh, "\xa1\xb2\xc3\xd4", 4) == 0) { little = false; nano = false; }
    else if (memcmp(gh, "\x4d\x3c\xb2\xa1", 4) == 0) { little = true; nano = true; }
    else if (memcmp(gh, "\xa1\xb2\x3c\x4d", 4) == 0) { little = false; nano = true; }
    else { fprintf(stderr, "error: unsupported PCAP magic; expected classic PCAP\n"); fclose(fp); return 1; }
    uint32_t linktype = decode_u32(gh + 20, little);
    if (linktype != 1) { fprintf(stderr, "error: this build supports Ethernet PCAP (linktype 1), got %u\n", linktype); fclose(fp); return 1; }
    uint64_t count = 0;
    for (;;) {
        uint8_t ph[16];
        size_t got = fread(ph, 1, sizeof(ph), fp);
        if (got == 0 && feof(fp)) break;
        if (got != sizeof(ph)) { fprintf(stderr, "error: truncated PCAP packet header\n"); fclose(fp); return 1; }
        uint32_t sec = decode_u32(ph, little), frac = decode_u32(ph + 4, little);
        uint32_t caplen = decode_u32(ph + 8, little);
        if (caplen > MAX_PACKET_SIZE) { fprintf(stderr, "error: packet capture length %u exceeds safety limit\n", caplen); fclose(fp); return 1; }
        uint8_t *packet = (uint8_t *)malloc(caplen ? caplen : 1U);
        if (!packet) { fprintf(stderr, "error: out of memory\n"); fclose(fp); return 1; }
        if (fread(packet, 1, caplen, fp) != caplen) { fprintf(stderr, "error: truncated PCAP packet data\n"); free(packet); fclose(fp); return 1; }
        double ts = (double)sec + (nano ? (double)frac / 1000000000.0 : (double)frac / 1000000.0);
        (void)engine_process(e, packet, caplen, ts);
        free(packet);
        count++;
        if (max_packets && count >= max_packets) break;
    }
    fclose(fp);
    return 0;
}

#ifdef __linux__
static int list_interfaces(void) {
    struct if_nameindex *items = if_nameindex();
    if (!items) { perror("if_nameindex"); return 1; }
    for (struct if_nameindex *p = items; p->if_index != 0 && p->if_name != NULL; ++p)
        printf("%s\n", p->if_name);
    if_freenameindex(items);
    return 0;
}
static int process_live(const char *iface, Engine *e, uint64_t max_packets, uint64_t duration) {
    unsigned int idx = if_nametoindex(iface);
    if (idx == 0) { fprintf(stderr, "error: interface '%s' not found\n", iface); return 1; }
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { fprintf(stderr, "error: raw packet socket failed: %s (try sudo or CAP_NET_RAW)\n", strerror(errno)); return 1; }
    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family = AF_PACKET; addr.sll_protocol = htons(ETH_P_ALL); addr.sll_ifindex = (int)idx;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "error: bind to %s failed: %s\n", iface, strerror(errno)); close(fd); return 1;
    }
    struct timeval timeout = {1, 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    uint8_t *buf = (uint8_t *)malloc(MAX_PACKET_SIZE);
    if (!buf) { close(fd); return 1; }
    signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
    fprintf(stderr, "CNetSentinel C %s: capturing on %s (Ctrl-C to stop)\n", CNS_VERSION, iface);
    double started = wall_time_seconds();
    uint64_t count = 0;
    while (!g_stop) {
        ssize_t n = recv(fd, buf, MAX_PACKET_SIZE, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                if (duration && wall_time_seconds() - started >= (double)duration) break;
                continue;
            }
            fprintf(stderr, "error: recv failed: %s\n", strerror(errno)); free(buf); close(fd); return 1;
        }
        (void)engine_process(e, buf, (size_t)n, wall_time_seconds());
        count++;
        if ((max_packets && count >= max_packets) || (duration && wall_time_seconds() - started >= (double)duration)) break;
    }
    free(buf); close(fd);
    return 0;
}
#else
static int list_interfaces(void) { fprintf(stderr, "live capture is supported on Linux only; use --read for PCAP files\n"); return 1; }
static int process_live(const char *iface, Engine *e, uint64_t max_packets, uint64_t duration) {
    (void)iface; (void)e; (void)max_packets; (void)duration;
    fprintf(stderr, "live capture is supported on Linux only; use --read for PCAP files\n"); return 1;
}
#endif

static void print_help(const char *argv0) {
    printf("CNetSentinel C %s - defensive network telemetry agent\n\n", CNS_VERSION);
    printf("Usage:\n  %s --read FILE [options]\n  %s --interface IFACE [options]\n  %s --list-interfaces\n\n", argv0, argv0, argv0);
    printf("Options:\n  --read FILE                 Read classic Ethernet PCAP\n  --interface IFACE           Linux live capture (requires CAP_NET_RAW/root)\n  --output FILE                JSON Lines output (default: stdout)\n  --duration SECONDS           Stop live capture after N seconds\n  --max-packets N              Stop after N packets\n  --max-flows N                Maximum tracked flows (default: %u)\n", DEFAULT_MAX_FLOWS);
    printf("  --port-scan-threshold N     Unique destination ports per source (default: %u)\n", DEFAULT_PORT_SCAN_THRESHOLD);
    printf("  --rate-threshold N          Average new flows/sec from a source (default: %.1f)\n", DEFAULT_RATE_THRESHOLD);
    printf("  --byte-threshold N          Bytes per flow alert threshold (default: %llu)\n", (unsigned long long)DEFAULT_BYTE_THRESHOLD);
    printf("  --list-interfaces           List interfaces on Linux\n  --help                      Show this help\n\n");
    printf("Alerts are heuristic indicators, not proof of compromise. Capture only authorized networks.\n");
}
static bool parse_u64(const char *s, uint64_t *out) {
    char *end = NULL; errno = 0; unsigned long long v = strtoull(s, &end, 10);
    if (errno || !s[0] || !end || *end) return false;
    *out = (uint64_t)v;
    return true;
}
static bool parse_options(int argc, char **argv, Options *o) {
    memset(o, 0, sizeof(*o)); o->max_flows = DEFAULT_MAX_FLOWS;
    o->port_scan_threshold = DEFAULT_PORT_SCAN_THRESHOLD;
    o->rate_threshold = DEFAULT_RATE_THRESHOLD; o->byte_threshold = DEFAULT_BYTE_THRESHOLD;
    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
#define NEED_VALUE() do { if (i + 1 >= argc) { fprintf(stderr, "missing value for %s\n", a); return false; } } while (0)
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) o->help = true;
        else if (!strcmp(a, "--list-interfaces")) o->list_interfaces = true;
        else if (!strcmp(a, "--read")) { NEED_VALUE(); o->read_file = argv[++i]; }
        else if (!strcmp(a, "--interface")) { NEED_VALUE(); o->interface_name = argv[++i]; }
        else if (!strcmp(a, "--output")) { NEED_VALUE(); o->output_file = argv[++i]; }
        else if (!strcmp(a, "--max-packets")) { NEED_VALUE(); if (!parse_u64(argv[++i], &o->max_packets)) return false; }
        else if (!strcmp(a, "--duration")) { NEED_VALUE(); if (!parse_u64(argv[++i], &o->duration_seconds)) return false; }
        else if (!strcmp(a, "--max-flows")) { uint64_t v; NEED_VALUE(); if (!parse_u64(argv[++i], &v) || v == 0 || v > 10000000) return false; o->max_flows = (size_t)v; }
        else if (!strcmp(a, "--port-scan-threshold")) { NEED_VALUE(); if (!parse_u64(argv[++i], &o->port_scan_threshold) || o->port_scan_threshold == 0) return false; }
        else if (!strcmp(a, "--rate-threshold")) { NEED_VALUE(); char *end = NULL; o->rate_threshold = strtod(argv[++i], &end); if (!end || *end || o->rate_threshold <= 0.0) return false; }
        else if (!strcmp(a, "--byte-threshold")) { NEED_VALUE(); if (!parse_u64(argv[++i], &o->byte_threshold)) return false; }
        else { fprintf(stderr, "unknown argument: %s\n", a); return false; }
#undef NEED_VALUE
    }
    return true;
}

int main(int argc, char **argv) {
    Options opt;
    if (!parse_options(argc, argv, &opt)) { print_help(argv[0]); return 2; }
    if (opt.help || argc == 1) { print_help(argv[0]); return 0; }
    if (opt.list_interfaces) return list_interfaces();
    if (!!opt.read_file == !!opt.interface_name) { fprintf(stderr, "error: specify exactly one of --read or --interface\n"); return 2; }

    static Engine engine; /* keep the bounded source table off the process stack */
    if (!engine_init(&engine, opt.max_flows, opt.port_scan_threshold, opt.rate_threshold, opt.byte_threshold)) {
        fprintf(stderr, "error: could not allocate flow table\n"); return 1;
    }
    int rc = opt.read_file ? process_pcap_file(opt.read_file, &engine, opt.max_packets)
                          : process_live(opt.interface_name, &engine, opt.max_packets, opt.duration_seconds);
    if (rc == 0) {
        FILE *out = stdout;
        if (opt.output_file && strcmp(opt.output_file, "-") != 0) {
            out = fopen(opt.output_file, "w");
            if (!out) { fprintf(stderr, "error: cannot open output '%s': %s\n", opt.output_file, strerror(errno)); rc = 1; }
        }
        if (rc == 0 && engine_write_report(out, &engine) != 0) { fprintf(stderr, "error: failed writing report\n"); rc = 1; }
        if (out != stdout && out) fclose(out);
    }
    fprintf(stderr, "CNetSentinel C summary: packets_seen=%" PRIu64 " parsed=%" PRIu64 " ignored=%" PRIu64 " flows=%zu sources=%zu\n",
            engine.packets_seen, engine.packets_parsed, engine.packets_ignored, engine.flow_count, engine.source_count);
    engine_free(&engine);
    return rc;
}
