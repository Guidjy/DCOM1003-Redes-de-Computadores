/* In-switch ML attack detection (v1model / BMv2).
 *
 * Per client host (indexed by switch port) and per 30 s window, the ingress keeps
 * counters, computes 17 integer features on every client->server TCP packet, runs a
 * generated decision tree / random forest, and drops that host's c2s traffic for the
 * rest of the window once it is classified anomalous.
 *
 * Modes (register `mode`, written by the controller):
 *   0 forward        no classification, no drop, no reports
 *   1 collect        digest snapshots (training data) + window-end summaries
 *   2 enforce        classify, block, drop; digest block events + window-end summaries
 *   3 classify-only  classify like enforce, count verdicts, never block
 *
 * When the model runs (modes 2 and 3): on the c2s packets where collect mode takes a training
 * snapshot (c2s_pkts a power of two, or the first c2s packet of a new ~1 s tick), once
 * c2s_pkts >= MIN_PKTS. The model then sees the same distribution of feature vectors it was
 * trained and validated on, so the offline per-window false-block rate carries over (on every
 * packet a benign window gets ~10x more chances to trip). Detection delay: at most ~1 s.
 *
 * Build: -DMODEL_DT or -DMODEL_RF selects the generated model; neither -> model_none.p4.
 * Optional: -DCLASSIFY_EVERY classifies every eligible c2s packet instead (PLAN.md's
 * original design; used as the worst case in experiment A); with it, -DCLASSIFY_MASK=7
 * classifies every 8th.
 */
#include <core.p4>
#include <v1model.p4>

#include "features.p4"

#if defined(MODEL_RF)
#include "model_rf.p4"
#elif defined(MODEL_DT)
#include "model_dt.p4"
#else
#include "model_none.p4"
#endif

#ifndef CLASSIFY_MASK
#define CLASSIFY_MASK 0
#endif

#ifndef MIN_PKTS
#define MIN_PKTS 8
#endif

const bit<16> TYPE_IPV4 = 0x0800;
const bit<8>  PROTO_TCP = 6;
const bit<9>  SRV_PORT  = 9;
#define N_HOSTS 16
#define PORT_BUCKETS 1024
const bit<48> WINDOW_US = 30000000;

// TCP flag bits (cwr ece urg ack psh rst syn fin)
const bit<8> F_FIN = 0x01;
const bit<8> F_SYN = 0x02;
const bit<8> F_RST = 0x04;
const bit<8> F_ACK = 0x10;

// First payload word, ASCII
const bit<32> W_GET  = 0x47455420; // "GET "
const bit<32> W_POST = 0x504F5354; // "POST"
const bit<32> W_HEAD = 0x48454144; // "HEAD"
const bit<32> W_PUT  = 0x50555420; // "PUT "
const bit<32> W_HTTP = 0x48545450; // "HTTP"

/*************************************************************************
 * Headers and metadata
 *************************************************************************/
header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header ipv4_opt_t { varbit<320> options; }

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<4>  res;
    bit<8>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

header tcp_opt_t { varbit<320> options; }

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    ipv4_opt_t ipv4_opt;
    tcp_t      tcp;
    tcp_opt_t  tcp_opt;
}

struct metadata_t {
    bit<16>    payload_len;
    bit<32>    first_word;
    bit<1>     has_word;
    features_t feat;
    report_t   rep;
}

/*************************************************************************
 * Parser
 *************************************************************************/
parser MyParser(packet_in packet, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t sm) {
    state start {
        meta.has_word = 0;
        meta.payload_len = 0;
        meta.first_word = 0;
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }
    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        packet.extract(hdr.ipv4_opt, (bit<32>)(((bit<16>)hdr.ipv4.ihl - 5) * 32));
        transition select(hdr.ipv4.protocol, hdr.ipv4.fragOffset) {
            (PROTO_TCP, 0): parse_tcp;
            default: accept;
        }
    }
    state parse_tcp {
        packet.extract(hdr.tcp);
        packet.extract(hdr.tcp_opt, (bit<32>)(((bit<16>)hdr.tcp.dataOffset - 5) * 32));
        meta.payload_len = hdr.ipv4.totalLen
                         - (((bit<16>)hdr.ipv4.ihl) << 2)
                         - (((bit<16>)hdr.tcp.dataOffset) << 2);
        transition select(meta.payload_len) {
            0 .. 3: accept;     // never look ahead on short payloads
            default: parse_word;
        }
    }
    state parse_word {
        meta.first_word = packet.lookahead<bit<32>>();
        meta.has_word = 1;
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) { apply { } }

/*************************************************************************
 * Ingress
 *************************************************************************/
control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t sm) {

    register<bit<8>>(1)        mode;
    register<bit<48>>(N_HOSTS) win_start;
    register<bit<16>>(N_HOSTS) win_id;
    register<bit<1>>(N_HOSTS)  blocked;
    register<bit<16>>(N_HOSTS) last_tick;
    register<bit<32>>(N_HOSTS) dropped_pkts;     // current window
    register<bit<32>>(N_HOSTS) dropped_total;    // since switch start
    register<bit<32>>(N_HOSTS) verdicts_total;   // classifications run (modes 2, 3)
    register<bit<32>>(N_HOSTS) verdicts_anom;    // anomalous verdicts (modes 2, 3)

    // Per-host per-window counters. Byte counters hold raw bytes; features use >> 6.
    register<bit<32>>(N_HOSTS) r_c2s_pkts;
    register<bit<32>>(N_HOSTS) r_s2c_pkts;
    register<bit<32>>(N_HOSTS) r_c2s_bytes;
    register<bit<32>>(N_HOSTS) r_s2c_bytes;
    register<bit<32>>(N_HOSTS) r_c2s_syn;
    register<bit<32>>(N_HOSTS) r_c2s_pure_ack;
    register<bit<32>>(N_HOSTS) r_c2s_rst;
    register<bit<32>>(N_HOSTS) r_c2s_fin;
    register<bit<32>>(N_HOSTS) r_s2c_synack;
    register<bit<32>>(N_HOSTS) r_s2c_rst;
    register<bit<32>>(N_HOSTS) r_http_req;
    register<bit<32>>(N_HOSTS) r_http_resp;
    register<bit<32>>(N_HOSTS) r_distinct_dports;
    register<bit<32>>(N_HOSTS) r_distinct_sports;

    // Distinct-port sets: each slot holds the win_id in which it was last set.
    register<bit<16>>(N_HOSTS * PORT_BUCKETS) dport_seen;
    register<bit<16>>(N_HOSTS * PORT_BUCKETS) sport_seen;

    Model() model;
    CopyToReport() copy_to_report;

    action drop() { mark_to_drop(sm); }
    action set_port(bit<9> port) { sm.egress_spec = port; }

    table ipv4_fwd {
        key = { hdr.ipv4.dstAddr: exact; }
        actions = { set_port; drop; }
        size = 64;
        default_action = drop();
    }

    apply {
        if (!hdr.ipv4.isValid()) { drop(); return; }
        ipv4_fwd.apply();
        if (!hdr.tcp.isValid()) { return; }

        // ---- direction and host index (port-based, cannot be spoofed)
        bool c2s = false;
        bool s2c = false;
        bit<32> idx = 0;
        if (sm.ingress_port != SRV_PORT && sm.egress_spec == SRV_PORT) {
            c2s = true;
            idx = (bit<32>)sm.ingress_port;
        } else if (sm.ingress_port == SRV_PORT && sm.egress_spec != SRV_PORT
                   && sm.egress_spec > 0 && sm.egress_spec < N_HOSTS) {
            s2c = true;
            idx = (bit<32>)sm.egress_spec;
        }
        if (!c2s && !s2c) { return; }

        bit<8> m;
        mode.read(m, 0);
        meta.rep.kind = 0;

        // ---- read state
        bit<48> now = sm.ingress_global_timestamp;
        bit<48> start;    win_start.read(start, idx);
        bit<16> wid;      win_id.read(wid, idx);
        bit<1>  blk;      blocked.read(blk, idx);
        bit<16> ltick;    last_tick.read(ltick, idx);
        bit<32> dropped;  dropped_pkts.read(dropped, idx);

        bit<32> c2s_pkts;   r_c2s_pkts.read(c2s_pkts, idx);
        bit<32> s2c_pkts;   r_s2c_pkts.read(s2c_pkts, idx);
        bit<32> c2s_bytes;  r_c2s_bytes.read(c2s_bytes, idx);
        bit<32> s2c_bytes;  r_s2c_bytes.read(s2c_bytes, idx);
        bit<32> c2s_syn;    r_c2s_syn.read(c2s_syn, idx);
        bit<32> c2s_pack;   r_c2s_pure_ack.read(c2s_pack, idx);
        bit<32> c2s_rst;    r_c2s_rst.read(c2s_rst, idx);
        bit<32> c2s_fin;    r_c2s_fin.read(c2s_fin, idx);
        bit<32> s2c_synack; r_s2c_synack.read(s2c_synack, idx);
        bit<32> s2c_rst;    r_s2c_rst.read(s2c_rst, idx);
        bit<32> http_req;   r_http_req.read(http_req, idx);
        bit<32> http_resp;  r_http_resp.read(http_resp, idx);
        bit<32> ddports;    r_distinct_dports.read(ddports, idx);
        bit<32> dsports;    r_distinct_sports.read(dsports, idx);

        // ---- window check (lazy reset). start == 0: first packet ever for this host.
        if (start == 0 || now - start >= WINDOW_US) {
            if (start != 0 && (m == 1 || m == 2)) {
                // window-end summary of the window that just closed
                meta.rep.kind = 3;
                meta.rep.host_idx = (bit<16>)idx;
                meta.rep.win_id = wid;
                meta.rep.dropped = dropped;
                meta.rep.ts_us = now;
                meta.rep.c2s_pkts = c2s_pkts;
                meta.rep.s2c_pkts = s2c_pkts;
                meta.rep.c2s_bytes64 = c2s_bytes >> 6;
                meta.rep.s2c_bytes64 = s2c_bytes >> 6;
                meta.rep.c2s_syn = c2s_syn;
                meta.rep.c2s_pure_ack = c2s_pack;
                meta.rep.c2s_rst = c2s_rst;
                meta.rep.c2s_fin = c2s_fin;
                meta.rep.s2c_synack = s2c_synack;
                meta.rep.s2c_rst = s2c_rst;
                meta.rep.http_req = http_req;
                meta.rep.http_resp = http_resp;
                meta.rep.distinct_dports = ddports;
                meta.rep.distinct_sports = dsports;
                meta.rep.win_age_ms = (bit<32>)((now - start) >> 10);
                meta.rep.blocked = (bit<8>)blk;
                if (c2s_pkts > s2c_pkts) { meta.rep.pkt_asym = c2s_pkts - s2c_pkts; }
                else { meta.rep.pkt_asym = 0; }
                if (http_req > http_resp) { meta.rep.unanswered_req = http_req - http_resp; }
                else { meta.rep.unanswered_req = 0; }
            }
            wid = wid + 1;
            start = now;
            blk = 0;
            ltick = 0;
            dropped = 0;
            c2s_pkts = 0; s2c_pkts = 0; c2s_bytes = 0; s2c_bytes = 0;
            c2s_syn = 0; c2s_pack = 0; c2s_rst = 0; c2s_fin = 0;
            s2c_synack = 0; s2c_rst = 0; http_req = 0; http_resp = 0;
            ddports = 0; dsports = 0;
            win_id.write(idx, wid);
            win_start.write(idx, start);
        }

        // ---- update counters
        bit<8>  fl = hdr.tcp.flags;
        bit<32> plen = sm.packet_length;
        if (c2s) {
            c2s_pkts = c2s_pkts + 1;
            c2s_bytes = c2s_bytes + plen;
            if ((fl & (F_SYN | F_ACK)) == F_SYN) { c2s_syn = c2s_syn + 1; }
            if ((fl & (F_SYN | F_FIN | F_RST)) == 0 && (fl & F_ACK) != 0
                && meta.payload_len == 0) { c2s_pack = c2s_pack + 1; }
            if ((fl & F_RST) != 0) { c2s_rst = c2s_rst + 1; }
            if ((fl & F_FIN) != 0) { c2s_fin = c2s_fin + 1; }
            if (meta.has_word == 1 && (meta.first_word == W_GET || meta.first_word == W_POST
                    || meta.first_word == W_HEAD || meta.first_word == W_PUT)) {
                http_req = http_req + 1;
            }

            bit<32> b;
            bit<16> seen;
            // Bucket = port mod 1024. CRC16/CRC32 are linear and collapse consecutive ports
            // (hping3, connect scans) into ~10% of the buckets; the low bits do not.
            b = (bit<32>)hdr.tcp.dstPort[9:0];
            dport_seen.read(seen, idx * PORT_BUCKETS + b);
            if (seen != wid) {
                dport_seen.write(idx * PORT_BUCKETS + b, wid);
                ddports = ddports + 1;
            }
            b = (bit<32>)hdr.tcp.srcPort[9:0];
            sport_seen.read(seen, idx * PORT_BUCKETS + b);
            if (seen != wid) {
                sport_seen.write(idx * PORT_BUCKETS + b, wid);
                dsports = dsports + 1;
            }
        } else {
            s2c_pkts = s2c_pkts + 1;
            s2c_bytes = s2c_bytes + plen;
            if ((fl & (F_SYN | F_ACK)) == (F_SYN | F_ACK)) { s2c_synack = s2c_synack + 1; }
            if ((fl & F_RST) != 0) { s2c_rst = s2c_rst + 1; }
            if (meta.has_word == 1 && meta.first_word == W_HTTP) { http_resp = http_resp + 1; }
        }

        // ---- features (exactly what the model and the digests see)
        meta.feat.c2s_pkts = c2s_pkts;
        meta.feat.s2c_pkts = s2c_pkts;
        meta.feat.c2s_bytes64 = c2s_bytes >> 6;
        meta.feat.s2c_bytes64 = s2c_bytes >> 6;
        meta.feat.c2s_syn = c2s_syn;
        meta.feat.c2s_pure_ack = c2s_pack;
        meta.feat.c2s_rst = c2s_rst;
        meta.feat.c2s_fin = c2s_fin;
        meta.feat.s2c_synack = s2c_synack;
        meta.feat.s2c_rst = s2c_rst;
        meta.feat.http_req = http_req;
        meta.feat.http_resp = http_resp;
        meta.feat.distinct_dports = ddports;
        meta.feat.distinct_sports = dsports;
        bit<48> age_us = now - start;
        meta.feat.win_age_ms = (bit<32>)(age_us >> 10);
        if (c2s_pkts > s2c_pkts) { meta.feat.pkt_asym = c2s_pkts - s2c_pkts; }
        else { meta.feat.pkt_asym = 0; }
        if (http_req > http_resp) { meta.feat.unanswered_req = http_req - http_resp; }
        else { meta.feat.unanswered_req = 0; }

        if (c2s) {
            // ---- snapshot trigger (collect): power-of-two c2s_pkts or a new ~1 s tick
            bit<16> tick = (bit<16>)(age_us >> 20);
            bool new_tick = tick != ltick;
            if (new_tick) { ltick = tick; }
            bool snap_point = ((c2s_pkts & (c2s_pkts - 1)) == 0) || new_tick;
            if (m == 1 && meta.rep.kind == 0 && snap_point) {
                meta.rep.kind = 1;
                meta.rep.blocked = (bit<8>)blk;
                meta.rep.host_idx = (bit<16>)idx;
                meta.rep.win_id = wid;
                meta.rep.dropped = dropped;
                meta.rep.ts_us = now;
                copy_to_report.apply(meta.feat, meta.rep);
            }

            // ---- classify
#ifdef CLASSIFY_EVERY
            bool classify_point = (c2s_pkts & CLASSIFY_MASK) == 0;
#else
            bool classify_point = snap_point;
#endif
            if ((m == 2 || m == 3) && blk == 0 && c2s_pkts >= MIN_PKTS && classify_point) {
                bit<1> label;
                model.apply(meta.feat, label);
                bit<32> vt; verdicts_total.read(vt, idx); verdicts_total.write(idx, vt + 1);
                if (label == 1) {
                    bit<32> va; verdicts_anom.read(va, idx); verdicts_anom.write(idx, va + 1);
                    if (m == 2) {
                        blk = 1;
                        if (meta.rep.kind == 0) {
                            meta.rep.kind = 2;
                            meta.rep.blocked = 1;
                            meta.rep.host_idx = (bit<16>)idx;
                            meta.rep.win_id = wid;
                            meta.rep.dropped = dropped;
                            meta.rep.ts_us = now;
                            copy_to_report.apply(meta.feat, meta.rep);
                        }
                    }
                }
            }

            // ---- drop
            if (m == 2 && blk == 1) {
                drop();
                dropped = dropped + 1;
                bit<32> dt; dropped_total.read(dt, idx); dropped_total.write(idx, dt + 1);
            }
        }

        // ---- write state back
        blocked.write(idx, blk);
        last_tick.write(idx, ltick);
        dropped_pkts.write(idx, dropped);
        r_c2s_pkts.write(idx, c2s_pkts);
        r_s2c_pkts.write(idx, s2c_pkts);
        r_c2s_bytes.write(idx, c2s_bytes);
        r_s2c_bytes.write(idx, s2c_bytes);
        r_c2s_syn.write(idx, c2s_syn);
        r_c2s_pure_ack.write(idx, c2s_pack);
        r_c2s_rst.write(idx, c2s_rst);
        r_c2s_fin.write(idx, c2s_fin);
        r_s2c_synack.write(idx, s2c_synack);
        r_s2c_rst.write(idx, s2c_rst);
        r_http_req.write(idx, http_req);
        r_http_resp.write(idx, http_resp);
        r_distinct_dports.write(idx, ddports);
        r_distinct_sports.write(idx, dsports);

        if (meta.rep.kind != 0) {
            digest<report_t>(1, meta.rep);
        }
    }
}

/*************************************************************************
 * Egress: timing registers for performance measurements only
 *************************************************************************/
control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t sm) {
    register<bit<32>>(1)    t_count;
    register<bit<64>>(1)    t_sum;
    register<bit<32>>(1)    t_max;
    register<bit<64>>(1)    t_sumsq;       // sum of d^2 (exact std)
    register<bit<32>>(4096) t_hist;        // 4 us buckets (0..16.4 ms), last bucket = overflow
    register<bit<32>>(4096) qmax_by_sec;   // max enq_qdepth on the server port per ~1 s

    apply {
        if (hdr.tcp.isValid()) {
            bit<32> total = (bit<32>)(sm.egress_global_timestamp - sm.ingress_global_timestamp);
            bit<32> d = 0;
            if (total > sm.deq_timedelta) { d = total - sm.deq_timedelta; }
            bit<32> c; t_count.read(c, 0); t_count.write(0, c + 1);
            bit<64> s; t_sum.read(s, 0); t_sum.write(0, s + (bit<64>)d);
            bit<64> s2; t_sumsq.read(s2, 0); t_sumsq.write(0, s2 + (bit<64>)d * (bit<64>)d);
            bit<32> mx; t_max.read(mx, 0);
            if (d > mx) { t_max.write(0, d); }
            bit<32> bkt = d >> 2;
            if (bkt > 4095) { bkt = 4095; }
            bit<32> h; t_hist.read(h, bkt); t_hist.write(bkt, h + 1);
        }
        if (sm.egress_port == SRV_PORT) {
            bit<32> sec = (bit<32>)((sm.ingress_global_timestamp >> 20) & 4095);
            bit<32> q; qmax_by_sec.read(q, sec);
            if ((bit<32>)sm.enq_qdepth > q) { qmax_by_sec.write(sec, (bit<32>)sm.enq_qdepth); }
        }
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) { apply { } }

control MyDeparser(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.ipv4_opt);
        packet.emit(hdr.tcp);
        packet.emit(hdr.tcp_opt);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(),
         MyComputeChecksum(), MyDeparser()) main;
