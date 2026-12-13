/* P0 baseline for performance tests: IPv4 forwarding table only, plus the same egress
 * timing registers as main.p4 so the measurement code costs the same in every variant.
 * Same table name/action as main.p4, so the controller installs it unchanged.
 */
#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_IPV4 = 0x0800;
const bit<8>  PROTO_TCP = 6;
const bit<9>  SRV_PORT  = 9;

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

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    ipv4_opt_t ipv4_opt;
    tcp_t      tcp;
}

struct metadata_t { }

parser MyParser(packet_in packet, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t sm) {
    state start {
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
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) { apply { } }

control MyIngress(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    action drop() { mark_to_drop(sm); }
    action set_port(bit<9> port) { sm.egress_spec = port; }
    table ipv4_fwd {
        key = { hdr.ipv4.dstAddr: exact; }
        actions = { set_port; drop; }
        size = 64;
        default_action = drop();
    }
    apply {
        if (hdr.ipv4.isValid()) { ipv4_fwd.apply(); } else { drop(); }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    register<bit<32>>(1)    t_count;
    register<bit<64>>(1)    t_sum;
    register<bit<32>>(1)    t_max;
    register<bit<64>>(1)    t_sumsq;
    register<bit<32>>(4096) t_hist;        // 4 us buckets, last = overflow
    register<bit<32>>(4096) qmax_by_sec;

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
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(),
         MyComputeChecksum(), MyDeparser()) main;
