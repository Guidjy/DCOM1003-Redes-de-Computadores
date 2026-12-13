/* Equivalence harness: includes the same generated model as main.p4.
 * A packet with EtherType 0x88B5 carries the 17 features (bit<32> each, features.yaml
 * order) plus a label field. The switch writes the model's label into it and sends the
 * packet back out of its ingress port. Build with -DMODEL_DT or -DMODEL_RF.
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

const bit<16> TYPE_FEAT = 0x88B5;

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

struct headers_t {
    ethernet_t ethernet;
    feat_hdr_t feat;
}

struct metadata_t { }

parser HParser(packet_in packet, out headers_t hdr, inout metadata_t meta,
               inout standard_metadata_t sm) {
    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_FEAT: parse_feat;
            default: accept;
        }
    }
    state parse_feat {
        packet.extract(hdr.feat);
        transition accept;
    }
}

control HVerify(inout headers_t hdr, inout metadata_t meta) { apply { } }

control HIngress(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    Model() model;
    CopyFromHeader() copy_from_header;
    apply {
        if (!hdr.feat.isValid()) { mark_to_drop(sm); return; }
        features_t f;
        copy_from_header.apply(hdr.feat, f);
        bit<1> label;
        model.apply(f, label);
        hdr.feat.label = (bit<32>)label;
        sm.egress_spec = sm.ingress_port;
    }
}

control HEgress(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    apply { }
}

control HCompute(inout headers_t hdr, inout metadata_t meta) { apply { } }

control HDeparser(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.feat);
    }
}

V1Switch(HParser(), HVerify(), HIngress(), HEgress(), HCompute(), HDeparser()) main;
