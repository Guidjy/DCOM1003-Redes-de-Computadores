#!/usr/bin/env python3
"""P4Runtime controller: pushes the pipeline, installs ipv4_fwd, sets the mode register,
and receives digests (snapshots, block events, window-end summaries).

Digest handling follows the three rules in PLAN.md: the DigestEntry is registered before
traffic starts, every DigestList is acknowledged, and the record is decoded field by
field in report_t order (generated from features.yaml).

Registers are read and written through BMv2's Thrift API (the P4Runtime register
support in BMv2 is limited); P4Runtime is used for the pipeline, tables and digests.
"""
import os
import queue
import sys
import threading
import time

import grpc
import yaml
from google.protobuf import text_format
from p4.config.v1 import p4info_pb2
from p4.v1 import p4runtime_pb2, p4runtime_pb2_grpc

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from network import GRPC_PORT, THRIFT_PORT, hosts_table  # noqa: E402

with open(os.path.join(ROOT, "features.yaml")) as _f:
    FEATURES = yaml.safe_load(_f)["features"]
REPORT_HEAD = ["kind", "host_idx", "win_id", "blocked", "dropped", "ts_us"]
REPORT_FIELDS = REPORT_HEAD + FEATURES
KIND_NAMES = {1: "snapshot", 2: "block", 3: "window_end"}


class _ReqQueue(queue.Queue):
    _END = object()

    def __iter__(self):
        return iter(self.get, self._END)

    def close(self):
        self.put(self._END)


class Controller:
    def __init__(self, json_path, p4info_path=None, grpc_addr=f"127.0.0.1:{GRPC_PORT}",
                 thrift_port=THRIFT_PORT, device_id=0):
        self.json_path = json_path
        self.p4info_path = p4info_path or json_path.replace(".json", ".p4info.txtpb")
        self.device_id = device_id
        self.p4info = p4info_pb2.P4Info()
        with open(self.p4info_path) as f:
            text_format.Merge(f.read(), self.p4info)
        self.channel = grpc.insecure_channel(grpc_addr)
        self.stub = p4runtime_pb2_grpc.P4RuntimeStub(self.channel)
        self.reqs = _ReqQueue()
        self.arb = queue.Queue()
        self.on_digest = None          # callback(dict) for every decoded record
        self.digest_count = 0
        self._stream = self.stub.StreamChannel(iter(self.reqs))
        self._thread = threading.Thread(target=self._rx, daemon=True)
        self._thread.start()
        self.thrift_port = thrift_port
        self._thrift = None
        self._thrift_lock = threading.Lock()

    # ---------------------------------------------------------------- P4Runtime
    def _rx(self):
        try:
            for msg in self._stream:
                if msg.HasField("arbitration"):
                    self.arb.put(msg.arbitration)
                elif msg.HasField("digest"):
                    self._handle_digest(msg.digest)
                elif msg.HasField("error"):
                    print("P4Runtime stream error:", msg.error, file=sys.stderr)
        except grpc.RpcError as e:
            if e.code() != grpc.StatusCode.CANCELLED:
                print("P4Runtime stream closed:", e, file=sys.stderr)

    def _handle_digest(self, dl):
        ack = p4runtime_pb2.StreamMessageRequest()
        ack.digest_ack.digest_id = dl.digest_id
        ack.digest_ack.list_id = dl.list_id
        self.reqs.put(ack)
        for d in dl.data:
            members = d.struct.members
            rec = {k: int.from_bytes(m.bitstring, "big") for k, m in zip(REPORT_FIELDS, members)}
            self.digest_count += 1
            if self.on_digest:
                self.on_digest(rec)

    def _id(self, kind, name):
        for e in getattr(self.p4info, kind):
            if e.preamble.name == name or e.preamble.alias == name:
                return e
        raise KeyError(f"{kind} {name} not in p4info")

    def setup(self, install_fwd=True, digests=True):
        req = p4runtime_pb2.StreamMessageRequest()
        req.arbitration.device_id = self.device_id
        req.arbitration.election_id.low = 1
        self.reqs.put(req)
        self.arb.get(timeout=10)

        cfg = p4runtime_pb2.SetForwardingPipelineConfigRequest()
        cfg.device_id = self.device_id
        cfg.election_id.low = 1
        cfg.action = p4runtime_pb2.SetForwardingPipelineConfigRequest.VERIFY_AND_COMMIT
        cfg.config.p4info.CopyFrom(self.p4info)
        with open(self.json_path, "rb") as f:
            cfg.config.p4_device_config = f.read()
        self.stub.SetForwardingPipelineConfig(cfg)

        if install_fwd:
            self.install_forwarding()
        if digests and len(self.p4info.digests):
            self.register_digest()

    def _write(self, entity_setter, utype=p4runtime_pb2.Update.INSERT):
        req = p4runtime_pb2.WriteRequest()
        req.device_id = self.device_id
        req.election_id.low = 1
        u = req.updates.add()
        u.type = utype
        entity_setter(u.entity)
        self.stub.Write(req)

    def install_forwarding(self):
        table = self._id("tables", "MyIngress.ipv4_fwd")
        action = self._id("actions", "MyIngress.set_port")
        for _name, ip, _mac, port in hosts_table():
            def setter(ent, ip=ip, port=port):
                te = ent.table_entry
                te.table_id = table.preamble.id
                m = te.match.add()
                m.field_id = table.match_fields[0].id
                m.exact.value = bytes(int(x) for x in ip.split("."))
                te.action.action.action_id = action.preamble.id
                p = te.action.action.params.add()
                p.param_id = action.params[0].id
                p.value = port.to_bytes(2, "big")
            self._write(setter)

    def register_digest(self, max_timeout_ns=5_000_000, max_list_size=64,
                        ack_timeout_ns=50_000_000):
        dg = self.p4info.digests[0]

        def setter(ent):
            de = ent.digest_entry
            de.digest_id = dg.preamble.id
            de.config.max_timeout_ns = max_timeout_ns
            de.config.max_list_size = max_list_size
            de.config.ack_timeout_ns = ack_timeout_ns
        self._write(setter)

    def close(self):
        self.reqs.close()
        self.channel.close()

    # ---------------------------------------------------------------- Thrift registers
    def _client(self):
        if self._thrift is None:
            import runtime_CLI
            services = runtime_CLI.RuntimeAPI.get_thrift_services(runtime_CLI.PreType.SimplePre)
            self._thrift = runtime_CLI.thrift_connect("127.0.0.1", self.thrift_port, services)[0]
        return self._thrift

    def reg_read(self, name, index=None):
        with self._thrift_lock:
            c = self._client()
            if index is None:
                return list(c.bm_register_read_all(0, name))
            return c.bm_register_read(0, name, index)

    def reg_write(self, name, index, value):
        with self._thrift_lock:
            self._client().bm_register_write(0, name, index, value)

    def reg_reset(self, name):
        with self._thrift_lock:
            self._client().bm_register_reset(0, name)

    def set_mode(self, mode):
        self.reg_write("MyIngress.mode", 0, int(mode))

    def get_mode(self):
        return self.reg_read("MyIngress.mode", 0)


def wait_for_switch(port=GRPC_PORT, timeout=20):
    import socket
    t0 = time.time()
    while time.time() - t0 < timeout:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False
