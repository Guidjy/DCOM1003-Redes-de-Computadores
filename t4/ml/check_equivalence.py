#!/usr/bin/env python3
"""BMv2 equivalence check (PLAN.md, Proving equivalence, check 2).

Starts simple_switch with build/harness_<kind>.json on a veth pair, pushes feature vectors
(EtherType 0x88B5, 17 x bit<32> + label) through it with a raw socket, and compares the
switch's labels with scikit-learn (predict_proba > threshold) and with the Python mirror.

  sudo $(which python3) ml/check_equivalence.py ml/models/dt.joblib [--n 10000]
  sudo $(which python3) ml/check_equivalence.py ml/models/rf.joblib

Vectors: held-out test snapshots (ml/test_vectors.csv, written by the notebook) plus
random vectors near every threshold of the model (x = floor(t), floor(t) + 1), which is
where a conversion error would show. Writes eval/results/equivalence_<kind>.json.
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import time

import joblib
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import p4gen  # noqa: E402

ETH_TYPE = 0x88B5
VETH_SW, VETH_HOST = "eqv0", "eqv1"
THRIFT = 9191


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def boundary_vectors(bundle, feats, n, rng):
    """Random vectors where one used feature sits exactly at / just above a threshold."""
    m = bundle["model"]
    trees = [m.tree_] if bundle["kind"] == "dt" else [e.tree_ for e in m.estimators_]
    names = bundle["features"]
    splits = [(names[t.feature[i]], int(np.floor(t.threshold[i])))
              for t in trees for i in range(t.node_count) if t.children_left[i] != -1]
    X = rng.integers(0, 2000, size=(n, len(feats)))
    for k in range(n):
        for _ in range(3):
            f, thr = splits[rng.integers(len(splits))]
            X[k, feats.index(f)] = max(0, thr + int(rng.integers(0, 2)))
    return X


def run_switch(json_path, X):
    sh(f"ip link del {VETH_SW}")
    sh(f"ip link add {VETH_SW} type veth peer name {VETH_HOST}")
    for v in (VETH_SW, VETH_HOST):
        sh(f"ip link set {v} up; sysctl -qw net.ipv6.conf.{v}.disable_ipv6=1")
    sw = subprocess.Popen(["simple_switch", "--thrift-port", str(THRIFT), "--device-id", "7",
                           "-i", f"0@{VETH_SW}", json_path],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_TYPE))
    s.bind((VETH_HOST, 0))
    s.settimeout(0.5)
    n_f = X.shape[1]
    fmt = ">" + "I" * (n_f + 1)
    labels = {}
    try:
        pending = list(range(len(X)))
        for attempt in range(5):
            for start in range(0, len(pending), 200):
                batch = pending[start:start + 200]
                for i in batch:
                    eth = struct.pack(">6s6sH", b"\x02\x00\x00\x00\x00\x01",
                                      i.to_bytes(6, "big"), ETH_TYPE)
                    s.send(eth + struct.pack(fmt, *[int(v) for v in X[i]], 0xFFFFFFFF))
                deadline = time.time() + 2
                want = set(batch)
                while want and time.time() < deadline:
                    try:
                        pkt = s.recv(2048)
                    except socket.timeout:
                        continue
                    i = int.from_bytes(pkt[6:12], "big")
                    vals = struct.unpack(fmt, pkt[14:14 + 4 * (n_f + 1)])
                    if vals[-1] != 0xFFFFFFFF:     # skip our own outgoing copy, if seen
                        labels[i] = vals[-1]
                        want.discard(i)
            pending = [i for i in range(len(X)) if i not in labels]
            if not pending:
                break
    finally:
        s.close()
        sw.terminate()
        sw.wait()
        sh(f"ip link del {VETH_SW}")
    return np.array([labels.get(i, -1) for i in range(len(X))])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--n", type=int, default=10000)
    ap.add_argument("--vectors", default=os.path.join(HERE, "test_vectors.csv"))
    a = ap.parse_args()
    bundle = joblib.load(a.bundle)
    kind = bundle["kind"]
    feats = p4gen.load_features()
    rng = np.random.default_rng(0)
    parts = []
    if os.path.exists(a.vectors):
        tv = pd.read_csv(a.vectors)[feats].to_numpy(dtype=np.int64)
        parts.append(tv[rng.permutation(len(tv))[: a.n // 2]])
    parts.append(boundary_vectors(bundle, feats, a.n - sum(len(p) for p in parts), rng))
    X_all = np.vstack(parts)
    X_model = X_all[:, [feats.index(f) for f in bundle["features"]]]

    json_path = os.path.join(ROOT, "build", f"harness_{kind}.json")
    t0 = time.time()
    got = run_switch(json_path, X_all)
    ref = p4gen.sklearn_predict(bundle, X_model)
    mir = p4gen.mirror_predict(bundle, X_model)
    answered = got >= 0
    res = {"kind": kind, "vectors": int(len(X_all)), "answered": int(answered.sum()),
           "agree_bmv2_sklearn": int((got[answered] == ref[answered]).sum()),
           "agree_bmv2_mirror": int((got[answered] == mir[answered]).sum()),
           "agree_mirror_sklearn": int((mir == ref).sum()),
           "anomalous_share": round(float(ref.mean()), 4),
           "seconds": round(time.time() - t0, 1)}
    if kind == "rf":
        p = bundle["model"].predict_proba(X_model.astype(np.float64))[:, 1]
        dis = np.nonzero(answered & (got != ref))[0]
        res["disagreements_mean_proba"] = [round(float(p[i]), 7) for i in dis[:20]]
    res["agreement_pct"] = round(100 * res["agree_bmv2_sklearn"] / max(1, res["answered"]), 4)
    print(json.dumps(res, indent=1))
    out = os.path.join(ROOT, "eval", "results", f"equivalence_{kind}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    return 0 if res["answered"] == len(X_all) and res["agree_bmv2_sklearn"] == len(X_all) else 1


if __name__ == "__main__":
    sys.exit(main())
