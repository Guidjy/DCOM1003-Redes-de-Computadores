#!/usr/bin/env python3
"""Measure BMv2's packet-rate ceiling (Phase 1).

tcpreplay replays a pcap of 64-byte TCP SYNs (h_i -> srv:80, varying source ports) at a
fixed rate from each of N clients. Offered load = packets received on the switch's client
veths (s1-ethI rx); processed = packets BMv2 transmitted toward srv (s1-eth9 tx). srv's
kernel answers each SYN with a RST, so the switch also carries the reverse traffic, as in
a real flood. Links are unshaped (--no-limits) so BMv2 is the bottleneck.

  sudo $(which python3) perf/capacity.py [--json build/main_none.json] [--clients 2]
Writes eval/results/capacity_<label>.csv.
"""
import argparse
import csv
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "topo"))
import controller as ctl_mod  # noqa: E402
import network  # noqa: E402
from mininet.log import setLogLevel  # noqa: E402

DEFAULT_RATES = [2000, 5000, 10000, 15000, 20000, 25000, 30000, 40000, 60000]


def sysfs(intf, stat):
    with open(f"/sys/class/net/{intf}/statistics/{stat}") as f:
        return int(f.read())


def make_pcap(path, i, n=2000, dport=80, flags="S"):
    from scapy.all import IP, TCP, Ether, wrpcap
    pkts = [Ether(src=network.host_mac(i), dst=network.host_mac(network.SRV_PORT))
            / IP(src=network.host_ip(i), dst=network.SRV_IP)
            / TCP(sport=10000 + k, dport=dport, flags=flags, seq=k) for k in range(n)]
    wrpcap(path, pkts)


def run_rate(net, hosts, rate, dur, pcaps):
    per = max(1, rate // len(hosts))
    rx0 = [sysfs(f"s1-eth{i}", "rx_packets") for i in hosts]
    tx0 = sysfs(f"s1-eth{network.SRV_PORT}", "tx_packets")
    t0 = time.time()
    for i in hosts:
        net.get(f"h{i}").cmd(f"tcpreplay -q -i eth0 --pps={per} --duration={dur} --loop=0 "
                             f"{pcaps[i]} > /tmp/tcpreplay_h{i}.txt 2>&1 &")
    for i in hosts:
        net.get(f"h{i}").cmd("wait")
    elapsed = time.time() - t0
    time.sleep(1.5)  # let BMv2 drain its queues
    offered = sum(sysfs(f"s1-eth{i}", "rx_packets") - r for i, r in zip(hosts, rx0))
    processed = sysfs(f"s1-eth{network.SRV_PORT}", "tx_packets") - tx0
    return {"target_pps": rate, "offered": offered, "processed": processed,
            "offered_pps": round(offered / dur), "processed_pps": round(processed / dur),
            "loss_pct": round(100 * (1 - processed / offered), 2) if offered else None,
            "wall_s": round(elapsed, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=os.path.join(ROOT, "build", "main_none.json"))
    ap.add_argument("--clients", type=int, default=2)
    ap.add_argument("--mode", type=int, default=0)
    ap.add_argument("--dur", type=int, default=5)
    ap.add_argument("--rates", type=lambda s: [int(x) for x in s.split(",")], default=DEFAULT_RATES)
    ap.add_argument("--label", default=None)
    a = ap.parse_args()
    label = a.label or f"{os.path.basename(a.json).replace('.json', '')}_m{a.mode}"
    out = os.path.join(ROOT, "eval", "results", f"capacity_{label}.csv")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    setLogLevel("warning")
    hosts = list(range(1, a.clients + 1))
    pcaps = {}
    for i in hosts:
        pcaps[i] = f"/tmp/syn_h{i}.pcap"
        make_pcap(pcaps[i], i)
    net = network.build_net(a.json, no_limits=True)
    ctl = ctl_mod.Controller(a.json)
    rows = []
    try:
        ctl.setup()
        if a.mode:
            ctl.set_mode(a.mode)
        for rate in a.rates:
            row = run_rate(net, hosts, rate, a.dur, pcaps)
            print(row, flush=True)
            rows.append(row)
            time.sleep(1)
    finally:
        ctl.close()
        net.stop()
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
