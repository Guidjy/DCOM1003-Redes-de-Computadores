#!/usr/bin/env python3
"""Performance experiment A: what the model costs the switch (PLAN.md).

Variants (no attack, links unshaped so BMv2 is the bottleneck, switch pinned to its cores):
  P0 basic.json            plain forwarding
  P1 main_none.json mode 0 feature collection only
  P2 main_dt.json   mode 3 decision tree at snapshot points (as deployed), never drops
  P3 main_rf.json   mode 3 random forest, same
  P2e main_dt_every.json mode 3 decision tree on every eligible c2s packet (worst case)
  P3e main_rf_every.json mode 3 random forest, same
Per variant:
  * byte throughput: iperf3 -P 4 from h1 and h2 to srv (TCP goodput, retransmits)
  * packet throughput: tcpreplay rate search with 64-byte TCP SYNs, highest rate < 1% loss
  * processing delay + switch jitter at 10/50/90% of P0's packet rate: egress registers
  * one-way delay + RFC 3550 flow jitter: nanosecond kernel timestamps (AF_PACKET) on
    s1-eth1 (in) / s1-eth9 (out)
  * switch CPU % and RSS (psutil) during each delay test
Raw samples go to eval/results/perf_a/<variant>/; the summary to eval/results/perf_a.csv.

  sudo $(which python3) perf/throughput.py [--variants P0,P1,P2,P3] [--repeats 5]
"""
import argparse
import signal
import collections
import csv
import json
import os
import statistics
import subprocess
import sys
import threading
import time

import numpy as np
import psutil

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "topo"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "traffic"))
os.environ["PATH"] = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")
import capacity  # noqa: E402
import controller as ctl_mod  # noqa: E402
import network  # noqa: E402
import read_delay_hist  # noqa: E402
from orchestrate import STALL_LIMIT_S, StallWatch  # noqa: E402
from mininet.log import setLogLevel  # noqa: E402

VARIANTS = {"P0": ("basic", None), "P1": ("main_none", 0), "P2": ("main_dt", 3),
            "P3": ("main_rf", 3), "P2e": ("main_dt_every", 3), "P3e": ("main_rf_every", 3)}
SWITCH_CPUS = "2,3"
GEN_CPUS = "0,1"
RATES = [2000, 4000, 6000, 7000, 8000, 9000, 10000, 11000, 12000, 13000, 14000, 16000, 18000]
OUT = os.path.join(ROOT, "eval", "results", "perf_a")


class Env:
    def __init__(self, variant):
        prog, self.mode = VARIANTS[variant]
        self.json = os.path.join(ROOT, "build", f"{prog}.json")
        subprocess.run(["mn", "-c"], capture_output=True)
        self.net = network.build_net(self.json, no_limits=True)
        self.ctl = ctl_mod.Controller(self.json)
        self.ctl.setup(digests=False)
        if self.mode is not None:
            self.ctl.set_mode(self.mode)
        pid = int(subprocess.run(["pgrep", "-n", "simple_switch"], capture_output=True,
                                 text=True).stdout.split()[0])
        subprocess.run(["taskset", "-a", "-cp", SWITCH_CPUS, str(pid)], capture_output=True)
        self.proc = psutil.Process(pid)
        for i in (1, 2):
            self.net.get(f"h{i}").cmd(f"taskset -cp {GEN_CPUS} $$ > /dev/null")

    def close(self):
        self.ctl.close()
        self.net.stop()


# ---------------------------------------------------------------- byte throughput
class TrialTimeout(Exception):
    pass


def _alarm(signum, frame):
    raise TrialTimeout()


def guarded(fn, *args, attempts=3, limit_s=600, **kw):
    """Run one trial; repeat it if the VM froze for more than STALL_LIMIT_S meanwhile
    (a freeze looks like loss and delay to every measurement here).
    limit_s: hard limit per attempt. A trial that overruns raises TrialTimeout (SIGALRM sent
    by the kernel to this process, so no AppArmor signal mediation is involved); main()
    abandons that variant and moves on, so nothing can hang the whole experiment."""
    for k in range(attempts):
        w = StallWatch()
        w.start()
        old = signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(int(limit_s))
        try:
            out = fn(*args, **kw)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
            st = w.stop()
        if st["max_stall_s"] <= STALL_LIMIT_S:
            return out
        print(f"  VM stall {st['max_stall_s']:.1f}s during {fn.__name__}; "
              + ("repeating" if k < attempts - 1 else "keeping the last attempt"), flush=True)
    return out


def iperf(env, dur=30):
    srv = env.net.get("srv")
    srv.cmd("pkill iperf3; iperf3 -s -p 5201 -D; iperf3 -s -p 5202 -D")
    time.sleep(1)
    for i, port in ((1, 5201), (2, 5202)):
        env.net.get(f"h{i}").cmd(f"iperf3 -c {network.SRV_IP} -p {port} -t {dur} -P 4 -J "
                                 f"> /tmp/iperf_h{i}.json 2>&1 &")
    for i in (1, 2):
        env.net.get(f"h{i}").cmd("wait")
    srv.cmd("pkill iperf3")
    mbps, retr = 0.0, 0
    for i in (1, 2):
        try:
            j = json.load(open(f"/tmp/iperf_h{i}.json"))
            mbps += j["end"]["sum_received"]["bits_per_second"] / 1e6
            retr += j["end"]["sum_sent"].get("retransmits", 0)
        except (ValueError, KeyError):
            pass
    return {"mbps": round(mbps, 2), "retransmits": retr}


# ---------------------------------------------------------------- packet throughput
def rate_search(env, pcaps, dur=10):
    rows, best = [], 0
    for rate in RATES:
        r = capacity.run_rate(env.net, [1, 2], rate, dur, pcaps)
        rows.append(r)
        if r["loss_pct"] is not None and r["loss_pct"] < 1.0:
            best = r["offered_pps"]
        elif r["loss_pct"] is not None and r["loss_pct"] > 10:
            break
        time.sleep(1)
    return best, rows


# ---------------------------------------------------------------- delay
class NsCapture:
    """Kernel-timestamped capture of TCP packets from SRC_IP on one interface, in one
    direction ("in" = received by the switch port, "out" = sent by it). Same timestamps as
    tcpdump/libpcap (packet tap, SO_TIMESTAMPNS), but stoppable without signals: AppArmor's
    tcpdump profile refuses signals from some callers (e.g. processes started from the
    VS Code snap), so `pkill tcpdump` cannot end a capture there.
    Records (ts_ns, (src, sport, seq)) like the old tcpdump parser."""
    SO_TIMESTAMPNS, PACKET_OUTGOING, ETH_P_ALL = 35, 4, 0x0003

    def __init__(self, iface, direction, src_ip="10.0.0.1"):
        import socket
        import struct
        self._socket, self._struct = socket, struct
        self.src = socket.inet_aton(src_ip)
        self.want_out = direction == "out"
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(self.ETH_P_ALL))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 2**20)
        self.sock.setsockopt(socket.SOL_SOCKET, self.SO_TIMESTAMPNS, 1)
        self.sock.bind((iface, 0))
        self.sock.settimeout(0.2)
        self.rows, self._stop = [], threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        socket, struct = self._socket, self._struct
        while not self._stop.is_set():
            try:
                data, anc, _, addr = self.sock.recvmsg(256, socket.CMSG_SPACE(16))
            except socket.timeout:
                continue
            if (addr[2] == self.PACKET_OUTGOING) != self.want_out:
                continue
            # bound to ETH_P_ALL: the kernel passes transmitted frames only to all-protocol taps
            if len(data) < 54 or data[12:14] != b"\x08\x00" or data[23] != 6 \
                    or data[26:30] != self.src:
                continue
            ts = None
            for level, typ, val in anc:
                if level == socket.SOL_SOCKET and typ == self.SO_TIMESTAMPNS:
                    sec, nsec = struct.unpack("qq", val[:16])
                    ts = sec * 10**9 + nsec
            if ts is None:
                continue
            ihl = (data[14] & 0x0F) * 4
            sport, = struct.unpack("!H", data[14 + ihl:16 + ihl])
            seq, = struct.unpack("!I", data[18 + ihl:22 + ihl])
            self.rows.append((ts, ("10.0.0.1", str(sport), str(seq))))

    def stop(self):
        time.sleep(0.5)               # let in-flight packets reach the out side
        self._stop.set()
        self._t.join()
        self.sock.close()
        return self.rows


def one_way(ins, outs):
    """ins/outs: lists of (ts_ns, key) from NsCapture."""
    q = collections.defaultdict(collections.deque)
    for ts, k in ins:
        q[k].append(ts)
    d = []
    for ts, k in outs:
        if q[k]:
            d.append((ts - q[k].popleft()) / 1000.0)   # us
    if not d:
        return {}
    d = np.array(d)
    # RFC 3550 interarrival jitter over the matched packet sequence
    j = 0.0
    for a, b in zip(d[:-1], d[1:]):
        j += (abs(b - a) - j) / 16
    return {"owd_n": int(len(d)), "owd_mean_us": round(float(d.mean()), 2),
            "owd_p50_us": round(float(np.percentile(d, 50)), 2),
            "owd_p99_us": round(float(np.percentile(d, 99)), 2),
            "owd_jitter_rfc3550_us": round(j, 2), "_samples": d}


def delay_test(env, pcaps, rate, dur, capture, tag):
    read_delay_hist.reset(env.ctl)      # basic.p4 has the same egress registers
    if capture:
        cin = NsCapture("s1-eth1", "in")
        cout = NsCapture("s1-eth9", "out")
        time.sleep(0.5)
    env.proc.cpu_percent()
    cpu = []
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            time.sleep(1)
            cpu.append(env.proc.cpu_percent())
    t = threading.Thread(target=sample, daemon=True)
    t.start()
    r = capacity.run_rate(env.net, [1, 2], rate, dur, pcaps)
    stop.set()
    t.join()
    res = {"rate_pps": rate, "loss_pct": r["loss_pct"],
           "cpu_pct": round(statistics.mean(cpu), 1) if cpu else None,
           "rss_mb": round(env.proc.memory_info().rss / 2**20, 1)}
    s = read_delay_hist.read(env.ctl)
    hist = s.pop("hist")
    res.update({f"proc_{k}": v for k, v in s.items()})
    with open(os.path.join(OUT, f"{tag}_hist.json"), "w") as f:
        json.dump(hist, f)
    if capture:
        ins, outs = cin.stop(), cout.stop()
        ow = one_way(ins, outs)
        ow["owd_captured_in"], ow["owd_captured_out"] = len(ins), len(outs)
        samples = ow.pop("_samples", None)
        if samples is not None:
            np.save(os.path.join(OUT, f"{tag}_owd_us.npy"), samples)
        res.update(ow)
    return res


def static_size(variant):
    prog = VARIANTS[variant][0]
    path = os.path.join(ROOT, "build", f"{prog}.json")
    j = json.load(open(path))
    reg_bits = sum(r["size"] * r["bitwidth"] for r in j.get("register_arrays", []))
    conds = sum(1 for p in j.get("pipelines", []) for c in p.get("conditionals", []))
    ct = None
    ctf = os.path.join(ROOT, "build", "compile_times.txt")
    if os.path.exists(ctf):
        for line in open(ctf):
            if line.startswith(prog + " "):
                ct = float(line.split()[1])
    return {"json_bytes": os.path.getsize(path), "register_bytes": reg_bits // 8,
            "bmv2_conditionals": conds, "compile_s": ct}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variants", default="P0,P1,P2,P3,P2e,P3e")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--search-repeats", type=int, default=3)
    ap.add_argument("--dur", type=int, default=30)
    ap.add_argument("--p0-pps", type=float, default=None,
                    help="P0's max packet rate (measured first if omitted)")
    ap.add_argument("--skip-existing", action="store_true",
                    help="skip variants already in eval/results/perf_a.csv (resume)")
    a = ap.parse_args()
    setLogLevel("warning")
    os.makedirs(OUT, exist_ok=True)
    pcaps = {}
    for i in (1, 2):
        pcaps[i] = f"/tmp/syn_h{i}.pcap"
        capacity.make_pcap(pcaps[i], i)
    summary_path = os.path.join(ROOT, "eval", "results", "perf_a.csv")
    raw_path = os.path.join(OUT, "raw.jsonl")
    p0 = a.p0_pps
    done = {}
    if os.path.exists(summary_path):
        done = {r["variant"]: r for r in csv.DictReader(open(summary_path))}
    if p0 is None and "P0" in done:
        p0 = float(done["P0"]["max_pps_mean"])
    for v in a.variants.split(","):
        if a.skip_existing and v in done:
            print(f"{v}: already in {summary_path}, skipped", flush=True)
            continue
        env = Env(v)
        try:
            row = {"variant": v, **static_size(v)}
            best = []
            for k in range(a.search_repeats):
                b, rows = guarded(rate_search, env, pcaps, limit_s=len(RATES) * 40)
                best.append(b)
                with open(raw_path, "a") as f:
                    f.write(json.dumps({"variant": v, "test": "rate_search", "rep": k,
                                        "rows": rows}) + "\n")
            row["max_pps_mean"] = round(statistics.mean(best))
            row["max_pps_ci95"] = round(1.96 * statistics.stdev(best) / len(best) ** .5) \
                if len(best) > 1 else 0
            if v == "P0" and p0 is None:
                p0 = row["max_pps_mean"]
            ip = []
            for k in range(a.repeats):
                r = guarded(iperf, env, a.dur, limit_s=a.dur * 3 + 60)
                ip.append(r["mbps"])
                with open(raw_path, "a") as f:
                    f.write(json.dumps({"variant": v, "test": "iperf", "rep": k, **r}) + "\n")
            row["iperf_mbps_mean"] = round(statistics.mean(ip), 2)
            row["iperf_mbps_ci95"] = round(1.96 * statistics.stdev(ip) / len(ip) ** .5, 2) \
                if len(ip) > 1 else 0
            if p0:
                for frac in (0.1, 0.5, 0.9):
                    reps = []
                    for k in range(a.repeats):
                        r = guarded(delay_test, env, pcaps, int(p0 * frac), a.dur, limit_s=a.dur * 3 + 60,
                                    capture=(k == 0),
                                       tag=f"{v}_{int(frac * 100)}_{k}")
                        reps.append(r)
                        with open(raw_path, "a") as f:
                            f.write(json.dumps({"variant": v, "test": "delay", "load": frac,
                                                "rep": k, **r}) + "\n")
                    pre = f"l{int(frac * 100)}_"
                    for key in ("proc_mean_us", "proc_p99_us", "proc_jitter_pdv_us",
                                "proc_std_us", "cpu_pct", "loss_pct"):
                        vals = [r[key] for r in reps if r.get(key) is not None]
                        if vals:
                            row[pre + key] = round(statistics.mean(vals), 2)
                            row[pre + key + "_ci95"] = round(
                                1.96 * statistics.stdev(vals) / len(vals) ** .5, 2) \
                                if len(vals) > 1 else 0
                    for key in ("owd_mean_us", "owd_p99_us", "owd_jitter_rfc3550_us"):
                        if key in reps[0]:
                            row[pre + key] = reps[0][key]
                    row[pre + "rss_mb"] = reps[-1]["rss_mb"]
            print(json.dumps(row), flush=True)
            exists = os.path.exists(summary_path)
            prev = list(csv.DictReader(open(summary_path))) if exists else []
            prev = [p for p in prev if p["variant"] != v] + [row]
            keys = sorted({k for p in prev for k in p}, key=lambda k: (k != "variant", k))
            with open(summary_path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=keys)
                w.writeheader()
                w.writerows(prev)
        except TrialTimeout:
            print(f"{v}: a trial exceeded its time limit; variant abandoned "
                  f"(rerun with --skip-existing to redo it)", flush=True)
            with open(raw_path, "a") as f:
                f.write(json.dumps({"variant": v, "test": "timeout"}) + "\n")
        finally:
            env.close()


if __name__ == "__main__":
    main()
