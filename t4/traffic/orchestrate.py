#!/usr/bin/env python3
"""Run orchestrator (PLAN.md, Life of one run).

  # whole dataset: draws scenarios from seeds and runs each in a fresh subprocess
  sudo $(which python3) traffic/orchestrate.py collect --runs 0-59 [--duration 300]

  # one scenario file with any program/mode (used by collect and by eval/run_eval.py)
  sudo $(which python3) traffic/orchestrate.py run runs/run_017/scenario.yaml \
       --json build/main_none.json --mode 1 --out runs/run_017

Each run directory holds scenario.yaml, snapshots.csv (collect mode), events.csv
(block / window-end digests), switch.json (interface counters, registers, loss), and
logs/ (gunicorn, benign request logs, attack tool output).
"""
import argparse
import csv
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "topo"))
VENV_BIN = os.path.dirname(sys.executable)
PY = sys.executable
os.environ["PATH"] = VENV_BIN + os.pathsep + os.environ.get("PATH", "")

N_CLIENTS = 8
SRV_BW = 5            # Mbit/s, see NOTES.md (BMv2 capacity)
ATTACK_DELAY = 5      # s after benign start

# Intensity levels, aggressive (0) to low-and-slow (3). Sized to BMv2's measured capacity.
ATTACKS = {
    "syn_flood": [{"gap_us": g} for g in (2500, 4000, 6000, 10000)],
    "ack_flood": [{"gap_us": g} for g in (2500, 4000, 6000, 10000)],
    "rst_flood": [{"gap_us": g} for g in (2500, 4000, 6000, 10000)],
    "http_flood": [{"rate": r} for r in (100, 60, 35, 20)],
    "port_scan": [{"max_rate": r} for r in (300, 150, 60, 30)],
    "conn_exhaustion": [{"sockets": s} for s in (300, 150, 100, 50)],
}


def intensity_str(role, p):
    if role.endswith("_flood") and "gap_us" in p:
        return f"{p['gap_us']}us"
    if role == "http_flood":
        return f"{p['rate']}rps"
    if role == "port_scan":
        return f"{p['scan']}_{p['max_rate']}pps"
    if role == "conn_exhaustion":
        return f"{p['sockets']}s_{p['interval_s']}i"
    return "-"


def draw_scenario(run_id, n_attackers=None):
    rng = random.Random(run_id)
    if n_attackers is None:
        n_attackers = 0 if run_id % 6 == 0 else 3      # 10 of 60 runs are benign-only
    ports = list(range(1, N_CLIENTS + 1))
    rng.shuffle(ports)
    attack_types = rng.sample(sorted(ATTACKS), n_attackers)
    hosts = {}
    for k, port in enumerate(ports):
        name = f"h{port}"
        if k < n_attackers:
            role = attack_types[k]
            level = rng.randrange(4)
            p = dict(ATTACKS[role][level])
            if role == "port_scan":
                p["scan"] = rng.choice(["sS", "sT"])
            if role == "conn_exhaustion":
                p["interval_s"] = rng.randint(5, 15)
            hosts[name] = {"role": role, "level": level, **p}
        elif rng.random() < 0.7:
            hosts[name] = {"role": "benign", "profile": "normal",
                           "think_mean_s": round(rng.uniform(0.5, 5.0), 2),
                           "keepalive": rng.choice([0, 1]), "download_share": 0.05}
        else:
            hosts[name] = {"role": "benign", "profile": "heavy",
                           "think_mean_s": round(rng.uniform(0.5, 3.0), 2),
                           "keepalive": rng.choice([0, 1]),
                           "download_share": round(rng.uniform(0.1, 0.5), 2)}
    return {"seed": run_id, "run_id": run_id,
            "hosts": dict(sorted(hosts.items(), key=lambda kv: int(kv[0][1:])))}


# ------------------------------------------------------------------ one run
class DigestWriter:
    """Writes snapshots (kind 1) and events (kinds 2, 3) with labels from the scenario."""

    def __init__(self, outdir, scn):
        from controller import FEATURES, KIND_NAMES
        self.kinds = KIND_NAMES
        self.scn = scn
        self.lock = threading.Lock()
        head = ["run_id", "host_idx", "win_id", "role", "attack_type", "intensity", "level",
                "label", "ts_us", "blocked", "dropped"] + FEATURES
        self.fs = open(os.path.join(outdir, "snapshots.csv"), "w", newline="")
        self.fe = open(os.path.join(outdir, "events.csv"), "w", newline="")
        self.ws = csv.DictWriter(self.fs, fieldnames=head, extrasaction="ignore")
        self.we = csv.DictWriter(self.fe, fieldnames=["event", "rx_wall"] + head,
                                 extrasaction="ignore")
        self.ws.writeheader()
        self.we.writeheader()
        self.counts = {1: 0, 2: 0, 3: 0}

    def __call__(self, rec):
        h = self.scn["hosts"].get(f"h{rec['host_idx']}", {"role": "unknown"})
        role = h["role"]
        rec = dict(rec, run_id=self.scn["run_id"],
                   role=role if role in ("benign", "idle") else "attacker",
                   attack_type="none" if role == "benign" else role,
                   intensity=intensity_str(role, h), level=h.get("level", -1),
                   label=0 if role in ("benign", "idle") else 1)
        with self.lock:
            self.counts[rec["kind"]] = self.counts.get(rec["kind"], 0) + 1
            if rec["kind"] == 1:
                self.ws.writerow(rec)
            else:
                self.we.writerow(dict(rec, event=self.kinds[rec["kind"]],
                                      rx_wall=f"{time.time():.3f}"))

    def close(self):
        with self.lock:
            self.fs.close()
            self.fe.close()


STALL_LIMIT_S = 3.0   # a run whose VM froze longer than this is redone (see NOTES.md)


class StallWatch:
    """Detects VM freezes: VirtualBox sometimes stops scheduling the guest for 1-3 minutes
    (kernel "rcu_preempt detected stalls"). The guest clock keeps running, so a thread that
    wakes every 0.25 s sees a jump. Records the longest and total stall in the run."""

    def __init__(self, tick=0.25):
        self.tick, self.max_gap, self.stalls, self.total = tick, 0.0, [], 0.0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        last = time.monotonic()
        while not self._stop.wait(self.tick):
            now = time.monotonic()
            gap = now - last - self.tick
            if gap > 1.0:
                self.stalls.append([round(time.time() - gap, 1), round(gap, 1)])
                self.total += gap
            self.max_gap = max(self.max_gap, gap)
            last = now

    def start(self):
        self._t.start()

    def stop(self):
        self._stop.set()
        self._t.join()
        return {"max_stall_s": round(self.max_gap, 2), "stall_total_s": round(self.total, 1),
                "stalls": self.stalls}


def if_stats():
    out = {}
    for i in range(1, N_CLIENTS + 2):
        d = f"/sys/class/net/s1-eth{i}/statistics"
        out[f"s1-eth{i}"] = {k: int(open(f"{d}/{k}").read())
                             for k in ("rx_packets", "tx_packets", "rx_dropped", "tx_dropped")}
    return out


def start_server(srv, logdir):
    srv.cmd(f"export PATH={VENV_BIN}:$PATH")
    for k, v in [("net.ipv4.tcp_syncookies", 0), ("net.ipv4.tcp_max_syn_backlog", 64),
                 ("net.core.somaxconn", 64)]:
        srv.cmd(f"sysctl -qw {k}={v}")
    got = srv.cmd("sysctl -n net.ipv4.tcp_syncookies").strip()
    srv.cmd(f"cd {ROOT} && gunicorn -c app/gunicorn.conf.py app.server:app "
            f"> {logdir}/gunicorn.log 2>&1 &")
    for _ in range(50):
        if ":80 " in srv.cmd("ss -ltn"):
            return got
        time.sleep(0.2)
    raise RuntimeError("gunicorn did not start")


def run_scenario(scn, json_path, mode, duration, outdir, srv_bw=SRV_BW, hooks=None,
                 sw_path=None, pin_switch=None):
    """Run one scenario. hooks: optional objects with start(net, ctl, outdir) / stop()."""
    import controller as ctl_mod
    import network
    from mininet.log import setLogLevel

    setLogLevel("warning")
    logdir = os.path.join(outdir, "logs")
    os.makedirs(logdir, exist_ok=True)
    with open(os.path.join(outdir, "scenario.yaml"), "w") as f:
        yaml.safe_dump(scn, f, sort_keys=False)
    subprocess.run(["mn", "-c"], capture_output=True)

    net = network.build_net(json_path, sw_path, srv_bw=srv_bw)
    ctl = ctl_mod.Controller(json_path)
    writer = DigestWriter(outdir, scn)
    ctl.on_digest = writer
    info = {"run_id": scn["run_id"], "mode": mode, "json": os.path.basename(json_path),
            "duration": duration, "srv_bw": srv_bw, "t_start": time.time()}
    hooks = hooks or []
    try:
        ctl.setup()
        ctl.set_mode(mode)
        sw_pid = int(subprocess.run(["pgrep", "-n", "simple_switch"], capture_output=True,
                                    text=True).stdout.split()[0])
        info["switch_pid"] = sw_pid
        if pin_switch is not None:
            subprocess.run(["taskset", "-a", "-cp", str(pin_switch), str(sw_pid)],
                           capture_output=True)
        srv = net.get("srv")
        info["srv_syncookies"] = start_server(srv, logdir)
        for name in scn["hosts"]:
            net.get(name).cmd(f"export PATH={VENV_BIN}:$PATH; cd {ROOT}")
        if0 = if_stats()
        watch = StallWatch()
        watch.start()
        for hk in hooks:
            hk.start(net, ctl, outdir)
        t0 = time.time()
        for name, h in scn["hosts"].items():
            if h["role"] != "benign":
                continue
            net.get(name).cmd(
                f"{PY} traffic/benign_user.py --profile {h['profile']} "
                f"--think-mean {h['think_mean_s']} --download-share {h['download_share']} "
                f"--keepalive {h['keepalive']} --duration {duration} "
                f"--seed {scn['seed'] * 100 + int(name[1:])} "
                f"--log {logdir}/{name}_benign.csv > {logdir}/{name}_benign.err 2>&1 &")
        time.sleep(ATTACK_DELAY)
        for name, h in scn["hosts"].items():
            r = h["role"]
            if r in ("benign", "idle"):    # idle: attacker slot silenced (no-attack baseline)
                continue
            if r.endswith("_flood") and r != "http_flood":
                args = f"{h['gap_us']}"
            elif r == "http_flood":
                args = f"{h['rate']} {scn['seed'] * 100 + int(name[1:])}"
            elif r == "port_scan":
                args = f"{h['scan']} {h['max_rate']}"
            else:
                args = f"{h['sockets']} {h['interval_s']}"
            net.get(name).cmd(f"PYTHON={PY} bash traffic/attacks.sh {r} {duration - ATTACK_DELAY} "
                              f"{network.SRV_IP} {args} > {logdir}/{name}_{r}.log 2>&1 &")
        while time.time() - t0 < duration:
            time.sleep(1)
        if1 = if_stats()
        info.update(watch.stop())
        for hk in hooks:
            hk.stop()
        # registers at the end of the run (cumulative and current-window state)
        regs = {}
        for r in ["dropped_total", "verdicts_total", "verdicts_anom", "blocked", "win_id",
                  "r_c2s_pkts"]:
            try:
                regs[r] = ctl.reg_read(f"MyIngress.{r}")[:N_CLIENTS + 2]
            except Exception:  # basic.p4 has none of these
                pass
        try:   # max enq_qdepth on the server port per ~1 s (index = (ts_us >> 20) & 4095)
            q = ctl.reg_read("MyEgress.qmax_by_sec")
            regs["qmax_by_sec_nonzero"] = {i: v for i, v in enumerate(q) if v}
        except Exception:
            pass
        delta = {k: {s: if1[k][s] - if0[k][s] for s in if1[k]} for k in if1}
        rx = sum(v["rx_packets"] for v in delta.values())
        tx = sum(v["tx_packets"] for v in delta.values())
        info.update({"t_end": time.time(), "if_delta": delta, "switch_rx": rx, "switch_tx": tx,
                     "switch_loss_pct": round(100 * (rx - tx) / rx, 3) if rx else None,
                     "registers": regs, "digests": writer.counts})
    finally:
        for name in list(scn["hosts"]) + ["srv"]:
            try:
                net.get(name).cmd("pkill -f benign_user.py; pkill -f attacks.sh; pkill hping3; "
                                  "pkill nmap; pkill -f slowloris; pkill -f http_flood.py; "
                                  "pkill -f gunicorn")
            except Exception:
                pass
        time.sleep(1)
        writer.close()
        ctl.close()
        net.stop()
        with open(os.path.join(outdir, "switch.json"), "w") as f:
            json.dump(info, f, indent=1)
    return info


# ------------------------------------------------------------------ CLI
def parse_range(s):
    out = []
    for part in s.split(","):
        a, _, b = part.partition("-")
        out += list(range(int(a), int(b or a) + 1))
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--runs", default="0-59")
    c.add_argument("--duration", type=int, default=300)
    c.add_argument("--json", default=os.path.join(ROOT, "build", "main_none.json"))
    c.add_argument("--outdir", default=os.path.join(ROOT, "runs"))
    c.add_argument("--skip-existing", action="store_true")
    c.add_argument("--attempts", type=int, default=3,
                   help="tries per run when the VM freezes for more than STALL_LIMIT_S")
    r = sub.add_parser("run")
    r.add_argument("scenario")
    r.add_argument("--json", required=True)
    r.add_argument("--mode", type=int, required=True)
    r.add_argument("--duration", type=int, default=300)
    r.add_argument("--out", required=True)
    r.add_argument("--srv-bw", type=float, default=SRV_BW)
    s = sub.add_parser("scenario", help="print the scenario drawn for a run id")
    s.add_argument("run_id", type=int)
    a = ap.parse_args()

    if a.cmd == "scenario":
        print(yaml.safe_dump(draw_scenario(a.run_id), sort_keys=False))
    elif a.cmd == "run":
        with open(a.scenario) as f:
            scn = yaml.safe_load(f)
        info = run_scenario(scn, a.json, a.mode, a.duration, a.out, srv_bw=a.srv_bw)
        print(json.dumps({k: info.get(k) for k in ("run_id", "switch_loss_pct", "max_stall_s",
                                                    "digests")}))
    else:
        for run_id in parse_range(a.runs):
            out = os.path.join(a.outdir, f"run_{run_id:03d}")
            if a.skip_existing and os.path.exists(os.path.join(out, "switch.json")):
                continue
            for attempt in range(1, a.attempts + 1):
                stall = collect_one(a, run_id, out)
                if stall is None or stall <= STALL_LIMIT_S:
                    break
                # keep the frozen attempt for the record, then redo the run
                keep = os.path.join(a.outdir, "_stalled", f"run_{run_id:03d}_try{attempt}")
                os.makedirs(os.path.dirname(keep), exist_ok=True)
                shutil.rmtree(keep, ignore_errors=True)
                shutil.move(out, keep)
                print(f"    VM stall {stall:.1f}s > {STALL_LIMIT_S}s: moved to {keep}"
                      + ("; retrying" if attempt < a.attempts else "; giving up"), flush=True)


def collect_one(a, run_id, out):
    """One collect-mode run in a subprocess. Returns the longest VM stall (s), or None."""
    os.makedirs(out, exist_ok=True)
    scn = draw_scenario(run_id)
    with open(os.path.join(out, "scenario.yaml"), "w") as f:
        yaml.safe_dump(scn, f, sort_keys=False)
    t0 = time.time()
    p = subprocess.run([PY, os.path.abspath(__file__), "run",
                        os.path.join(out, "scenario.yaml"), "--json", a.json,
                        "--mode", "1", "--duration", str(a.duration), "--out", out],
                       capture_output=True, text=True)
    last = (p.stdout.strip().splitlines() or [""])[-1]
    print(f"[{time.strftime('%H:%M:%S')}] run {run_id:03d} rc={p.returncode} "
          f"{time.time() - t0:.0f}s {last}", flush=True)
    if p.returncode != 0:
        with open(os.path.join(out, "error.txt"), "w") as f:
            f.write(p.stdout + "\n" + p.stderr)
        return None
    try:
        with open(os.path.join(out, "switch.json")) as f:
            return json.load(f).get("max_stall_s")
    except (OSError, ValueError):
        return None

if __name__ == "__main__":
    main()
