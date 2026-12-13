"""1 Hz resource sampler used as an orchestrator hook (PLAN.md, Performance measurements).

Per second: simple_switch CPU % and RSS; gunicorn workers' total CPU %; srv connections in
SYN-RECV and ESTAB (ss inside srv's namespace via mnexec); tc byte/drop counters of the
server-facing qdisc s1-eth9. Writes <outdir>/resources.csv.
"""
import csv
import os
import re
import subprocess
import threading
import time

import psutil


def _tc_counters(dev="s1-eth9"):
    out = subprocess.run(["tc", "-s", "qdisc", "show", "dev", dev],
                         capture_output=True, text=True).stdout
    sent = re.findall(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+)", out)
    b = sum(int(s[0]) for s in sent[:1])
    d = sum(int(s[2]) for s in sent)
    return b, d


class ResourceSampler:
    def __init__(self, interval=1.0):
        self.interval = interval
        self._stop = threading.Event()

    def start(self, net, ctl, outdir):
        self.srv_pid = net.get("srv").pid
        pid = int(subprocess.run(["pgrep", "-n", "simple_switch"], capture_output=True,
                                 text=True).stdout.split()[0])
        self.sw = psutil.Process(pid)
        self.sw.cpu_percent()
        self.f = open(os.path.join(outdir, "resources.csv"), "w", newline="")
        self.w = csv.writer(self.f)
        self.w.writerow(["ts", "switch_cpu_pct", "switch_rss_mb", "gunicorn_cpu_pct",
                         "srv_syn_recv", "srv_estab", "tc_bytes", "tc_drops"])
        self._gprocs = {}
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _gunicorn_cpu(self):
        total = 0.0
        for p in psutil.process_iter(["pid", "cmdline"]):
            cmd = " ".join(p.info["cmdline"] or [])
            if "gunicorn" in cmd and "app.server" in cmd:
                if p.pid not in self._gprocs:
                    self._gprocs[p.pid] = p
                    p.cpu_percent()
                    continue
                try:
                    total += self._gprocs[p.pid].cpu_percent()
                except psutil.Error:
                    pass
        return total

    def _ss(self):
        out = subprocess.run(["mnexec", "-a", str(self.srv_pid), "ss", "-tan"],
                             capture_output=True, text=True).stdout
        return out.count("SYN-RECV"), out.count("ESTAB")

    def _loop(self):
        nxt = time.time()
        while not self._stop.is_set():
            try:
                syn, est = self._ss()
                b, d = _tc_counters()
                self.w.writerow([f"{time.time():.3f}", self.sw.cpu_percent(),
                                 round(self.sw.memory_info().rss / 2**20, 1),
                                 round(self._gunicorn_cpu(), 1), syn, est, b, d])
                self.f.flush()
            except (psutil.Error, OSError):
                pass
            nxt += self.interval
            time.sleep(max(0, nxt - time.time()))

    def stop(self):
        self._stop.set()
        self.t.join(timeout=3)
        self.f.close()


class ProbeHook:
    """Runs perf/probe_client.py on one host for the duration of the run."""

    def __init__(self, host, duration, py):
        self.host, self.duration, self.py = host, duration, py

    def start(self, net, ctl, outdir):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.h = net.get(self.host)
        self.h.cmd(f"{self.py} {root}/perf/probe_client.py --duration {self.duration} "
                   f"--log {outdir}/logs/probe_{self.host}.csv > /dev/null 2>&1 &")

    def stop(self):
        pass
