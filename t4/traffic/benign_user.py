#!/usr/bin/env python3
"""Benign HTTP user model (PLAN.md, Traffic per role).

Sessions of 3-15 page views with exponential think time between views and a longer
pause between sessions. 'heavy' users fetch 4 resources in parallel and download often.
Every request is logged: ts, endpoint, status, latency_s, bytes, ok (5 s timeout).
"""
import argparse
import csv
import random
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

TIMEOUT = 5.0


def pick(rng, download_share):
    if rng.random() < download_share:
        return "GET", "/download"
    r = rng.random()
    if r < 0.30:
        return "GET", "/"
    if r < 0.70:
        return "GET", f"/item/{rng.randint(1, 500)}"
    if r < 0.92:
        return "GET", f"/search?q={rng.choice(['shoes', 'hat', 'lamp', 'desk', 'cable'])}"
    return "POST", "/login"


def endpoint_label(ep):
    path = ep.split("?")[0]
    return "/item" if path.startswith("/item/") else path


class User:
    def __init__(self, a):
        self.a = a
        self.rng = random.Random(a.seed)
        self.base = f"http://{a.server}"
        self.lock = threading.Lock()
        self.local = threading.local()
        self.f = open(a.log, "w", newline="") if a.log else sys.stdout
        self.w = csv.writer(self.f)
        self.w.writerow(["ts", "method", "endpoint", "status", "latency_s", "bytes", "ok"])

    def session(self):
        if not self.a.keepalive:
            s = requests.Session()
            s.headers["Connection"] = "close"
            return s
        if not hasattr(self.local, "s"):
            self.local.s = requests.Session()
        return self.local.s

    def fetch(self, method, ep):
        t0 = time.time()
        status, n, ok = 0, 0, 0
        try:
            s = self.session()
            if method == "POST":
                r = s.post(self.base + ep, data={"user": "alice", "pw": "x"}, timeout=TIMEOUT)
            else:
                r = s.get(self.base + ep, timeout=TIMEOUT)
            status, n, ok = r.status_code, len(r.content), int(r.status_code == 200)
            if not self.a.keepalive:
                s.close()
        except requests.RequestException:
            pass
        lat = time.time() - t0
        with self.lock:
            self.w.writerow([f"{t0:.3f}", method, endpoint_label(ep), status, f"{lat:.4f}", n, ok])
            self.f.flush()

    def run(self):
        end = time.time() + self.a.duration
        par = 4 if self.a.profile == "heavy" else 1
        pool = ThreadPoolExecutor(par)
        while time.time() < end:
            for _ in range(self.rng.randint(3, 15)):
                if time.time() >= end:
                    break
                reqs = [pick(self.rng, self.a.download_share) for _ in range(par)]
                list(pool.map(lambda mr: self.fetch(*mr), reqs))
                time.sleep(min(self.rng.expovariate(1 / self.a.think_mean), 30))
            time.sleep(min(self.rng.expovariate(1 / (3 * self.a.think_mean)), 30))
        pool.shutdown()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="10.0.0.9")
    ap.add_argument("--profile", choices=["normal", "heavy"], default="normal")
    ap.add_argument("--think-mean", type=float, default=2.0)
    ap.add_argument("--download-share", type=float, default=0.05)
    ap.add_argument("--keepalive", type=int, default=1)
    ap.add_argument("--duration", type=float, default=300)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--log", default=None)
    User(ap.parse_args()).run()


if __name__ == "__main__":
    main()
