#!/usr/bin/env python3
"""Response-time probe: curl /item/1 once per second (5 s timeout), log connect time,
time to first byte, total time and HTTP code. Requests are launched on schedule even if
an earlier one is still waiting, so a stalled server shows up as failures, not gaps."""
import argparse
import subprocess
import threading
import time

FMT = "%{http_code} %{time_connect} %{time_starttransfer} %{time_total}"


def one(url, t0, out, lock):
    p = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "5", "-H", "Connection: close",
                        "-w", FMT, url], capture_output=True, text=True)
    parts = (p.stdout.split() + ["0"] * 4)[:4]
    code = int(parts[0]) if parts[0].isdigit() else 0
    with lock:
        out.write(f"{t0:.3f},{code},{parts[1]},{parts[2]},{parts[3]},{int(code == 200)}\n")
        out.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://10.0.0.9/item/1")
    ap.add_argument("--duration", type=float, default=300)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    lock = threading.Lock()
    with open(a.log, "w") as out:
        out.write("ts,http_code,connect_s,ttfb_s,total_s,ok\n")
        start = time.time()
        k = 0
        threads = []
        while time.time() - start < a.duration:
            t = threading.Thread(target=one, args=(a.url, time.time(), out, lock))
            t.start()
            threads.append(t)
            k += 1
            time.sleep(max(0, start + k - time.time()))
        for t in threads:
            t.join()


if __name__ == "__main__":
    main()
