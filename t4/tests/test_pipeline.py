#!/usr/bin/env python3
"""Phase 2 gate: hand-crafted packets against main.p4 (toy DT model: c2s_syn > 20).

  sudo $(which python3) tests/test_pipeline.py [--sw debug|perf] [--skip-window]

Checks every counter, the distinct-port sets, HTTP detection (incl. TCP options and short
payloads), snapshot digests, block + drop in enforce mode, classify-only mode, and the
30 s lazy window reset with its window-end digest.
"""
import argparse
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "topo"))

import controller as ctl_mod  # noqa: E402
import network  # noqa: E402
from mininet.log import setLogLevel  # noqa: E402

PY = sys.executable
SEND = os.path.join(HERE, "send.py")
FAILS = []


def check(name, got, want):
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: got {got}, want {want}")
    if not ok:
        FAILS.append(name)


def send(host, *specs):
    out = host.cmd(f"{PY} {SEND} {network.SRV_IP} {' '.join(specs)}")
    time.sleep(0.5)
    return out.strip()


def regs(ctl, idx):
    names = ["c2s_pkts", "s2c_pkts", "c2s_bytes", "s2c_bytes", "c2s_syn", "c2s_pure_ack",
             "c2s_rst", "c2s_fin", "s2c_synack", "s2c_rst", "http_req", "http_resp",
             "distinct_dports", "distinct_sports"]
    r = {n: ctl.reg_read(f"MyIngress.r_{n}", idx) for n in names}
    for n in ["win_id", "blocked", "dropped_pkts", "verdicts_total", "verdicts_anom"]:
        r[n] = ctl.reg_read(f"MyIngress.{n}", idx)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sw", choices=["debug", "perf"], default="perf")
    ap.add_argument("--skip-window", action="store_true")
    a = ap.parse_args()
    sw = network.SW_DEBUG if a.sw == "debug" else network.default_sw_path()
    setLogLevel("warning")
    json_path = os.path.join(ROOT, "build", "main_dt.json")
    net = network.build_net(json_path, sw)
    ctl = ctl_mod.Controller(json_path)
    digests = []
    ctl.on_digest = digests.append
    try:
        ctl.setup()
        h1, h2, h3, srv = net.get("h1", "h2", "h3", "srv")
        # srv: nothing listens on 80/81 during this test, so the kernel answers RST.

        print("\n== reachability (non-TCP forwarded, not counted)")
        out = h1.cmd(f"ping -c 2 -W 1 {network.SRV_IP}")
        check("ping h1->srv", " 0% packet loss" in out, True)
        check("ICMP not counted", ctl.reg_read("MyIngress.r_c2s_pkts", 1), 0)

        print("\n== mode 1 (collect): counters and digests from h1")
        ctl.set_mode(1)
        send(h1, "S:1000:80::3")                 # 3 SYNs, sports 1000-1002 -> srv RST,ACK x3
        send(h1, "A:2000:80")                    # pure ACK -> srv RST
        send(h1, "PA:2001:80:GET_/_HTTP/1.1")    # HTTP request -> srv RST
        send(h1, "PA:2002:80:POST_/login:1:1")   # HTTP request with TCP options
        send(h1, "PA:2003:80:GE")                # 2-byte payload: no lookahead, not a request
        send(h1, "PA:2004:80:XYZW")              # 4 bytes, not a method
        send(h1, "F:2005:81")                    # FIN, second dport
        send(h1, "R:2006:80")                    # RST (srv stays silent)
        r = regs(ctl, 1)
        check("c2s_pkts", r["c2s_pkts"], 10)
        check("c2s_syn", r["c2s_syn"], 3)
        check("c2s_pure_ack", r["c2s_pure_ack"], 1)
        check("c2s_fin", r["c2s_fin"], 1)
        check("c2s_rst", r["c2s_rst"], 1)
        check("http_req", r["http_req"], 2)
        check("distinct_dports", r["distinct_dports"], 2)
        check("distinct_sports", r["distinct_sports"], 10)
        check("s2c_rst (srv resets all but the RST)", r["s2c_rst"], 9)
        check("s2c_pkts", r["s2c_pkts"], 9)
        check("s2c_synack", r["s2c_synack"], 0)
        check("c2s_bytes > 0", r["c2s_bytes"] > 0, True)
        check("win_id", r["win_id"], 1)
        check("no parser error-induced loss of later counters", r["blocked"], 0)

        print("\n== server side: SYN-ACK and HTTP response detection (real listener)")
        srv.cmd("python3 -c \"import socket,time\n"
                "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                "s.bind(('0.0.0.0',8000));s.listen(5)\n"
                "c,_=s.accept();c.recv(100);c.sendall(b'HTTP/1.0 200 OK\\r\\n\\r\\nhi');time.sleep(0.5);c.close()\" &")
        time.sleep(1)
        out = h2.cmd(f"{PY} -c \"import socket;s=socket.create_connection(('{network.SRV_IP}',8000));"
                     f"s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n');print(s.recv(100))\"")
        time.sleep(1)
        r = regs(ctl, 2)
        check("h2 got response", "200 OK" in out, True)
        check("h2 s2c_synack", r["s2c_synack"], 1)
        check("h2 http_req", r["http_req"], 1)
        check("h2 http_resp", r["http_resp"], 1)
        check("h2 c2s_syn", r["c2s_syn"], 1)
        check("h2 c2s_fin >= 1", r["c2s_fin"] >= 1, True)

        snaps = [d for d in digests if d["kind"] == 1]
        h1s = [d for d in snaps if d["host_idx"] == 1]
        print(f"\n== digests: {len(digests)} total, {len(h1s)} snapshots for h1")
        check("h1 snapshots include c2s_pkts 1,2,4,8",
              {1, 2, 4, 8} <= {d["c2s_pkts"] for d in h1s}, True)
        last = h1s[-1] if h1s else {}
        check("snapshot carries http_req", last.get("http_req") is not None, True)
        if h1s:
            d8 = [d for d in h1s if d["c2s_pkts"] == 8][0]
            check("snapshot pkt_asym = sat(c2s - s2c)", d8["pkt_asym"],
                  max(d8["c2s_pkts"] - d8["s2c_pkts"], 0))

        # The model runs at snapshot points: c2s_pkts a power of two (>= MIN_PKTS = 8) or a
        # new ~1 s tick. 40 SYNs sent within one tick are classified at 8, 16 and 32; the toy
        # model (c2s_syn > 20) fires only at 32.
        print("\n== mode 3 (classify-only): verdicts counted at snapshot points, never blocks")
        ctl.set_mode(3)
        t = time.time()
        send(h3, "S:3000:80::40")
        check("h3 burst sent within one tick (< 1 s)", time.time() - t < 1.0, True)
        r = regs(ctl, 3)
        check("h3 c2s_syn", r["c2s_syn"], 40)
        check("h3 verdicts_total (pkts 8, 16, 32)", r["verdicts_total"], 3)
        check("h3 verdicts_anom (pkt 32)", r["verdicts_anom"], 1)
        check("h3 not blocked", r["blocked"], 0)
        check("h3 nothing dropped", r["dropped_pkts"], 0)

        print("\n== mode 2 (enforce): SYN flood from h4 gets blocked")
        ctl.set_mode(2)
        h4 = net.get("h4")
        n0 = len(digests)
        srv.cmd("tcpdump -l -i eth0 -n 'tcp and src host 10.0.0.4' > /tmp/h4.txt 2>/dev/null &")
        time.sleep(1)
        send(h4, "S:4000:80::40")
        time.sleep(1)
        srv.cmd("pkill -INT tcpdump")
        time.sleep(0.5)
        got_at_srv = int(srv.cmd("wc -l < /tmp/h4.txt").strip() or 0)
        r = regs(ctl, 4)
        check("h4 blocked", r["blocked"], 1)
        check("h4 dropped (syn 32..40; the blocking packet too)", r["dropped_pkts"], 9)
        check("h4 c2s_syn keeps counting", r["c2s_syn"], 40)
        check("srv saw only 31 SYNs from h4", got_at_srv, 31)
        check("h4 classified until blocked (8, 16, 32)", r["verdicts_total"], 3)
        blocks = [d for d in digests[n0:] if d["kind"] == 2]
        check("one block digest", len(blocks), 1)
        if blocks:
            check("block digest at c2s_syn 32", blocks[0]["c2s_syn"], 32)
        send(h2, "S:5000:80::3")
        check("h2 unaffected", ctl.reg_read("MyIngress.blocked", 2), 0)

        if not a.skip_window:
            print("\n== window reset after 30 s (waiting 31 s)")
            time.sleep(31)
            n0 = len(digests)
            send(h4, "S:6000:80")
            r = regs(ctl, 4)
            check("h4 win_id incremented", r["win_id"], 2)
            check("h4 unblocked", r["blocked"], 0)
            check("h4 counters reset", (r["c2s_pkts"], r["c2s_syn"], r["dropped_pkts"]), (1, 1, 0))
            check("h4 distinct_sports reset", r["distinct_sports"], 1)
            ends = [d for d in digests[n0:] if d["kind"] == 3 and d["host_idx"] == 4]
            check("window-end digest", len(ends), 1)
            if ends:
                e = ends[0]
                check("window-end: blocked, dropped, c2s_syn",
                      (e["blocked"], e["dropped"], e["c2s_syn"]), (1, 9, 40))
                check("window-end age >= 30 s", e["win_age_ms"] * 1024 >= 30_000_000, True)
    finally:
        ctl.close()
        net.stop()
    print(f"\n{'ALL PASSED' if not FAILS else 'FAILED: ' + ', '.join(FAILS)}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
