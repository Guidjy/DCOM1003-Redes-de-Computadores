#!/usr/bin/env python3
"""Mininet + BMv2 topology: s1 with clients h1-h8 on ports 1-8 and srv on port 9.

Client links 100 Mbit/s, server link 10 Mbit/s with a ~100 packet queue (the bottleneck),
1 ms delay each, static ARP. Must run as root.

Interactive use:
  sudo python3 topo/network.py --json build/main_none.json [--mode 1] [--no-limits]
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
UTILS = os.path.abspath(os.path.join(ROOT, "..", "..", "..", "utils"))
sys.path.insert(0, UTILS)

from mininet.link import TCLink  # noqa: E402
from mininet.log import setLogLevel  # noqa: E402
from mininet.net import Mininet  # noqa: E402
from p4_mininet import P4Host  # noqa: E402
from p4runtime_switch import P4RuntimeSwitch  # noqa: E402

N_CLIENTS = 8
SRV_PORT = 9
SRV_IP = "10.0.0.9"
SW_DEBUG = "/usr/local/bin/simple_switch_grpc"
SW_PERF = "/opt/bmv2-perf/bin/simple_switch_grpc"
GRPC_PORT = 50051
THRIFT_PORT = 9090


def host_ip(i):
    return f"10.0.0.{i}"


def host_mac(i):
    return f"08:00:00:00:00:{i:02x}"


def hosts_table():
    """(name, ip, mac, switch port) for every host, including srv."""
    rows = [(f"h{i}", host_ip(i), host_mac(i), i) for i in range(1, N_CLIENTS + 1)]
    rows.append(("srv", SRV_IP, host_mac(SRV_PORT), SRV_PORT))
    return rows


def default_sw_path():
    return SW_PERF if os.path.exists(SW_PERF) else SW_DEBUG


def build_net(json_path, sw_path=None, client_bw=100, srv_bw=10, srv_queue=100,
              delay="1ms", no_limits=False, log_file="/tmp/p4s.s1.log", pcap=None,
              log_console=False):
    sw_path = sw_path or default_sw_path()
    net = Mininet(controller=None, link=TCLink, autoSetMacs=False, autoStaticArp=False)
    s1 = net.addSwitch("s1", cls=P4RuntimeSwitch, sw_path=sw_path,
                       json_path=os.path.abspath(json_path),
                       grpc_port=GRPC_PORT, thrift_port=THRIFT_PORT,
                       device_id=0, pcap_dump=pcap,
                       log_file=log_file, log_console=log_console)
    for name, ip, mac, port in hosts_table():
        h = net.addHost(name, cls=P4Host, ip=ip + "/24", mac=mac)
        if no_limits:
            net.addLink(h, s1, port2=port, cls=TCLink)
        elif port == SRV_PORT:
            net.addLink(h, s1, port2=port, bw=srv_bw, delay=delay,
                        max_queue_size=srv_queue, use_htb=True)
        else:
            net.addLink(h, s1, port2=port, bw=client_bw, delay=delay, use_htb=True)
    # BMv2 reads each port with libpcap (immediate mode, default 2 MB ring). If the interface
    # has segmentation/receive offloads on, libpcap sizes every ring slot for a 64 KB packet,
    # so the ring holds ~30 frames and a burst of small packets (e.g. slowloris refreshing all
    # its sockets at once) overflows it: silent drops that no interface counter shows. With
    # the offloads off, slots are MTU-sized (~1,000 frames). Must happen before net.start().
    for port in range(1, N_CLIENTS + 2):
        subprocess.run(["ethtool", "-K", f"s1-eth{port}", "tso", "off", "gso", "off",
                        "gro", "off", "lro", "off", "sg", "off"], capture_output=True)
    net.start()
    net.staticArp()
    return net


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=os.path.join(ROOT, "build", "main_none.json"))
    ap.add_argument("--sw", default=None, help="simple_switch_grpc path (default: perf build)")
    ap.add_argument("--mode", type=int, default=0)
    ap.add_argument("--srv-bw", type=float, default=10)
    ap.add_argument("--no-limits", action="store_true")
    a = ap.parse_args()

    setLogLevel("info")
    sys.path.insert(0, HERE)
    import controller
    from mininet.cli import CLI

    net = build_net(a.json, a.sw, srv_bw=a.srv_bw, no_limits=a.no_limits)
    ctl = controller.Controller(a.json)
    ctl.setup()
    ctl.set_mode(a.mode)
    try:
        CLI(net)
    finally:
        ctl.close()
        net.stop()


if __name__ == "__main__":
    main()
