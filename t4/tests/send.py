#!/usr/bin/env python3
"""Send crafted TCP packets from inside a Mininet host.
usage: send.py <dst_ip> <spec> [<spec> ...]
spec = flags:sport:dport[:payload[:count[:opts]]]   e.g. S:1000:80  PA:1001:80:GET_/_HTTP/1.1
payload: '_' -> space, '-' -> empty. opts=1 adds TCP options (MSS, NOP, WScale, SACKOK)."""
import sys
from scapy.all import IP, TCP, Ether, Raw, conf, get_if_list, sendp
conf.verb = 0
dst = sys.argv[1]
# explicit MACs: scapy's L3 send() ignores the kernel's static ARP table
dst_mac = "08:00:00:00:00:%02x" % int(dst.split(".")[-1])
iface = [i for i in get_if_list() if i.endswith("eth0")][0]
pkts = []
for spec in sys.argv[2:]:
    parts = spec.split(":")
    flags, sport, dport = parts[0], int(parts[1]), int(parts[2])
    payload = parts[3].replace("_", " ") if len(parts) > 3 and parts[3] != "-" else ""
    count = int(parts[4]) if len(parts) > 4 else 1
    opts = [("MSS", 1460), ("NOP", None), ("WScale", 7), ("SAckOK", b"")] \
        if len(parts) > 5 and parts[5] == "1" else []
    for i in range(count):
        p = Ether(dst=dst_mac) / IP(dst=dst) / TCP(sport=sport + i, dport=dport, flags=flags, seq=1000, options=opts)
        if payload:
            p = p / Raw(payload.encode())
        pkts.append(p)
sendp(pkts, iface=iface, inter=0.002)
print(f"sent {len(pkts)}")
