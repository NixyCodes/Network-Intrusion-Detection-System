"""Write a synthetic attack pcap FILE for the dashboard demo. Sends nothing on any network.

Packets are timestamped ending "now", so the dashboard's default time ranges work.
  python lab/make_demo_pcap.py [out.pcap]
"""
import random
import sys
import time

from scapy.all import ICMP, IP, TCP, Ether, wrpcap

out = sys.argv[1] if len(sys.argv) > 1 else "logs/pcaps/demo_attacks.pcap"
random.seed(7)
pkts = []
t = time.time() - 120          # 2 minutes of traffic, ending now


def add(pkt, ts):
    pkt.time = ts
    pkts.append(pkt)


def eth(ip):
    return Ether() / ip


# normal client: a few HTTP-ish packets every second for 2 minutes
for i in range(120):
    for _ in range(3):
        add(eth(IP(src="192.168.56.10", dst="192.168.56.1") /
                TCP(sport=40000 + i, dport=80, flags="PA")), t + i + random.random() * .5)

# port scan from .66 at t+20: 60 distinct ports in ~3 s
for n in range(60):
    add(eth(IP(src="192.168.56.66", dst="192.168.56.1") /
            TCP(sport=51000, dport=1000 + n, flags="S")), t + 20 + n * 0.05)

# SYN flood from .77 at t+50: 400 SYNs in 2 s
for n in range(400):
    add(eth(IP(src="192.168.56.77", dst="192.168.56.1") /
            TCP(sport=random.randint(1024, 65000), dport=80, flags="S")), t + 50 + n * 0.005)

# ICMP flood from .88 at t+85: 200 echo requests in 2 s
for n in range(200):
    add(eth(IP(src="192.168.56.88", dst="192.168.56.1") / ICMP(type=8)), t + 85 + n * 0.01)

pkts.sort(key=lambda p: p.time)
wrpcap(out, pkts)
print(f"wrote {len(pkts)} packets to {out}")
