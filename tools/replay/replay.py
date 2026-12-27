"""Replay a PCAP onto the lab network from inside a lab container (needs scapy + CAP_NET_RAW).

Frames are re-addressed to the broadcast MAC so the bridge delivers them to every port, including the
sensor's capture interface. Original inter-packet gaps are compressed to at most --max-gap seconds.
Usage: python3 replay.py file.pcap [--iface eth0] [--max-gap 0.05]
"""
import argparse
import time

from scapy.all import Ether, conf, rdpcap  # noqa: F401

ap = argparse.ArgumentParser()
ap.add_argument("pcap")
ap.add_argument("--iface", default="eth0")
ap.add_argument("--max-gap", type=float, default=0.05)
a = ap.parse_args()

pkts = rdpcap(a.pcap)
sock = conf.L2socket(iface=a.iface)      # one socket for the whole replay (sendp opens one per packet)
prev = None
for p in pkts:
    if prev is not None:
        time.sleep(min(max(float(p.time - prev), 0.0), a.max_gap))
    prev = p.time
    if Ether in p:
        p[Ether].dst = "ff:ff:ff:ff:ff:ff"
    sock.send(p)
sock.close()
print(f"replayed {len(pkts)} packets")
