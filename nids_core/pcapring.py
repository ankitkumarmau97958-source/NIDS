"""Packet capture ring and flow extraction (v3.2: "pivot alert -> packets").

capture: a sidecar in the sensor's network namespace records every frame on the monitored interface into a
ring of pcap files (`cap-<first packet epoch us>.pcap`, `NIDS_PCAP_FILE_MB` each, the oldest deleted beyond
`NIDS_PCAP_FILES`), so the last few minutes to hours of traffic are always on disk, as the sensor saw them.

extract: given a flow (IPs, ports, protocol) and a time window, read the files that overlap the window and
return the flow's packets, both directions, as a new pcap. Standard library only; IPv4 / IPv6, Ethernet with
802.1Q tags, TCP / UDP / ICMP.

    python -m nids_core.pcapring capture --iface eth0 --dir /pcap
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass
from typing import Iterator

PCAP_MAGIC = 0xA1B2C3D4                 # microsecond timestamps
LINKTYPE_ETHERNET = 1
SNAPLEN = 65535
GLOBAL_HEADER = struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, SNAPLEN, LINKTYPE_ETHERNET)
PROTOS = {"tcp": 6, "udp": 17, "icmp": 1, "ipv6-icmp": 58, "icmpv6": 58}
ETH_P_ALL = 0x0003


# ------------------------------------------------------------------ reading
def read_pcap(path: str) -> Iterator[tuple[float, bytes]]:
    """(epoch seconds, frame) for each record; stops quietly at a truncated tail (file still being written)."""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        magic = struct.unpack("<I", head[:4])[0]
        if magic == PCAP_MAGIC:
            endian, nano = "<", False
        elif magic == 0xA1B23C4D:
            endian, nano = "<", True
        elif magic == 0xD4C3B2A1:
            endian, nano = ">", False
        elif magic == 0x4D3CB2A1:
            endian, nano = ">", True
        else:
            raise ValueError(f"{path}: not a pcap file")
        rec = struct.Struct(endian + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, _orig = rec.unpack(h)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac / (1e9 if nano else 1e6), data


def first_ts(path: str) -> float | None:
    for ts, _ in read_pcap(path):
        return ts
    return None


@dataclass(frozen=True)
class Flow:
    a: bytes          # packed address
    b: bytes
    proto: int        # IP protocol number, 0 = any
    pa: int = 0       # port of a (0 = any)
    pb: int = 0

    @classmethod
    def of(cls, src: str, dst: str, proto: str | int = 0, sport: int = 0, dport: int = 0) -> "Flow":
        p = PROTOS.get(str(proto).lower(), 0) if not isinstance(proto, int) else proto
        return cls(ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed, p, int(sport or 0),
                   int(dport or 0))


def parse(frame: bytes) -> tuple[bytes, bytes, int, int, int] | None:
    """(src addr, dst addr, protocol, sport, dport) of an Ethernet frame, None if not IP."""
    off, etype = 14, int.from_bytes(frame[12:14], "big") if len(frame) >= 14 else 0
    while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:            # VLAN tags
        etype = int.from_bytes(frame[off + 2:off + 4], "big")
        off += 4
    if etype == 0x0800 and len(frame) >= off + 20:
        ihl = (frame[off] & 0x0F) * 4
        proto = frame[off + 9]
        src, dst = frame[off + 12:off + 16], frame[off + 16:off + 20]
        frag = int.from_bytes(frame[off + 6:off + 8], "big") & 0x1FFF
        l4 = off + ihl if frag == 0 else None
    elif etype == 0x86DD and len(frame) >= off + 40:
        proto = frame[off + 6]
        src, dst = frame[off + 8:off + 24], frame[off + 24:off + 40]
        l4 = off + 40
    else:
        return None
    sport = dport = 0
    if l4 is not None and proto in (6, 17) and len(frame) >= l4 + 4:
        sport, dport = int.from_bytes(frame[l4:l4 + 2], "big"), int.from_bytes(frame[l4 + 2:l4 + 4], "big")
    return src, dst, proto, sport, dport


def matches(flow: Flow, p: tuple) -> bool:
    src, dst, proto, sport, dport = p
    if flow.proto and proto != flow.proto:
        return False
    if src == flow.a and dst == flow.b:
        return (not flow.pa or sport == flow.pa) and (not flow.pb or dport == flow.pb)
    if src == flow.b and dst == flow.a:
        return (not flow.pa or dport == flow.pa) and (not flow.pb or sport == flow.pb)
    return False


def ring_files(directory: str) -> list[tuple[float, str]]:
    """(start epoch, path) of the ring's files, oldest first."""
    out = []
    try:
        names = os.listdir(directory)
    except FileNotFoundError:
        return []
    for n in names:
        if n.startswith("cap-") and n.endswith(".pcap"):
            try:
                out.append((int(n[4:-5]) / 1e6, os.path.join(directory, n)))
            except ValueError:
                continue
    return sorted(out)


def extract(directory: str, flow: Flow, start: float, end: float, max_packets: int = 20000,
            max_bytes: int = 32 << 20) -> tuple[bytes, dict]:
    """The flow's packets in [start, end] as a pcap file, and what was searched."""
    files = ring_files(directory)
    out, n, size, scanned = [GLOBAL_HEADER], 0, 24, 0
    oldest = files[0][0] if files else None
    for i, (fstart, path) in enumerate(files):
        fend = files[i + 1][0] if i + 1 < len(files) else time.time() + 1
        if fend < start or fstart > end:
            continue
        scanned += 1
        try:
            for ts, frame in read_pcap(path):
                if ts < start:
                    continue
                if ts > end:
                    break
                p = parse(frame)
                if p is None or not matches(flow, p):
                    continue
                sec = int(ts)
                out.append(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)) % 1_000_000, len(frame), len(frame)))
                out.append(frame)
                n += 1
                size += 16 + len(frame)
                if n >= max_packets or size >= max_bytes:
                    break
        except (OSError, ValueError):
            continue          # rotated away while reading, or damaged: skip it
        if n >= max_packets or size >= max_bytes:
            break
    return b"".join(out), {"packets": n, "bytes": size, "files_scanned": scanned, "ring_files": len(files),
                           "ring_start": oldest, "truncated": n >= max_packets or size >= max_bytes}


# ------------------------------------------------------------------ writing (capture sidecar)
class Ring:
    def __init__(self, directory: str, file_bytes: int = 32 << 20, files: int = 8, flush_seconds: float = 1.0):
        self.dir, self.file_bytes, self.files, self.flush_seconds = directory, file_bytes, files, flush_seconds
        os.makedirs(directory, exist_ok=True)
        self.f = None
        self.written = 0
        self.last_flush = 0.0
        self.packets = 0

    def _open(self, ts: float) -> None:
        if self.f:
            self.f.close()
        path = os.path.join(self.dir, f"cap-{int(ts * 1e6):017d}.pcap")
        self.f = open(path, "wb", buffering=1 << 20)     # readers skip a file whose header is not written yet
        self.f.write(GLOBAL_HEADER)
        self.f.flush()
        self.written = 24
        for _, old in ring_files(self.dir)[:-self.files]:
            try:
                os.remove(old)
            except OSError:
                pass

    def write(self, ts: float, frame: bytes) -> None:
        if self.f is None or self.written + 16 + len(frame) > self.file_bytes:
            self._open(ts)
        sec = int(ts)
        self.f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(frame), len(frame)))
        self.f.write(frame)
        self.written += 16 + len(frame)
        self.packets += 1
        if ts - self.last_flush >= self.flush_seconds:
            self.f.flush()
            self.last_flush = ts

    def tick(self) -> None:
        if self.f and time.time() - self.last_flush >= self.flush_seconds:
            self.f.flush()
            self.last_flush = time.time()


def capture(iface: str, ring: Ring) -> None:  # pragma: no cover - needs CAP_NET_RAW and a live interface
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind((iface, 0))
    s.settimeout(1.0)
    buf = bytearray(SNAPLEN)
    print(f"[pcapring] capturing on {iface} into {ring.dir} ({ring.files} x {ring.file_bytes >> 20} MB)", flush=True)
    while True:
        try:
            n = s.recv_into(buf)
        except socket.timeout:
            ring.tick()
            continue
        ring.write(time.time(), bytes(buf[:n]))


def main(argv=None) -> None:  # pragma: no cover
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["capture"])
    ap.add_argument("--iface", default=os.environ.get("NIDS_PCAP_IFACE", "eth0"))
    ap.add_argument("--dir", default=os.environ.get("NIDS_PCAP_DIR", "/pcap"))
    ap.add_argument("--file-mb", type=int, default=int(os.environ.get("NIDS_PCAP_FILE_MB", "32")))
    ap.add_argument("--files", type=int, default=int(os.environ.get("NIDS_PCAP_FILES", "8")))
    a = ap.parse_args(argv)
    capture(a.iface, Ring(a.dir, a.file_mb << 20, a.files))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
