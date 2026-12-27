"""Labelled lab traffic for the v2.1 flow classifier: seeded PCAPs of benign office traffic and attack flows.

    python tools/gen_lab_flows.py data/pcaps/lab-flows 1      # -> lab_benign_s1.pcap, lab_attack_s1.pcap

A flow is malicious when an ATTACKER_NET address is one of its endpoints (attacker, C2, exfil drop), so
labels come from addressing, never from the traffic itself. Different seeds give independent corpora:
train on one, test on another.
"""
from __future__ import annotations

import ipaddress
import random
import sys
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_pcaps import BASE_TIME, Clock, eth  # noqa: E402

BENIGN_NET = "10.77.0.0/16"
ATTACKER_NET = "203.0.113.128/25"      # external attackers, C2 and drop servers
VICTIM_NET = "10.78.0.0/16"            # internal hosts that attackers target or that are compromised
EXTERNAL_OK = [f"198.51.100.{i}" for i in range(100, 140)]


def is_malicious(src: str, dst: str) -> bool:
    net = ipaddress.ip_network(ATTACKER_NET)
    return any(ipaddress.ip_address(x) in net for x in (src, dst) if x)


class Gen:
    def __init__(self, seed: int, start: float):
        self.r = random.Random(seed)
        self.c = Clock(start=start)
        self.pkts = []
        self.port = 20000
        self.flow_gap = 0.001
        self._acks = 0

    def sport(self):
        self.port = 20000 + (self.port - 19999) % 40000
        return self.port

    def add(self, p, gap=None):
        self.pkts.append(self.c.stamp(eth(p), self.flow_gap if gap is None else gap))

    def new_flow(self, gap=None):
        """Per-flow packet spacing, log-uniform 0.1-50 ms (the same for benign and attack flows, so timing
        alone never separates the classes)."""
        self.flow_gap = gap if gap is not None else 10 ** self.r.uniform(-4, -1.3)

    def tcp(self, cli, srv, dport, out=0, inn=0, close="fin", reply=True, seg=1400, gap=None, hello=None):
        """TCP flow: handshake (or SYN only), optional protocol greeting (client bytes, server bytes) so the
        sensor recognises the service, data both ways in segments, then FIN / RST / nothing."""
        self.new_flow(gap)
        sp, cs, ss = self.sport(), self.r.randrange(1, 2**31), self.r.randrange(1, 2**31)
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="S", seq=cs), gap=self.r.uniform(0.001, 0.2))
        if not reply:
            return
        if close == "rej":
            self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="RA", seq=0, ack=cs + 1))
            return
        self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="SA", seq=ss, ack=cs + 1))
        cs, ss = cs + 1, ss + 1
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="A", seq=cs, ack=ss))
        if hello:
            c_hello, s_hello = hello
            self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="PA", seq=cs, ack=ss) / Raw(c_hello))
            cs += len(c_hello)
            self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="PA", seq=ss, ack=cs) / Raw(s_hello))
            ss += len(s_hello)
        tls = bool(hello) and hello[0][:1] == b"\x16"
        for direction, total in (("o", out), ("i", inn)):
            sent = 0
            while sent < total:
                n = min(seg, total - sent)
                # after a TLS handshake, data travels in application-data records, as in real traffic
                data = (b"\x17\x03\x03" + max(n - 5, 0).to_bytes(2, "big") + bytes(max(n - 5, 0)))[:max(n, 5)] \
                    if tls else bytes(n)
                n = len(data)
                if direction == "o":
                    self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="PA", seq=cs, ack=ss) / Raw(data))
                    cs += n
                else:
                    self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="PA", seq=ss, ack=cs) / Raw(data))
                    ss += n
                sent += n
                self._acks += 1
                if self._acks % 2 == 0:                   # delayed ACK from the receiver every 2 segments
                    if direction == "o":
                        self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="A", seq=ss, ack=cs))
                    else:
                        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="A", seq=cs, ack=ss))
        if close == "rst":
            self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="R", seq=cs))
            return
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="FA", seq=cs, ack=ss))
        self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="FA", seq=ss, ack=cs + 1))
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="A", seq=cs + 1, ack=ss + 1))

    def http(self, cli, srv, path, status=200, body=0, dport=80):
        req = f"GET {path} HTTP/1.1\r\nHost: {srv}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()
        resp = f"HTTP/1.1 {status} OK\r\nContent-Length: {body}\r\n\r\n".encode() + bytes(body)
        self.new_flow()
        sp = self.sport()
        cs, ss = self.r.randrange(1, 2**31), self.r.randrange(1, 2**31)
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="S", seq=cs), gap=self.r.uniform(0.001, 0.3))
        self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="SA", seq=ss, ack=cs + 1))
        cs, ss = cs + 1, ss + 1
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="A", seq=cs, ack=ss))
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="PA", seq=cs, ack=ss) / Raw(req))
        cs += len(req)
        for i in range(0, len(resp), 1400):
            chunk = resp[i:i + 1400]
            self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="PA", seq=ss, ack=cs) / Raw(chunk))
            ss += len(chunk)
            if (i // 1400) % 2 == 1:                       # delayed ACK
                self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="A", seq=cs, ack=ss))
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="FA", seq=cs, ack=ss))
        self.add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sp, flags="FA", seq=ss, ack=cs + 1))
        self.add(IP(src=cli, dst=srv) / TCP(sport=sp, dport=dport, flags="A", seq=cs + 1, ack=ss + 1))

    def dns(self, cli, server, name):
        self.new_flow()
        sp, tx = self.sport(), self.r.randrange(65536)
        self.add(IP(src=cli, dst=server) / UDP(sport=sp, dport=53) / DNS(id=tx, rd=1, qd=DNSQR(qname=name)),
                 gap=self.r.uniform(0.001, 0.3))
        self.add(IP(src=server, dst=cli) / UDP(sport=53, dport=sp) /
                 DNS(id=tx, qr=1, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=60, rdata="192.0.2.1")))

    def udp(self, cli, srv, dport, out, inn):
        self.new_flow()
        sp = self.sport()
        self.add(IP(src=cli, dst=srv) / UDP(sport=sp, dport=dport) / Raw(bytes(out)), gap=self.r.uniform(0.001, 0.2))
        if inn:
            self.add(IP(src=srv, dst=cli) / UDP(sport=dport, dport=sp) / Raw(bytes(inn)))

    def ping(self, cli, srv, n):
        for i in range(n):
            self.add(IP(src=cli, dst=srv) / ICMP(type=8, id=7, seq=i) / Raw(bytes(56)), gap=0.01)
            self.add(IP(src=srv, dst=cli) / ICMP(type=0, id=7, seq=i) / Raw(bytes(56)))


def _host(r, net, lo=2, hi=250):
    n = ipaddress.ip_network(net)
    if n.prefixlen >= 24:                       # small net: pick inside it
        return str(n.network_address + r.randrange(1, n.num_addresses - 1))
    return str(n.network_address + r.randrange(1, 40) * 256 + r.randrange(lo, hi))


def _words(r, n):
    return ".".join(r.choice(["www", "mail", "api", "cdn", "static", "img", "login", "docs", "shop", "news"])
                    for _ in range(n))


def benign(seed: int, flows: int = 2500) -> list:
    g, r = Gen(seed * 7919, BASE_TIME + seed * 86400), random.Random(seed)
    server = _host(r, BENIGN_NET)
    resolver = _host(r, BENIGN_NET)
    for _ in range(flows):
        cli, ext = _host(r, BENIGN_NET), r.choice(EXTERNAL_OK)
        k = r.random()
        if k < 0.30:
            g.http(cli, ext, "/" + _words(r, 2).replace(".", "/"), 200, r.choice([512, 2048, 9000, 30000, 64000]))
        elif k < 0.45:
            g.tcp(cli, ext, 443, out=r.randrange(300, 2500), inn=r.randrange(2000, 120000),
                  hello=_tls(r, f"{_words(r, 1)}.example{r.randrange(9)}.com") if r.random() < 0.8 else None)
        elif k < 0.65:
            g.dns(cli, resolver, f"{_words(r, r.randrange(1, 3))}.example{r.randrange(9)}.com")
        elif k < 0.72:
            g.tcp(cli, server, 22, out=r.randrange(3000, 40000), inn=r.randrange(5000, 90000), gap=0.05,
                  hello=SSH_HELLO)
        elif k < 0.82:
            g.tcp(cli, server, 445, out=r.randrange(400, 4000), inn=r.randrange(4000, 100000))
        elif k < 0.87:
            g.tcp(cli, server, 25, out=r.randrange(1500, 30000), inn=r.randrange(200, 900))
        elif k < 0.92:
            g.udp(cli, ext, 123, 48, 48)
        elif k < 0.95:
            g.ping(cli, server, r.randrange(1, 5))
        elif k < 0.98:                       # long-lived, low-volume TLS (keep-alive, websocket, long poll)
            g.tcp(cli, ext, 443, out=r.randrange(800, 12000), inn=r.randrange(2000, 80000), gap=r.uniform(0.05, 0.8),
                  hello=_tls(r, f"push.example{r.randrange(9)}.com"))
        else:
            g.tcp(cli, ext, 443, out=r.randrange(20000, 400000), inn=r.randrange(20000, 400000),   # video call / sync
                  hello=_tls(r, f"meet.example{r.randrange(9)}.com"))
    return g.pkts



def drifted(seed: int, flows: int = 600) -> list:
    """Benign traffic whose mix has shifted (v2.5 drift tests): the office now mostly uploads (cloud backup over
    TLS), relays media over UDP and pings a lot. Nothing malicious, but the flow classifier's inputs no longer
    look like the traffic its threshold was checked on."""
    g, r = Gen(seed * 15485863, BASE_TIME + seed * 86400 + 21600), random.Random(seed + 5000)
    server = _host(r, BENIGN_NET)
    for _ in range(flows):
        cli, ext = _host(r, BENIGN_NET), r.choice(EXTERNAL_OK)
        k = r.random()
        if k < 0.45:                                           # backup upload: big out, tiny in
            g.tcp(cli, ext, 443, out=r.randrange(40_000, 150_000), inn=r.randrange(300, 1500),
                  hello=_tls(r, f"backup{r.randrange(9)}.example{r.randrange(9)}.com"))
        elif k < 0.75:                                         # media relay (TURN)
            g.udp(cli, ext, 3478, r.randrange(900, 1300), r.randrange(900, 1300))
        elif k < 0.90:                                         # health checks
            g.ping(cli, server, r.randrange(5, 12))
        else:                                                  # chatty API over 8443, small both ways
            g.tcp(cli, server, 8443, out=r.randrange(100, 600), inn=r.randrange(100, 600))
    return g.pkts

def attack(seed: int, flows: int = 1200) -> list:
    g, r = Gen(seed * 104729, BASE_TIME + seed * 86400 + 43200), random.Random(seed + 1000)
    resolver = _host(r, BENIGN_NET)
    done = 0
    while done < flows:
        att, victim = _host(r, ATTACKER_NET), _host(r, VICTIM_NET)
        k = r.random()
        if k < 0.25:                                           # port scan: SYN -> RST, or no answer
            for port in r.sample(range(1, 10000), r.randrange(10, 40)):
                g.tcp(att, victim, port, close=r.choice(["rej", "rej", "none"]), reply=r.random() < 0.7)
                done += 1
        elif k < 0.40:                                         # login brute force
            port = r.choice([22, 21, 3389, 23])
            for _ in range(r.randrange(8, 25)):
                g.tcp(att, victim, port, out=r.randrange(40, 400), inn=r.randrange(60, 500), close=r.choice(["fin", "rst"]),
                      hello=SSH_HELLO if port == 22 else None)
                done += 1
        elif k < 0.55:                                         # web attacks: probes with error / short replies
            for _ in range(r.randrange(5, 20)):
                g.http(att, victim, "/" + r.choice(["?id=1'+OR+1=1--", "../../etc/passwd", "<script>", "wp-admin",
                                                    ".env", "cgi-bin/;id"]), r.choice([400, 403, 404, 500]),
                       r.randrange(0, 600))
                done += 1
        elif k < 0.65:                                         # SYN flood
            for _ in range(r.randrange(20, 60)):
                g.tcp(att, victim, r.choice([80, 443]), reply=False)
                done += 1
        elif k < 0.72:                                         # UDP flood / amplification
            for _ in range(r.randrange(10, 30)):
                g.udp(att, victim, r.choice([53, 123, 1900, 11211]), r.randrange(400, 1400), 0)
                done += 1
        elif k < 0.80:                                         # exfiltration from a compromised host
            port = r.choice([443, 8443, 21])
            g.tcp(victim, att, port, out=r.randrange(500_000, 3_000_000), inn=r.randrange(200, 3000),
                  hello=_tls(r, f"cdn{r.randrange(99)}.drop.test") if port != 21 else None)
            done += 1
        elif k < 0.90:                                         # beacons: tiny, repeated
            for _ in range(r.randrange(5, 15)):
                g.tcp(victim, att, r.choice([443, 8080]), out=r.randrange(80, 300), inn=r.randrange(60, 200),
                      hello=_tls(r, f"api{r.randrange(9)}.c2.test") if r.random() < 0.7 else None)
                done += 1
        else:                                                  # DNS tunnel: queries to an attacker resolver
            for _ in range(r.randrange(5, 15)):
                label = "".join(r.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(r.randrange(30, 60)))
                g.dns(victim, att, f"{label}.t.tunnel{r.randrange(9)}.test")
                done += 1
    return g.pkts


def generate(out_dir: Path, seed: int) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for kind, fn in (("benign", benign), ("attack", attack)):
        p = out_dir / f"lab_{kind}_s{seed}.pcap"
        wrpcap(str(p), fn(seed))
        paths[kind] = p
    return paths


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "data" / "pcaps" / "lab-flows"
    for s in (int(x) for x in (sys.argv[2:] or ["1", "2"])):
        for k, p in generate(out, s).items():
            print(k, p, p.stat().st_size)


# ------------------------------------------------------------------ protocol greetings (service recognition)
def _tls(r, sni: str) -> tuple[bytes, bytes]:
    from gen_pcaps import tls_client_hello
    body = b"\x03\x03" + bytes(r.randrange(256) for _ in range(32)) + b"\x00" + b"\xc0\x2f" + b"\x00" + b"\x00\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return tls_client_hello(sni), b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def ssh_packet(payload: bytes) -> bytes:
    """SSH binary packet (RFC 4253 6): uint32 length, padding length, payload, padding to a multiple of 8."""
    pad = 8 - ((5 + len(payload)) % 8)
    pad = pad + 8 if pad < 4 else pad
    return (1 + len(payload) + pad).to_bytes(4, "big") + bytes([pad]) + payload + bytes(pad)


def _namelist(s: str) -> bytes:
    return len(s).to_bytes(4, "big") + s.encode()


SSH_KEXINIT = ssh_packet(b"\x14" + bytes(range(16)) + b"".join(_namelist(x) for x in (
    "curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256",
    "none", "none", "", "")) + b"\x00" + bytes(4))
SSH_NEWKEYS = ssh_packet(b"\x15")
# banner, KEXINIT, NEWKEYS: from here on the session is "encrypted" and the sensor stops parsing it
SSH_HELLO = (b"SSH-2.0-OpenSSH_9.6\r\n" + SSH_KEXINIT + SSH_NEWKEYS,
             b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n" + SSH_KEXINIT + SSH_NEWKEYS)
