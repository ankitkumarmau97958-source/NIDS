"""Generate synthetic, labelled PCAP files for NIDS testing (v0.1).

Every scenario is deterministic (fixed IPs, ports, timestamps) so test results are
repeatable. Run:  python tools/gen_pcaps.py [output_dir]
"""
from __future__ import annotations

import sys
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

# Addressing plan: 10.0.0.0/24 is HOME_NET, attackers use documentation ranges.
SERVER = "10.0.0.10"
CLIENT = "10.0.0.25"
DNS_SERVER = "8.8.8.8"
ATTACKER_SCAN = "203.0.113.50"
ATTACKER_SSH = "203.0.113.60"
ATTACKER_WEB = "203.0.113.70"
ATTACKER_ICMP = "198.51.100.7"

BASE_TIME = 1_765_000_000.0  # fixed epoch for reproducibility


class Clock:
    def __init__(self, start: float = BASE_TIME, step: float = 0.001):
        self.t = start
        self.step = step

    def stamp(self, pkt, gap: float | None = None):
        self.t += self.step if gap is None else gap
        pkt.time = self.t
        return pkt


def eth(p):
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / p


def tcp_session(clock: Clock, cli: str, srv: str, sport: int, dport: int,
                request: bytes = b"", response: bytes = b"") -> list:
    """A complete TCP session: handshake, optional request/response, FIN teardown."""
    pkts = []
    c_seq, s_seq = 1000, 5000
    add = lambda p: pkts.append(clock.stamp(eth(p)))  # noqa: E731

    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="S", seq=c_seq))
    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1))
    c_seq += 1
    s_seq += 1
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq))
    if request:
        add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq, ack=s_seq) / Raw(request))
        c_seq += len(request)
        add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="A", seq=s_seq, ack=c_seq))
    if response:
        add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq, ack=c_seq) / Raw(response))
        s_seq += len(response)
        add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq))
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="FA", seq=c_seq, ack=s_seq))
    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="FA", seq=s_seq, ack=c_seq + 1))
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1))
    return pkts


def http_get(path: str, host: str = "shop.local") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
            f"Accept: */*\r\n\r\n").encode()


HTTP_OK = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n"
           b"<h1>Hello</h1>")


def dns_exchange(clock: Clock, cli: str, qname: str, sport: int, txid: int) -> list:
    q = eth(IP(src=cli, dst=DNS_SERVER) / UDP(sport=sport, dport=53) /
            DNS(id=txid, rd=1, qd=DNSQR(qname=qname)))
    a = eth(IP(src=DNS_SERVER, dst=cli) / UDP(sport=53, dport=sport) /
            DNS(id=txid, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=qname),
                an=DNSRR(rrname=qname, ttl=300, rdata="93.184.216.34")))
    return [clock.stamp(q), clock.stamp(a)]


# --------------------------------------------------------------------------- scenarios
def benign() -> list:
    c = Clock()
    pkts = []
    pkts += dns_exchange(c, CLIENT, "www.example.com", 40001, 0x1111)
    pkts += tcp_session(c, CLIENT, SERVER, 40100, 80, http_get("/index.html"), HTTP_OK)
    pkts += tcp_session(c, CLIENT, SERVER, 40101, 80, http_get("/products.php?id=42"), HTTP_OK)
    pkts += tcp_session(c, CLIENT, SERVER, 40102, 22, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6\r\n")
    for i in range(3):
        pkts.append(c.stamp(eth(IP(src=CLIENT, dst=SERVER) / ICMP(type=8, id=7, seq=i)), gap=1.0))
        pkts.append(c.stamp(eth(IP(src=SERVER, dst=CLIENT) / ICMP(type=0, id=7, seq=i))))
    pkts += dns_exchange(c, CLIENT, "mail.example.org", 40002, 0x2222)
    return pkts


def portscan() -> list:
    c = Clock()
    pkts = []
    for port in range(1, 101):
        pkts.append(c.stamp(eth(IP(src=ATTACKER_SCAN, dst=SERVER) /
                                TCP(sport=55555, dport=port, flags="S", seq=12345))))
        pkts.append(c.stamp(eth(IP(src=SERVER, dst=ATTACKER_SCAN) /
                                TCP(sport=port, dport=55555, flags="RA", seq=0, ack=12346))))
    return pkts


def ssh_bruteforce() -> list:
    c = Clock()
    pkts = []
    for i in range(10):
        pkts += tcp_session(c, ATTACKER_SSH, SERVER, 50000 + i, 22,
                            b"SSH-2.0-libssh_0.9.6\r\n", b"SSH-2.0-OpenSSH_9.6\r\n")
    return pkts


def sqli() -> list:
    c = Clock()
    path = "/products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"
    return tcp_session(c, ATTACKER_WEB, SERVER, 51000, 80, http_get(path), HTTP_OK)


def path_traversal() -> list:
    c = Clock()
    return tcp_session(c, ATTACKER_WEB, SERVER, 51001, 80,
                       http_get("/download?file=../../../../etc/passwd"), HTTP_OK)


def icmp_flood() -> list:
    c = Clock(step=0.005)
    return [c.stamp(eth(IP(src=ATTACKER_ICMP, dst=SERVER) / ICMP(type=8, id=99, seq=i) /
                        Raw(b"X" * 56))) for i in range(300)]


def dns_tunnel() -> list:
    c = Clock(step=0.2)
    pkts = []
    chunks = ["mzxw6ytboi2ggzljnzsxemlomvzgk3tufzxgk3ttnfxgo2lpnyfa",
              "onugk4tfmqqhizlymvzhi2lomrxw4ztmn5xgk3ttnfxgo2lpnyfb",
              "nbswy3dpeb3w64tmmqqgc3tef5xxe2lopbqws3tmmvzgk3tufzxa"]
    for i, ch in enumerate(chunks):
        pkts += dns_exchange(c, CLIENT, f"{ch}.{i}.exfil-c2.example.net", 41000 + i, 0x3000 + i)
    return pkts


SCENARIOS = {
    "benign": benign,
    "portscan": portscan,
    "ssh_bruteforce": ssh_bruteforce,
    "sqli": sqli,
    "path_traversal": path_traversal,
    "icmp_flood": icmp_flood,
    "dns_tunnel": dns_tunnel,
}


def generate(out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    for name, fn in SCENARIOS.items():
        path = out_dir / f"{name}.pcap"
        wrpcap(str(path), fn())
        written[name] = path
    return written


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "data" / "pcaps"
    for name, path in generate(target).items():
        print(f"{name:16s} -> {path} ({path.stat().st_size} bytes)")


# --------------------------------------------------------------------------- v1.3 threat-intel PCAP
# Replayed onto the live lab (not part of the offline v0.1 scenario set). Every flow contacts an
# indicator served by the lab TI feeds (tools/feeds/), except the benign control flow.
TI_CLIENT = "172.28.0.25"
TI_EXPECTED = {   # (ioc type, ioc value as stored, feed) -> observed value in traffic
    ("domain", "badcorp.test", "abuse.ch-threatfox"): "c2.badcorp.test",
    ("ip", "203.0.113.66", "abuse.ch-feodo"): "203.0.113.66",
    ("domain", "apt-exfil.test", "misp"): "apt-exfil.test",
    ("url", "http://malware-drop.test/payload.exe", "abuse.ch-urlhaus"): "http://malware-drop.test/payload.exe",
}
TI_BENIGN_DOMAIN = "benign-control.example.org"


def tls_client_hello(sni: str) -> bytes:
    """Minimal TLS 1.2 ClientHello record carrying an SNI extension (enough for Zeek / Suricata)."""
    name = sni.encode()
    sni_list = b"\x00" + len(name).to_bytes(2, "big") + name
    ext_sni = b"\x00\x00" + (len(sni_list) + 2).to_bytes(2, "big") + len(sni_list).to_bytes(2, "big") + sni_list
    ext_groups = b"\x00\x0a\x00\x04\x00\x02\x00\x17"                 # supported_groups: secp256r1
    exts = ext_sni + ext_groups
    suites = b"\xc0\x2f\xc0\x2b\x00\x9c\x00\x2f"
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + len(suites).to_bytes(2, "big") + suites + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def ti_iocs() -> list:
    global DNS_SERVER
    c = Clock()
    saved, DNS_SERVER = DNS_SERVER, "192.0.2.53"
    try:
        pkts = dns_exchange(c, TI_CLIENT, "c2.badcorp.test", 40101, 101)                    # ThreatFox domain (parent)
        pkts += dns_exchange(c, TI_CLIENT, TI_BENIGN_DOMAIN, 40102, 102)                   # control: no IOC
    finally:
        DNS_SERVER = saved
    pkts += tcp_session(c, TI_CLIENT, "203.0.113.66", 49900, 443,                         # Feodo IP + MISP SNI
                        request=tls_client_hello("apt-exfil.test"))
    pkts += tcp_session(c, TI_CLIENT, "198.51.100.50", 41011, 80,                         # URLhaus URL
                        request=http_get("/payload.exe", host="malware-drop.test"),
                        response=b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nMZ\x90\x00")
    return pkts


def generate_ti(out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "ti_iocs.pcap"
    wrpcap(str(path), ti_iocs())
    return path


# --------------------------------------------------------------------------- v2.0 behaviour PCAPs
# One PCAP per behaviour detector plus a benign control, replayed onto the live lab and run offline through
# Zeek. Hosts are fake (10.66.x.x is inside HOME_NET 10.0.0.0/8; nothing in the lab answers them) and
# every scenario uses its own addresses, so detector cooldowns never interact.
B_SCAN = ("203.0.113.81", "10.66.1.10")
B_BRUTE = ("203.0.113.82", "10.66.2.10")
B_DNS = ("10.66.3.25", "10.66.3.53", "exfil-tunnel.test")
B_BEACON = ("10.66.4.25", "198.51.100.84")
B_EXFIL = ("10.66.5.25", "198.51.100.85")
B_LATERAL = ("10.66.6.25", [f"10.66.6.{101 + i}" for i in range(6)])
B_BENIGN = "10.66.9.25"
BEACON_INTERVAL = 2.0      # seconds; the replay must keep gaps of at least this long
BEHAVIOR_EXPECTED = {      # pcap -> (detector, entity key the finding must carry)
    "bhv_scan": ("scan", B_SCAN[0]),
    "bhv_bruteforce": ("bruteforce", f"{B_BRUTE[0]}>{B_BRUTE[1]}:22"),
    "bhv_dns_tunnel": ("dns_tunnel", f"{B_DNS[0]}>{B_DNS[2]}"),
    "bhv_beacon": ("beacon", f"{B_BEACON[0]}>{B_BEACON[1]}:443"),
    "bhv_exfil": ("exfil", f"{B_EXFIL[0]}>{B_EXFIL[1]}"),
    "bhv_lateral": ("lateral", B_LATERAL[0]),
}
BENIGN_HOSTS = ("10.66.9.25", "10.66.9.10", "10.66.9.53", "198.51.100.90", "198.51.100.91", "198.51.100.92",
                "198.51.100.93", "198.51.100.94", "198.51.100.95", "198.51.100.96", "198.51.100.97")


def tcp_bulk(clock: Clock, cli: str, srv: str, sport: int, dport: int, out_bytes: int, in_bytes: int = 0,
             seg: int = 1400) -> list:
    """A TCP session moving out_bytes client->server then in_bytes back, in MTU-sized segments."""
    pkts = []
    add = lambda p: pkts.append(clock.stamp(eth(p)))  # noqa: E731
    c_seq, s_seq = 7000, 9000
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="S", seq=c_seq))
    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1))
    c_seq, s_seq = c_seq + 1, s_seq + 1
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq))
    for direction, total in (("out", out_bytes), ("in", in_bytes)):
        sent, n = 0, 0
        while sent < total:
            size = min(seg, total - sent)
            if direction == "out":
                add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq, ack=s_seq) / Raw(b"\x5a" * size))
                c_seq += size
            else:
                add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq, ack=c_seq) / Raw(b"\x3c" * size))
                s_seq += size
            sent, n = sent + size, n + 1
            if n % 16 == 0 or sent >= total:      # delayed ACKs
                if direction == "out":
                    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="A", seq=s_seq, ack=c_seq))
                else:
                    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq))
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="FA", seq=c_seq, ack=s_seq))
    add(IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="FA", seq=s_seq, ack=c_seq + 1))
    add(IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1))
    return pkts


def _dns(clock, cli, server, qname, sport, txid):
    global DNS_SERVER
    saved, DNS_SERVER = DNS_SERVER, server
    try:
        return dns_exchange(clock, cli, qname, sport, txid)
    finally:
        DNS_SERVER = saved


def bhv_scan() -> list:
    c, (att, tgt) = Clock(), B_SCAN
    pkts = []
    for port in list(range(20, 31)) + [53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389,
                                       5900, 8080]:
        pkts.append(c.stamp(eth(IP(src=att, dst=tgt) / TCP(sport=61000, dport=port, flags="S", seq=4242))))
        pkts.append(c.stamp(eth(IP(src=tgt, dst=att) / TCP(sport=port, dport=61000, flags="RA", seq=0, ack=4243))))
    return pkts


def bhv_bruteforce() -> list:
    c, (att, tgt) = Clock(), B_BRUTE
    pkts = []
    for i in range(14):
        pkts += tcp_session(c, att, tgt, 52000 + i, 22, b"SSH-2.0-libssh_0.9.6\r\n" + b"\x00" * 40,
                            b"SSH-2.0-OpenSSH_9.6\r\n" + b"\x00" * 120)
    return pkts


def bhv_dns_tunnel() -> list:
    import base64
    c, (cli, resolver, domain) = Clock(step=0.05), B_DNS
    pkts = []
    secret = bytes(range(256)) * 2
    for i in range(8):
        chunk = base64.b32encode(secret[i * 30:(i + 1) * 30]).decode().rstrip("=").lower()
        pkts += _dns(c, cli, resolver, f"{chunk}.s{i}.{domain}", 42000 + i, 0x4000 + i)
    return pkts


def bhv_beacon() -> list:
    cli, c2 = B_BEACON
    pkts = []
    for i in range(8):                       # one short TLS-sized exchange every BEACON_INTERVAL seconds
        c = Clock(start=BASE_TIME + i * BEACON_INTERVAL)
        pkts += tcp_session(c, cli, c2, 43000 + i, 443, b"\x17\x03\x03\x00\x30" + bytes(48),
                            b"\x17\x03\x03\x00\x20" + bytes(32))
    return pkts


def bhv_exfil() -> list:
    c, (cli, dst) = Clock(step=0.0005), B_EXFIL
    return tcp_bulk(c, cli, dst, 44000, 443, out_bytes=6_000_000, in_bytes=20_000)


def bhv_lateral() -> list:
    c, (cli, hosts) = Clock(), B_LATERAL
    pkts = []
    for i, h in enumerate(hosts):
        pkts += tcp_session(c, cli, h, 45000 + i, 445 if i % 2 == 0 else 3389, b"\x00\x00\x00\x2f" + bytes(47),
                            b"\x00\x00\x00\x40" + bytes(64))
    return pkts


def bhv_benign() -> list:
    """Ordinary office traffic from one host: must not fire any behaviour detector."""
    c, cli = Clock(), B_BENIGN
    pkts = []
    names = ["www.example.com", "mail.example.org", "cdn.example.net", "d1a2b3c4d5e6f7.cloudfront.example",
             "updates.vendor.example", "api.weather.example", "time.example.org", "news.example.com"]
    for i, n in enumerate(names):
        pkts += _dns(c, cli, "10.66.9.53", n, 46000 + i, 0x5000 + i)
    for i, web in enumerate(BENIGN_HOSTS[3:]):                                   # downloads: in >> out
        pkts += tcp_bulk(c, cli, web, 46100 + i, 443, out_bytes=900, in_bytes=60_000)
    pkts += tcp_session(c, cli, "10.66.9.10", 46200, 22, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6\r\n")
    for i in range(2):                                                            # file server, one host
        pkts += tcp_session(c, cli, "10.66.9.10", 46210 + i, 445, b"\x00\x00\x00\x2f" + bytes(47), bytes(68))
    for i, gap in enumerate([0.7, 3.1, 1.2, 4.0, 2.2, 0.9, 2.8]):                 # irregular polling
        c.t += gap
        pkts += tcp_session(c, cli, BENIGN_HOSTS[3], 46300 + i, 443, bytes(120), bytes(400))
    return pkts


BEHAVIOR_SCENARIOS = {"bhv_scan": bhv_scan, "bhv_bruteforce": bhv_bruteforce, "bhv_dns_tunnel": bhv_dns_tunnel,
                      "bhv_beacon": bhv_beacon, "bhv_exfil": bhv_exfil, "bhv_lateral": bhv_lateral,
                      "bhv_benign": bhv_benign}


def generate_behavior(out_dir: Path, names=None) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    for name in names or BEHAVIOR_SCENARIOS:
        path = out_dir / f"{name}.pcap"
        wrpcap(str(path), BEHAVIOR_SCENARIOS[name]())
        written[name] = path
    return written


# --------------------------------------------------------------------------- v3.0 multi-stage attack
# One intrusion, five stages: recon (port scan), initial access (SQL injection on a web server inside the
# sensor's HOME_NET, so the Suricata rule fires), command and control (beaconing), lateral movement (SMB / RDP to
# six neighbours), exfiltration (bulk upload). The correlator must make it one incident. `net` (1-254) picks the
# external addresses 198.18.<net>.x and the neighbours 10.251.<net>.x, so repeated runs do not hit the behaviour
# engine's per-entity cooldown. Timestamps run forward stage by stage; beacon gaps need replay --max-gap >=
# BEACON_INTERVAL.
MS_VICTIM = "172.28.0.12"          # unused address in the lab's HOME_NET (172.28.0.0/28)


def multistage_hosts(net: int = 77, victim: str = MS_VICTIM) -> dict:
    return {"attacker": f"198.18.{net}.10", "victim": victim, "c2": f"198.18.{net}.99", "drop": f"198.18.{net}.200",
            "neighbours": [f"10.251.{net}.{101 + i}" for i in range(6)]}


def multistage(net: int = 77, victim: str = MS_VICTIM) -> list:
    h = multistage_hosts(net, victim)
    att, vic = h["attacker"], h["victim"]
    c = Clock()
    pkts = []
    for port in list(range(20, 31)) + [53, 80, 110, 135, 139, 443, 445, 3306, 3389, 5900, 8080]:   # recon
        pkts.append(c.stamp(eth(IP(src=att, dst=vic) / TCP(sport=61001, dport=port, flags="S", seq=777))))
        pkts.append(c.stamp(eth(IP(src=vic, dst=att) / TCP(sport=port, dport=61001, flags="RA", seq=0, ack=778))))
    c.t += 1.0
    path = "/products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"                # initial access
    pkts += tcp_session(c, att, vic, 51077, 80, http_get(path), HTTP_OK)
    start = c.t + 1.0
    for i in range(8):                                                                             # C2 beacons
        bc = Clock(start=start + i * BEACON_INTERVAL)
        pkts += tcp_session(bc, vic, h["c2"], 43100 + i, 443, b"\x17\x03\x03\x00\x30" + bytes(48),
                            b"\x17\x03\x03\x00\x20" + bytes(32))
    c.t = start + 8 * BEACON_INTERVAL + 1.0
    for i, n in enumerate(h["neighbours"]):                                                        # lateral
        pkts += tcp_session(c, vic, n, 45100 + i, 445 if i % 2 == 0 else 3389, b"\x00\x00\x00\x2f" + bytes(47),
                            b"\x00\x00\x00\x40" + bytes(64))
    c.t += 1.0
    c.step = 0.0005
    pkts += tcp_bulk(c, vic, h["drop"], 44100, 443, out_bytes=6_000_000, in_bytes=20_000)          # exfiltration
    return pkts
