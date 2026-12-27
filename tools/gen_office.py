"""Office-network traffic with stable hosts for the v2.2 anomaly detectors (host baselines).

    python tools/gen_office.py data/pcaps/office 21 22 23     # -> office_s21.pcap, ...

Unlike gen_lab_flows (a fresh random host for nearly every flow), each corpus has a fixed population of
office hosts, each with a persona (workstation, developer, server) and its own favourite destinations, so
every host builds up a history the detectors can baseline. With attacks=True, some hosts are compromised
after a clean warm-up and turn part of their traffic into a scenario (scan, lateral movement, exfiltration,
beaconing, brute force, DNS tunnel), and external attackers probe the office.

Labels come from addressing, never from the traffic itself: a flow is an attack when one endpoint is in
ATTACKER_NET or VICTIM_NET (office hosts never touch either on their own).
"""
from __future__ import annotations

import ipaddress
import random
import sys
from pathlib import Path

from scapy.utils import wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_lab_flows import (ATTACKER_NET, BENIGN_NET, EXTERNAL_OK, SSH_HELLO, VICTIM_NET, Gen, _host,  # noqa: E402
                           _tls, _words)
from gen_pcaps import BASE_TIME  # noqa: E402

SCENARIOS = ("scan", "lateral", "exfil", "beacon", "bruteforce", "dnstunnel")
EXTERNAL_SCENARIOS = ("ext_scan", "ext_bruteforce", "ext_webprobe")
PERSONAS = {"workstation": 0.6, "developer": 0.25, "server": 0.15}
_NETS = [ipaddress.ip_network(n) for n in (ATTACKER_NET, VICTIM_NET)]

# (hosts, flows, attacks)
# 21 train, 22 calibrate thresholds, 23 test (with attacks), 24 live gate (with attacks), 25 unseen benign gate
CORPORA = {21: (60, 9000, False), 22: (40, 5000, False), 23: (40, 5000, True), 24: (16, 1200, True),
           25: (40, 5000, False)}


def is_attack(src: str, dst: str) -> bool:
    return any(ipaddress.ip_address(x) in n for x in (src, dst) if x for n in _NETS)


class Office:
    def __init__(self, seed: int):
        self.r = random.Random(seed)
        self.g = Gen(seed * 15485863, BASE_TIME + seed * 86400)
        r = self.r
        self.resolver, self.files, self.mail, self.dev, self.backup = (_host(r, BENIGN_NET) for _ in range(5))

    def host(self, persona: str) -> dict:
        r = self.r
        return {"ip": _host(r, BENIGN_NET), "persona": persona, "weight": r.uniform(0.3, 2.0),
                "sites": r.sample(EXTERNAL_OK, r.randrange(3, 9))}

    def normal(self, h: dict) -> None:
        g, r, ip = self.g, self.r, h["ip"]
        site = r.choice(h["sites"]) if r.random() < 0.88 else r.choice(EXTERNAL_OK)
        k, p = r.random(), h["persona"]
        if p == "workstation":
            if k < 0.25:
                g.http(ip, site, "/" + _words(r, 2).replace(".", "/"), 200, r.choice([512, 2048, 9000, 30000]))
            elif k < 0.58:
                g.tcp(ip, site, 443, out=r.randrange(300, 2500), inn=r.randrange(2000, 40000),
                      hello=_tls(r, f"{_words(r, 1)}.example{r.randrange(9)}.com"))
            elif k < 0.83:
                g.dns(ip, self.resolver, f"{_words(r, r.randrange(1, 3))}.example{r.randrange(9)}.com")
            elif k < 0.88:
                g.tcp(ip, self.mail, 25, out=r.randrange(1500, 20000), inn=r.randrange(200, 900))
            else:
                g.tcp(ip, self.files, 445, out=r.randrange(400, 4000), inn=r.randrange(4000, 60000))
        elif p == "developer":
            if k < 0.25:
                g.tcp(ip, self.dev, 22, out=r.randrange(3000, 30000), inn=r.randrange(5000, 60000), gap=0.05,
                      hello=SSH_HELLO)
            elif k < 0.55:
                g.tcp(ip, site, 443, out=r.randrange(1000, 20000), inn=r.randrange(5000, 80000),
                      hello=_tls(r, f"git.example{r.randrange(9)}.com"))
            elif k < 0.75:
                g.dns(ip, self.resolver, f"{_words(r, r.randrange(1, 3))}.example{r.randrange(9)}.com")
            elif k < 0.85:
                g.http(ip, site, "/" + _words(r, 2).replace(".", "/"), 200, r.choice([2048, 9000, 30000]))
            else:
                g.tcp(ip, self.files, 445, out=r.randrange(400, 8000), inn=r.randrange(4000, 60000))
        else:                                                           # server
            if k < 0.2:
                g.udp(ip, r.choice(h["sites"]), 123, 48, 48)
            elif k < 0.5:
                g.dns(ip, self.resolver, f"{_words(r, 1)}.example{r.randrange(9)}.com")
            elif k < 0.7:
                g.tcp(ip, self.backup, 22, out=r.randrange(20_000, 80_000), inn=r.randrange(2000, 8000),
                      gap=0.01, hello=SSH_HELLO)
            else:
                g.tcp(ip, site, 443, out=r.randrange(500, 3000), inn=r.randrange(5000, 60000),
                      hello=_tls(r, f"updates.example{r.randrange(9)}.com"))

    def attack(self, ip: str, scenario: str, st: dict) -> None:
        g, r = self.g, self.r
        if scenario == "scan":
            g.tcp(ip, st["victim"], r.randrange(1, 10000), close="rej", reply=r.random() < 0.8)
        elif scenario == "lateral":
            g.tcp(ip, _host(r, VICTIM_NET), r.choice([445, 3389, 22, 5985]), out=r.randrange(200, 3000),
                  inn=r.randrange(200, 3000))
        elif scenario == "exfil":
            g.tcp(ip, st["drop"], 443, out=r.randrange(100_000, 250_000), inn=r.randrange(200, 3000),
                  hello=_tls(r, f"cdn{r.randrange(99)}.drop.test"))
        elif scenario == "beacon":
            g.tcp(ip, st["c2"], 443, out=r.randrange(80, 300), inn=r.randrange(60, 200),
                  hello=_tls(r, "api.c2.test"))
        elif scenario == "bruteforce":
            g.tcp(ip, st["victim"], 22, out=r.randrange(40, 400), inn=r.randrange(60, 500),
                  close=r.choice(["fin", "rst"]), hello=SSH_HELLO)
        elif scenario == "dnstunnel":
            label = "".join(r.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(r.randrange(30, 60)))
            g.dns(ip, st["c2"], f"{label}.t.tunnel.test")
        elif scenario == "ext_scan":
            g.tcp(ip, st["victim"], r.randrange(1, 10000), close="rej", reply=r.random() < 0.8)
        elif scenario == "ext_bruteforce":
            g.tcp(ip, st["victim"], r.choice([22, 3389]), out=r.randrange(40, 400), inn=r.randrange(60, 500),
                  close=r.choice(["fin", "rst"]))
        else:                                                           # ext_webprobe
            g.http(ip, st["victim"], "/" + r.choice(["?id=1'+OR+1=1--", "../../etc/passwd", "wp-admin", ".env"]),
                   r.choice([400, 403, 404]), r.randrange(0, 600))


def office(seed: int, hosts: int, flows: int, attacks: bool) -> tuple[list, dict[str, str]]:
    """Packets of one corpus, and {host ip: scenario} for the attacking hosts."""
    o = Office(seed)
    r = o.r
    pop = [o.host(r.choices(list(PERSONAS), list(PERSONAS.values()))[0]) for _ in range(hosts)]
    weights = [h["weight"] for h in pop]
    plan: dict[str, str] = {}
    state: dict[str, dict] = {}
    start = flows // 3                                       # compromise only after a clean warm-up
    if attacks:
        for h, sc in zip(r.sample(pop, len(SCENARIOS)), SCENARIOS):
            plan[h["ip"]] = sc
        for sc in EXTERNAL_SCENARIOS:
            plan[_host(r, ATTACKER_NET)] = sc
        for ip in plan:
            state[ip] = {"victim": _host(r, VICTIM_NET), "drop": _host(r, ATTACKER_NET), "c2": _host(r, ATTACKER_NET)}
    externals = [ip for ip, sc in plan.items() if sc in EXTERNAL_SCENARIOS]
    for i in range(flows):
        if externals and i > start and r.random() < 0.02:  # external attackers come in occasional bursts
            ip = r.choice(externals)
            for _ in range(r.randrange(5, 15)):
                o.attack(ip, plan[ip], state[ip])
            continue
        h = r.choices(pop, weights)[0]
        sc = plan.get(h["ip"])
        if sc and i > start and r.random() < 0.7:
            o.attack(h["ip"], sc, state[h["ip"]])
        else:
            o.normal(h)
    return o.g.pkts, plan


def generate(out_dir: Path, seed: int) -> tuple[Path, dict[str, str]]:
    hosts, flows, attacks = CORPORA[seed]
    out_dir.mkdir(parents=True, exist_ok=True)
    pkts, plan = office(seed, hosts, flows, attacks)
    p = out_dir / f"office_s{seed}.pcap"
    wrpcap(str(p), pkts)
    return p, plan


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "data" / "pcaps" / "office"
    for s in (int(x) for x in (sys.argv[2:] or list(map(str, CORPORA)))):
        p, plan = generate(out, s)
        print(p, p.stat().st_size, plan)
