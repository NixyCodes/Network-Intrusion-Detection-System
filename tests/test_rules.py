from rules import RuleBasedDetector
from tests.helpers import pkt


def run(det, pkts):
    out = []
    for p in pkts:
        out += det.process_record(p)
    return out


def test_port_scan_not_syn_flood():
    det = RuleBasedDetector(10, cooldown_seconds=10)
    alerts = run(det, [pkt(i * 0.01, dport=1000 + i, flags="S") for i in range(120)])
    assert [a["attack_type"] for a in alerts] == ["port_scan"]
    assert alerts[0]["detector"] == "rule" and alerts[0]["source_ip"] == "10.0.0.1"


def test_syn_flood_single_port():
    det = RuleBasedDetector(10)
    alerts = run(det, [pkt(i * 0.01, flags="S") for i in range(150)])
    assert [a["attack_type"] for a in alerts] == ["syn_flood"]


def test_icmp_flood_and_cooldown():
    det = RuleBasedDetector(10, cooldown_seconds=10)
    alerts = run(det, [pkt(i * 0.01, proto="ICMP", icmp_type=8) for i in range(200)])
    assert [a["attack_type"] for a in alerts] == ["icmp_flood"]


def test_normal_traffic_quiet():
    det = RuleBasedDetector(10)
    assert run(det, [pkt(i, flags="A", dport=443) for i in range(100)]) == []
