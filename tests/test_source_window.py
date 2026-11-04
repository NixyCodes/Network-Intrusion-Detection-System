from capture.flow_tracker import SourceWindowTracker
from tests.helpers import pkt


def test_counters():
    t = SourceWindowTracker(window_seconds=10)
    for i, port in enumerate([22, 80, 443, 80]):
        t.update(pkt(i, dport=port, flags="S", length=100))
    t.update(pkt(4, dst="10.0.0.9", flags="SA"))
    t.update(pkt(4.1, flags="A"))
    t.update(pkt(4.2, flags="R"))
    t.update(pkt(4.3, proto="ICMP", icmp_type=8))
    t.update(pkt(4.4, proto="ICMP", icmp_type=0))
    t.update(pkt(4.5, proto="UDP", dport=53))
    s = t.get_stats("10.0.0.1")
    assert s["packet_count"] == 10
    assert s["syn_count"] == 4
    assert s["synack_count"] == 1
    assert s["ack_count"] == 2          # "SA" and "A"
    assert s["rst_count"] == 1
    assert s["icmp_echo_request_count"] == 1
    assert s["udp_count"] == 1
    assert s["distinct_dst_ports"] == 4  # 22, 80, 443, 53 (ICMP has no port)
    assert s["distinct_dst_ips"] == 2
    assert s["byte_count"] == 4 * 100 + 6 * 60
    assert s["packets_per_sec"] == 10 / 10


def test_window_expiry():
    t = SourceWindowTracker(window_seconds=10)
    t.update(pkt(0, dport=1, flags="S"))
    t.update(pkt(5, dport=2, flags="S"))
    assert t.get_stats("10.0.0.1")["packet_count"] == 2
    t.update(pkt(12, dport=3, flags="S"))   # packet at t=0 is now out of window
    s = t.get_stats("10.0.0.1")
    assert s["packet_count"] == 2 and s["distinct_dst_ports"] == 2 and s["syn_count"] == 2
    t.update(pkt(30, src="10.0.0.7"))        # everything from .1 expires
    assert "10.0.0.1" not in t.snapshot()
    assert t.get_stats("10.0.0.1")["packet_count"] == 0


def test_sources_are_separate():
    t = SourceWindowTracker()
    t.update(pkt(0, src="1.1.1.1"))
    t.update(pkt(0, src="2.2.2.2"))
    t.update(pkt(1, src="2.2.2.2"))
    snap = t.snapshot()
    assert snap["1.1.1.1"]["packet_count"] == 1
    assert snap["2.2.2.2"]["packet_count"] == 2


def test_determinism():
    records = [pkt(i * 0.7, dport=i % 5, flags="S" if i % 2 else "A") for i in range(50)]
    a, b = SourceWindowTracker(), SourceWindowTracker()
    for r in records:
        a.update(r)
    for r in records:
        b.update(r)
    assert a.snapshot() == b.snapshot()
