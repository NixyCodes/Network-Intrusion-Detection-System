import csv

from capture.flow_tracker import (FEATURE_NAMES, FlowTracker, flow_to_features,
                                  flows_to_csv)
from tests.helpers import pkt


def collect(tracker):
    done = []
    tracker.on_expire(done.append)
    return done


def test_bidirectional_single_flow():
    t = FlowTracker()
    done = collect(t)
    t.update(pkt(0, "10.0.0.1", "10.0.0.2", sport=5000, dport=80, flags="S", length=60))
    t.update(pkt(0.1, "10.0.0.2", "10.0.0.1", sport=80, dport=5000, flags="SA", length=60))
    t.update(pkt(0.2, "10.0.0.1", "10.0.0.2", sport=5000, dport=80, flags="A", length=40))
    assert len(t) == 1
    t.flush()
    assert len(done) == 1
    f = done[0]
    assert (f.src_ip, f.dst_ip, f.dst_port) == ("10.0.0.1", "10.0.0.2", 80)
    assert (f.fwd_packets, f.bwd_packets) == (2, 1)
    assert (f.fwd_bytes, f.bwd_bytes) == (100, 60)
    assert f.duration == 0.2 and f.syn_count == 2 and f.ack_count == 2
    assert abs(f.mean_packet_size - 160 / 3) < 1e-9


def test_idle_timeout_expiry():
    t = FlowTracker(idle_timeout=30)
    done = collect(t)
    t.update(pkt(0, sport=1, dport=80))
    t.update(pkt(10, src="10.0.0.5", sport=2, dport=81))
    assert done == []
    t.update(pkt(40, src="10.0.0.6", sport=3, dport=82))   # first flow idle for 40s
    assert len(done) == 1 and done[0].src_port == 1
    # same 5-tuple after the timeout starts a NEW flow
    t.update(pkt(45, sport=1, dport=80))
    # the t=10 flow is now idle too (35s) and swept; the t=0 5-tuple starts fresh
    assert len(done) == 2 and done[1].src_port == 2
    assert len(t) == 2
    t.flush()
    new_flow = done[-1] if done[-1].src_port == 1 else done[-2]
    assert new_flow.start_time == 45 and new_flow.total_packets == 1


def test_rst_and_fin_expiry():
    t = FlowTracker()
    done = collect(t)
    t.update(pkt(0, sport=1, dport=80, flags="S"))
    t.update(pkt(1, sport=1, dport=80, flags="R"))
    assert len(done) == 1 and done[0].rst_count == 1 and len(t) == 0

    t.update(pkt(2, sport=2, dport=80, flags="FA"))
    assert len(done) == 1                                   # lone FIN: still open
    t.update(pkt(3, src="10.0.0.2", dst="10.0.0.1", sport=80, dport=2, flags="FA"))
    assert len(done) == 2 and done[1].fin_count == 2


def test_features_match_names():
    t = FlowTracker()
    done = collect(t)
    t.update(pkt(0, proto="ICMP", icmp_type=8))
    t.update(pkt(1, proto="UDP", dport=53))
    t.flush()
    assert len(done) == 2
    for f in done:
        v = flow_to_features(f)
        assert len(v) == len(FEATURE_NAMES)
        assert all(isinstance(x, float) for x in v)


def test_csv_export(tmp_path):
    t = FlowTracker()
    done = collect(t)
    t.update(pkt(0))
    t.update(pkt(2, src="10.0.0.2", dst="10.0.0.1", sport=80, dport=40000))
    t.flush()
    path = tmp_path / "f.csv"
    assert flows_to_csv(done, str(path), label="normal") == 1
    rows = list(csv.reader(open(path)))
    assert rows[0] == ["src_ip", "dst_ip"] + FEATURE_NAMES + ["label"]
    assert rows[1][-1] == "normal" and len(rows[1]) == len(rows[0])


def test_determinism():
    records = [pkt(i * 0.9, sport=1000 + i % 7, dport=80, flags="S") for i in range(100)]

    def run():
        t = FlowTracker(idle_timeout=5)
        done = collect(t)
        for r in records:
            t.update(r)
        t.flush()
        return [flow_to_features(f) for f in done]

    assert run() == run()
