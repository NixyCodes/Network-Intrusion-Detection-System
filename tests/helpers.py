"""Small helper to build PacketRecords in memory."""
from capture.packet_record import PacketRecord


def pkt(ts, src="10.0.0.1", dst="10.0.0.2", proto="TCP", sport=40000, dport=80,
        flags="", length=60, icmp_type=None):
    if proto not in ("TCP", "UDP"):
        sport = dport = None
    return PacketRecord(ts, src, dst, proto, sport, dport, flags, length, icmp_type)
