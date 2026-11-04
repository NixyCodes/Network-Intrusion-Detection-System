"""PacketRecord: the one small, library-independent packet summary every module uses."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

# Importing the layers registers them with Scapy, so pcap link types (Ethernet, ...)
# are decoded into IP/TCP/UDP packets instead of raw bytes.
import scapy.layers.inet  # noqa: F401
import scapy.layers.inet6  # noqa: F401
import scapy.layers.l2  # noqa: F401


@dataclass
class PacketRecord:
    timestamp: float                 # capture time, seconds since epoch
    src_ip: str
    dst_ip: str
    proto: str                       # "TCP", "UDP", "ICMP" or "OTHER"
    src_port: Optional[int] = None   # None when not TCP/UDP
    dst_port: Optional[int] = None
    tcp_flags: str = ""              # e.g. "S", "SA", "A", "FA", "R" ("" if not TCP)
    length: int = 0                  # IP total length in bytes
    icmp_type: Optional[int] = None  # 8 = echo request, 0 = echo reply


# TCP flag bits. Letters are emitted in this order, so SYN+ACK -> "SA", FIN+ACK -> "FA".
_FLAG_BITS = (("S", 0x02), ("F", 0x01), ("R", 0x04), ("P", 0x08),
              ("A", 0x10), ("U", 0x20), ("E", 0x40), ("C", 0x80))


def flags_to_str(flags: int) -> str:
    """Convert a TCP flag bitmask to letters, e.g. 0x12 -> 'SA'."""
    return "".join(letter for letter, bit in _FLAG_BITS if int(flags) & bit)


def packet_to_record(pkt) -> Optional[PacketRecord]:
    """Convert a Scapy packet to a PacketRecord. Returns None for non-IPv4 packets."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP

    if not pkt.haslayer(IP):  # skips ARP, IPv6, etc.
        return None
    ip = pkt[IP]
    ts = float(pkt.time)
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        return PacketRecord(ts, ip.src, ip.dst, "TCP", int(t.sport), int(t.dport),
                            flags_to_str(int(t.flags)), int(ip.len or len(pkt)))
    if pkt.haslayer(UDP):
        u = pkt[UDP]
        return PacketRecord(ts, ip.src, ip.dst, "UDP", int(u.sport), int(u.dport),
                            "", int(ip.len or len(pkt)))
    if pkt.haslayer(ICMP):
        return PacketRecord(ts, ip.src, ip.dst, "ICMP", None, None, "",
                            int(ip.len or len(pkt)), int(pkt[ICMP].type))
    return PacketRecord(ts, ip.src, ip.dst, "OTHER", None, None, "", int(ip.len or len(pkt)))
