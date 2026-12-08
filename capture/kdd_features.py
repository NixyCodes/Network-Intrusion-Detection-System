"""Turn finished flows into the 16 NSL-KDD "live" features the trained model expects.

Per-connection: protocol_type, service, flag, duration, src_bytes, dst_bytes, land.
2-second window (connections that started in the 2 s before this one):
count, srv_count, serror/rerror rates, same/diff_srv_rate, srv_diff_host_rate.

These are approximations of the original KDD'99 definitions, derived from packets
(no payload inspection). Pure analysis; nothing touches the network.
"""
from __future__ import annotations

from collections import deque
from typing import Deque, Dict, Optional, Tuple

from capture.flow_tracker import Flow

WINDOW_SEC = 2.0

# Estimated IP+transport header bytes per packet (no options), to turn the
# tracker's IP byte counts into KDD-style payload byte counts.
_HEADER = {"TCP": 40, "UDP": 28, "ICMP": 28}

_TCP_SERVICES = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time",
    43: "whois", 53: "domain", 70: "gopher", 79: "finger", 80: "http", 88: "kshell",
    109: "pop_2", 110: "pop_3", 111: "sunrpc", 113: "auth", 119: "nntp",
    139: "netbios_ssn", 143: "imap4", 179: "bgp", 194: "IRC", 389: "ldap",
    443: "http", 512: "exec", 513: "login", 514: "shell", 515: "printer",
    543: "klogin", 544: "kshell", 6000: "X11", 8001: "http_8001",
}
_UDP_SERVICES = {53: "domain_u", 69: "tftp_u", 123: "ntp_u", 137: "netbios_ns",
                 138: "netbios_dgm"}

SERROR_FLAGS = frozenset({"S0", "S1", "S2", "S3"})
RERROR_FLAGS = frozenset({"REJ"})


def service_of(flow: Flow) -> str:
    if flow.proto == "ICMP":
        return "eco_i" if flow.icmp_type in (None, 8) else (
            "ecr_i" if flow.icmp_type == 0 else "other")
    table = _TCP_SERVICES if flow.proto == "TCP" else _UDP_SERVICES
    if flow.dst_port in table:
        return table[flow.dst_port]
    return "private" if flow.dst_port >= 1024 else "other"


def flag_of(flow: Flow) -> str:
    """KDD connection state: SF, S0, S1, S2, S3, REJ, RSTO, RSTR, RSTOS0, SH, OTH."""
    if flow.proto != "TCP":
        return "SF"
    if flow.syn_fwd and not flow.syn_bwd:           # handshake never got a SYN/ACK
        if flow.rst_bwd:
            return "REJ"
        if flow.rst_fwd:
            return "RSTOS0"
        if flow.fin_fwd:
            return "SH"
        return "OTH" if flow.bwd_packets else "S0"
    if flow.syn_fwd and flow.syn_bwd:               # established
        if flow.rst_fwd:
            return "RSTO"
        if flow.rst_bwd:
            return "RSTR"
        if flow.fin_fwd and flow.fin_bwd:
            return "SF"
        if flow.fin_fwd:
            return "S2"
        if flow.fin_bwd:
            return "S3"
        return "S1"
    return "OTH"                                     # started mid-connection


def base_features(flow: Flow) -> Optional[Dict[str, object]]:
    """Per-connection features, or None for protocols the model does not know."""
    proto = flow.proto.lower()
    if proto not in ("tcp", "udp", "icmp"):
        return None
    hdr = _HEADER[flow.proto]
    return {
        "protocol_type": proto,
        "service": service_of(flow),
        "flag": flag_of(flow),
        "duration": int(flow.duration),
        "src_bytes": max(0, flow.fwd_bytes - flow.fwd_packets * hdr),
        "dst_bytes": max(0, flow.bwd_bytes - flow.bwd_packets * hdr),
        "land": int(flow.src_ip == flow.dst_ip and flow.src_port == flow.dst_port),
    }


class KddFeatureExtractor:
    """Call `features(flow)` for flows in the order they finish."""

    def __init__(self, window_sec: float = WINDOW_SEC) -> None:
        self.window_sec = window_sec
        # (start_time, dst_ip, service, flag) of recent connections
        self._recent: Deque[Tuple[float, str, str, str]] = deque()
        self._max_start = float("-inf")

    def features(self, flow: Flow) -> Optional[Dict[str, object]]:
        row = base_features(flow)
        if row is None:
            return None
        entry = (flow.start_time, flow.dst_ip, row["service"], row["flag"])
        self._recent.append(entry)
        self._max_start = max(self._max_start, flow.start_time)
        keep_after = self._max_start - 5 * self.window_sec     # slack for out-of-order ends
        while self._recent and self._recent[0][0] < keep_after:
            self._recent.popleft()

        lo = flow.start_time - self.window_sec
        win = [e for e in self._recent if lo <= e[0] <= flow.start_time]
        same_host = [e for e in win if e[1] == flow.dst_ip]
        same_srv = [e for e in win if e[2] == row["service"]]

        def rate(items, pred):
            return sum(1 for e in items if pred(e)) / len(items) if items else 0.0

        sf = lambda e: e[3] in SERROR_FLAGS
        rf = lambda e: e[3] in RERROR_FLAGS
        same_srv_rate = rate(same_host, lambda e: e[2] == row["service"])
        row.update({
            "count": len(same_host),
            "srv_count": len(same_srv),
            "serror_rate": rate(same_host, sf),
            "srv_serror_rate": rate(same_srv, sf),
            "rerror_rate": rate(same_host, rf),
            "srv_rerror_rate": rate(same_srv, rf),
            "same_srv_rate": same_srv_rate,
            "diff_srv_rate": 1.0 - same_srv_rate if same_host else 0.0,
            "srv_diff_host_rate": rate(same_srv, lambda e: e[1] != flow.dst_ip),
        })
        return row
