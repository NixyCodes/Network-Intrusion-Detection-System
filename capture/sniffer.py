"""Passive packet capture and pcap reading.

This module only OBSERVES traffic. It never sends, forges or replays packets.

Examples:
    python -m capture.sniffer --list-ifaces
    python -m capture.sniffer --pcap-in logs/pcaps/example.pcap --print
    sudo python -m capture.sniffer --iface eth0 --count 50 --print
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from collections import Counter
from typing import Callable, Iterator, Optional

from capture.packet_record import PacketRecord, packet_to_record

log = logging.getLogger(__name__)


def is_admin() -> bool:
    """True if we have the privileges needed for live capture."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:  # Windows
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_interfaces() -> list[str]:
    """Interface names usable with --iface. Falls back to the OS list if Scapy finds none."""
    names: list[str] = []
    try:
        from scapy.interfaces import get_if_list
        names = list(get_if_list())
    except Exception as exc:
        log.debug("scapy could not list interfaces: %s", exc)
    if not names:
        try:
            import socket
            names = [name for _, name in socket.if_nameindex()]
        except (AttributeError, OSError) as exc:
            log.debug("socket.if_nameindex failed: %s", exc)
    return names


def read_pcap(path: str) -> Iterator[PacketRecord]:
    """Yield PacketRecords from a pcap file, in file order (offline analysis)."""
    from scapy.utils import PcapReader
    with PcapReader(path) as reader:
        for pkt in reader:
            try:
                rec = packet_to_record(pkt)
            except Exception as exc:  # malformed packet: skip, don't crash
                log.debug("skipping unparsable packet: %s", exc)
                continue
            if rec is not None:
                yield rec


def start_capture(callback: Callable[[PacketRecord], None],
                  iface: Optional[str] = None,
                  bpf_filter: Optional[str] = None,
                  count: int = 0,
                  timeout: Optional[float] = None,
                  pcap_out: Optional[str] = None) -> int:
    """Passively capture packets and pass each parsed PacketRecord to `callback`.

    Returns the number of records delivered. Ctrl+C stops capture cleanly.
    Raises PermissionError if not running with sufficient privileges.
    """
    if not is_admin():
        raise PermissionError(
            "Live capture needs administrator/root rights.\n"
            "  Linux/macOS: run with sudo (e.g. sudo .venv/bin/python -m capture.sniffer ...)\n"
            "  Windows: run the terminal as Administrator and install Npcap "
            "(https://npcap.com, tick 'WinPcap API-compatible mode').")
    from scapy.sendrecv import sniff
    from scapy.utils import PcapWriter

    writer = PcapWriter(pcap_out, append=False, sync=True) if pcap_out else None
    delivered = 0

    def handle(pkt) -> None:
        nonlocal delivered
        if writer is not None:
            writer.write(pkt)
        try:
            rec = packet_to_record(pkt)
        except Exception as exc:
            log.debug("skipping unparsable packet: %s", exc)
            return
        if rec is not None:
            delivered += 1
            callback(rec)

    try:
        sniff(iface=iface, filter=bpf_filter, prn=handle, store=False,
              count=count, timeout=timeout)
    except KeyboardInterrupt:
        log.info("Stopped by user (Ctrl+C).")
    finally:
        if writer is not None:
            writer.close()
    return delivered


def _format(rec: PacketRecord) -> str:
    src = f"{rec.src_ip}:{rec.src_port}" if rec.src_port is not None else rec.src_ip
    dst = f"{rec.dst_ip}:{rec.dst_port}" if rec.dst_port is not None else rec.dst_ip
    extra = f" flags={rec.tcp_flags}" if rec.tcp_flags else ""
    if rec.icmp_type is not None:
        extra += f" icmp_type={rec.icmp_type}"
    return f"{rec.timestamp:.6f} {rec.proto:<5} {src} -> {dst} len={rec.length}{extra}"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m capture.sniffer",
                                description="Passive packet capture / pcap reader.")
    p.add_argument("--list-ifaces", action="store_true", help="list interfaces and exit")
    p.add_argument("--iface", help="interface to capture on (default: Scapy default)")
    p.add_argument("--bpf", help="BPF filter, e.g. 'tcp port 80'")
    p.add_argument("--count", type=int, default=0, help="stop after N packets (0 = unlimited)")
    p.add_argument("--timeout", type=float, help="stop after N seconds")
    p.add_argument("--pcap-in", help="read this pcap instead of capturing live")
    p.add_argument("--pcap-out", help="save the raw live capture to this pcap file")
    p.add_argument("--print", dest="do_print", action="store_true", help="print each packet")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    if args.list_ifaces:
        for name in list_interfaces():
            print(name)
        return 0

    stats: Counter = Counter()

    def on_record(rec: PacketRecord) -> None:
        stats["packets"] += 1
        stats["bytes"] += rec.length
        stats[rec.proto] += 1
        if args.do_print:
            print(_format(rec))

    try:
        if args.pcap_in:
            for rec in read_pcap(args.pcap_in):
                on_record(rec)
        else:
            start_capture(on_record, args.iface, args.bpf, args.count,
                          args.timeout, args.pcap_out)
    except PermissionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError:
        print(f"ERROR: file not found: {args.pcap_in}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"\nSummary: {stats['packets']} packets, {stats['bytes']} bytes "
          f"(TCP={stats['TCP']} UDP={stats['UDP']} ICMP={stats['ICMP']} OTHER={stats['OTHER']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
