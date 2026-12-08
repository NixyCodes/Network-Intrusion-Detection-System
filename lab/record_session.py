"""Record a labelled, passive capture on this machine (observation only).

Example (Linux/macOS; needs root):
    sudo .venv/bin/python lab/record_session.py --iface vboxnet0 --label normal --duration 120

The pcap is saved as logs/pcaps/<label>_NN.pcap. Afterwards, write the printed
start/end times into lab/labels_template.csv by hand.
"""
from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capture.sniffer import start_capture  # noqa: E402


def next_path(out_dir: Path, label: str) -> Path:
    """First free <label>_NN.pcap in out_dir (NN = 01, 02, ...)."""
    n = 1
    while (out_dir / f"{label}_{n:02d}.pcap").exists():
        n += 1
    return out_dir / f"{label}_{n:02d}.pcap"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Record a labelled passive capture.")
    p.add_argument("--iface", required=True, help="interface to listen on (see --list-ifaces)")
    p.add_argument("--label", required=True, help="short name for this session, e.g. normal")
    p.add_argument("--duration", type=float, default=60, help="seconds to record (default 60)")
    p.add_argument("--out", default=str(ROOT / "logs" / "pcaps"), help="output directory")
    args = p.parse_args(argv)

    label = re.sub(r"[^A-Za-z0-9_-]", "_", args.label)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = next_path(out_dir, label)

    start = datetime.now()
    print(f"Recording '{label}' on {args.iface} for {args.duration:g}s -> {path}")
    print(f"Start: {start.isoformat(timespec='seconds')}  (Ctrl+C stops early)")
    try:
        n = start_capture(lambda rec: None, iface=args.iface,
                          timeout=args.duration, pcap_out=str(path))
    except PermissionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    end = datetime.now()

    print(f"End:   {end.isoformat(timespec='seconds')}")
    print(f"Saved {n} IPv4 packets to {path}")
    if n == 0:
        print("WARNING: nothing captured. Check the interface (lab/SETUP.md, Troubleshooting).")
    print("\nREMINDER: add a row to lab/labels_template.csv by hand:")
    print(f"  {label},{start.isoformat(timespec='seconds')},{end.isoformat(timespec='seconds')},<attacker src_ip>,<notes>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
