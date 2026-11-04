# Network-Intrusion-Detection-System

## Capture and Analysis Layer

Passive packet capture, per-source sliding-window counters, and per-flow features for
the team's detectors and ML model. It **only observes** traffic; it never sends or replays any.

## Setup
```bash
cd network-ids
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```
Windows live capture also needs [Npcap](https://npcap.com).

## Commands
```bash
pytest -q                                              # tests (no root needed)
python -m capture.sniffer --list-ifaces
python -m capture.sniffer --pcap-in logs/pcaps/x.pcap --print        # offline
sudo .venv/bin/python -m capture.sniffer --iface eth0 --count 20 --print   # live
sudo .venv/bin/python -m capture.sniffer --iface eth0 --timeout 30 --pcap-out logs/pcaps/t.pcap
sudo .venv/bin/python lab/record_session.py --iface vboxnet0 --label normal --duration 120
```
Other options: `--bpf "tcp port 80"`, `--count N`, `--timeout S`. Live capture needs root
(Linux/macOS) or an Administrator terminal (Windows).

## Docs
- `docs/interfaces.md`: record fields, stats keys, feature definitions, alert format
- `lab/SETUP.md`: isolated VM lab guide
