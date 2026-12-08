#!/usr/bin/env bash
# Demo launcher for the network IDS dashboard.
#   ./demo.sh demo     # Part 1: sample data, no root, no network needed (safest)
#   ./demo.sh replay   # Part 2: real pipeline: pcap -> main.py -> alerts.csv -> dashboard
#   ./demo.sh attack   # Part 3: REAL simulated attacks from this machine against loopback (needs sudo)
#   ./demo.sh live IFACE   # Part 3 (optional): live capture, needs sudo + isolated lab
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv ] && source .venv/bin/activate
PY=${PY:-python}
PORT=${PORT:-5000}
MODE=${1:-demo}

case "$MODE" in
  demo)
    echo ">> Open http://127.0.0.1:$PORT  (DEMO DATA banner is expected)"
    exec $PY -m dashboard.app --demo --port "$PORT"
    ;;
  replay)
    PCAP=${PCAP:-logs/pcaps/demo_attacks.pcap}
    $PY lab/make_demo_pcap.py "$PCAP"
    # start from a clean alert log (old one is kept as a backup)
    [ -f logs/alerts.csv ] && mv logs/alerts.csv "logs/alerts.csv.bak.$(date +%s)"
    echo ">> Replaying $PCAP through the rule engine"
    $PY main.py --pcap-in "$PCAP" --record-metrics
    echo ">> Detection finished; alerts written to logs/alerts.csv"
    echo ">> Open http://127.0.0.1:$PORT and choose range = All if the page looks empty"
    exec $PY -m dashboard.app --port "$PORT"
    ;;
  attack)
    # Real packets: simulator -> loopback -> live sniffer -> rules -> alerts.csv -> dashboard
    VPY="$(command -v $PY)"
    [ -f logs/alerts.csv ] && mv logs/alerts.csv "logs/alerts.csv.bak.$(date +%s)"
    sudo -v
    sudo "$VPY" main.py --iface lo --record-metrics &
    IDS_PID=$!
    trap 'sudo pkill -INT -f "main.py --iface lo" 2>/dev/null || true' EXIT
    sleep 3
    sudo "$VPY" lab/simulate_attack.py --attack all --target 127.0.0.1
    sleep 2
    sudo pkill -INT -f "main.py --iface lo" 2>/dev/null || true
    wait $IDS_PID 2>/dev/null || true
    trap - EXIT
    echo ">> Alerts from real traffic are in logs/alerts.csv"
    exec $PY -m dashboard.app --port "$PORT"
    ;;
  live)
    IFACE=${2:?usage: ./demo.sh live IFACE}
    echo ">> Terminal 1 (this): live detection on $IFACE. Run the dashboard in another terminal:"
    echo "     python -m dashboard.app"
    exec sudo "$(command -v $PY)" main.py --iface "$IFACE" --record-metrics
    ;;
  *) echo "usage: $0 demo|replay|attack|live IFACE"; exit 1;;
esac
