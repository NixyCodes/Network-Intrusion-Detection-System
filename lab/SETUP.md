# Lab setup guide (observation only)

Goal: an **isolated** network of two machines, your host and one VM, so the capture
layer has realistic traffic to *observe*. This guide only covers building the network and
watching it. The capture code never sends traffic.

> **Keep the lab isolated.** Use only machines you own, with a **Host-Only** adapter
> (no internet, no real network). Never point anything at, or capture on, networks you
> don't own or have permission to monitor.

## 1. Install VirtualBox
- **Windows / macOS:** download the installer from https://www.virtualbox.org and run it.
- **Debian/Ubuntu/Kali:** `sudo apt install virtualbox` (this installs a system package, so run it yourself).

## 2. Import a Kali Linux VM
1. Download the prebuilt *VirtualBox* image from https://www.kali.org/get-kali/ (Virtual Machines).
2. Unzip it, then in VirtualBox: **File > Import Appliance** (OVA) or **Machine > Add** (`.vbox`).
3. Start it once to confirm it boots (default login on the official image is `kali` / `kali`; change it).

## 3. Use a Host-Only network adapter
1. VirtualBox: **File > Tools > Network Manager > Host-only Networks > Create** (default 192.168.56.0/24 is fine).
2. Select the VM > **Settings > Network > Adapter 1**: *Attached to* **Host-only Adapter**, pick the network above.
   Remove/disable other adapters (NAT/Bridged) so the lab stays isolated.

## 4. Find the host-only interface name and IPs
On the **host**:

| OS | Command | Typical name |
|---|---|---|
| Linux | `ip -br addr` | `vboxnet0` (IP 192.168.56.1) |
| macOS | `ifconfig` | `vboxnet0` |
| Windows | `ipconfig` | "VirtualBox Host-Only Ethernet Adapter" (192.168.56.1) |

Inside the **VM**: `ip -br addr` (e.g. `eth0`, IP like 192.168.56.101).

## 5. Verify connectivity with ping
- Host to VM: `ping -c 3 192.168.56.101` (Windows: `ping -n 3 ...`)
- VM to host: `ping -c 3 192.168.56.1`

Replies mean the two machines can talk.

## 6. Pick the capture interface
```bash
python -m capture.sniffer --list-ifaces
```
Choose the host-only one (`vboxnet0` on Linux/macOS). On Windows, Scapy names look like
`\Device\NPF_{GUID}`; match it by running `ipconfig` and comparing, or by trial.

Quick test (needs root/admin), run a ping in another terminal:
```bash
sudo .venv/bin/python -m capture.sniffer --iface vboxnet0 --count 10 --print
```

## 7. Host firewall notes
- Host firewalls normally don't block *capturing*, but may block *incoming* ping/replies from the VM.
  Allow ICMP echo on the host-only adapter only, if pings from the VM fail.
- Don't disable the firewall globally. Scope any rule to the host-only network (192.168.56.0/24).

## Troubleshooting
| Symptom | Fix |
|---|---|
| **Wrong interface** (only your own unrelated traffic appears) | Re-check `ip -br addr`; the host-only adapter has the 192.168.56.x address. |
| **No packets seen** | Start `ping` between host and VM while capturing; check the VM adapter is *Host-only* and the VM is running; try without `--bpf`. |
| **Interface missing in `--list-ifaces`** | Start the VM once so VirtualBox creates `vboxnet0`; re-run the list. |
| **Permission errors** | Run with `sudo` (Linux/macOS) or an Administrator terminal (Windows). With a venv: `sudo .venv/bin/python ...`. |
| **Npcap missing (Windows)** | Install Npcap from https://npcap.com with "WinPcap API-compatible mode", then reopen the terminal. |
| **0 packets in a saved pcap** | The pcap only keeps what was on the chosen interface; confirm the interface with a live `--print` first. |
