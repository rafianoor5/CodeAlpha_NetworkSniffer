# CodeAlpha_NetworkSniffer

A basic network sniffer built in **Python** with **Scapy** as part of the CodeAlpha Cyber Security Internship (Task 1).

It captures live network traffic and shows, for every packet: the time, source and destination IP, protocol (TCP / UDP / ICMP), ports, TCP flags, packet size, and a payload preview. It can also filter traffic, stop after a set number of packets, print a protocol summary, and save captures to a `.pcap` file for Wireshark.

> **Ethical use:** This tool is for learning. Only capture traffic on networks you own or have permission to monitor.

---

## Features

- Live packet capture with Scapy
- Shows source/destination IP, protocol, ports, TCP flags, size, and payload preview
- BPF filters (e.g. `tcp`, `icmp`, `udp port 53`)
- Limit the number of packets or stop anytime with `Ctrl+C`
- Protocol summary at the end of each run
- Save captures to `.pcap` and open them in Wireshark

## Requirements

- Python 3.10 or newer
- [Scapy](https://scapy.net/)
- **Windows:** [Npcap](https://npcap.com/) (installed with Wireshark too)
- **Linux/macOS:** run with `sudo`

## Installation

```bash
git clone https://github.com/<your-username>/CodeAlpha_NetworkSniffer.git
cd CodeAlpha_NetworkSniffer
pip install -r requirements.txt
```

## Usage

Run from an **Administrator** terminal (Windows) or with `sudo` (Linux/macOS).

```bash
python sniffer.py -c 20                                   # capture 20 packets
python sniffer.py -f "tcp" -c 15 -o tcp_capture.pcap      # TCP only, save to file
python sniffer.py -f "icmp" -c 8 -o ping_capture.pcap     # ping traffic
python sniffer.py -f "tcp[tcpflags] & tcp-syn != 0" -c 6 -o handshake_capture.pcap   # SYN / SYN-ACK
python sniffer.py -i "Wi-Fi"                              # choose an interface
```

| Option | Description |
|---|---|
| `-i`, `--iface` | Network interface (default: auto) |
| `-c`, `--count` | Number of packets to capture (0 = until Ctrl+C) |
| `-f`, `--filter` | BPF filter expression |
| `-o`, `--output` | Save captured packets to a `.pcap` file |

## Sample output

```
[09:22:44] TCP    192.168.100.67 -> 4.150.223.108  45705 -> 443 flags=S
           size=66 bytes | payload: -
--------------------------------------------------------------------------------
[09:22:44] TCP    4.150.223.108 -> 192.168.100.67  443 -> 45705 flags=SA
           size=66 bytes | payload: -
--------------------------------------------------------------------------------
[09:22:44] TCP    192.168.100.67 -> 4.150.223.108  45705 -> 443 flags=A
           size=54 bytes | payload: -
```

Screenshots are in the [`screenshots/`](screenshots/) folder and the saved captures are in [`captures/`](captures/).

## What I learned from the captures

### 1. TCP three-way handshake
Before any data is sent, a TCP connection is set up in three steps:

| Step | Direction | Flags | Meaning |
|---|---|---|---|
| 1 | Client → Server | `S` (SYN) | "I want to connect" |
| 2 | Server → Client | `SA` (SYN-ACK) | "OK, I'm ready" |
| 3 | Client → Server | `A` (ACK) | "Connection established" |

My sniffer and Wireshark showed the same packets. In Wireshark, the SYN-ACK replies had `Ack=1`, and each side advertised its own options during the handshake (MSS, window scaling, SACK). The two servers advertised different MSS values (1412 and 1384) from my PC's 1460.

### 2. Connection teardown
Packets with `flags=FA` (FIN+ACK) mark the end of a connection, the opposite of the handshake.

### 3. ICMP (ping)
Capturing `ping google.com` showed pairs of **type 8 (Echo Request)** and **type 0 (Echo Reply)**. The payload `abcdefghijklmnopqrstuvwabcdefghi` is the default filler Windows puts in ping packets, and it is readable in plain text.

### 4. Encrypted traffic
Most of the traffic I captured was **HTTPS (TCP 443)** or **QUIC (UDP 443)**. The payloads look like random characters because they are encrypted. Only the IP addresses, ports, flags, and sizes are visible. Plain ICMP, in contrast, is fully readable. This shows why encryption matters.

### 5. Protocol mix
In a 20-packet sample, 14 packets were TCP and 6 were UDP. The UDP packets were QUIC (port 443).

### 6. Local network detail
In Wireshark, the destination MAC for outgoing packets is my **router**, not the remote server. On a local network, packets go to the router first, which then forwards them to the internet.

## Project structure

```
CodeAlpha_NetworkSniffer/
├── sniffer.py
├── requirements.txt
├── README.md
├── .gitignore
├── screenshots/
└── captures/
    ├── ping_capture.pcap
    ├── tcp_capture.pcap
    └── handshake_capture.pcap
```

## How it works

1. `sniff()` from Scapy captures packets and calls `process_packet()` for each one.
2. `process_packet()` reads the IP layer for addresses and protocol, then the TCP/UDP/ICMP layer for ports, flags, and type.
3. `payload_preview()` shows the first 60 bytes of the payload as printable characters.
4. When the capture ends, a protocol summary is printed and packets are optionally saved with `wrpcap()`.

## Author

Rafia Noor — CodeAlpha Cyber Security Internship

## Disclaimer

For educational purposes only. Do not use this tool on networks without authorization.
