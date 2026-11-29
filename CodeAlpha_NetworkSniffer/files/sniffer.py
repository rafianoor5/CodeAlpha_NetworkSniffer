#!/usr/bin/env python3
"""
Basic Network Sniffer (CodeAlpha Task 1)

Captures packets and shows: time, source/destination IP, protocol,
ports, TCP flags, and a payload preview.

Use ONLY on networks you own or have permission to monitor.
Run as Administrator (Windows) or with sudo (Linux/macOS).
"""

import argparse
from collections import Counter
from datetime import datetime

from scapy.all import sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, Raw

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}

captured = []          # packets kept for saving to .pcap
stats = Counter()      # packet count per protocol


def payload_preview(pkt, limit=60):
    """Return the first `limit` bytes of the payload as printable text."""
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load)[:limit]
        return "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return "-"


def process_packet(pkt):
    """Called by scapy for every captured packet."""
    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
        proto = PROTOCOLS.get(pkt[IP].proto, f"Other({pkt[IP].proto})")
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
        proto = PROTOCOLS.get(pkt[IPv6].nh, f"Other({pkt[IPv6].nh})")
    else:
        return  # skip non-IP packets (ARP, etc.)

    captured.append(pkt)
    stats[proto] += 1

    ports = ""
    extra = ""
    if TCP in pkt:
        ports = f"{pkt[TCP].sport} -> {pkt[TCP].dport}"
        extra = f"flags={pkt[TCP].flags}"
    elif UDP in pkt:
        ports = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif ICMP in pkt:
        extra = f"type={pkt[ICMP].type}"

    now = datetime.now().strftime("%H:%M:%S")
    print(f"[{now}] {proto:<6} {src} -> {dst}  {ports} {extra}")
    print(f"           size={len(pkt)} bytes | payload: {payload_preview(pkt)}")
    print("-" * 80)


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-i", "--iface", help="network interface (default: auto)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                        help='BPF filter, e.g. "tcp", "udp port 53", "icmp"')
    parser.add_argument("-o", "--output", help="save packets to a .pcap file")
    args = parser.parse_args()

    print("Sniffing started... press Ctrl+C to stop.\n")
    try:
        sniff(iface=args.iface, count=args.count, filter=args.filter,
              prn=process_packet, store=False)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("Permission denied. Run as Administrator / with sudo.")
        return

    print("\n=== Summary ===")
    print(f"Total packets: {sum(stats.values())}")
    for proto, n in stats.most_common():
        print(f"  {proto}: {n}")

    if args.output and captured:
        wrpcap(args.output, captured)
        print(f"Saved {len(captured)} packets to {args.output}")


if __name__ == "__main__":
    main()
