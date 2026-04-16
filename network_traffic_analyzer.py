#!/usr/bin/env python3
"""
Network Traffic Analyzer
========================
Objective : Capture and analyze network traffic to identify unusual patterns,
            malware indicators, and signs of an attack.
Skills    : Packet sniffing, traffic analysis, malware/anomaly detection.
Tools     : Scapy (capture/analysis), colorama (colored output), tabulate (tables).

Requirements
------------
    pip install scapy colorama tabulate

Run with root/admin privileges for live capture:
    sudo python3 network_traffic_analyzer.py

Or analyze an existing PCAP file without privileges:
    python3 network_traffic_analyzer.py --pcap sample.pcap
"""

import argparse
import collections
import datetime
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Optional dependency helpers
# ---------------------------------------------------------------------------

def _try_import(module_name, pip_name=None):
    import importlib
    try:
        return importlib.import_module(module_name)
    except ImportError:
        pkg = pip_name or module_name
        print(f"[!] Missing dependency '{pkg}'. Install with:  pip install {pkg}")
        sys.exit(1)


colorama  = _try_import("colorama")
tabulate  = _try_import("tabulate")
scapy_all = _try_import("scapy.all", "scapy")

from colorama import Fore, Back, Style, init as colorama_init
from tabulate import tabulate as make_table
from scapy.all import (
    sniff, rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw,
    ARP, Ether, wrpcap, get_if_list
)

colorama_init(autoreset=True)

# ---------------------------------------------------------------------------
# Constants & Threat Intelligence (simple built-in IOC lists)
# ---------------------------------------------------------------------------

SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    1337: "Common backdoor",
    31337: "Elite backdoor / Back Orifice",
    6667: "IRC (often botnet C2)",
    6668: "IRC alt",
    6669: "IRC alt",
    9001: "Tor relay",
    9030: "Tor directory",
    8080: "HTTP alt / proxy",
    8443: "HTTPS alt",
    23:   "Telnet (plaintext)",
    21:   "FTP (plaintext)",
    69:   "TFTP",
    135:  "RPC (lateral movement)",
    445:  "SMB (EternalBlue target)",
    3389: "RDP (brute-force target)",
    5900: "VNC",
    1433: "MSSQL",
    3306: "MySQL",
    27017:"MongoDB (no-auth exposure)",
}

MALWARE_DNS_PATTERNS = [
    re.compile(r, re.IGNORECASE) for r in [
        r"\.onion$",
        r"[a-z0-9]{20,}\.(com|net|org|info)$",   # DGA-like long random domain
        r"\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}",       # IP in domain name
        r"(update|secure|login|verify|account|paypal|apple|microsoft)"
        r".*(\.tk|\.ml|\.ga|\.cf|\.gq)$",          # Phishing on free TLDs
    ]
]

ICMP_FLOOD_THRESHOLD  = 50   # packets/s from a single src
SYN_FLOOD_THRESHOLD   = 100  # SYN packets/s from a single src
PORT_SCAN_THRESHOLD   = 15   # unique dst-ports in the analysis window
DNS_BURST_THRESHOLD   = 30   # DNS queries/s from a single src
LARGE_PAYLOAD_BYTES   = 5000 # flag Raw payloads larger than this (data exfil?)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

class Stats:
    def __init__(self):
        self.total_packets      = 0
        self.total_bytes        = 0
        self.start_time         = None
        self.end_time           = None

        # Counters
        self.proto_counts       = collections.Counter()
        self.src_ip_counts      = collections.Counter()
        self.dst_ip_counts      = collections.Counter()
        self.dst_port_counts    = collections.Counter()
        self.dns_queries        = collections.Counter()

        # Per-source tracking for anomaly detection
        self.src_syn_counts     = collections.Counter()
        self.src_icmp_counts    = collections.Counter()
        self.src_dns_counts     = collections.Counter()
        self.src_ports_seen     = collections.defaultdict(set)   # src -> {dst_ports}

        # Alerts
        self.alerts             = []

        # Raw packet log (lightweight)
        self.packet_log         = []   # list of dicts

    def record_alert(self, level, category, message, src=None, dst=None):
        alert = {
            "time"    : datetime.datetime.now().isoformat(timespec="seconds"),
            "level"   : level,
            "category": category,
            "message" : message,
            "src"     : src or "",
            "dst"     : dst or "",
        }
        self.alerts.append(alert)
        _print_alert(alert)


# ---------------------------------------------------------------------------
# Pretty-printing helpers
# ---------------------------------------------------------------------------

LEVEL_COLOR = {
    "CRITICAL": Fore.RED   + Style.BRIGHT,
    "HIGH"    : Fore.RED,
    "MEDIUM"  : Fore.YELLOW,
    "LOW"     : Fore.CYAN,
    "INFO"    : Fore.WHITE,
}

def _print_alert(alert):
    color  = LEVEL_COLOR.get(alert["level"], Fore.WHITE)
    ts     = alert["time"].split("T")[1]
    src    = f"  src={alert['src']}" if alert["src"] else ""
    dst    = f"  dst={alert['dst']}" if alert["dst"] else ""
    print(
        f"{Fore.WHITE}[{ts}] "
        f"{color}[{alert['level']:8s}] "
        f"{Fore.MAGENTA}[{alert['category']}]{Style.RESET_ALL} "
        f"{alert['message']}{src}{dst}"
    )


def _banner():
    banner = r"""
  _   _  ___ ___    ___           __   ___           __
 | \ | ||  _|  _ \ / _ \         / /  |_ _|_ ___    / /
 |  \| || |_| |_) | | | |       / /    | || '_ \  / /
 | |\  ||  _|  _ <| |_| |      / /     | || | | |/ /
 |_| \_||_| |_| \_\\___/      /_/     |___|_| |_/_/

       Network Traffic Analyzer  v1.0
       Packet Sniffing · Anomaly Detection · Threat Intelligence
"""
    print(Fore.GREEN + Style.BRIGHT + banner + Style.RESET_ALL)


# ---------------------------------------------------------------------------
# Packet analysis
# ---------------------------------------------------------------------------

def _protocol_name(pkt):
    if pkt.haslayer(TCP):  return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(ICMP): return "ICMP"
    if pkt.haslayer(ARP):  return "ARP"
    if pkt.haslayer(IPv6): return "IPv6"
    if pkt.haslayer(IP):   return "IP"
    return "OTHER"


def analyze_packet(pkt, stats: Stats):
    stats.total_packets += 1
    pkt_len = len(pkt)
    stats.total_bytes += pkt_len

    now = time.time()
    if stats.start_time is None:
        stats.start_time = now
    stats.end_time = now

    proto = _protocol_name(pkt)
    stats.proto_counts[proto] += 1

    src_ip = dst_ip = src_port = dst_port = None

    # ---- IP layer ----
    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        stats.src_ip_counts[src_ip] += 1
        stats.dst_ip_counts[dst_ip] += 1

    # ---- TCP ----
    if pkt.haslayer(TCP):
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        flags    = pkt[TCP].flags
        stats.dst_port_counts[dst_port] += 1

        if src_ip:
            stats.src_ports_seen[src_ip].add(dst_port)

        # SYN flood detection
        if flags == "S":   # pure SYN
            stats.src_syn_counts[src_ip] += 1
            if stats.src_syn_counts[src_ip] == SYN_FLOOD_THRESHOLD:
                stats.record_alert(
                    "HIGH", "SYN Flood",
                    f"SYN flood suspected ({SYN_FLOOD_THRESHOLD}+ SYNs)",
                    src=src_ip, dst=dst_ip
                )

        # Suspicious port
        if dst_port in SUSPICIOUS_PORTS and stats.dst_port_counts[dst_port] == 1:
            stats.record_alert(
                "MEDIUM", "Suspicious Port",
                f"Traffic on port {dst_port} → {SUSPICIOUS_PORTS[dst_port]}",
                src=src_ip, dst=f"{dst_ip}:{dst_port}"
            )

        # Port scan detection
        if src_ip and len(stats.src_ports_seen[src_ip]) == PORT_SCAN_THRESHOLD:
            stats.record_alert(
                "HIGH", "Port Scan",
                f"Port scan suspected ({PORT_SCAN_THRESHOLD} unique dst-ports probed)",
                src=src_ip
            )

    # ---- UDP ----
    if pkt.haslayer(UDP):
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
        stats.dst_port_counts[dst_port] += 1

        if src_ip:
            stats.src_ports_seen[src_ip].add(dst_port)

        if dst_port in SUSPICIOUS_PORTS and stats.dst_port_counts[dst_port] == 1:
            stats.record_alert(
                "MEDIUM", "Suspicious Port",
                f"UDP traffic on port {dst_port} → {SUSPICIOUS_PORTS[dst_port]}",
                src=src_ip, dst=f"{dst_ip}:{dst_port}"
            )

    # ---- DNS ----
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        try:
            qname = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
        except Exception:
            qname = str(pkt[DNSQR].qname)

        stats.dns_queries[qname] += 1

        if src_ip:
            stats.src_dns_counts[src_ip] += 1
            if stats.src_dns_counts[src_ip] == DNS_BURST_THRESHOLD:
                stats.record_alert(
                    "MEDIUM", "DNS Burst",
                    f"Unusual DNS query burst ({DNS_BURST_THRESHOLD}+ queries)",
                    src=src_ip
                )

        # Malware DNS pattern check
        for pattern in MALWARE_DNS_PATTERNS:
            if pattern.search(qname):
                stats.record_alert(
                    "HIGH", "Malicious DNS",
                    f"Suspicious domain queried: {qname}",
                    src=src_ip
                )
                break

    # ---- ICMP flood ----
    if pkt.haslayer(ICMP) and src_ip:
        stats.src_icmp_counts[src_ip] += 1
        if stats.src_icmp_counts[src_ip] == ICMP_FLOOD_THRESHOLD:
            stats.record_alert(
                "MEDIUM", "ICMP Flood",
                f"ICMP flood suspected ({ICMP_FLOOD_THRESHOLD}+ packets)",
                src=src_ip
            )

    # ---- Large payload (possible exfiltration) ----
    if pkt.haslayer(Raw):
        payload_len = len(pkt[Raw].load)
        if payload_len > LARGE_PAYLOAD_BYTES:
            stats.record_alert(
                "LOW", "Large Payload",
                f"Packet with {payload_len} raw bytes (possible data exfil?)",
                src=src_ip, dst=dst_ip
            )

    # ---- ARP spoofing heuristic ----
    if pkt.haslayer(ARP) and pkt[ARP].op == 2:  # ARP reply (is-at)
        stats.record_alert(
            "LOW", "ARP Reply",
            "Unsolicited ARP reply detected (possible ARP spoofing)",
            src=pkt[ARP].psrc
        )

    # ---- Lightweight log entry ----
    stats.packet_log.append({
        "no"     : stats.total_packets,
        "proto"  : proto,
        "src"    : f"{src_ip}:{src_port}" if src_port else (src_ip or ""),
        "dst"    : f"{dst_ip}:{dst_port}" if dst_port else (dst_ip or ""),
        "len"    : pkt_len,
    })


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def _duration(stats: Stats):
    if stats.start_time and stats.end_time:
        return max(stats.end_time - stats.start_time, 0.001)
    return 1.0


def print_summary(stats: Stats):
    dur = _duration(stats)
    pps = stats.total_packets / dur
    bps = stats.total_bytes   / dur

    print("\n" + Fore.CYAN + Style.BRIGHT + "=" * 70)
    print("  CAPTURE SUMMARY")
    print("=" * 70 + Style.RESET_ALL)

    summary = [
        ["Total Packets",  stats.total_packets],
        ["Total Bytes",    f"{stats.total_bytes:,}  ({stats.total_bytes/1024:.1f} KB)"],
        ["Duration",       f"{dur:.2f} s"],
        ["Avg Pkt Rate",   f"{pps:.1f} pkt/s"],
        ["Avg Bit Rate",   f"{bps*8/1000:.1f} kbit/s"],
        ["Alerts Raised",  len(stats.alerts)],
    ]
    print(make_table(summary, tablefmt="rounded_outline"))

    # Protocol breakdown
    print(Fore.CYAN + Style.BRIGHT + "\n  PROTOCOL BREAKDOWN" + Style.RESET_ALL)
    proto_rows = [
        [p, c, f"{100*c/max(stats.total_packets,1):.1f}%"]
        for p, c in stats.proto_counts.most_common()
    ]
    print(make_table(proto_rows, headers=["Protocol", "Packets", "Share"],
                     tablefmt="rounded_outline"))

    # Top talkers
    print(Fore.CYAN + Style.BRIGHT + "\n  TOP SOURCE IPs" + Style.RESET_ALL)
    top_src = stats.src_ip_counts.most_common(10)
    print(make_table(top_src, headers=["Source IP", "Packets"],
                     tablefmt="rounded_outline"))

    # Top destinations
    print(Fore.CYAN + Style.BRIGHT + "\n  TOP DESTINATION PORTS" + Style.RESET_ALL)
    top_ports = [
        [p, c, SUSPICIOUS_PORTS.get(p, "")]
        for p, c in stats.dst_port_counts.most_common(10)
    ]
    print(make_table(top_ports, headers=["Port", "Packets", "Note"],
                     tablefmt="rounded_outline"))

    # DNS
    if stats.dns_queries:
        print(Fore.CYAN + Style.BRIGHT + "\n  TOP DNS QUERIES" + Style.RESET_ALL)
        top_dns = stats.dns_queries.most_common(10)
        print(make_table(top_dns, headers=["Domain", "Count"],
                         tablefmt="rounded_outline"))

    # Port scan summary
    scanners = {
        ip: len(ports)
        for ip, ports in stats.src_ports_seen.items()
        if len(ports) >= PORT_SCAN_THRESHOLD
    }
    if scanners:
        print(Fore.RED + Style.BRIGHT + "\n  POTENTIAL PORT SCANNERS" + Style.RESET_ALL)
        scan_rows = sorted(scanners.items(), key=lambda x: -x[1])
        print(make_table(scan_rows, headers=["Source IP", "Unique Ports Probed"],
                         tablefmt="rounded_outline"))

    # Alerts table
    if stats.alerts:
        print(Fore.RED + Style.BRIGHT + f"\n  ALERTS  ({len(stats.alerts)} total)" + Style.RESET_ALL)
        alert_rows = [
            [a["time"].split("T")[1], a["level"], a["category"],
             a["message"][:60], a["src"][:20]]
            for a in stats.alerts
        ]
        print(make_table(
            alert_rows,
            headers=["Time", "Level", "Category", "Message", "Src"],
            tablefmt="rounded_outline"
        ))
    else:
        print(Fore.GREEN + Style.BRIGHT + "\n  No alerts raised — traffic looks clean!\n" + Style.RESET_ALL)


def save_report(stats: Stats, out_path: str):
    report = {
        "generated"       : datetime.datetime.now().isoformat(),
        "total_packets"   : stats.total_packets,
        "total_bytes"     : stats.total_bytes,
        "duration_s"      : round(_duration(stats), 3),
        "proto_breakdown" : dict(stats.proto_counts),
        "top_src_ips"     : dict(stats.src_ip_counts.most_common(20)),
        "top_dst_ports"   : {str(k): v for k, v in stats.dst_port_counts.most_common(20)},
        "top_dns_queries" : dict(stats.dns_queries.most_common(20)),
        "alerts"          : stats.alerts,
    }
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print(Fore.GREEN + f"\n[✓] JSON report saved → {out_path}" + Style.RESET_ALL)


# ---------------------------------------------------------------------------
# Main entry points
# ---------------------------------------------------------------------------

def list_interfaces():
    print(Fore.CYAN + "\nAvailable network interfaces:" + Style.RESET_ALL)
    for iface in get_if_list():
        print(f"  {Fore.YELLOW}{iface}{Style.RESET_ALL}")
    print()


def live_capture(iface: str, count: int, timeout: int,
                 bpf_filter: str, stats: Stats, save_pcap: str = None):
    print(Fore.GREEN + Style.BRIGHT +
          f"\n[*] Starting live capture on '{iface}'  "
          f"(count={count or '∞'}, timeout={timeout or '∞'}s)"
          + Style.RESET_ALL)
    if bpf_filter:
        print(Fore.YELLOW + f"    BPF filter: {bpf_filter}" + Style.RESET_ALL)
    print(Fore.WHITE + "    Press Ctrl+C to stop early.\n" + Style.RESET_ALL)

    pkts = sniff(
        iface=iface,
        count=count or 0,
        timeout=timeout or None,
        filter=bpf_filter or None,
        prn=lambda p: analyze_packet(p, stats),
        store=bool(save_pcap),
    )

    if save_pcap and pkts:
        wrpcap(save_pcap, pkts)
        print(Fore.GREEN + f"[✓] Packets saved → {save_pcap}" + Style.RESET_ALL)


def pcap_analysis(pcap_file: str, stats: Stats):
    path = Path(pcap_file)
    if not path.exists():
        print(Fore.RED + f"[!] File not found: {pcap_file}" + Style.RESET_ALL)
        sys.exit(1)

    print(Fore.GREEN + Style.BRIGHT +
          f"\n[*] Analyzing PCAP file: {pcap_file}" + Style.RESET_ALL)

    packets = rdpcap(str(path))
    total   = len(packets)
    print(f"    Loaded {total} packets …\n")

    for i, pkt in enumerate(packets, 1):
        analyze_packet(pkt, stats)
        if i % 1000 == 0:
            print(f"    Processed {i}/{total} packets …", end="\r")

    print(f"    Processed {total}/{total} packets.     ")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser():
    p = argparse.ArgumentParser(
        description="Network Traffic Analyzer — capture, detect, report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Live capture on default interface (100 packets)
  sudo python3 network_traffic_analyzer.py -c 100

  # Live capture on eth0 with BPF filter, save PCAP, 60s timeout
  sudo python3 network_traffic_analyzer.py -i eth0 -t 60 -f "tcp" --save-pcap out.pcap

  # Analyze an existing PCAP file
  python3 network_traffic_analyzer.py --pcap capture.pcap

  # List available interfaces
  python3 network_traffic_analyzer.py --list-interfaces
        """
    )
    p.add_argument("-i", "--iface",    default=None,
                   help="Network interface for live capture (default: auto)")
    p.add_argument("-c", "--count",    type=int, default=0,
                   help="Number of packets to capture (0 = unlimited)")
    p.add_argument("-t", "--timeout",  type=int, default=0,
                   help="Capture duration in seconds (0 = unlimited)")
    p.add_argument("-f", "--filter",   default="",
                   help="BPF filter expression (e.g. 'tcp port 80')")
    p.add_argument("--pcap",           default=None,
                   help="Analyze an existing PCAP file instead of live capture")
    p.add_argument("--save-pcap",      default=None,
                   help="Save captured packets to a PCAP file")
    p.add_argument("--report",         default=None,
                   help="Save JSON report to file (default: no file)")
    p.add_argument("--list-interfaces", action="store_true",
                   help="List available network interfaces and exit")
    return p


def main():
    _banner()
    args   = build_arg_parser().parse_args()
    stats  = Stats()

    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)

    print(Fore.WHITE + Style.DIM +
          "Thresholds:  "
          f"SYN flood={SYN_FLOOD_THRESHOLD}/src  "
          f"ICMP flood={ICMP_FLOOD_THRESHOLD}/src  "
          f"Port scan={PORT_SCAN_THRESHOLD} ports/src  "
          f"DNS burst={DNS_BURST_THRESHOLD}/src"
          + Style.RESET_ALL)

    try:
        if args.pcap:
            pcap_analysis(args.pcap, stats)
        else:
            # Detect default interface
            iface = args.iface
            if iface is None:
                ifaces = get_if_list()
                # Prefer non-loopback
                iface = next((i for i in ifaces if "lo" not in i.lower()), ifaces[0])
                print(Fore.YELLOW + f"[*] Auto-selected interface: {iface}" + Style.RESET_ALL)

            live_capture(
                iface=iface,
                count=args.count,
                timeout=args.timeout,
                bpf_filter=args.filter,
                stats=stats,
                save_pcap=args.save_pcap,
            )

    except PermissionError:
        print(Fore.RED + Style.BRIGHT +
              "\n[!] Permission denied — run with sudo / admin privileges for live capture."
              + Style.RESET_ALL)
        sys.exit(1)
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n\n[*] Capture interrupted by user." + Style.RESET_ALL)

    print_summary(stats)

    if args.report:
        save_report(stats, args.report)
    else:
        ts  = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out = f"nta_report_{ts}.json"
        save_report(stats, out)


if __name__ == "__main__":
    main()
