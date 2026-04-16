#!/usr/bin/env python3
"""
Personal Firewall - Python Implementation
Monitors and filters incoming/outgoing network traffic using scapy and iptables (Linux)
or Windows Filtering Platform (Windows).

Requirements:
    pip install scapy colorama tabulate
    Linux: iptables must be installed, run as root
    Windows: Npcap/WinPcap must be installed, run as Administrator
"""

import os
import sys
import time
import json
import logging
import threading
import platform
import subprocess
import signal
from datetime import datetime
from collections import defaultdict, deque
from dataclasses import dataclass, field, asdict
from typing import Optional

# ── Third-party imports ─────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, IP, TCP, UDP, ICMP, DNS, Raw,
        get_if_list, conf
    )
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError:
    print("[ERROR] scapy not found. Install with: pip install scapy")
    sys.exit(1)

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
except ImportError:
    print("[WARN] colorama not found. Install with: pip install colorama")
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = RESET = ""
    class Style:
        BRIGHT = DIM = RESET_ALL = ""

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False


# ── Logging Setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("firewall.log"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("PersonalFirewall")


# ── Data Classes ─────────────────────────────────────────────────────────────
@dataclass
class FirewallRule:
    """Represents a single firewall rule."""
    rule_id: int
    action: str           # "ALLOW" or "BLOCK"
    direction: str        # "IN", "OUT", or "BOTH"
    protocol: str         # "TCP", "UDP", "ICMP", "ANY"
    src_ip: str = "*"     # "*" = any
    dst_ip: str = "*"
    src_port: Optional[int] = None   # None = any
    dst_port: Optional[int] = None
    description: str = ""
    enabled: bool = True
    hits: int = 0

    def matches(self, pkt_info: dict) -> bool:
        """Check if this rule matches the given packet info dict."""
        if not self.enabled:
            return False
        if self.direction not in (pkt_info.get("direction", ""), "BOTH"):
            return False
        if self.protocol != "ANY" and self.protocol != pkt_info.get("protocol", ""):
            return False
        if self.src_ip != "*" and self.src_ip != pkt_info.get("src_ip", ""):
            return False
        if self.dst_ip != "*" and self.dst_ip != pkt_info.get("dst_ip", ""):
            return False
        if self.src_port is not None and self.src_port != pkt_info.get("src_port"):
            return False
        if self.dst_port is not None and self.dst_port != pkt_info.get("dst_port"):
            return False
        return True


@dataclass
class PacketLog:
    """Log entry for a processed packet."""
    timestamp: str
    action: str
    direction: str
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    size: int
    rule_id: Optional[int]
    flags: str = ""
    payload_preview: str = ""


@dataclass
class FirewallStats:
    """Runtime statistics."""
    total_packets: int = 0
    allowed_packets: int = 0
    blocked_packets: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    start_time: float = field(default_factory=time.time)

    @property
    def uptime_seconds(self) -> float:
        return time.time() - self.start_time

    @property
    def uptime_str(self) -> str:
        secs = int(self.uptime_seconds)
        h, rem = divmod(secs, 3600)
        m, s = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"


# ── Rate Limiter (DDoS / Port-Scan Detection) ────────────────────────────────
class ConnectionTracker:
    """Tracks connection rates per source IP for anomaly detection."""

    def __init__(self, window_sec: int = 10, max_conns: int = 50):
        self.window = window_sec
        self.max_conns = max_conns
        self._buckets: dict[str, deque] = defaultdict(deque)
        self._blocked: set[str] = set()
        self._lock = threading.Lock()

    def record(self, src_ip: str) -> bool:
        """
        Record a connection attempt. Returns True if the IP should be blocked
        due to exceeding the rate limit.
        """
        now = time.time()
        with self._lock:
            if src_ip in self._blocked:
                return True
            dq = self._buckets[src_ip]
            # Remove old entries outside the window
            while dq and now - dq[0] > self.window:
                dq.popleft()
            dq.append(now)
            if len(dq) > self.max_conns:
                self._blocked.add(src_ip)
                logger.warning(
                    f"[RATE-LIMIT] {src_ip} blocked: {len(dq)} connections "
                    f"in {self.window}s"
                )
                return True
        return False

    def unblock(self, ip: str):
        with self._lock:
            self._blocked.discard(ip)
            self._buckets.pop(ip, None)

    def blocked_ips(self) -> list:
        with self._lock:
            return list(self._blocked)


# ── iptables Helper (Linux) ──────────────────────────────────────────────────
class IPTablesManager:
    """Simple wrapper around iptables for Linux enforcement."""

    def __init__(self):
        self.is_linux = platform.system() == "Linux"
        self._managed_rules: list[str] = []

    def _run(self, args: list[str]) -> bool:
        if not self.is_linux:
            return False
        try:
            subprocess.run(["iptables"] + args, check=True,
                           capture_output=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            logger.debug(f"iptables error: {e}")
            return False

    def block_ip(self, ip: str, direction: str = "BOTH") -> bool:
        success = False
        if direction in ("IN", "BOTH"):
            if self._run(["-I", "INPUT", "-s", ip, "-j", "DROP"]):
                self._managed_rules.append(f"INPUT -s {ip} -j DROP")
                success = True
        if direction in ("OUT", "BOTH"):
            if self._run(["-I", "OUTPUT", "-d", ip, "-j", "DROP"]):
                self._managed_rules.append(f"OUTPUT -d {ip} -j DROP")
                success = True
        return success

    def unblock_ip(self, ip: str):
        for chain, flag in [("INPUT", "-s"), ("OUTPUT", "-d")]:
            self._run(["-D", chain, flag, ip, "-j", "DROP"])

    def block_port(self, port: int, protocol: str = "tcp",
                   direction: str = "IN") -> bool:
        chain = "INPUT" if direction == "IN" else "OUTPUT"
        flag = "--dport" if direction == "IN" else "--sport"
        rule = ["-I", chain, "-p", protocol, flag, str(port), "-j", "DROP"]
        if self._run(rule):
            self._managed_rules.append(" ".join(rule[1:]))
            return True
        return False

    def flush_managed(self):
        """Remove all rules added during this session."""
        for rule in self._managed_rules:
            parts = rule.split()
            self._run(["-D"] + parts)
        self._managed_rules.clear()


# ── Main Firewall Engine ─────────────────────────────────────────────────────
class PersonalFirewall:
    """
    Core firewall engine.

    Flow:
        1. Sniff packets via scapy (promiscuous mode)
        2. Extract packet metadata
        3. Check rate-limiter / dynamic blocks
        4. Evaluate rules in priority order (first match wins)
        5. Log decision
        6. Optionally enforce via iptables
    """

    DEFAULT_RULES = [
        # Allow loopback
        FirewallRule(1, "ALLOW", "BOTH", "ANY", "127.0.0.1", "127.0.0.1",
                     description="Loopback traffic"),
        # Block common malicious ports (inbound)
        FirewallRule(2, "BLOCK", "IN", "TCP", dst_port=23,
                     description="Block Telnet"),
        FirewallRule(3, "BLOCK", "IN", "TCP", dst_port=445,
                     description="Block SMB"),
        FirewallRule(4, "BLOCK", "IN", "TCP", dst_port=135,
                     description="Block RPC"),
        FirewallRule(5, "BLOCK", "IN", "TCP", dst_port=3389,
                     description="Block RDP"),
        # Allow DNS
        FirewallRule(6, "ALLOW", "BOTH", "UDP", dst_port=53,
                     description="Allow DNS"),
        FirewallRule(7, "ALLOW", "BOTH", "UDP", src_port=53,
                     description="Allow DNS responses"),
        # Allow HTTP/HTTPS
        FirewallRule(8, "ALLOW", "BOTH", "TCP", dst_port=80,
                     description="Allow HTTP"),
        FirewallRule(9, "ALLOW", "BOTH", "TCP", dst_port=443,
                     description="Allow HTTPS"),
        # Allow ICMP (ping)
        FirewallRule(10, "ALLOW", "BOTH", "ICMP",
                     description="Allow ICMP/ping"),
        # Default allow-all (change to BLOCK for whitelist mode)
        FirewallRule(99, "ALLOW", "BOTH", "ANY",
                     description="Default allow"),
    ]

    def __init__(self,
                 iface: Optional[str] = None,
                 log_file: str = "firewall_packets.jsonl",
                 enforce_iptables: bool = False,
                 rate_limit_window: int = 10,
                 rate_limit_max: int = 100):
        self.iface = iface
        self.log_file = log_file
        self.enforce_iptables = enforce_iptables and platform.system() == "Linux"

        self.rules: list[FirewallRule] = list(self.DEFAULT_RULES)
        self.stats = FirewallStats()
        self.tracker = ConnectionTracker(rate_limit_window, rate_limit_max)
        self.iptables = IPTablesManager()

        self._running = False
        self._lock = threading.Lock()
        self._dynamic_blocks: set[str] = set()

        # Packet log buffer (last 1000 entries for display)
        self._pkt_log: deque[PacketLog] = deque(maxlen=1000)
        self._log_fh = open(log_file, "a")

        self._local_ips = self._detect_local_ips()

    # ── Setup ────────────────────────────────────────────────────────────────
    def _detect_local_ips(self) -> set[str]:
        """Attempt to determine the machine's own IP addresses."""
        ips = {"127.0.0.1", "::1"}
        try:
            import socket
            hostname = socket.gethostname()
            ips.add(socket.gethostbyname(hostname))
        except Exception:
            pass
        return ips

    # ── Rule Management ──────────────────────────────────────────────────────
    def add_rule(self, rule: FirewallRule):
        with self._lock:
            # Keep sorted by rule_id
            self.rules.append(rule)
            self.rules.sort(key=lambda r: r.rule_id)
        logger.info(f"Rule added: [{rule.rule_id}] {rule.action} "
                    f"{rule.direction} {rule.protocol} "
                    f"{rule.src_ip}:{rule.src_port} -> "
                    f"{rule.dst_ip}:{rule.dst_port} | {rule.description}")

    def remove_rule(self, rule_id: int) -> bool:
        with self._lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r.rule_id != rule_id]
            return len(self.rules) < before

    def block_ip_dynamic(self, ip: str):
        """Dynamically block an IP (runtime, not a formal rule)."""
        with self._lock:
            self._dynamic_blocks.add(ip)
        if self.enforce_iptables:
            self.iptables.block_ip(ip)
        logger.warning(f"[DYNAMIC BLOCK] {ip}")

    def unblock_ip_dynamic(self, ip: str):
        with self._lock:
            self._dynamic_blocks.discard(ip)
        self.tracker.unblock(ip)
        if self.enforce_iptables:
            self.iptables.unblock_ip(ip)

    # ── Packet Processing ────────────────────────────────────────────────────
    def _extract_info(self, pkt) -> Optional[dict]:
        """Extract a normalized info dict from a scapy packet."""
        if not pkt.haslayer(IP):
            return None

        ip = pkt[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        size = len(pkt)
        protocol = "OTHER"
        src_port = dst_port = None
        flags = ""
        payload_preview = ""

        if pkt.haslayer(TCP):
            protocol = "TCP"
            tcp = pkt[TCP]
            src_port, dst_port = tcp.sport, tcp.dport
            flag_map = {0x01: "F", 0x02: "S", 0x04: "R",
                        0x08: "P", 0x10: "A", 0x20: "U"}
            flags = "".join(v for k, v in flag_map.items()
                            if tcp.flags & k)
            if pkt.haslayer(Raw):
                raw = bytes(pkt[Raw].load)
                payload_preview = raw[:40].hex()

        elif pkt.haslayer(UDP):
            protocol = "UDP"
            udp = pkt[UDP]
            src_port, dst_port = udp.sport, udp.dport

        elif pkt.haslayer(ICMP):
            protocol = "ICMP"

        # Determine direction (best-effort)
        direction = "IN" if dst_ip in self._local_ips else "OUT"

        return {
            "src_ip": src_ip, "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": src_port, "dst_port": dst_port,
            "direction": direction,
            "size": size, "flags": flags,
            "payload_preview": payload_preview,
        }

    def _evaluate(self, info: dict) -> tuple[str, Optional[int]]:
        """
        Returns ("ALLOW"|"BLOCK", matched_rule_id|None).
        Dynamic blocks and rate-limiter take priority over rules.
        """
        src = info["src_ip"]

        # Dynamic block list
        if src in self._dynamic_blocks:
            return "BLOCK", None

        # Rate-limiter check (TCP SYN or any UDP connection attempt)
        is_new_conn = (
            info["protocol"] == "TCP" and "S" in info.get("flags", "")
        ) or info["protocol"] == "UDP"

        if is_new_conn and self.tracker.record(src):
            self.block_ip_dynamic(src)
            return "BLOCK", None

        # Rule evaluation
        with self._lock:
            for rule in self.rules:
                if rule.matches(info):
                    rule.hits += 1
                    return rule.action, rule.rule_id

        return "ALLOW", None  # Fallback

    def _handle_packet(self, pkt):
        """Scapy callback: called for every captured packet."""
        info = self._extract_info(pkt)
        if info is None:
            return

        action, rule_id = self._evaluate(info)

        # Update stats
        self.stats.total_packets += 1
        if action == "ALLOW":
            self.stats.allowed_packets += 1
            if info["direction"] == "IN":
                self.stats.bytes_in += info["size"]
            else:
                self.stats.bytes_out += info["size"]
        else:
            self.stats.blocked_packets += 1

        # Build log entry
        entry = PacketLog(
            timestamp=datetime.now().isoformat(),
            action=action,
            direction=info["direction"],
            protocol=info["protocol"],
            src_ip=info["src_ip"],
            dst_ip=info["dst_ip"],
            src_port=info["src_port"],
            dst_port=info["dst_port"],
            size=info["size"],
            rule_id=rule_id,
            flags=info.get("flags", ""),
            payload_preview=info.get("payload_preview", ""),
        )
        self._pkt_log.append(entry)

        # Write to JSONL log
        try:
            self._log_fh.write(json.dumps(asdict(entry)) + "\n")
            self._log_fh.flush()
        except Exception:
            pass

        # Console output
        color = Fore.GREEN if action == "ALLOW" else Fore.RED
        proto_str = info["protocol"]
        port_str = (
            f":{info['src_port']}" if info["src_port"] else ""
        ) + " -> " + (
            f":{info['dst_port']}" if info["dst_port"] else ""
        )
        rule_str = f"[Rule {rule_id}]" if rule_id else "[Dynamic]"
        print(
            f"{color}[{action:5}]{Style.RESET_ALL} "
            f"{Fore.CYAN}{proto_str:4}{Style.RESET_ALL} "
            f"{info['direction']:3} "
            f"{info['src_ip']}{port_str}{info['dst_ip']} "
            f"{info['size']:>6}B "
            f"{Fore.YELLOW}{rule_str}{Style.RESET_ALL}"
        )

    # ── Control ──────────────────────────────────────────────────────────────
    def start(self):
        """Start packet sniffing in a background thread."""
        self._running = True
        self._sniff_thread = threading.Thread(
            target=self._sniff_loop, daemon=True, name="sniffer"
        )
        self._sniff_thread.start()
        logger.info(
            f"Firewall started | iface={self.iface or 'all'} | "
            f"pid={os.getpid()} | platform={platform.system()}"
        )

    def stop(self):
        """Gracefully stop the firewall."""
        self._running = False
        if self.enforce_iptables:
            self.iptables.flush_managed()
        self._log_fh.close()
        logger.info("Firewall stopped.")

    def _sniff_loop(self):
        kwargs = dict(
            prn=self._handle_packet,
            store=False,
            stop_filter=lambda _: not self._running,
        )
        if self.iface:
            kwargs["iface"] = self.iface
        try:
            sniff(**kwargs)
        except Exception as e:
            logger.error(f"Sniff error: {e}")

    # ── Reporting ────────────────────────────────────────────────────────────
    def print_stats(self):
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"  FIREWALL STATISTICS  (uptime {self.stats.uptime_str})")
        print(f"{'='*60}{Style.RESET_ALL}")
        data = [
            ["Total Packets",   self.stats.total_packets],
            ["Allowed",         f"{Fore.GREEN}{self.stats.allowed_packets}{Style.RESET_ALL}"],
            ["Blocked",         f"{Fore.RED}{self.stats.blocked_packets}{Style.RESET_ALL}"],
            ["Bytes IN",        f"{self.stats.bytes_in:,}"],
            ["Bytes OUT",       f"{self.stats.bytes_out:,}"],
            ["Dynamic Blocks",  len(self._dynamic_blocks)],
        ]
        if HAS_TABULATE:
            print(tabulate(data, headers=["Metric", "Value"], tablefmt="rounded_outline"))
        else:
            for row in data:
                print(f"  {row[0]:<20} {row[1]}")

    def print_rules(self):
        print(f"\n{Fore.CYAN}{'='*70}")
        print("  ACTIVE FIREWALL RULES")
        print(f"{'='*70}{Style.RESET_ALL}")
        rows = []
        for r in self.rules:
            status = f"{Fore.GREEN}ON{Style.RESET_ALL}" if r.enabled else f"{Fore.RED}OFF{Style.RESET_ALL}"
            color = Fore.GREEN if r.action == "ALLOW" else Fore.RED
            rows.append([
                r.rule_id,
                f"{color}{r.action}{Style.RESET_ALL}",
                r.direction,
                r.protocol,
                r.src_ip,
                r.dst_ip,
                r.src_port or "*",
                r.dst_port or "*",
                r.hits,
                status,
                r.description[:30],
            ])
        headers = ["ID", "Action", "Dir", "Proto",
                   "SrcIP", "DstIP", "SPort", "DPort",
                   "Hits", "En", "Description"]
        if HAS_TABULATE:
            print(tabulate(rows, headers=headers, tablefmt="rounded_outline"))
        else:
            print("  " + " | ".join(f"{h:>8}" for h in headers))
            for row in rows:
                print("  " + " | ".join(f"{str(v):>8}" for v in row))

    def print_recent_packets(self, n: int = 20):
        recent = list(self._pkt_log)[-n:]
        print(f"\n{Fore.CYAN}  Last {len(recent)} packets:{Style.RESET_ALL}")
        for e in recent:
            color = Fore.GREEN if e.action == "ALLOW" else Fore.RED
            print(
                f"  {color}[{e.action:5}]{Style.RESET_ALL} "
                f"{e.timestamp[11:19]} {e.protocol:4} "
                f"{e.src_ip}:{e.src_port or '*'} -> "
                f"{e.dst_ip}:{e.dst_port or '*'} "
                f"{e.size}B"
            )


# ── Interactive CLI ───────────────────────────────────────────────────────────
BANNER = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════╗
║          PERSONAL FIREWALL  (Python + scapy)             ║
║          Platform: {platform.system():<38}║
╚══════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""

HELP = f"""
{Fore.YELLOW}Commands:{Style.RESET_ALL}
  stats          - Show runtime statistics
  rules          - List all rules
  log [N]        - Show last N packets (default 20)
  block <IP>     - Dynamically block an IP
  unblock <IP>   - Unblock a dynamic IP
  add            - Interactively add a rule
  del <ID>       - Delete rule by ID
  toggle <ID>    - Enable/disable rule
  blocked        - Show dynamically blocked IPs
  help           - Show this help
  quit / exit    - Stop firewall and exit
"""


def interactive_add_rule(fw: PersonalFirewall):
    """Walk the user through adding a new rule interactively."""
    print(f"\n{Fore.CYAN}--- Add New Rule ---{Style.RESET_ALL}")
    try:
        rule_id = int(input("  Rule ID (lower = higher priority): "))
        action = input("  Action [ALLOW/BLOCK]: ").strip().upper()
        assert action in ("ALLOW", "BLOCK")
        direction = input("  Direction [IN/OUT/BOTH]: ").strip().upper()
        assert direction in ("IN", "OUT", "BOTH")
        protocol = input("  Protocol [TCP/UDP/ICMP/ANY]: ").strip().upper()
        assert protocol in ("TCP", "UDP", "ICMP", "ANY")
        src_ip = input("  Source IP (* = any): ").strip() or "*"
        dst_ip = input("  Dest IP (* = any): ").strip() or "*"
        sp = input("  Source port (blank = any): ").strip()
        dp = input("  Dest port (blank = any): ").strip()
        desc = input("  Description: ").strip()

        rule = FirewallRule(
            rule_id=rule_id, action=action, direction=direction,
            protocol=protocol, src_ip=src_ip, dst_ip=dst_ip,
            src_port=int(sp) if sp else None,
            dst_port=int(dp) if dp else None,
            description=desc,
        )
        fw.add_rule(rule)
        print(f"{Fore.GREEN}  Rule {rule_id} added.{Style.RESET_ALL}")
    except (ValueError, AssertionError) as e:
        print(f"{Fore.RED}  Invalid input: {e}{Style.RESET_ALL}")


def run_cli(fw: PersonalFirewall):
    """Main interactive command loop."""
    print(BANNER)
    print(HELP)
    fw.start()

    while True:
        try:
            cmd = input(f"\n{Fore.MAGENTA}firewall>{Style.RESET_ALL} ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not cmd:
            continue

        parts = cmd.split()
        verb = parts[0].lower()

        if verb == "stats":
            fw.print_stats()

        elif verb == "rules":
            fw.print_rules()

        elif verb == "log":
            n = int(parts[1]) if len(parts) > 1 else 20
            fw.print_recent_packets(n)

        elif verb == "block" and len(parts) == 2:
            fw.block_ip_dynamic(parts[1])
            print(f"{Fore.RED}Blocked {parts[1]}{Style.RESET_ALL}")

        elif verb == "unblock" and len(parts) == 2:
            fw.unblock_ip_dynamic(parts[1])
            print(f"{Fore.GREEN}Unblocked {parts[1]}{Style.RESET_ALL}")

        elif verb == "blocked":
            ips = fw.tracker.blocked_ips() + list(fw._dynamic_blocks)
            print(f"  Dynamically blocked IPs: {set(ips) or 'none'}")

        elif verb == "add":
            interactive_add_rule(fw)

        elif verb == "del" and len(parts) == 2:
            rid = int(parts[1])
            ok = fw.remove_rule(rid)
            msg = f"Rule {rid} removed." if ok else f"Rule {rid} not found."
            print(msg)

        elif verb == "toggle" and len(parts) == 2:
            rid = int(parts[1])
            with fw._lock:
                for r in fw.rules:
                    if r.rule_id == rid:
                        r.enabled = not r.enabled
                        print(f"  Rule {rid} {'enabled' if r.enabled else 'disabled'}.")
                        break
                else:
                    print(f"  Rule {rid} not found.")

        elif verb in ("help", "?"):
            print(HELP)

        elif verb in ("quit", "exit"):
            break

        else:
            print(f"  Unknown command. Type 'help' for options.")

    fw.stop()
    fw.print_stats()
    print("Goodbye.")


# ── Entry Point ───────────────────────────────────────────────────────────────
def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Personal Firewall - Python/scapy based packet monitor"
    )
    parser.add_argument("--iface", "-i", default=None,
                        help="Network interface to sniff (default: all)")
    parser.add_argument("--log", "-l", default="firewall_packets.jsonl",
                        help="JSONL file to log packets")
    parser.add_argument("--enforce", "-e", action="store_true",
                        help="Enforce blocks via iptables (Linux root only)")
    parser.add_argument("--rate-window", type=int, default=10,
                        help="Rate-limit window in seconds (default 10)")
    parser.add_argument("--rate-max", type=int, default=100,
                        help="Max connections per window before block (default 100)")
    parser.add_argument("--list-ifaces", action="store_true",
                        help="List available network interfaces and exit")
    args = parser.parse_args()

    if args.list_ifaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(f"  {iface}")
        sys.exit(0)

    # Privilege check
    is_root = (os.geteuid() == 0) if platform.system() != "Windows" else True
    if not is_root:
        print(f"{Fore.YELLOW}[WARNING] Not running as root/Administrator. "
              f"Packet capture may be limited.{Style.RESET_ALL}")

    fw = PersonalFirewall(
        iface=args.iface,
        log_file=args.log,
        enforce_iptables=args.enforce,
        rate_limit_window=args.rate_window,
        rate_limit_max=args.rate_max,
    )

    # Graceful shutdown on SIGINT/SIGTERM
    def _sig_handler(sig, frame):
        print("\nShutting down...")
        fw.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    run_cli(fw)


if __name__ == "__main__":
    main()
