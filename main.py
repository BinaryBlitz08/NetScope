from __future__ import annotations
import argparse
import logging
import os
import signal
import sys
import time

from colorama import Fore, Style, init as colorama_init
from tabulate import tabulate

from scanner.arp_scanner import ARPScanner, get_default_interface, get_subnet
from scanner.device_registry import DeviceRegistry
from scanner.icmp_pinger import ICMPPinger
from scanner.packet_sniffer import PacketSniffer
from scanner.topology_engine import TopologyEngine

try:
    from mac_vendor_lookup import MacLookup
    _mac_lookup = MacLookup()
    try:
        _mac_lookup.update_vendors()
    except Exception:
        pass
    _VENDOR_LOOKUP_AVAILABLE = True
except ImportError:
    _VENDOR_LOOKUP_AVAILABLE = False

colorama_init(autoreset=True)

def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        level=level,
    )

def lookup_vendor(mac: str) -> str:
    if not _VENDOR_LOOKUP_AVAILABLE:
        return "—"
    try:
        return _mac_lookup.lookup(mac)
    except Exception:
        return "—"

def _status_col(status: str) -> str:
    if status == "online":
        return Fore.GREEN + "● online " + Style.RESET_ALL
    return Fore.RED + "● offline" + Style.RESET_ALL

def _latency_col(latency_ms: float | None) -> str:
    if latency_ms is None:
        return Fore.RED + "timeout" + Style.RESET_ALL
    if latency_ms < 10:
        colour = Fore.CYAN
    elif latency_ms < 50:
        colour = Fore.GREEN
    elif latency_ms < 150:
        colour = Fore.YELLOW
    else:
        colour = Fore.RED
    return colour + f"{latency_ms:>7.1f} ms" + Style.RESET_ALL


def print_device_table(registry: DeviceRegistry, scan_num: int) -> None:
    devices = registry.get_all()
    if not devices:
        print(Fore.YELLOW + "  No devices found yet." + Style.RESET_ALL)
        return

    devices.sort(key=lambda d: (0 if d["status"] == "online" else 1, d["ip"]))

    rows = []
    for d in devices:
        vendor = d.get("vendor") or lookup_vendor(d["mac"]) or "—"
        if d.get("vendor") is None and vendor != "—":
            registry.update_device(d["ip"], d["mac"], vendor=vendor)

        rows.append([
            _status_col(d["status"]),
            d["ip"],
            d["mac"],
            d.get("hostname") or "—",
            vendor[:28],
            _latency_col(d.get("latency_ms")),
            time.strftime("%H:%M:%S", time.localtime(d["last_seen"])),
        ])

    headers = ["Status", "IP Address", "MAC Address", "Hostname", "Vendor", "Latency", "Last Seen"]
    table = tabulate(rows, headers=headers, tablefmt="rounded_outline")

    online = registry.count_online()
    total = registry.count()

    print()
    print(
        f"{Fore.WHITE}Scan #{scan_num}  |  "
        f"{Fore.GREEN}{online} online{Style.RESET_ALL}  /  "
        f"{Fore.WHITE}{total} total  |  "
        f"{time.strftime('%H:%M:%S')}{Style.RESET_ALL}"
    )
    print(table)

def print_link_table(topology: TopologyEngine) -> None:
    links = topology.get_links()
    if not links:
        print(Fore.YELLOW + "\n  No traffic links captured yet." + Style.RESET_ALL)
        return
    
    rows = []
    for data in links[:10]:
        rows.append([
            data["name_a"], 
            " ⟷ ", 
            data["name_b"], 
            data["packets"],
            f"{data['bytes'] / 1024:.1f} KB"
        ])

    headers = ["Node A", "   ", "Node B", "Total Packets", "Total Bytes"]
    table = tabulate(rows, headers=headers, tablefmt="rounded_outline")
    print(Fore.CYAN + "\nTop Communication Links (Live Traffic)" + Style.RESET_ALL)
    print(table)

def print_event(event_type: str, ip: str, mac: str, extra: str = "") -> None:
    ts = time.strftime("%H:%M:%S")
    if event_type == "new_device":
        icon = "🆕"
        colour = Fore.CYAN
        msg = f"New device joined: {ip}  [{mac}]"
    else:
        icon = "ℹ"
        colour = Fore.WHITE
        msg = extra

    print(f"\n{colour}{icon}  [{ts}] {msg}{Style.RESET_ALL}")

def run(args: argparse.Namespace) -> None:

    iface = args.iface or get_default_interface()
    subnet = get_subnet(iface) if iface else None

    if not iface or not subnet:
        print(Fore.RED + "ERROR: Could not determine network interface / subnet." + Style.RESET_ALL)
        print("  Try specifying it manually: python main.py --iface <name>")
        sys.exit(1)

    print(f"  Interface: {Fore.CYAN}{iface}{Style.RESET_ALL}")
    print(f"  Subnet: {Fore.CYAN}{subnet}{Style.RESET_ALL}")
    print(f"  Mode: {Fore.CYAN}{'Continuous' if args.continuous else 'Single scan'}{Style.RESET_ALL}")
    if args.continuous:
        print(f"  Interval: {Fore.CYAN}{args.interval}s{Style.RESET_ALL}")
    print()

    registry = DeviceRegistry()
    topology = TopologyEngine(registry)

    def on_new_device(ip: str, mac: str) -> None:
        print_event("new_device", ip, mac)

    scanner = ARPScanner(
        registry,
        interval=args.interval,
        timeout=args.arp_timeout,
        iface=iface,
        on_new_device=on_new_device,
    )

    pinger = ICMPPinger(
        registry,
        interval=max(args.interval // 2, 3),
        timeout=args.ping_timeout,
    )

    sniffer = PacketSniffer(
        on_packet=topology.process_packet,
        iface=iface,
    )

    stop_flag = {"stop": False}

    def _shutdown(sig, frame):
        stop_flag["stop"] = True
        print(f"\n{Fore.YELLOW}Stopping…{Style.RESET_ALL}")
        scanner.stop()
        pinger.stop()
        sniffer.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)

    if not args.continuous:
        print(Fore.WHITE + "Running ARP sweep…" + Style.RESET_ALL)
        scanner.scan_once()

        print(Fore.WHITE + "Running ping round…" + Style.RESET_ALL)
        pinger.ping_all_once()

        print_device_table(registry, scan_num=1)
        print()
        return

    scanner.start()
    pinger.start()
    sniffer.start()

    scan_count = 0
    print(Fore.WHITE + "Press Ctrl-C to stop.\n" + Style.RESET_ALL)

    try:
        while not stop_flag["stop"]:
            time.sleep(args.interval)
            scan_count += 1
            os.system("cls" if os.name == "nt" else "clear")
            print(f"  Interface: {Fore.CYAN}{iface}{Style.RESET_ALL}   Subnet: {Fore.CYAN}{subnet}{Style.RESET_ALL}")
            print_device_table(registry, scan_num=scan_count)
            print_link_table(topology)
            print(f"\n  {Fore.WHITE}Press Ctrl-C to stop.{Style.RESET_ALL}")
    except KeyboardInterrupt:
        pass
    finally:
        scanner.stop()
        pinger.stop()
        sniffer.stop()

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python main.py",
        description="Network Topology & Anomaly Detection CLI Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--continuous", "-c",
        action="store_true",
        help="Continuously scan and refresh the device table (default: single scan).",
    )
    p.add_argument(
        "--interval", "-i",
        type=float,
        default=12.0,
        metavar="SECONDS",
        help="Seconds between ARP sweeps in continuous mode (default: 12).",
    )
    p.add_argument(
        "--iface",
        type=str,
        default=None,
        metavar="IFACE",
        help="Network interface to scan (e.g. eth0, Wi-Fi). Auto-detected if omitted.",
    )
    p.add_argument(
        "--arp-timeout",
        type=float,
        default=3.0,
        metavar="SECONDS",
        help="Max seconds to wait for ARP replies per sweep (default: 3).",
    )
    p.add_argument(
        "--ping-timeout",
        type=float,
        default=1.0,
        metavar="SECONDS",
        help="Max seconds to wait for an ICMP reply per device (default: 1).",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug-level logging.",
    )
    return p

if __name__ == "__main__":
    args = build_parser().parse_args()
    setup_logging(args.verbose)
    run(args)
