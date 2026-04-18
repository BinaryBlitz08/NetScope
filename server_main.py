from __future__ import annotations
import eventlet
eventlet.monkey_patch()

import argparse
import logging
import signal
import sys
import time

from colorama import Fore, Style, init as colorama_init

from scanner.arp_scanner import ARPScanner, get_default_interface, get_subnet
from scanner.device_registry import DeviceRegistry
from scanner.icmp_pinger import ICMPPinger
from scanner.packet_sniffer import PacketSniffer
from scanner.topology_engine import TopologyEngine
from scanner.anomaly_detector import AnomalyDetector
from scanner.port_scanner import PortScanner
from server.app import create_app, socketio
from server.events import (
    start_background_push,
    broadcast_new_device,
    broadcast_alert,
)

colorama_init(autoreset=True)

def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        level=level,
    )
    for noisy in ("werkzeug", "engineio", "socketio", "scapy.runtime", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _check_port(port: int) -> bool:
    import socket as _socket
    sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", port))
        sock.close()
        return True
    except OSError:
        sock.close()
        if sys.platform == "win32":
            try:
                import subprocess
                result = subprocess.run(
                    ["netstat", "-ano"],
                    capture_output=True, text=True, timeout=5,
                )
                import re
                for line in result.stdout.splitlines():
                    if f":{port}" in line and "LISTENING" in line:
                        parts = line.split()
                        pid = parts[-1]
                        print(f"  {Fore.YELLOW}Port {port} in use by PID {pid} — killing…{Style.RESET_ALL}")
                        subprocess.run(["taskkill", "/F", "/PID", pid],
                                       capture_output=True, timeout=5)
                        time.sleep(1)
                        return True
            except Exception:
                pass
        return False

def run(args: argparse.Namespace) -> None:

    _check_port(args.port)

    iface = args.iface or get_default_interface()
    subnet = get_subnet(iface) if iface else None

    if not iface or not subnet:
        print(Fore.RED + "ERROR: Cannot detect network interface / subnet." + Style.RESET_ALL)
        print("  Use --iface <name> to specify manually.")
        sys.exit(1)

    print(f"  Interface: {Fore.CYAN}{iface}{Style.RESET_ALL}")
    print(f"  Subnet: {Fore.CYAN}{subnet}{Style.RESET_ALL}")
    print(f"  Server: {Fore.GREEN}http://{args.host}:{args.port}{Style.RESET_ALL}")
    print(f"  Sniffer: {Fore.CYAN}{'enabled' if not args.no_sniffer else 'disabled'}{Style.RESET_ALL}")
    print()

    registry = DeviceRegistry()
    topology = TopologyEngine(registry)

    app = create_app(registry, topology)

    def _alert_cb(severity, title, description, device_ip):
        broadcast_alert(severity, title, description, device_ip)

    anomaly = AnomalyDetector(registry, on_alert=_alert_cb)
    app.config["ANOMALY"] = anomaly

    port_scanner = PortScanner(
        registry,
        on_unexpected=lambda ip, mac, port: anomaly.on_unexpected_port(ip, mac, port),
    )

    _initial_scan_done = {"done": False}

    def on_new_device(ip: str, mac: str) -> None:
        if not _initial_scan_done["done"]:
            return
        dev = registry.get_by_mac(mac)
        hostname = dev.get("hostname") if dev else None
        vendor = dev.get("vendor") if dev else None
        broadcast_new_device(ip, mac, hostname=hostname, vendor=vendor)
        logging.getLogger(__name__).info("New device: %s [%s]", ip, mac)
        port_scanner.scan_device_async(ip, mac)
        anomaly.on_device_seen(ip, mac, is_new=True)

    scanner = ARPScanner(
        registry,
        interval=args.scan_interval,
        timeout=args.arp_timeout,
        iface=iface,
        on_new_device=on_new_device,
    )

    pinger = ICMPPinger(
        registry,
        interval=max(args.scan_interval // 2, 3),
        timeout=args.ping_timeout,
        iface=iface,
    )

    def _on_packet(pkt_meta: dict):
        topology.process_packet(pkt_meta)
        anomaly.on_packet(pkt_meta)

    sniffer = None
    if not args.no_sniffer:
        sniffer = PacketSniffer(
            on_packet=_on_packet,
            iface=iface,
        )

    def _shutdown(sig, frame):
        print(f"\n{Fore.YELLOW}Shutting down…{Style.RESET_ALL}")
        scanner.stop()
        pinger.stop()
        if sniffer:
            sniffer.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(Fore.WHITE + "  Running initial ARP sweep…" + Style.RESET_ALL)
    try:
        scanner.scan_once()
        print(
            f"  Found {Fore.GREEN}{registry.count_online()} device(s){Style.RESET_ALL} "
            "on the network."
        )
    except Exception as exc:
        print(Fore.YELLOW + f"  Warning: Initial ARP sweep failed: {exc}" + Style.RESET_ALL)
        print("  (Try running as Administrator / root)")

    _initial_scan_done["done"] = True

    socketio.start_background_task(scanner._loop)
    socketio.start_background_task(pinger._loop)
    if sniffer:
        socketio.start_background_task(sniffer._loop)

    print()
    print(f"{Fore.GREEN}Server running at: {Fore.CYAN}http://{args.host}:{args.port}{Style.RESET_ALL}")
    print(f"REST API: {Fore.CYAN}http://{args.host}:{args.port}/api/devices{Style.RESET_ALL}")
    print(f"Topology: {Fore.CYAN}http://{args.host}:{args.port}/api/topology{Style.RESET_ALL}")
    print(f"WebSocket: {Fore.CYAN}ws://{args.host}:{args.port}/socket.io/{Style.RESET_ALL}")
    print(f"\n  Press Ctrl-C to stop.\n")

    start_background_push(app)

    socketio.run(
        app,
        host=args.host,
        port=args.port,
        debug=False,
        use_reloader=False,
        log_output=args.verbose,
    )

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python server_main.py",
        description="Network Topology & Anomaly Detection Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    p.add_argument("--port", "-p", type=int, default=5000, help="Port (default: 5000)")
    p.add_argument("--iface", default=None, help="Network interface (auto-detected)")
    p.add_argument("--scan-interval", type=float, default=12.0, metavar="S",
                   help="Seconds between ARP sweeps (default: 12)")
    p.add_argument("--arp-timeout", type=float, default=3.0, metavar="S",
                   help="ARP reply wait time (default: 3)")
    p.add_argument("--ping-timeout", type=float, default=1.0, metavar="S",
                   help="ICMP reply wait time (default: 1)")
    p.add_argument("--no-sniffer", action="store_true",
                   help="Disable packet sniffer (no link/traffic data)")
    p.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")
    return p

if __name__ == "__main__":
    args = build_parser().parse_args()
    setup_logging(args.verbose)
    run(args)
