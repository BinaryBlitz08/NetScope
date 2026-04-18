from __future__ import annotations
import ipaddress
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
from typing import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

import netifaces

logger = logging.getLogger(__name__)

def get_default_interface() -> str | None:
    gateways = netifaces.gateways()
    default = gateways.get("default", {})
    entry = default.get(netifaces.AF_INET)
    if entry:
        return entry[1]
    return None

def get_scapy_iface(iface: str | None) -> str | None:
    if iface is None:
        return None
    if sys.platform == "win32" and not iface.startswith("\\Device\\"):
        if iface.startswith("{") and iface.endswith("}"):
            return f"\\Device\\NPF_{iface}"
    return iface

def get_subnet(iface: str) -> str | None:
    addrs = netifaces.ifaddresses(iface)
    ipv4 = addrs.get(netifaces.AF_INET)
    if not ipv4:
        return None
    addr_info = ipv4[0]
    ip = addr_info.get("addr", "")
    mask = addr_info.get("netmask", "255.255.255.0")

    prefix_len = sum(bin(int(x)).count("1") for x in mask.split("."))
    if prefix_len >= 32:
        prefix_len = 24
        mask = "255.255.255.0"
    ip_parts = [int(x) for x in ip.split(".")]
    mask_parts = [int(x) for x in mask.split(".")]
    net_parts = [str(ip_parts[i] & mask_parts[i]) for i in range(4)]
    return ".".join(net_parts) + f"/{prefix_len}"

def get_local_ip(iface: str) -> str | None:
    addrs = netifaces.ifaddresses(iface)
    ipv4 = addrs.get(netifaces.AF_INET)
    if ipv4:
        return ipv4[0].get("addr")
    return None

def get_gateway_ip() -> str | None:
    gateways = netifaces.gateways()
    default = gateways.get("default", {})
    entry = default.get(netifaces.AF_INET)
    if entry:
        return entry[0]
    return None

def _ping_host(ip: str, timeout_ms: int = 300) -> bool:
    try:
        if sys.platform == "win32":
            cmd = ["ping", "-n", "1", "-w", str(timeout_ms), str(ip)]
        else:
            timeout_sec = max(timeout_ms / 1000, 1)
            cmd = ["ping", "-c", "1", "-W", str(int(timeout_sec)), str(ip)]

        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_ms / 1000 + 1,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, Exception):
        return False

def _broadcast_ping(subnet: str) -> None:
    try:
        network = ipaddress.IPv4Network(subnet, strict=False)
        broadcast = str(network.broadcast_address)

        if sys.platform == "win32":
            subprocess.run(
                ["ping", "-n", "2", "-w", "500", broadcast],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            subprocess.run(
                ["ping", "-b", "-c", "2", "-W", "1", broadcast],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
    except Exception as exc:
        logger.debug("Broadcast ping failed (non-critical): %s", exc)

def _ping_sweep_ipv6(iface: str) -> None:
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["ping", "-6", "-n", "2", "-w", "500", "ff02::1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
        elif sys.platform == "darwin":
            subprocess.run(
                ["ping6", "-c", "2", f"ff02::1%{iface}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4
            )
        else:
            subprocess.run(
                ["ping6", "-c", "2", "-I", iface, "ff02::1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4
            )
    except Exception:
        pass

def _parse_ndp_table() -> list[dict]:
    results = []
    try:
        if sys.platform == "win32":
            output = subprocess.check_output(
                ["netsh", "interface", "ipv6", "show", "neighbors"], text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            pattern = re.compile(
                r"([0-9a-fA-F:-]+)\s+([0-9a-fA-F:-]{17})", re.IGNORECASE
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1).split("%")[0]
                mac = match.group(2).replace("-", ":").lower()
                if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("33:33:"): continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})
        elif sys.platform == "darwin":
            output = subprocess.check_output(
                ["ndp", "-an"], text=True, timeout=10
            )
            pattern = re.compile(
                r"([0-9a-fA-F:]+)(?:%\w+)?\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})"
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1).split("%")[0]
                raw_mac = match.group(2).lower()
                mac = ":".join(p.zfill(2) for p in raw_mac.split(":"))
                if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("33:33:"): continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})
        else:
            output = subprocess.check_output(
                ["ip", "-6", "neigh"], text=True, timeout=10
            )
            pattern = re.compile(
                r"([0-9a-fA-F:]+)\s+dev.*?lladdr\s+([0-9a-fA-F:]{17})"
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1).split("%")[0]
                mac = match.group(2).lower()
                if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("33:33:"): continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})
    except Exception as exc:
        logger.error("Failed to parse NDP table: %s", exc)
    return results

def _resolve_mac_for_ip(ip: str) -> str | None:
    """Look up the MAC address of a single IP via the ARP or NDP cache."""
    try:
        import platform
        if platform.system() == "Darwin":
            output = subprocess.check_output(["arp", "-n", ip], text=True, timeout=3)
            match = re.search(r"([0-9a-fA-F:]{17})", output)
            if match:
                return match.group(1).lower()
        elif platform.system() == "Windows":
            output = subprocess.check_output(["arp", "-a", ip], text=True, timeout=3)
            match = re.search(r"([0-9a-fA-F-]{17})", output)
            if match:
                return match.group(1).replace("-", ":").lower()
        else:
            output = subprocess.check_output(["ip", "neigh", "show", ip], text=True, timeout=3)
            match = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", output)
            if match:
                return match.group(1).lower()
    except Exception:
        pass
    return None


def _parse_arp_table() -> list[dict]:
    results = []
    try:
        if sys.platform == "win32":
            output = subprocess.check_output(
                ["arp", "-a"], text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            pattern = re.compile(
                r"^\s*(\d+\.\d+\.\d+\.\d+)\s+"
                r"([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-]"
                r"[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})\s+"
                r"(\w+)",
                re.MULTILINE,
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1)
                mac_raw = match.group(2)
                entry_type = match.group(3).lower()
                mac = mac_raw.replace("-", ":").lower()
                if mac == "ff:ff:ff:ff:ff:ff":
                    continue
                results.append({"ip": ip_addr, "mac": mac, "type": entry_type})
        else:
            output = subprocess.check_output(
                ["arp", "-an"], text=True, timeout=10
            )
            pattern = re.compile(
                r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+"
                r"([0-9a-fA-F:]{17})",
            )
            for match in pattern.finditer(output):
                ip_addr = match.group(1)
                mac = match.group(2).lower()
                if mac == "ff:ff:ff:ff:ff:ff":
                    continue
                results.append({"ip": ip_addr, "mac": mac, "type": "dynamic"})

    except Exception as exc:
        logger.error("Failed to parse ARP table: %s", exc)

    return results

class ARPScanner:
    def __init__(
        self,
        registry,
        interval: float = 12.0,
        timeout: float = 3.0,
        iface: str | None = None,
        on_new_device: Callable | None = None,
    ):
        self.registry = registry
        self.interval = interval
        self.timeout = timeout
        self.on_new_device = on_new_device
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.iface = iface or get_default_interface()
        if self.iface is None:
            raise RuntimeError("Cannot determine default network interface.")
        self.scapy_iface = get_scapy_iface(self.iface)
        self.subnet = get_subnet(self.iface)
        if self.subnet is None:
            logger.warning(f"Interface '{self.iface}' has no IPv4 address. Running IPv6-only via NDP.")
            self._network = None
        else:
            self._network = ipaddress.IPv4Network(self.subnet, strict=False)
        self._local_ip = get_local_ip(self.iface)
        self._gateway_ip = get_gateway_ip()
        logger.info(
            "ARP Scanner ready — interface: %s  subnet: %s  local_ip: %s  gateway: %s",
            self.iface, self.subnet, self._local_ip, self._gateway_ip,
        )

    def scan_once(self) -> list[dict]:
        logger.debug("Network sweep → %s", self.subnet)
        t_start = time.perf_counter()
        
        if self._network:
            num_hosts = self._network.num_addresses - 2
            _broadcast_ping(self.subnet)
            if num_hosts <= 254:
                self._ping_sweep_all(timeout_ms=300)
            elif num_hosts <= 510:
                self._ping_sweep_all(timeout_ms=200)
            else:
                self._ping_sweep_smart()
                
        _ping_sweep_ipv6(self.iface)
        
        arp_entries = _parse_arp_table()
        ndp_entries = _parse_ndp_table()
        all_entries = arp_entries + ndp_entries
        
        t_elapsed = (time.perf_counter() - t_start) * 1000
        results = []
        known_macs_before = {d["mac"] for d in self.registry.get_all()}
        
        for entry in all_entries:
            ip = entry["ip"]
            mac = entry["mac"]
            
            try:
                ip_obj = ipaddress.ip_address(ip)
            except ValueError:
                continue
                
            if ip == self._local_ip or ip_obj.is_multicast or (ip_obj.is_link_local and ip_obj.version == 4):
                continue
                
            is_new = mac not in known_macs_before
            self.registry.update_device(ip, mac, status="online")
            if is_new and self.on_new_device:
                self.on_new_device(ip, mac)
            results.append({"ip": ip, "mac": mac, "response_time_ms": 0.0})
            logger.debug("  Found: %-17s  %s", mac, ip)
            
        seen_macs = {r["mac"] for r in results}
        for dev in self.registry.get_online():
            if dev["mac"] not in seen_macs:
                self.registry.mark_offline(dev["mac"])
                logger.debug("  Offline: %s (%s)", dev["mac"], dev.get("ip", "unknown"))

        # Always register the gateway as a known node so links can connect to it
        if self._gateway_ip:
            gw_entries = [e for e in all_entries if e["ip"] == self._gateway_ip]
            if not gw_entries:
                # Gateway not found via ARP/NDP — try resolving its MAC via arp
                try:
                    gw_mac = _resolve_mac_for_ip(self._gateway_ip)
                    if gw_mac:
                        self.registry.update_device(self._gateway_ip, gw_mac, status="online", hostname="Gateway")
                        if gw_mac not in seen_macs:
                            results.append({"ip": self._gateway_ip, "mac": gw_mac, "response_time_ms": 0.0})
                except Exception:
                    pass

        logger.info(
            "Network sweep complete — %d device(s) online in %.0f ms",
            len(results), t_elapsed,
        )
        return results

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.warning("ARP scanner already running.")
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="arp-scanner")
        self._thread.start()
        logger.info("ARP scanner started (interval=%.0fs).", self.interval)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=self.timeout + 2)
        logger.info("ARP scanner stopped.")

    def _ping_sweep_all(self, timeout_ms: int = 300) -> None:
        hosts = [str(h) for h in self._network.hosts()]
        if self._local_ip and self._local_ip in hosts:
            hosts.remove(self._local_ip)
        if not hosts:
            return
        max_workers = min(64, len(hosts))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(_ping_host, ip, timeout_ms): ip
                for ip in hosts
            }
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    pass

    def _ping_sweep_smart(self) -> None:
        targets = set()
        if self._gateway_ip:
            targets.add(self._gateway_ip)
        for dev in self.registry.get_all():
            targets.add(dev["ip"])
        if self._local_ip:
            try:
                our_ip_int = int(ipaddress.IPv4Address(self._local_ip))
                for offset in range(-128, 129):
                    neighbour = ipaddress.IPv4Address(our_ip_int + offset)
                    if neighbour in self._network and str(neighbour) != self._local_ip:
                        targets.add(str(neighbour))
            except Exception:
                pass
        target_list = list(targets)[:300]
        logger.debug(
            "Smart scan: %d targets (subnet has %d hosts)",
            len(target_list), self._network.num_addresses - 2,
        )
        max_workers = min(64, len(target_list))
        if not target_list:
            return
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(_ping_host, ip, 300): ip
                for ip in target_list
            }
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    pass

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception as exc:
                logger.error("ARP scan error: %s", exc, exc_info=True)
            self._stop_event.wait(timeout=self.interval)

    def _resolve_and_update(self, ip: str, mac: str) -> None:
        from scanner.device_registry import DeviceRegistry
        hostname = DeviceRegistry.resolve_hostname(ip)
        if hostname:
            self.registry.update_device(ip, mac, hostname=hostname)

    def _resolve_hostnames_batch(self, devices: list[tuple[str, str]]) -> None:
        for ip, mac in devices:
            try:
                self._resolve_and_update(ip, mac)
            except Exception:
                pass
