from __future__ import annotations
import logging
import os
import re
import subprocess
import sys
import threading
import time
from typing import Callable

logger = logging.getLogger(__name__)

class PacketSniffer:
    def __init__(
        self,
        on_packet: Callable[[dict], None],
        iface: str | None = None,
        bpf_filter: str = "ip or ip6 or arp",
    ):
        self.on_packet = on_packet
        self.iface = iface
        self.bpf_filter = bpf_filter
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._mode = "unknown"
        self._gateway_mac = self._resolve_gateway_mac()
        logger.info(
            "Packet Sniffer ready — interface: %s  filter: %s  gateway_mac: %s",
            iface or "default", bpf_filter, self._gateway_mac or "unknown"
        )

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.warning("Packet Sniffer already running.")
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="packet-sniffer"
        )
        self._thread.start()
        logger.info("Packet Sniffer started.")

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        logger.info("Packet Sniffer stopped.")

    def _loop(self) -> None:
        # Always run the lsof-based connection monitor — it works even when
        # Scapy can't see L2 frames (AP isolation, Wi-Fi hotspot, etc.)
        netstat_thread = threading.Thread(
            target=self._netstat_loop, daemon=True, name="packet-sniffer-lsof"
        )
        netstat_thread.start()
        logger.info("Packet Sniffer: lsof connection monitor started.")

        if self._try_scapy_sniff():
            # Scapy ran and finished (stop_event was set)
            self._stop_event.set()
        else:
            logger.info("Scapy L2 sniffing unavailable — lsof monitor is the only active sniffer.")

        netstat_thread.join(timeout=2.0)

    def _try_scapy_sniff(self) -> bool:
        try:
            from scapy.sendrecv import sniff
            from scapy.config import conf
            l2_name = str(type(conf.L2socket).__name__) if conf.L2socket else ""
            if "NotAvailable" in l2_name or "wpcap" in l2_name.lower():
                return False
        except ImportError:
            return False

        self._mode = "scapy"
        from scanner.arp_scanner import get_scapy_iface
        scapy_iface = get_scapy_iface(self.iface)

        def _should_stop(_pkt) -> bool:
            return self._stop_event.is_set()

        try:
            sniff(
                iface=scapy_iface,
                filter=self.bpf_filter,
                prn=self._process_scapy_packet,
                stop_filter=_should_stop,
                store=False,
            )
            return True
        except Exception as exc:
            logger.warning("Scapy sniffer failed: %s — falling back to netstat", exc)
            return False

    def _process_scapy_packet(self, pkt) -> None:
        try:
            from scapy.layers.l2 import Ether
            from scapy.layers.inet import IP
            from scapy.layers.inet6 import IPv6

            if not pkt.haslayer(Ether):
                return

            eth = pkt[Ether]
            src_mac = eth.src.lower()
            dst_mac = eth.dst.lower()

            if dst_mac == "ff:ff:ff:ff:ff:ff" or dst_mac.startswith("01:00:5e") or dst_mac.startswith("33:33:"):
                return

            src_ip = None
            dst_ip = None
            proto = "Other"
            pkt_len = len(pkt)

            if pkt.haslayer(IP):
                ip_layer = pkt[IP]
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
                proto = ip_layer.sprintf("%IP.proto%")
            elif pkt.haslayer(IPv6):
                ipv6_layer = pkt[IPv6]
                src_ip = ipv6_layer.src
                dst_ip = ipv6_layer.dst
                proto = "IPv6"

            metadata = {
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "proto": proto,
                "bytes":   pkt_len,
            }

            self.on_packet(metadata)

        except Exception:
            pass

    def _netstat_loop(self) -> None:
        seen_connections = set()
        while not self._stop_event.is_set():
            try:
                connections = self._parse_netstat()
                new_this_round = set()

                for conn in connections:
                    src_ip = conn["src_ip"]
                    dst_ip = conn["dst_ip"]
                    key = (src_ip, dst_ip)

                    if key in new_this_round:
                        continue
                    new_this_round.add(key)

                    src_mac = self._ip_to_mac_hint(src_ip)
                    dst_mac = self._ip_to_mac_hint(dst_ip)

                    # If only one end resolves (e.g. local→internet), link it to gateway
                    if src_mac and not dst_mac:
                        dst_mac = self._gateway_mac
                    elif dst_mac and not src_mac:
                        src_mac = self._gateway_mac

                    metadata = {
                        "src_mac": src_mac,
                        "dst_mac": dst_mac,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "proto": conn.get("proto", "TCP"),
                        "bytes":   64,
                    }

                    if metadata["src_mac"] and metadata["dst_mac"] and metadata["src_mac"] != metadata["dst_mac"]:
                        self.on_packet(metadata)

                seen_connections = new_this_round

            except Exception as exc:
                logger.error("Netstat monitor error: %s", exc, exc_info=True)

            self._stop_event.wait(timeout=5)

    def _parse_netstat(self) -> list[dict]:
        results = []
        try:
            if sys.platform == "win32":
                output = subprocess.check_output(
                    ["netstat", "-n"], text=True, timeout=10
                )
                return self._parse_netstat_windows(output)
            else:
                # lsof gives full untruncated IPv6 addresses unlike netstat on macOS
                output = subprocess.check_output(
                    ["lsof", "-i", "-n", "-P"], text=True, timeout=10
                )
                return self._parse_lsof(output)

        except Exception as exc:
            logger.debug("connection parse error: %s", exc)

        return results

    def _parse_lsof(self, output: str) -> list[dict]:
        results = []
        # lsof format: "COMMAND PID USER FD TYPE DEVICE SIZE NODE NAME"
        # NAME looks like: "[fe80::1]:443->[fe80::2]:8080 (ESTABLISHED)"
        # or: "1.2.3.4:443->5.6.7.8:80 (ESTABLISHED)"
        pattern = re.compile(
            r"\[?([0-9a-fA-F:.]+(?:%\w+)?)\]?:(\d+)"
            r"->"
            r"\[?([0-9a-fA-F:.]+(?:%\w+)?)\]?:(\d+)"
            r"\s+\(ESTABLISHED\)"
        )
        for line in output.splitlines():
            m = pattern.search(line)
            if not m:
                continue
            src_ip = m.group(1).split("%")[0]   # strip zone ID like %en0
            src_port = int(m.group(2))
            dst_ip = m.group(3).split("%")[0]
            dst_port = int(m.group(4))

            # Skip pure loopback
            if src_ip.startswith("127.") or dst_ip.startswith("127.") \
                    or src_ip == "::1" or dst_ip == "::1":
                continue

            results.append({
                "proto": "TCP",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
            })
        return results

    def _parse_netstat_windows(self, output: str) -> list[dict]:
        results = []
        pattern = re.compile(
            r"(TCP)\s+([\[\]0-9a-fA-F:.]+):(\d+)\s+([\[\]0-9a-fA-F:.]+):(\d+)\s+(ESTABLISHED|CLOSE_WAIT|TIME_WAIT)",
            re.IGNORECASE,
        )
        for m in pattern.finditer(output):
            src_ip = m.group(2).strip("[]")
            dst_ip = m.group(4).strip("[]")
            if src_ip.startswith("127.") or dst_ip.startswith("127.") or src_ip == "::1" or dst_ip == "::1":
                continue
            results.append({
                "proto": "TCP",
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": int(m.group(3)), "dst_port": int(m.group(5)),
            })
        return results

    def _resolve_gateway_mac(self) -> str | None:
        """Find the MAC address of the default gateway so we can draw gateway links."""
        try:
            from scanner.arp_scanner import get_gateway_ip
            gw_ip = get_gateway_ip()
            if gw_ip:
                return self._ip_to_mac_hint(gw_ip)
        except Exception:
            pass
        return None

    _ndp_cache: dict = {}
    _ndp_cache_ts: float = 0.0

    def _ip_to_mac_hint(self, ip: str) -> str | None:
        try:
            if ":" in ip:
                # Normalize: strip numeric zone IDs embedded by lsof (e.g. fe80:d::... → fe80::...)
                # lsof encodes the interface index as a segment after fe80 e.g. "fe80:d::" = fe80:: on iface 13
                bare_ip = re.sub(r"^(fe80):[0-9a-fA-F]+::", r"\1::", ip, flags=re.IGNORECASE)

                if sys.platform == "win32":
                    output = subprocess.check_output(
                        ["netsh", "interface", "ipv6", "show", "neighbors"], text=True, timeout=3,
                        creationflags=subprocess.CREATE_NO_WINDOW
                    )
                    pattern = re.compile(r"([0-9a-fA-F:-]+)\s+([0-9a-fA-F:-]{17})", re.IGNORECASE)
                    for match in pattern.finditer(output):
                        if bare_ip == match.group(1).split("%")[0]:
                            return match.group(2).replace("-", ":").lower()
                elif sys.platform == "darwin":
                    # Use cached full NDP table scan — much more reliable than ndp -n <ip>
                    now = time.time()
                    if now - PacketSniffer._ndp_cache_ts > 30 or not PacketSniffer._ndp_cache:
                        raw = subprocess.check_output(["ndp", "-an"], text=True, timeout=5)
                        cache = {}
                        ndp_pat = re.compile(
                            r"([0-9a-fA-F:]+(?:%\S+)?)\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})"
                        )
                        for m in ndp_pat.finditer(raw):
                            ndp_ip = m.group(1).split("%")[0]
                            raw_mac = m.group(2).lower()
                            mac = ":".join(p.zfill(2) for p in raw_mac.split(":"))
                            cache[ndp_ip] = mac
                        PacketSniffer._ndp_cache = cache
                        PacketSniffer._ndp_cache_ts = now
                    return PacketSniffer._ndp_cache.get(bare_ip)
                else:
                    output = subprocess.check_output(["ip", "-6", "neigh", "show", "to", bare_ip], text=True, timeout=3)
                    match = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", output)
                    if match: return match.group(1).lower()
            else:
                if sys.platform == "win32":
                    output = subprocess.check_output(
                        ["arp", "-a", ip], text=True, timeout=3
                    )
                    match = re.search(
                        r"([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-]"
                        r"[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})",
                        output,
                    )
                    if match:
                        return match.group(1).replace("-", ":").lower()
                else:
                    output = subprocess.check_output(
                        ["arp", "-n", ip], text=True, timeout=3
                    )
                    match = re.search(r"([0-9a-fA-F:]{17})", output)
                    if match:
                        return match.group(1).lower()
        except Exception:
            pass
        return None
