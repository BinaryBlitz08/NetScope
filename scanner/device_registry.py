from __future__ import annotations
import socket
import threading
import time
from collections import deque

_LATENCY_HISTORY_LEN = 30

class DeviceRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._devices: dict[str, dict] = {}

    def update_device(
        self,
        ip: str,
        mac: str,
        *,
        hostname: str | None = None,
        vendor: str | None = None,
        latency_ms: float | None = None,
        open_ports: list[int] | None = None,
        status: str = "online",
    ) -> dict:
        mac = mac.lower()
        now = time.time()

        with self._lock:
            if mac not in self._devices:
                self._devices[mac] = {
                    "ip": ip,
                    "ipv4": ip if ":" not in ip else None,
                    "ipv6": ip if ":" in ip else None,
                    "mac": mac,
                    "hostname": hostname,
                    "vendor": vendor,
                    "status": status,
                    "latency_ms": latency_ms,
                    "latency_history": deque(maxlen=_LATENCY_HISTORY_LEN),
                    "first_seen": now,
                    "last_seen": now,
                    "scan_count": 1,
                }
            else:
                dev = self._devices[mac]
                if ":" in ip:
                    dev["ipv6"] = ip
                    if not dev.get("ipv4"):
                        dev["ip"] = ip
                else:
                    dev["ipv4"] = ip
                    dev["ip"] = ip
                
                dev["status"] = status
                dev["last_seen"] = now
                dev["scan_count"] += 1

                if hostname is not None:
                    dev["hostname"] = hostname
                if vendor is not None:
                    dev["vendor"] = vendor
                if latency_ms is not None:
                    dev["latency_ms"] = latency_ms
                if open_ports is not None:
                    dev["open_ports"] = open_ports

            if latency_ms is not None:
                self._devices[mac]["latency_history"].append(latency_ms)

            return dict(self._devices[mac])

    def mark_offline(self, mac: str) -> None:
        mac = mac.lower()
        with self._lock:
            if mac in self._devices:
                self._devices[mac]["status"] = "offline"

    def get_all(self) -> list[dict]:
        with self._lock:
            return [dict(d) for d in self._devices.values()]

    def get_online(self) -> list[dict]:
        with self._lock:
            return [dict(d) for d in self._devices.values() if d["status"] == "online"]

    def get_by_mac(self, mac: str) -> dict | None:
        with self._lock:
            return dict(self._devices[mac.lower()]) if mac.lower() in self._devices else None

    def get_by_ip(self, ip: str) -> dict | None:
        with self._lock:
            for d in self._devices.values():
                if d["ip"] == ip:
                    return dict(d)
            return None

    def count(self) -> int:
        with self._lock:
            return len(self._devices)

    def count_online(self) -> int:
        with self._lock:
            return sum(1 for d in self._devices.values() if d["status"] == "online")

    @staticmethod
    def resolve_hostname(ip: str, timeout: float = 1.0) -> str | None:
        try:
            old_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(timeout)
            hostname = socket.gethostbyaddr(ip)[0]
            socket.setdefaulttimeout(old_timeout)
            return hostname
        except Exception:
            return None
