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

class ICMPPinger:
    def __init__(
        self,
        registry,
        interval: float = 5.0,
        timeout: float = 1.0,
        on_latency: Callable | None = None,
        iface: str | None = None,
    ):
        self.registry = registry
        self.interval = interval
        self.timeout = timeout
        self.on_latency = on_latency
        self.iface = iface
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def ping(self, ip: str) -> float | None:
        try:
            timeout_ms = max(int(self.timeout * 1000), 500)

            if sys.platform == "win32":
                cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
                if ":" in ip: cmd.insert(1, "-6")
            else:
                timeout_sec = max(int(self.timeout), 1)
                is_ipv6 = ":" in ip
                is_link_local = ip.lower().startswith("fe80")
                if is_ipv6:
                    target = ip
                    if is_link_local and self.iface:
                        if sys.platform == "darwin":
                            # macOS requires %iface appended to link-local address instead of -I
                            target = f"{target}%{self.iface}"
                            # macOS ping6 does NOT take a wait timeout parameter like Linux does
                            cmd = ["ping6", "-c", "1", target]
                        else:
                            # Linux typically uses -I for link-local addresses
                            cmd = ["ping6", "-c", "1", "-W", str(timeout_sec), "-I", self.iface, target]
                    else:
                        if sys.platform == "darwin":
                            cmd = ["ping6", "-c", "1", target]
                        else:
                            cmd = ["ping6", "-c", "1", "-W", str(timeout_sec), target]
                else:
                    cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 3,
            )

            if result.returncode != 0:
                return None

            output = result.stdout

            if sys.platform == "win32":
                match = re.search(r"time[=<](\d+\.?\d*)ms", output, re.IGNORECASE)
            else:
                match = re.search(r"time[=](\d+\.?\d*)\s*ms", output, re.IGNORECASE)

            if match:
                return round(float(match.group(1)), 2)

            return 0.5

        except subprocess.TimeoutExpired:
            return None
        except Exception as exc:
            logger.warning("Ping error for %s: %s", ip, exc)
            return None

    def ping_all_once(self) -> dict[str, float | None]:
        devices = self.registry.get_online()
        results: dict[str, float | None] = {}

        for dev in devices:
            ip = dev["ip"]
            mac = dev["mac"]
            try:
                rtt = self.ping(ip)
            except Exception as exc:
                logger.warning("Ping error for %s: %s", ip, exc)
                rtt = None

            results[ip] = rtt
            self.registry.update_device(ip, mac, latency_ms=rtt)

            if self.on_latency:
                self.on_latency(ip, mac, rtt)

            logger.debug(
                "  Ping %s → %s",
                ip,
                f"{rtt:.1f} ms" if rtt is not None else "timeout",
            )
            time.sleep(0.05)

        if devices:
            avg = _safe_avg([r for r in results.values() if r is not None])
            logger.info(
                "Ping round complete — %d device(s), avg RTT %.1f ms",
                len(devices), avg,
            )
        return results

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.warning("ICMP pinger already running.")
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="icmp-pinger"
        )
        self._thread.start()
        logger.info("ICMP pinger started (interval=%.0fs).", self.interval)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=self.timeout + 2)
        logger.info("ICMP pinger stopped.")

    def _loop(self) -> None:
        time.sleep(2)
        while not self._stop_event.is_set():
            try:
                self.ping_all_once()
            except Exception as exc:
                logger.error("ICMP ping round error: %s", exc, exc_info=True)
            self._stop_event.wait(timeout=self.interval)

def _safe_avg(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0
