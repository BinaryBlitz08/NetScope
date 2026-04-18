from __future__ import annotations
import logging
import threading
import time
from collections import defaultdict, deque
from typing import Callable

logger = logging.getLogger(__name__)

SPIKE_FACTOR = 3.0
RATE_WINDOW_SEC = 30
SPIKE_MIN_SAMPLES = 5
PORT_SCAN_PORT_THRESH = 15
PORT_SCAN_TIME_WINDOW = 20
OFFLINE_MIN_SCANS = 3

class AnomalyDetector:
    def __init__(self, registry, on_alert: Callable | None = None):
        self.registry = registry
        self.on_alert = on_alert or (lambda *a, **kw: None)
        self._lock = threading.Lock()
        self._ip_to_macs: dict[str, set] = defaultdict(set)
        self._traffic: dict[str, deque] = defaultdict(lambda: deque(maxlen=120))
        self._port_attempts: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500)
        )
        self._last_alert: dict[tuple, float] = {}
        self._alert_cooldown = 60.0
        self.event_log: deque = deque(maxlen=200)

    def on_device_seen(self, ip: str, mac: str, is_new: bool) -> None:
        with self._lock:
            self._ip_to_macs[ip].add(mac)
            claimants = self._ip_to_macs[ip]

        if len(claimants) > 1:
            other_macs = ", ".join(claimants - {mac})
            self._raise(
                severity="critical",
                kind="arp_spoof",
                key=ip,
                title="ARP Spoofing Detected",
                description=(
                    f"IP {ip} is being claimed by multiple MACs: "
                    f"{mac}  AND  {other_macs}. "
                    "Possible ARP poisoning / man-in-the-middle attack."
                ),
                device_ip=ip,
            )

    def on_packet(self, pkt_meta: dict) -> None:
        src_mac = pkt_meta.get("src_mac")
        dst_mac = pkt_meta.get("dst_mac")
        pkt_bytes = pkt_meta.get("bytes", 0)
        now      = time.time()

        if src_mac:
            with self._lock:
                self._traffic[src_mac].append((now, pkt_bytes))
            self._check_traffic_spike(src_mac)

        dst_ip = pkt_meta.get("dst_ip")
        proto = pkt_meta.get("proto", "")

        if src_mac and proto in ("tcp", "6", "TCP"):
            self._check_port_scan(src_mac, dst_ip, now)

    def on_device_offline(self, mac: str, ip: str, scan_count: int) -> None:
        if scan_count >= OFFLINE_MIN_SCANS:
            self._raise(
                severity="warning",
                kind="unexpected_offline",
                key=mac,
                title="Device Unexpectedly Disconnected",
                description=(
                    f"Device {ip} [{mac}] was active for {scan_count} scan(s) "
                    "and has stopped responding. Possible network fault or forced disconnect."
                ),
                device_ip=ip,
            )

    def on_unexpected_port(self, ip: str, mac: str, port: int) -> None:
        port_names = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC",
                      1433: "MSSQL", 3306: "MySQL", 139: "NetBIOS", 445: "SMB"}
        pname = port_names.get(port, str(port))
        self._raise(
            severity="warning",
            kind=f"open_port_{port}",
            key=mac,
            title=f"Unexpected Open Port: {pname} ({port})",
            description=(
                f"Device {ip} [{mac}] has port {port} ({pname}) open. "
                "This port is not typically expected on this type of device."
            ),
            device_ip=ip,
        )

    def _check_traffic_spike(self, mac: str) -> None:
        now = time.time()
        with self._lock:
            history = list(self._traffic[mac])

        window = [(ts, b) for ts, b in history if now - ts <= RATE_WINDOW_SEC]
        if len(window) < SPIKE_MIN_SAMPLES:
            return

        all_bytes = [b for _, b in window]
        recent_5 = all_bytes[-5:]
        avg_rate = sum(all_bytes[:-5]) / max(len(all_bytes) - 5, 1) if len(all_bytes) > 5 else 0

        if avg_rate == 0:
            return

        recent_rate = sum(recent_5) / len(recent_5)
        if recent_rate > avg_rate * SPIKE_FACTOR:
            dev = self.registry.get_by_mac(mac)
            ip = dev["ip"] if dev else "unknown"
            self._raise(
                severity="warning",
                kind="traffic_spike",
                key=mac,
                title="Traffic Spike Detected",
                description=(
                    f"Device {ip} [{mac}] is generating {recent_rate:.0f} B/pkt avg "
                    f"(baseline: {avg_rate:.0f} B/pkt) — "
                    f"{recent_rate / avg_rate:.1f}× above normal."
                ),
                device_ip=ip,
            )

    def _check_port_scan(self, src_mac: str, dst_ip: str | None, now: float) -> None:
        if not dst_ip:
            return

        with self._lock:
            self._port_attempts[src_mac].append((now, dst_ip))
            attempts = list(self._port_attempts[src_mac])

        recent = [dst for ts, dst in attempts if now - ts <= PORT_SCAN_TIME_WINDOW]
        distinct_targets = len(set(recent))

        if distinct_targets >= PORT_SCAN_PORT_THRESH:
            dev = self.registry.get_by_mac(src_mac)
            ip  = dev["ip"] if dev else "unknown"
            self._raise(
                severity="critical",
                kind="port_scan",
                key=src_mac,
                title="Port Scan Behaviour Detected",
                description=(
                    f"Device {ip} [{src_mac}] has attempted connections to "
                    f"{distinct_targets} different hosts/ports in the last "
                    f"{PORT_SCAN_TIME_WINDOW}s. Possible network reconnaissance."
                ),
                device_ip=ip,
            )

    def _raise(
        self,
        *,
        severity: str,
        kind: str,
        key: str,
        title: str,
        description: str,
        device_ip: str = None,
    ) -> None:
        dedup_key = (kind, key)
        now = time.time()

        with self._lock:
            last = self._last_alert.get(dedup_key, 0)
            if now - last < self._alert_cooldown:
                return
            self._last_alert[dedup_key] = now

        entry = {
            "severity": severity,
            "kind": kind,
            "title": title,
            "description": description,
            "device_ip": device_ip,
            "ts": now,
        }
        self.event_log.append(entry)

        icon = {"info": "ℹ", "warning": "⚠", "critical": "🚨"}.get(severity, "●")
        logger.warning("%s ANOMALY [%s] %s — %s", icon, severity.upper(), title, description)

        try:
            self.on_alert(severity, title, description, device_ip)
        except Exception as exc:
            logger.error("Alert callback error: %s", exc)

    def get_log(self) -> list[dict]:
        return list(reversed(self.event_log))
