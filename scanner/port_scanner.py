from __future__ import annotations
import logging
import socket
import threading
import time

logger = logging.getLogger(__name__)

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5900, 8080, 8443,
]

EXPECTED_PORTS = {80, 443, 53}
CONNECT_TIMEOUT = 0.4

class PortScanner:
    def __init__(
        self,
        registry,
        on_open_port=None,
        on_unexpected=None,
        ports=None,
    ):
        self.registry = registry
        self.on_open_port = on_open_port
        self.on_unexpected = on_unexpected
        self.ports = ports or COMMON_PORTS
        self._scanned = set()
        self._lock = threading.Lock()

    def scan_device_async(self, ip: str, mac: str) -> None:
        with self._lock:
            if ip in self._scanned:
                return
            self._scanned.add(ip)

        t = threading.Thread(
            target=self._scan,
            args=(ip, mac),
            daemon=True,
            name=f"portscan-{ip}",
        )
        t.start()

    def _scan(self, ip: str, mac: str) -> None:
        logger.debug("Port scan → %s", ip)
        open_ports = []

        for port in self.ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(CONNECT_TIMEOUT)
                result = sock.connect_ex((ip, port))
                sock.close()
                if result == 0:
                    open_ports.append(port)
                    logger.debug("  %s:%d OPEN", ip, port)
                    if self.on_open_port:
                        self.on_open_port(ip, mac, port)
                    if port not in EXPECTED_PORTS and self.on_unexpected:
                        self.on_unexpected(ip, mac, port)
            except Exception:
                pass

        self.registry.update_device(ip, mac, open_ports=open_ports)
        logger.info(
            "Port scan %s done — %d open port(s): %s",
            ip, len(open_ports), open_ports or "none"
        )
