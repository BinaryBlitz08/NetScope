from __future__ import annotations
import time
import logging
from flask import request
from flask_socketio import emit

from server.app import socketio

logger = logging.getLogger(__name__)

PUSH_INTERVAL = 5

@socketio.on("connect")
def on_connect():
    logger.info("Dashboard client connected: %s", request.sid)
    _push_topology_to(request.sid)
    emit("connected", {"message": "Connected to Network Dashboard", "sid": request.sid})

@socketio.on("disconnect")
def on_disconnect():
    logger.info("Dashboard client disconnected: %s", request.sid)

@socketio.on("ping")
def on_ping(data=None):
    emit("ping_ack", {"ts": time.time()})

def start_background_push(app):
    socketio.start_background_task(_push_loop, app)

def _push_loop(app):
    with app.app_context():
        while True:
            socketio.sleep(PUSH_INTERVAL)
            try:
                _broadcast_topology(app)
            except Exception as exc:
                logger.error("Background push error: %s", exc, exc_info=True)

def _broadcast_topology(app):
    registry = app.config["REGISTRY"]
    topology = app.config["TOPOLOGY"]

    devices = []
    for dev in registry.get_all():
        devices.append({
            "ip": dev.get("ip"),
            "mac": dev.get("mac"),
            "hostname": dev.get("hostname"),
            "vendor": dev.get("vendor"),
            "status": dev.get("status", "offline"),
            "latency_ms": dev.get("latency_ms"),
            "latency_history": list(dev.get("latency_history", [])),
            "last_seen": dev.get("last_seen"),
        })

    links = topology.get_links()

    payload = {
        "devices": devices,
        "links":   links,
        "timestamp": time.time(),
        "online_count": sum(1 for d in devices if d["status"] == "online"),
    }

    socketio.emit("topology_update", payload)
    logger.debug("topology_update pushed — %d devices, %d links", len(devices), len(links))

def _push_topology_to(sid: str):
    from flask import current_app
    try:
        registry = current_app.config["REGISTRY"]
        topology = current_app.config["TOPOLOGY"]
    except RuntimeError:
        return

    devices = []
    for dev in registry.get_all():
        devices.append({
            "ip": dev.get("ip"),
            "mac": dev.get("mac"),
            "hostname": dev.get("hostname"),
            "vendor": dev.get("vendor"),
            "status": dev.get("status", "offline"),
            "latency_ms": dev.get("latency_ms"),
            "latency_history": list(dev.get("latency_history", [])),
            "last_seen": dev.get("last_seen"),
        })

    links = topology.get_links()

    emit("topology_update", {
        "devices": devices,
        "links":   links,
        "timestamp": time.time(),
        "online_count": sum(1 for d in devices if d["status"] == "online"),
    }, to=sid)

def broadcast_new_device(ip: str, mac: str, hostname: str = None, vendor: str = None):
    socketio.emit("new_device", {
        "ip": ip,
        "mac": mac,
        "hostname": hostname,
        "vendor": vendor,
        "ts":       time.time(),
    })
    logger.info("new_device broadcast: %s (%s)", ip, mac)

def broadcast_alert(severity: str, title: str, description: str, device_ip: str = None):
    socketio.emit("alert", {
        "severity": severity,
        "title": title,
        "description": description,
        "device_ip": device_ip,
        "ts":          time.time(),
    })
    logger.warning("ALERT [%s] %s — %s", severity.upper(), title, description)
