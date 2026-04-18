from __future__ import annotations
import time
from flask import Blueprint, current_app, jsonify

api_bp = Blueprint("api", __name__)

_START_TIME = time.time()

def _registry():
    return current_app.config["REGISTRY"]

def _topology():
    return current_app.config["TOPOLOGY"]

def _serialise_device(d: dict) -> dict:
    return {
        "ip": d.get("ip"),
        "mac": d.get("mac"),
        "hostname": d.get("hostname"),
        "vendor": d.get("vendor"),
        "status": d.get("status"),
        "latency_ms": d.get("latency_ms"),
        "latency_history": list(d.get("latency_history", [])),
        "first_seen": d.get("first_seen"),
        "last_seen": d.get("last_seen"),
        "scan_count": d.get("scan_count"),
    }

@api_bp.route("/status")
def status():
    reg = _registry()
    return jsonify({
        "status": "ok",
        "uptime_seconds": round(time.time() - _START_TIME, 1),
        "total_devices": reg.count(),
        "online_devices": reg.count_online(),
        "timestamp": time.time(),
    })

@api_bp.route("/devices")
def get_devices():
    devices = [_serialise_device(d) for d in _registry().get_all()]
    devices.sort(key=lambda d: (0 if d["status"] == "online" else 1, d["ip"] or ""))
    return jsonify({"devices": devices, "count": len(devices)})

@api_bp.route("/devices/online")
def get_online_devices():
    devices = [_serialise_device(d) for d in _registry().get_online()]
    devices.sort(key=lambda d: d["ip"] or "")
    return jsonify({"devices": devices, "count": len(devices)})

@api_bp.route("/devices/<path:mac>")
def get_device(mac: str):
    device = _registry().get_by_mac(mac)
    if device is None:
        return jsonify({"error": f"Device '{mac}' not found."}), 404
    return jsonify(_serialise_device(device))

@api_bp.route("/topology")
def get_topology():
    reg = _registry()
    topo = _topology()

    nodes = []
    for dev in reg.get_all():
        label = dev.get("hostname") or dev.get("ip") or dev.get("mac")
        nodes.append({
            "id": dev["mac"],
            "ip": dev.get("ip"),
            "mac": dev["mac"],
            "label": label,
            "vendor": dev.get("vendor"),
            "status": dev.get("status", "offline"),
            "latency_ms": dev.get("latency_ms"),
        })

    edges = []
    for link in topo.get_links():
        edges.append({
            "source": link["src_mac"],
            "target": link["dst_mac"],
            "packets": link["packets"],
            "bytes": link["bytes"],
        })

    return jsonify({
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "timestamp": time.time(),
    })

@api_bp.route("/links")
def get_links():
    links = _topology().get_links()
    return jsonify({"links": links, "count": len(links)})

@api_bp.route("/alerts")
def get_alerts():
    anomaly = current_app.config.get("ANOMALY")
    if anomaly is None:
        return jsonify({"alerts": [], "count": 0})
    log = anomaly.get_log()
    return jsonify({"alerts": log, "count": len(log)})
