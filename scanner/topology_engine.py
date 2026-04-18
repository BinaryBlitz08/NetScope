from __future__ import annotations
import threading
import networkx as nx

class TopologyEngine:
    def __init__(self, registry):
        self.registry = registry
        self.graph = nx.Graph()
        self._lock = threading.Lock()

    def process_packet(self, pkt_meta: dict) -> None:
        src_mac = pkt_meta["src_mac"]
        dst_mac = pkt_meta["dst_mac"]

        if src_mac == dst_mac:
            return

        with self._lock:
            if not self.graph.has_node(src_mac):
                self.graph.add_node(src_mac)
            if not self.graph.has_node(dst_mac):
                self.graph.add_node(dst_mac)

            if self.graph.has_edge(src_mac, dst_mac):
                edge = self.graph[src_mac][dst_mac]
                edge["packets"] += 1
                edge["bytes"] += pkt_meta["bytes"]
            else:
                self.graph.add_edge(
                    src_mac, dst_mac,
                    packets=1,
                    bytes=pkt_meta["bytes"]
                )

    def get_links(self) -> list[dict]:
        with self._lock:
            links = []
            for u, v, data in self.graph.edges(data=True):
                dev_u = self.registry.get_by_mac(u)
                dev_v = self.registry.get_by_mac(v)

                name_u = dev_u["ip"] if dev_u else u
                name_v = dev_v["ip"] if dev_v else v

                links.append({
                    "src_mac": u,
                    "dst_mac": v,
                    "name_a": name_u,
                    "name_b": name_v,
                    "packets": data.get("packets", 0),
                    "bytes": data.get("bytes", 0),
                })
            
            links.sort(key=lambda x: x["bytes"], reverse=True)
            return links
