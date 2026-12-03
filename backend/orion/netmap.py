"""Builds the network-map graph from scan results. The topology is INFERRED: Orion only sees what answered
the scan, not cabling. A gateway is chosen from router-like devices (or the .1 address) and other hosts hang off it."""
import ipaddress

from orion.rules import classify_device

TYPES = ("router", "switch", "server", "workstation", "printer", "camera", "unknown")


def _sort_key(ip: str):
    return ipaddress.ip_address(ip)


def build_map(hosts: list, cidr: str) -> dict:
    hosts = sorted(hosts, key=lambda h: _sort_key(h["ip"]))
    nodes, counts = [], {t: 0 for t in TYPES}
    for h in hosts:
        t = h.get("device_type") or classify_device(h)
        t = t if t in TYPES else "unknown"
        counts[t] += 1
        nodes.append({"id": h["ip"], "ip": h["ip"], "label": h.get("hostname") or h["ip"], "type": t,
                      "vendor": h.get("vendor", ""), "os": h.get("os", ""),
                      "ports": [p["port"] for p in h.get("ports", [])]})
    gateway = next((n for n in nodes if n["type"] == "router"), None)
    if gateway is None:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            first = str(net.network_address + 1)
            gateway = next((n for n in nodes if n["ip"] == first), None)
        except ValueError:
            gateway = None
    edges = []
    if gateway is not None:
        gateway["role"] = "gateway"
        edges = [{"from": gateway["id"], "to": n["id"]} for n in nodes if n["id"] != gateway["id"]]
    elif nodes:
        nodes.insert(0, {"id": "network", "ip": "", "label": cidr, "type": "network", "virtual": True,
                         "vendor": "", "os": "", "ports": []})
        edges = [{"from": "network", "to": n["id"]} for n in nodes[1:]]
    return {"cidr": cidr, "nodes": nodes, "edges": edges, "counts": counts, "inferred": True}
