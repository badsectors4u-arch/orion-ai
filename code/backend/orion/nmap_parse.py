"""Builds nmap command lines (argument lists, never shell strings) and parses its XML output."""
import ipaddress
import xml.etree.ElementTree as ET

DISCOVERY_PROBES = "21,22,23,25,80,135,139,443,445,3389,8080"


class NmapParseError(ValueError):
    pass


def _ips(hosts: list[str]) -> list[str]:
    out = []
    for h in hosts:
        ip = ipaddress.ip_address(h)          # raises on anything that is not an IP
        if ip.version != 4:
            raise ValueError("IPv4 only")
        out.append(str(ip))
    return out


def discovery_args(cidr: str) -> list[str]:
    net = ipaddress.ip_network(cidr, strict=True)
    return ["nmap", "-sn", "-n", "-PS" + DISCOVERY_PROBES, "--max-retries", "1", "-oX", "-", str(net)]


def services_args(hosts: list[str], top_ports: int, mode: str = "connect") -> list[str]:
    if top_ports not in (100, 200, 1000):
        raise ValueError("bad top_ports")
    scan = "-sS" if mode == "syn" else "-sT"
    return ["nmap", scan, "-sV", "--version-light", "-n", "-Pn", "--top-ports", str(top_ports),
            "-T3", "--max-retries", "2", "--host-timeout", "10m", "-oX", "-"] + _ips(hosts)


def parse_xml(text: str) -> list[dict]:
    if "<!ENTITY" in text:                     # nmap never emits entities; refuse crafted XML
        raise NmapParseError("Unexpected XML entities in nmap output.")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise NmapParseError(f"Could not parse nmap output: {exc}")
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip = mac = vendor = ""
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", ""), a.get("vendor", "")
        if not ip:
            continue
        hn = h.find("hostnames/hostname")
        os_match = h.find("os/osmatch")
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid", "0")), "proto": p.get("protocol", "tcp"),
                "service": (svc.get("name", "") if svc is not None else ""),
                "product": (svc.get("product", "") if svc is not None else ""),
                "version": (svc.get("version", "") if svc is not None else ""),
            })
        hosts.append({"ip": ip, "mac": mac, "vendor": vendor,
                      "hostname": hn.get("name", "") if hn is not None else "",
                      "os": os_match.get("name", "") if os_match is not None else "",
                      "ports": sorted(ports, key=lambda x: x["port"])})
    return hosts
