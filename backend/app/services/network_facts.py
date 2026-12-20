"""Facts about the modelled network that diagnosis rules can cite as evidence.

Built from Batfish answers (interface properties including SHUT interfaces, layer-3 links,
routes) plus the package's cabling file. Nothing here guesses: each helper answers one
factual question, or None when the facts are not there.
"""
import ipaddress
import re
from typing import Any

INTERFACE_NAME = re.compile(r"^(?P<node>[^\[]+)\[(?P<iface>[^\]]+)\]$")


def as_int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def parse_vlans(value: Any) -> set[int]:
    """'10,20' or '1-4094' or '' -> set of VLAN numbers."""
    vlans: set[int] = set()
    for part in str(value or "").replace(" ", "").split(","):
        if "-" in part:
            low, high = (as_int(x) for x in part.split("-", 1))
            if low is not None and high is not None:
                vlans.update(range(low, high + 1))
        elif as_int(part) is not None:
            vlans.add(as_int(part))
    return vlans


def _split(name: Any) -> tuple[str, str] | None:
    match = INTERFACE_NAME.match(str(name or ""))
    return (match["node"].lower(), match["iface"]) if match else None


def interface_state(interface_rows: list[dict]) -> list[dict]:
    """A compact copy of each interface's analysed state, stored on the run (W2 issue tracking)."""
    out = []
    for row in interface_rows:
        key = _split(row.get("Interface"))
        if key:
            out.append({"node": key[0], "interface": key[1], "admin_up": row.get("Admin_Up"), "active": row.get("Active"),
                        "switchport_mode": row.get("Switchport_Mode"),
                        "allowed_vlans": None if row.get("Allowed_VLANs") is None else str(row.get("Allowed_VLANs")),
                        "access_vlan": as_int(row.get("Access_VLAN")),
                        "encapsulation_vlan": as_int(row.get("Encapsulation_VLAN")),
                        "primary_address": None if row.get("Primary_Address") is None else str(row.get("Primary_Address"))})
    return out


class NetworkFacts:
    def __init__(self, interface_rows: list[dict], layer3_rows: list[dict], route_rows: list[dict],
                 cabling_edges: list[dict], assets: list[dict]) -> None:
        self.interfaces: dict[tuple[str, str], dict] = {}
        for row in interface_rows:
            key = _split(row.get("Interface"))
            if key:
                self.interfaces[key] = row
        self.cable: dict[tuple[str, str], tuple[str, str]] = {}
        for edge in cabling_edges:
            a = (str(edge["node1"]["hostname"]).lower(), str(edge["node1"]["interfaceName"]))
            b = (str(edge["node2"]["hostname"]).lower(), str(edge["node2"]["interfaceName"]))
            self.cable[a], self.cable[b] = b, a
        self.links = []
        for row in layer3_rows:
            local, remote = _split(row.get("Interface")), _split(row.get("Remote_Interface"))
            if local and remote:
                self.links.append({"node": local[0], "interface": local[1], "remote_node": remote[0],
                                   "remote_interface": remote[1], "remote_ips": list(row.get("Remote_IPs") or [])})
        self.routes = route_rows
        self.endpoints = {str(a["ip"]): a for a in assets if a.get("ip")}
        # hosts (assets with an address): their interfaces are never gateways, so they are not route owners
        self.endpoint_nodes = {str(a["batfish_node"]).lower() for a in assets if a.get("ip")}

    def row(self, node: str, iface: str) -> dict | None:
        return self.interfaces.get((node.lower(), iface))

    def endpoint_ports(self, ip: str) -> list[tuple[str, str]]:
        """The endpoint's own interfaces and the switch ports they are cabled to."""
        asset = self.endpoints.get(ip)
        if asset is None:
            return []
        node = str(asset["batfish_node"]).lower()
        ports = [(node, iface) for iface in asset.get("interfaces", [])]
        return ports + [self.cable[p] for p in ports if p in self.cable]

    def has_specific_route(self, node: str, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        for row in self.routes:
            if str(row.get("Node", "")).lower() != node.lower():
                continue
            try:
                network = ipaddress.ip_network(str(row.get("Network")), strict=False)
            except ValueError:
                continue
            if network.prefixlen > 0 and address in network:
                return True
        return False

    def networks_owned(self, node: str, ip: str) -> list[str]:
        address = ipaddress.ip_address(ip)
        found = []
        for (n, _iface), row in self.interfaces.items():
            if n != node.lower():
                continue
            prefixes = row.get("All_Prefixes") or ([row["Primary_Address"]] if row.get("Primary_Address") else [])
            for prefix in prefixes:
                try:
                    network = ipaddress.ip_interface(str(prefix)).network
                except ValueError:
                    continue
                if network.prefixlen > 0 and address in network and str(network) not in found:
                    found.append(str(network))
        return found

    def neighbours(self, node: str) -> list[dict]:
        return [link for link in self.links if link["node"] == node.lower()]

    def _prefixes(self, row: dict) -> list:
        prefixes = row.get("All_Prefixes") or ([row["Primary_Address"]] if row.get("Primary_Address") else [])
        out = []
        for prefix in prefixes:
            try:
                out.append(ipaddress.ip_interface(str(prefix)))
            except ValueError:
                continue
        return out

    def interface_with_address(self, ip: str) -> dict | None:
        """The analysed interface whose own address is exactly `ip` (shut interfaces included), or None."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        found = []
        for (node, iface), row in self.interfaces.items():
            if any(p.ip == address for p in self._prefixes(row)):
                found.append({"node": node, "interface": iface, "admin_up": row.get("Admin_Up"),
                              "active": row.get("Active"), "address": ip})
        found.sort(key=lambda f: (f["node"], f["interface"]))
        return found[0] if found else None

    def network_owners(self, ip: str, exclude_node: str | None = None) -> list[dict]:
        """Gateway candidates for `ip`: interfaces of NETWORK DEVICES (never of hosts) configured in a network that
        contains it, other than exclude_node's; most specific first, shut interfaces included so a down gateway is
        still found. A host's own interface shares the subnet but says nothing about routing."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return []
        found = []
        for (node, iface), row in self.interfaces.items():
            if (exclude_node and node == exclude_node.lower()) or node in self.endpoint_nodes:
                continue
            for p in self._prefixes(row):
                if p.network.prefixlen > 0 and address in p.network:
                    found.append({"node": node, "interface": iface, "network": str(p.network),
                                  "admin_up": row.get("Admin_Up"), "active": row.get("Active"), "address": str(p.ip)})
        found.sort(key=lambda f: (-ipaddress.ip_network(f["network"]).prefixlen, f["node"], f["interface"]))
        return found

    def link_to(self, node: str, other: str) -> dict | None:
        """The layer-3 link from node to other, if the analysis derived one."""
        return next((l for l in self.neighbours(node) if l["remote_node"] == other.lower()), None)
