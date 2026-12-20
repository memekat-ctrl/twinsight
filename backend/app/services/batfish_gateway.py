"""The only place that talks to Batfish.

Everything else receives plain lists of dicts, so the rules can be tested without a
running Batfish. Calls mirror the tested scripts (run_live_checks.py, run_s2_check.py).
"""
import math
from importlib import metadata
from pathlib import Path
from typing import Any, Protocol


class BatfishError(RuntimeError):
    pass


class BatfishQueryError(BatfishError):
    """Batfish answered, but not with a result table (for example "No matching source
    locations"). The question, its parameters and Batfish's own message are kept."""

    def __init__(self, question: str, message: str, parameters: dict | None = None) -> None:
        super().__init__(f"{question}: the analysis engine did not return a result table: {message}")
        self.question, self.message, self.parameters = question, message, parameters or {}


def answer_message(answer: Any) -> str:
    """Batfish's own explanation from a non-table answer."""
    try:
        elements = answer["answerElements"]
        texts = [str(e.get("answer")) for e in elements if isinstance(e, dict) and e.get("answer")]
        if texts:
            return "; ".join(texts)[:500]
    except (KeyError, TypeError, IndexError):
        pass
    return str(answer)[:500]


class BatfishGateway(Protocol):
    def load_snapshot(self, network: str, snapshot: str, network_dir: Path) -> None: ...
    def use_snapshot(self, network: str, snapshot: str) -> None: ...
    def question(self, name: str, **kwargs: Any) -> list[dict[str, Any]]: ...
    def versions(self) -> dict[str, str]: ...
    def reachability(self, src: str, dst: str, start: str, protocol: str, port: int | None) -> list[dict]: ...
    def test_filters(self, node: str, filters: str, start: str, src: str, dst: str,
                     protocol: str, port: int | None) -> list[dict]: ...
    def test_filter_packet(self, node: str, filter_name: str, start: str, packet: dict) -> list[dict]: ...


def json_safe(value: Any) -> Any:
    """Batfish tables contain NaN and rich objects; make them storable as JSON."""
    if isinstance(value, float) and math.isnan(value):
        return None
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _attr(obj: Any, name: str) -> str | None:
    value = getattr(obj, name, None)
    return None if value is None else str(value)


# Every field of the engine's Flow, in case the installed pybatfish object cannot list its own fields. A filter can
# match on any of them (addresses, ports, protocol, TCP flags, ICMP type/code, DSCP/ECN, length, fragment offset).
PACKET_FIELDS = ("ingressNode", "ingressInterface", "ingressVrf", "srcIp", "dstIp", "ipProtocol", "srcPort", "dstPort",
                 "icmpVar", "icmpCode", "dscp", "ecn", "fragmentOffset", "packetLength",
                 "tcpFlagsAck", "tcpFlagsCwr", "tcpFlagsEce", "tcpFlagsFin", "tcpFlagsPsh", "tcpFlagsRst",
                 "tcpFlagsSyn", "tcpFlagsUrg")
TCP_FLAGS = (("ack", "tcpFlagsAck"), ("cwr", "tcpFlagsCwr"), ("ece", "tcpFlagsEce"), ("fin", "tcpFlagsFin"),
             ("psh", "tcpFlagsPsh"), ("rst", "tcpFlagsRst"), ("syn", "tcpFlagsSyn"), ("urg", "tcpFlagsUrg"))


def packet_to_dict(flow: Any) -> dict[str, Any] | None:
    """The packet exactly as the engine recorded it at a step: every Flow field, JSON-safe. None when absent."""
    if flow is None:
        return None
    try:
        import attr
        names = [a.name for a in attr.fields(type(flow))] if attr.has(type(flow)) else list(PACKET_FIELDS)
    except ImportError:  # pragma: no cover
        names = list(PACKET_FIELDS)
    packet = {name: json_safe(getattr(flow, name, None)) for name in names}
    return packet if packet.get("srcIp") and packet.get("dstIp") else None


def _type_name(value: Any) -> str | None:
    if value is None:
        return None
    return type(value).__name__ if hasattr(value, "__attrs_attrs__") else str(value)


def _step_extras(detail: Any) -> dict[str, Any]:
    """Evidence kept since evidence-preservation 1, added BESIDE the original step keys (never replacing them):
    the step's type, the packet at a filter, a translation and its changed fields, a session step, and the packet
    leaving an interface after translation. Absent on runs stored before this change: absent means "not recorded",
    never "no translation" or "no session"."""
    kind = type(detail).__name__ if detail is not None else None
    extras: dict[str, Any] = {"step_type": kind, "packet": None, "transformation": None, "session": None,
                              "transformed_packet": None}
    if kind == "FilterStepDetail":
        extras["packet"] = packet_to_dict(getattr(detail, "flow", None))
    elif kind == "TransformationStepDetail":
        extras["transformation"] = {
            "type": _attr(detail, "transformationType"),
            "diffs": [{"field": _attr(d, "fieldName"), "old": _attr(d, "oldValue"), "new": _attr(d, "newValue")}
                      for d in (getattr(detail, "flowDiffs", None) or [])]}
    elif kind in ("SetupSessionStepDetail", "MatchSessionStepDetail"):
        extras["session"] = {"kind": "setup" if kind.startswith("Setup") else "match",
                             "scope": _type_name(getattr(detail, "sessionScope", None)),
                             "action": _type_name(getattr(detail, "sessionAction", None))}
    elif kind == "ExitOutputIfaceStepDetail":
        extras["transformed_packet"] = packet_to_dict(getattr(detail, "transformedFlow", None))
    return extras


# FLOW: Where an engine answer becomes TwinSight data. Each trace is copied into plain dictionaries and stored
# with the run, so the diagnosis and the AI facts are built from saved evidence that can be shown and audited.
def trace_to_dict(trace: Any) -> dict[str, Any]:
    """Turn a pybatfish Trace into plain data, keeping what diagnosis needs: for every
    hop, the node and each step's action, interfaces, filter, routes and resolved next hop;
    plus (additive) the step type, the packet at each filter, translations, sessions and translated packets."""
    hops = []
    for hop in getattr(trace, "hops", None) or []:
        steps = []
        for step in getattr(hop, "steps", None) or []:
            detail = getattr(step, "detail", None)
            steps.append({
                "action": str(getattr(step, "action", "")),
                "input_interface": _attr(detail, "inputInterface"),
                "output_interface": _attr(detail, "outputInterface"),
                "filter": _attr(detail, "filter"),
                "filter_type": _attr(detail, "filterType"),
                "routes": [str(r) for r in (getattr(detail, "routes", None) or [])],
                "next_hop": _attr(detail, "resolvedNexthopIp"),   # exit/ARP steps: the IP the device tried to reach
                **_step_extras(detail),
            })
        hops.append({"node": str(getattr(hop, "node", "")), "steps": steps})
    return {"disposition": str(getattr(trace, "disposition", "")), "hops": hops, "text": str(trace)}


class PacketIncomplete(ValueError):
    """The recorded packet lacks a field the filter decision depends on; the lookup must not guess it."""


def packet_headers(packet: dict[str, Any]):
    """HeaderConstraints pinned to one recorded packet, so a filter sees exactly what it saw in the trace."""
    from pybatfish.datamodel import HeaderConstraints

    missing = [k for k in ("srcIp", "dstIp", "ipProtocol") if packet.get(k) in (None, "")]
    if missing:
        raise PacketIncomplete(f"the recorded packet has no {', '.join(missing)}")
    protocol = str(packet["ipProtocol"]).upper()
    fields: dict[str, Any] = {"srcIps": str(packet["srcIp"]), "dstIps": str(packet["dstIp"]), "ipProtocols": [protocol]}
    if protocol in ("TCP", "UDP"):
        if packet.get("srcPort") is None or packet.get("dstPort") is None:
            raise PacketIncomplete(f"the recorded {protocol} packet has no source or destination port")
        fields["srcPorts"], fields["dstPorts"] = str(int(packet["srcPort"])), str(int(packet["dstPort"]))
    if protocol == "TCP":
        if any(packet.get(field) is None for _, field in TCP_FLAGS):
            raise PacketIncomplete("the recorded TCP packet does not state every TCP flag")
        from pybatfish.datamodel.flow import MatchTcpFlags, TcpFlags
        flags = TcpFlags(**{name: bool(int(packet[field])) for name, field in TCP_FLAGS})
        fields["tcpFlags"] = [MatchTcpFlags(flags, *([True] * len(TCP_FLAGS)))]   # every flag must match exactly
    if protocol == "ICMP":
        if packet.get("icmpVar") is None or packet.get("icmpCode") is None:
            raise PacketIncomplete("the recorded ICMP packet has no type or code")
        fields["icmpTypes"], fields["icmpCodes"] = [int(packet["icmpVar"])], [int(packet["icmpCode"])]
    for key, field in (("dscps", "dscp"), ("ecns", "ecn")):
        if packet.get(field) is not None:
            fields[key] = [int(packet[field])]
    for key, field in (("packetLengths", "packetLength"), ("fragmentOffsets", "fragmentOffset")):
        if packet.get(field) is not None:
            fields[key] = str(int(packet[field]))
    return HeaderConstraints(**fields)


def quoted_filter(name: str) -> str:
    """A filter specifier naming exactly one filter. Names containing a double quote cannot be quoted safely."""
    if '"' in name:
        raise PacketIncomplete(f"the filter name {name!r} cannot be named exactly in a filter specifier")
    return f'"{name}"'


def _headers(src: str, dst: str, protocol: str, port: int | None):
    from pybatfish.datamodel import HeaderConstraints

    fields: dict[str, Any] = {"srcIps": src, "dstIps": dst, "ipProtocols": [protocol]}
    if port is not None:
        fields["dstPorts"] = str(port)
    return HeaderConstraints(**fields)


class PybatfishGateway:
    def __init__(self, host: str) -> None:
        from pybatfish.client.session import Session  # imported here so tests need no Batfish

        self._bf = Session(host=host)

    def load_snapshot(self, network: str, snapshot: str, network_dir: Path) -> None:
        self._bf.set_network(network)
        # overwrite=False: a run never replaces an existing snapshot.
        self._bf.init_snapshot(str(network_dir), name=snapshot, overwrite=False)
        self._bf.set_snapshot(snapshot)

    def use_snapshot(self, network: str, snapshot: str) -> None:
        """Point at a snapshot an earlier run already loaded (Batfish may have lost it after a restart)."""
        self._bf.set_network(network)
        self._bf.set_snapshot(snapshot)

    def question(self, name: str, **kwargs: Any) -> list[dict[str, Any]]:
        # FLOW: The one place every tabular engine question passes through (interfaces, routes, links, parse status,
        # filter tests). An answer that carries no result table is raised as an error, never read as "no rows".
        answer = getattr(self._bf.q, name)(**kwargs).answer()
        if not hasattr(answer, "frame"):
            raise BatfishQueryError(name, answer_message(answer), {k: str(v) for k, v in kwargs.items()})
        return json_safe(answer.frame().to_dict(orient="records"))

    def reachability(self, src: str, dst: str, start: str, protocol: str, port: int | None) -> list[dict]:
        from pybatfish.datamodel import PathConstraints

        # FLOW: The traffic question behind every access requirement: starting at this host, where does this packet end
        # up? Successful and failed paths are both requested, so a requirement is judged on every outcome the engine finds.
        answer = self._bf.q.reachability(pathConstraints=PathConstraints(startLocation=start),
                                         headers=_headers(src, dst, protocol, port),
                                         actions="success,failure").answer()
        if not hasattr(answer, "frame"):
            raise BatfishQueryError("reachability", answer_message(answer),
                                    {"src": src, "dst": dst, "start": start, "protocol": protocol, "port": port})
        return [trace_to_dict(t) for _, row in answer.frame().iterrows() for t in row["Traces"]]

    def test_filters(self, node: str, filters: str, start: str, src: str, dst: str,
                     protocol: str, port: int | None) -> list[dict]:
        return self.question("testFilters", nodes=node, filters=filters, startLocation=start,
                             headers=_headers(src, dst, protocol, port))

    def test_filter_packet(self, node: str, filter_name: str, start: str, packet: dict) -> list[dict]:
        """testFilters on exactly one named filter with one pinned packet (the packet recorded at that filter)."""
        return self.question("testFilters", nodes=node, filters=quoted_filter(filter_name), startLocation=start,
                             headers=packet_headers(packet))

    def versions(self) -> dict[str, str]:
        found = {"pybatfish": metadata.version("pybatfish")}
        try:
            found.update({k: str(v) for k, v in self._bf.get_component_versions().items()})
        except Exception:  # version reporting must never break an analysis
            pass
        return found
