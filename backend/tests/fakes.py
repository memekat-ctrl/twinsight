"""Small helpers for building Batfish-shaped traces in tests."""


def step(action, input_interface=None, output_interface=None, filter=None, filter_type=None, routes=(), next_hop=None):
    return {"action": action, "input_interface": input_interface, "output_interface": output_interface,
            "filter": filter, "filter_type": filter_type, "routes": list(routes), "next_hop": next_hop}


def firewall_trace(disposition, node="i-fw", in_if="vlan30", out_if="vlan40", action="DENIED", routes=()):
    """src -> firewall (filter decision on the way out) [-> destination if accepted]."""
    hops = [{"node": "src", "steps": [step("ORIGINATED"), step("TRANSMITTED", output_interface="Gi0/0")]},
            {"node": node, "steps": [step("RECEIVED", input_interface=in_if),
                                     step("FORWARDED", output_interface=out_if, routes=routes),
                                     step(action, filter=f"interface~{out_if}~OUTGOING_FILTER",
                                          filter_type="EGRESS_FILTER")]}]
    if disposition == "ACCEPTED":
        hops.append({"node": "dst", "steps": [step("RECEIVED", input_interface="Gi0/0"), step("ACCEPTED")]})
    return {"disposition": disposition, "hops": hops, "text": f"{disposition} via {node}"}


class ScriptedBatfish:
    """Answers reachability from a rule function and testFilters from a policy table."""

    def __init__(self, rule, policies=None):
        self.rule = rule
        self.policies = policies or {}
        self.filter_calls = []

    def reachability(self, src, dst, start, protocol, port):
        return self.rule(src, dst, start, protocol, port)

    def test_filters(self, node, filters, start, src, dst, protocol, port):
        self.filter_calls.append((node, filters, start))
        entry = self.policies.get((node, src, dst))
        if entry is None:
            return [{"Action": "DENY", "Trace": "No policy matched (implicit deny)"}]
        action, policy_id, name = entry
        return [{"Action": action, "Trace": f"Matched policy named {name}: {policy_id}"}]
