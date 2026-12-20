"""Plain-language wording for anything a normal user reads that the server itself writes: failure reasons and the
candidate report. The engine's name and raw outcome codes never appear there; the stored evidence, the run history
and the configuration downloads keep their exact values. Generic: no package, device or scenario names."""
from __future__ import annotations

import re

# What an outcome code means, in plain words (a noun phrase that reads after "was" or in parentheses).
OUTCOME_TEXT = {
    "ACCEPTED": "delivered",
    "DELIVERED_TO_SUBNET": "delivered to the destination subnet",
    "EXITS_NETWORK": "left the analysed network",
    "DENIED_IN": "blocked by a firewall policy",
    "DENIED_OUT": "blocked by a firewall policy",
    "NO_ROUTE": "not delivered: no route to the destination",
    "NULL_ROUTED": "dropped by a discard route",
    "NEIGHBOR_UNREACHABLE": "not delivered: the next device could not be reached",
    "INSUFFICIENT_INFO": "not decided: not enough information",
    "LOOP": "caught in a routing loop",
}
UNRECOGNISED = "Outcome not recognised"
ENGINE = re.compile(r"\bBatfish(?:'s)?\b")
VERDICT_TEXT = {
    "fix_works": "Fix works for the tested requirements",
    "fix_needs_review": "Review required — new configuration concerns or projected results",
    "fix_has_side_effects": "Fix works, but with side effects",
    "fix_incomplete": "Fix incomplete",
}
CHANGE_TEXT = {
    "fixed": "Fixed (was failing)", "now_passing_was_unknown": "Now passing (was unknown)", "still_failing": "Still failing",
    "newly_failing": "Newly failing (was passing)", "now_failing_was_unknown": "Now failing (was unknown)",
    "newly_unknown": "Newly unknown (was passing)", "now_unknown_was_failing": "Now unknown (was failing)", "unchanged": "Unchanged",
}
TARGET_TEXT = {"pass": "met", "projected": "projected pass, pending fresh evidence", "fail": "not met", "unknown": "unknown", "none": "none"}


def plain_outcome(code: str | None) -> str:
    """One code -> plain words; an unknown code gets the neutral label (its value stays in the stored evidence)."""
    return OUTCOME_TEXT.get(str(code or "").upper(), UNRECOGNISED)


def plain_text(text: str) -> str:
    """Rewords a server-written sentence for a user: the engine name becomes 'the traffic analysis'; the templates the
    analysis writes are rebuilt as whole sentences; a remaining known code becomes its phrase. Unknown words stay."""
    if not text:
        return text
    out = re.sub(r"\bBatfish(?:Query)?Error\b", "Analysis engine problem", text)
    out = ENGINE.sub(lambda m: "the traffic analysis'" if m.group(0).endswith("'s") else "the traffic analysis", out)
    out = re.sub(r"\bfails with ([A-Z][A-Z_]{3,}) at ([^.;:]+?)([.;]|$)",
                 lambda m: (f"fails at {m.group(2).strip()}: {re.sub(r'^not (delivered|decided): ', '', OUTCOME_TEXT[m.group(1)])}{m.group(3)}"
                            if m.group(1) in OUTCOME_TEXT else m.group(0)), out)
    out = re.sub(r"\((?:[A-Z][A-Z_]{3,})(?:,\s*[A-Z][A-Z_]{3,})*\)",
                 lambda m: ("(" + "; ".join(dict.fromkeys(OUTCOME_TEXT[c] for c in re.split(r",\s*", m.group(0)[1:-1]))) + ")")
                 if all(c in OUTCOME_TEXT for c in re.split(r",\s*", m.group(0)[1:-1])) else m.group(0), out)
    out = re.sub(r"\b(" + "|".join(OUTCOME_TEXT) + r")\b", lambda m: OUTCOME_TEXT[m.group(1)], out)
    return re.sub(r"(^|[.!?]\s+)the traffic analysis", lambda m: m.group(1) + "The traffic analysis", out)


def failure_text(exc: BaseException) -> str:
    """A run's failure reason for the analyst: what went wrong, without the engine's class or product name."""
    name = type(exc).__name__
    kind = "Analysis engine problem" if "Batfish" in name else name
    return plain_text(f"{kind}: {str(exc)[:500]}")


def plain_change(change: dict) -> str:
    """A candidate change in plain words (mirrors the page's wording); a missing field is left out, never invented."""
    c = change or {}
    dev = c.get("device") or c.get("asset_id") or "the device"
    policy = f"policy {c['policy_id']}" if c.get("policy_id") is not None else "the policy"
    kind = c.get("type")
    if kind == "firewall_policy":
        op = c.get("operation")
        if op == "set_action":
            return f"Set the action of {policy} on {dev} to {c.get('action', 'the given action')}"
        if op == "set_source":
            return f"Set the source of {policy} on {dev} to {', '.join(c.get('srcaddr') or []) or 'the given address objects'}"
        if op == "delete_policy":
            return f"Delete {policy} on {dev}"
        if op == "move_policy":
            if c.get("before") is not None:
                return f"Move {policy} above policy {c['before']} on {dev}"
            if c.get("after") is not None:
                return f"Move {policy} below policy {c['after']} on {dev}"
            return f"Move {policy} on {dev}"
        return f"Change {policy} on {dev}"
    if kind in ("ios_acl", "asa_acl"):
        word = "router access-list" if kind == "ios_acl" else "access-list"
        where = f" entry {c['entry_index']}" if c.get("entry_index") is not None else ""
        if c.get("operation") == "delete_entry":
            return f"Remove {word} {c.get('acl', '?')}{where} on {dev}" + (f" ({c['entry_text']})" if c.get("entry_text") else "")
        if c.get("operation") == "move_entry":
            return (f"Move {word} {c.get('acl', '?')}{where} above entry {c.get('target_index', '?')} on {dev}"
                    + (f" ({c['entry_text']})" if c.get("entry_text") else "")
                    + " — the moved entry keeps its text, so the new order applies to every flow it matches, not only the tested one")
        if c.get("operation") == "set_action":
            before = c.get("entry_text") or ""
            after = (f"{c.get('action')} " + before.split(" ", 1)[1]) if before and before.split(" ", 1)[0] in ("permit", "deny") and len(before.split(" ", 1)) > 1 else c.get("action", "?")
            return (f"Change {word} {c.get('acl', '?')}{where} on {dev} to {c.get('action', '?')}"
                    + (f": '{before}' becomes '{after}'" if before else "") + " — every other field of the entry is kept")
        e = c.get("entry") or {}
        text = (f"{e.get('action', 'permit')} {e.get('protocol', 'ip')} {e.get('source', '?')} {e.get('destination', '?')}"
                + (f" eq {e['port']}" if e.get("port") else "")) if e else "an entry"
        pos = "at the end of" if c.get("position") == "end" else f"{c.get('position', 'before')}{where} of"
        return f"Insert \"{text}\" {pos} {word} {c.get('acl', '?')} on {dev}"
    if kind == "static_route":
        return f"Add a static route to {c.get('network', 'the network')} via {c.get('gateway', 'the next hop')} on {dev}"
    if kind == "trunk_vlan":
        return f"Allow VLAN {c.get('vlan', '?')} on trunk {c.get('interface', '?')} of {dev}"
    if kind == "no_shutdown":
        return f"Re-enable interface {c.get('interface', '?')} on {dev} (no shutdown)"
    if kind == "assume_interface":
        return (f"Assume interface {c.get('interface', '?')} on {dev} is restored (admin up, oper up; projected, "
                "not an observation)")
    if kind == "assume_service":
        return f"Assume the {c.get('service', '')} service on {dev} is restarted (projected, not an observation)"
    return "Configuration change"
