"""Real-engine checks for the prepared forwarding-analysis copy. They run only where Batfish is up (laptop); elsewhere
they are skipped, never faked. Each test uses its own engine network (unique name, overwrite=False) and never touches the
app's database or data folder.

1. Probes per syntax family: what the engine REJECTS (warning), IGNORES (silent) and MODELS, compared with the lists in
   services/preparation.py, which were read from the public FortiOS grammar.
2. Raw enriched r2 blocks the unchanged gate at the recorded lines; the prepared copy passes it.
3. Equivalence: original S9 (raw) versus enriched r2 (prepared) — interfaces, addresses, VLANs, states, routes, bound
   cables and all 17 access-requirement outcomes. Matching establishes the tested scope only (these two packages, this
   engine build), not universal FortiOS support.
"""
import json
import socket
import uuid
from pathlib import Path

import pytest

from app.services import cabling, parse_gate, preparation
from app.services.batfish_gateway import PybatfishGateway
from app.services.management import device_addresses
from app.services.package_check import check_package
from app.services.requirements_check import build_scope_hosts, check_requirement

FIXTURES = Path(__file__).parent / "fixtures"
ORIGINAL = FIXTURES / "s9_original"
ENRICHED = FIXTURES / "s9_enriched_r2"


def batfish_up() -> bool:
    try:
        with socket.create_connection(("localhost", 9996), timeout=1):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not batfish_up(), reason="needs a running Batfish on localhost:9996")
NET = lambda: f"twinsight_prep_{uuid.uuid4().hex[:10]}"   # noqa: E731


def load(network_dir: Path, snapshot: str = "s") -> PybatfishGateway:
    g = PybatfishGateway("localhost")
    g.load_snapshot(NET(), snapshot, network_dir)
    return g


def warnings_of(g: PybatfishGateway) -> list[tuple[int, str]]:
    return sorted((int(r["Line"]), str(r["Text"]).strip()) for r in g.question("parseWarning"))


def tiny_network(tmp_path: Path, name: str, body: str) -> Path:
    net = tmp_path / name / "network"
    (net / "configs").mkdir(parents=True)
    text = ('config system global\n    set hostname "PROBE-FW"\nend\n'
                                           'config system interface\n    edit "port1"\n        set vdom "root"\n        set ip 10.1.1.1 255.255.255.0\n        set type physical\n    next\nend\n' + body)
    if body.startswith("config system global\n"):
        text = text.replace(body, "").replace('    set hostname "PROBE-FW"\n', '    set hostname "PROBE-FW"\n' + body.removeprefix("config system global\n").removesuffix("end\n"))
    (net / "configs" / "fw.cfg").write_text(text)
    (net / "batfish").mkdir()
    (net / "batfish" / "layer1_topology.json").write_text('{"edges": []}')
    return net


# ---------------------------------------------------------------- 1. probes per family
FAMILIES = {
    # name: (body, expected engine behaviour)
    "prepared_global": ("config system global\n    set admintimeout 5\n    set admin-lockout-threshold 3\n    set admin-lockout-duration 900\n    set strong-crypto enable\nend\n", "rejected"),
    "prepared_allowaccess": ("config system interface\n    edit \"port2\"\n        set vdom \"root\"\n        set type physical\n        set allowaccess https ssh\n    next\nend\n", "rejected"),
    "prepared_auto_install": ("config system auto-install\n    set auto-install-config disable\n    set auto-install-image disable\nend\n", "rejected"),
    "append_allowaccess": ("config system interface\n    edit \"port3\"\n        set vdom \"root\"\n        set allowaccess https\n        append allowaccess ssh\n    next\nend\n", "rejected"),
    "ignored_admin": ("config system admin\n    edit \"admin\"\n        set trusthost1 10.0.0.0 255.0.0.0\n    next\nend\n", "ignored"),
    "ignored_accprofile": ("config system accprofile\n    edit \"ro\"\n        set scope vdom\n    next\nend\n", "ignored"),
    "ignored_address6": ("config firewall address6\n    edit \"v6\"\n        set ip6 ::/0\n    next\nend\n", "ignored"),
    "modelled_zone_alias": ("config system zone\n    edit \"inside\"\n        set interface \"port1\"\n    next\nend\n", "modelled"),
    "unknown_ntp": ("config system ntp\n    set ntpsync enable\nend\n", "rejected"),
    # preparation version 2: the password policy (any documented value, here stronger than the benchmark)
    "prepared_password_policy": ("config system password-policy\n    set status enable\n    set apply-to admin-password ipsec-preshared-key\n"
                                 "    set minimum-length 12\n    set min-lower-case-letter 1\n    set min-upper-case-letter 1\n"
                                 "    set min-non-alphanumeric 1\n    set min-number 1\n    set change-4-characters enable\n"
                                 "    set expire-status enable\n    set expire-day 60\n    set reuse-password disable\nend\n", "rejected"),
    "password_policy_unknown_key": ("config system password-policy\n    set status enable\n    set min-change-characters 4\nend\n", "rejected"),
    "blank_lines": ("\n\n\n", "modelled"),
    # preparation version 3 (physical-lab exports): interface metadata, policy flags, the full auto-install block
    "prepared_interface_metadata": ("config system interface\n    edit \"port4\"\n        set vdom \"root\"\n        set mode static\n"
                                    "        set ip 10.4.4.1 255.255.255.0\n        set type physical\n        set role wan\n        set snmp-index 4\n    next\nend\n", "rejected"),
    # review of 30 Nov: dynamic addressing is never prepared; a referenced hardware switch is never excluded — both stay rejected
    "kept_mode_dhcp": ("config system interface\n    edit \"port5\"\n        set vdom \"root\"\n        set mode dhcp\n"
                       "        set type physical\n    next\nend\n", "rejected"),
    "kept_hard_switch_referenced": ("config system interface\n    edit \"internal\"\n        set vdom \"root\"\n        set type hard-switch\n"
                                    "        set stp enable\n    next\nend\nconfig system zone\n    edit \"inside\"\n        set interface \"internal\" \"port1\"\n    next\nend\n", "rejected"),
    "prepared_policy_flags": ("config firewall address\n    edit \"A\"\n        set subnet 10.1.1.10 255.255.255.255\n    next\nend\n"
                              "config firewall service custom\n    edit \"ALL\"\n        set protocol IP\n    next\nend\n"
                              "config firewall policy\n    edit 1\n        set srcintf \"port1\"\n        set dstintf \"port1\"\n"
                              "        set srcaddr \"A\"\n        set dstaddr \"A\"\n        set action accept\n        set service \"ALL\"\n"
                              "        set fsso disable\n        set logtraffic disable\n    next\nend\n", "rejected"),
    "prepared_auto_install_full": ("config system auto-install\n    set auto-install-config disable\n    set auto-install-image disable\n"
                                   "    set default-config-file \"fgt_system.conf\"\n    set default-image-file \"image.out\"\nend\n", "rejected"),
    "prepared_hard_switch_entry": ("config system interface\n    edit \"internal\"\n        set vdom \"root\"\n        set allowaccess ping https ssh\n"
                                   "        set type hard-switch\n        set stp enable\n        set role lan\n        set snmp-index 6\n    next\nend\n", "rejected"),
    "modelled_tunnel_alias_and_addressless": ("config system interface\n    edit \"ssl.root\"\n        set vdom \"root\"\n        set type tunnel\n"
                                              "        set alias \"SSL VPN interface\"\n        set snmp-index 5\n    next\n    edit \"modem\"\n"
                                              "        set vdom \"root\"\n        set type physical\n        set snmp-index 4\n    next\nend\n", "modelled"),
}


@pytest.mark.parametrize("family", list(FAMILIES))
def test_probe_family_behaviour_matches_the_catalogue_lists(tmp_path, family):
    body, expected = FAMILIES[family]
    net = tiny_network(tmp_path, family, body)
    g = load(net)
    found = warnings_of(g)
    family_warnings = found  # global settings are inserted into the one existing global section
    report = {"family": family, "expected": expected, "engine": g.versions(), "warnings": family_warnings}
    print(json.dumps(report))
    if expected == "rejected":
        assert family_warnings, "expected the engine to reject this family with warnings"
        if family == "password_policy_unknown_key" or family.startswith("kept_"):   # never prepared, still reaches the gate
            prepared, excluded, _, _ = preparation.prepare_text((net / "configs" / "fw.cfg").read_text())
            assert excluded == [] and warnings_of(load(net, "s-kept")) == family_warnings
        if family.startswith("prepared_"):
            # the tiny network's topology has no edges: the cabling is known and empty (what prepare_network would pass)
            prepared, excluded, _, reason = preparation.prepare_text((net / "configs" / "fw.cfg").read_text(), frozenset())
            assert excluded and reason is None
            (net / "configs" / "fw.cfg").write_text(prepared)
            g2 = load(net)
            assert warnings_of(g2) == [], "the prepared copy must carry no warning"
            issues = [r for r in g2.question("initIssues") if not parse_gate.is_known_warning(r.get("Line_Text"), r.get("Details"))]
            assert issues == [], f"the prepared copy must raise no init issue either: {issues}"
            if family == "prepared_hard_switch_entry":
                names = {str(r["Interface"]) for r in g2.question("interfaceProperties", excludeShutInterfaces=False)}
                assert "probe-fw[internal]" not in names and "probe-fw[port1]" in names
    else:
        assert family_warnings == [], "expected the engine to ignore or model this family silently"
        if family.startswith("ignored_"):
            section = body.split("\n", 1)[0].removeprefix("config ")
            assert section in preparation.ENGINE_IGNORED_SECTIONS


# ---------------------------------------------------------------- 2. the unchanged gate on raw and prepared r2
def test_raw_enriched_blocks_at_the_recorded_lines_and_prepared_passes(tmp_path):
    summary = check_package(ENRICHED)["summary"]
    raw = load(ENRICHED / "network")
    gate_raw = parse_gate.evaluate({q: raw.question(q) for q in parse_gate.PARSE_QUESTIONS}, summary["configs"], summary["cables"])
    assert gate_raw["gate"] == "blocked"
    lines = {(str(r["Filename"]).replace("\\", "/").split("/")[-1], int(r["Line"])) for r in raw.question("parseWarning")}
    assert {("i-fw.cfg", 3), ("i-fw.cfg", 4), ("i-fw.cfg", 5), ("i-fw.cfg", 6), ("i-fw.cfg", 12), ("p-fw.cfg", 17)} <= lines
    assert any("Compliance page" in p["message"] for p in gate_raw["problems"])
    target = tmp_path / "staging" / "run_x" / "prepared" / "network"
    record = preparation.prepare_network(ENRICHED / "network", target)
    assert record["applied"] and record["excluded_lines"] == 12   # 6 entries per firewall (4 global settings, 1 allowaccess, 1 auto-install block)
    prepared = load(target)
    gate_prep = parse_gate.evaluate({q: prepared.question(q) for q in parse_gate.PARSE_QUESTIONS}, summary["configs"], summary["cables"])
    assert gate_prep["gate"] == "passed", gate_prep["problems"]
    assert gate_prep["known_warnings"] == 12               # the twelve `set schedule "always"` lines, as in the original


# ---------------------------------------------------------------- 3. equivalence original vs enriched-prepared
INTERFACE_COLUMNS = ("Interface", "Primary_Address", "All_Prefixes", "Active", "Admin_Up", "Encapsulation_VLAN", "Access_VLAN",
                     "Allowed_VLANs", "Switchport_Mode", "VRF")
ROUTE_COLUMNS = ("Node", "VRF", "Network", "Next_Hop_IP", "Next_Hop_Interface", "Protocol")


def _rows(rows, columns):
    return sorted(tuple(json.dumps(r.get(c), sort_keys=True, default=str) for c in columns) for r in rows)


def _requirements(g: PybatfishGateway, package: Path) -> dict:
    assets = json.loads((package / "assets.json").read_text())["assets"]
    reqs = json.loads((package / "requirements.json").read_text())
    rows = g.question("interfaceProperties", excludeShutInterfaces=False)
    hosts = build_scope_hosts(reqs["scopes"], assets, rows)
    out = {}
    for q in reqs["access"]:
        r = check_requirement(g, q, hosts, device_addresses(rows, assets))
        out[q["id"]] = (r["status"], r["coverage"], [(f["src"], f["dst"], f["protocol"], f["port"], f["dispositions"]) for f in r["flows"]])
    return out


def test_original_and_enriched_prepared_are_equivalent_for_the_forwarding_model(tmp_path):
    target = tmp_path / "staging" / "run_y" / "prepared" / "network"
    assert preparation.prepare_network(ENRICHED / "network", target)["applied"]
    g_orig, g_prep = load(ORIGINAL / "network"), load(target)
    # interfaces, addresses, VLANs, states
    rows_orig = g_orig.question("interfaceProperties", excludeShutInterfaces=False)
    rows_prep = g_prep.question("interfaceProperties", excludeShutInterfaces=False)
    assert _rows(rows_orig, INTERFACE_COLUMNS) == _rows(rows_prep, INTERFACE_COLUMNS)
    # routes
    assert _rows(g_orig.question("routes"), ROUTE_COLUMNS) == _rows(g_prep.question("routes"), ROUTE_COLUMNS)
    # cables: user-provided, bound and inactive
    edges = json.loads((ORIGINAL / "network" / "batfish" / "layer1_topology.json").read_text())["edges"]
    assert json.loads((ENRICHED / "network" / "batfish" / "layer1_topology.json").read_text())["edges"] == edges
    b_orig = cabling.binding(cabling.resolve(edges, rows_orig)["edges"], g_orig.question("layer1Edges"), rows_orig)
    b_prep = cabling.binding(cabling.resolve(edges, rows_prep)["edges"], g_prep.question("layer1Edges"), rows_prep)
    assert (b_orig["bound"], b_orig["inactive"], b_orig["unbound"]) == (b_prep["bound"], b_prep["inactive"], b_prep["unbound"])
    assert b_orig["unbound"] == []
    # the 17 access requirements, flow by flow
    r_orig, r_prep = _requirements(g_orig, ORIGINAL), _requirements(g_prep, ENRICHED)
    assert len(r_orig) == 17 and r_orig == r_prep
    print(json.dumps({"engine": g_prep.versions(), "requirements": {k: v[0] for k, v in r_prep.items()}}))


def test_cable_translation_on_a_prepared_copy_binds_like_the_original(tmp_path):
    """A case-variant cable name on the enriched package: prepared copy → translated staged copy → bound."""
    import shutil
    pkg = tmp_path / "pkg" / "network"
    shutil.copytree(ENRICHED / "network", pkg)
    cab = pkg / "batfish" / "layer1_topology.json"
    doc = json.loads(cab.read_text())
    edge = next(e for e in doc["edges"] if e["node2"]["hostname"] == "i-fw" and e["node2"]["interfaceName"] == "port1")
    edge["node2"]["interfaceName"] = "Port1"
    cab.write_text(json.dumps(doc))
    root = tmp_path / "staging" / "run_z"
    assert preparation.prepare_network(pkg, root / "prepared" / "network")["applied"]
    g = load(root / "prepared" / "network")
    rows = g.question("interfaceProperties", excludeShutInterfaces=False)
    resolution = cabling.resolve(doc["edges"], rows)
    assert resolution["problems"] == [] and resolution["translations"][0]["to"] == "port1"
    staged = cabling.stage(root / "prepared" / "network", root, resolution["edges"])
    assert (staged / "configs" / "i-fw.cfg").read_text().splitlines()[2] == ""        # the blank survives the second copy
    g2 = load(staged, "s-cabled")
    bound = cabling.binding(resolution["edges"], g2.question("layer1Edges"), g2.question("interfaceProperties", excludeShutInterfaces=False))
    assert bound["unbound"] == [] and len(bound["bound"]) == 10 and len(bound["inactive"]) == 1
    assert "set admintimeout 5" in (pkg / "configs" / "i-fw.cfg").read_text()             # the source is untouched


def test_password_policy_preparation_keeps_line_numbers_and_the_forwarding_model(tmp_path):
    """Enriched r2 plus a password-policy block on both firewalls: the prepared copy passes the unchanged gate, keeps every
    line number, and the forwarding model (interfaces, routes, 17 requirement outcomes) still equals the original S9."""
    import shutil
    pkg = tmp_path / "pkg"
    shutil.copytree(ENRICHED, pkg)
    block = ("config system password-policy\n    set status enable\n    set apply-to admin-password\n    set minimum-length 10\n"
             "    set expire-status enable\n    set expire-day 90\n    set reuse-password disable\nend\n")
    for name in ("i-fw.cfg", "p-fw.cfg"):
        cfg = pkg / "network" / "configs" / name
        cfg.write_text(cfg.read_text() + block)
    raw_text = (pkg / "network" / "configs" / "i-fw.cfg").read_text()
    target = tmp_path / "staging" / "run_pw" / "prepared" / "network"
    record = preparation.prepare_network(pkg / "network", target)
    assert record["applied"] and record["version"] == 3
    ifw = next(f for f in record["files"] if f["file"] == "i-fw.cfg")
    pw = next(e for e in ifw["excluded"] if e["section"] == "system password-policy")
    prepared_text = (target / "configs" / "i-fw.cfg").read_text()
    assert len(prepared_text.splitlines()) == len(raw_text.splitlines())
    assert all(prepared_text.splitlines()[n - 1] == "" for n in pw["lines"])
    assert (pkg / "network" / "configs" / "i-fw.cfg").read_text() == raw_text                   # raw untouched
    summary = check_package(pkg)["summary"]
    g = load(target)
    gate = parse_gate.evaluate({q: g.question(q) for q in parse_gate.PARSE_QUESTIONS}, summary["configs"], summary["cables"])
    assert gate["gate"] == "passed", gate["problems"]
    g_orig = load(ORIGINAL / "network")
    assert _rows(g.question("interfaceProperties", excludeShutInterfaces=False), INTERFACE_COLUMNS) == \
        _rows(g_orig.question("interfaceProperties", excludeShutInterfaces=False), INTERFACE_COLUMNS)
    assert _rows(g.question("routes"), ROUTE_COLUMNS) == _rows(g_orig.question("routes"), ROUTE_COLUMNS)
    assert _requirements(g, pkg) == _requirements(g_orig, ORIGINAL)


# ---------------------------------------------------------------- 4. a scoped lab-shaped package (physical-lab repair)
def test_scoped_lab_package_passes_the_gate_and_adds_no_forwarding_adjacency(tmp_path):
    """The synthetic lab-shaped package of tests/test_physical_lab_repair.py, built here and loaded as the analysis would load
    it (prepared copy): the unchanged gate passes with only the schedule warnings; the two interface entries the old
    projection left out (dmz, ssl.root) appear in the model but form NO layer-3 adjacency; the lab flow
    outcome follows FW1's policy order. Run this on the laptop before relying on a rebuilt physical-lab package."""
    from tests.test_physical_lab_repair import build
    pkg, _, _ = build(tmp_path, policy_first="2")
    summary = check_package(pkg)["summary"]
    target = tmp_path / "staging" / "prepared" / "network"
    record = preparation.prepare_network(pkg / "network", target)
    assert record["applied"] and record["version"] == 3
    g = load(target)
    gate = parse_gate.evaluate({q: g.question(q) for q in parse_gate.PARSE_QUESTIONS}, summary["configs"], summary["cables"])
    assert gate["gate"] == "passed", gate["problems"]
    assert gate["known_warnings"] == 4
    names = {str(r["Interface"]) for r in g.question("interfaceProperties", excludeShutInterfaces=False)}
    assert {"ts-fw1[dmz]", "ts-fw1[ssl.root]", "ts-fw1[internal1]", "ts-fw1[wan1]"} <= names
    assert not {"ts-fw1[internal]", "ts-fw1[wan2]", "ts-fw1[modem]"} & names        # left out of the scoped configuration, recorded
    edges = {(str(r["Interface"]), str(r["Remote_Interface"])) for r in g.question("layer3Edges")}
    assert not any(any(x in e for x in ("[dmz]", "[ssl.root]")) for pair in edges for e in pair), edges
    print(json.dumps({"engine": g.versions(), "gate": gate, "layer3Edges": sorted(edges)}))
    allowed = g.reachability("10.77.10.10", "10.77.20.10", "lab-client", "TCP", 8000)
    assert allowed and allowed[0]["disposition"] == "ACCEPTED", allowed
