"""Cable endpoints: package names resolved to the engine's names, staged copy, binding check (services/cabling.py).

The ASA-aware fake engine below behaves like the installed Batfish did in the 16 Nov probe: an interface with a
`nameif` is known ONLY by that name, its Declared_Names list both names, a cable whose endpoint name it cannot find is
dropped without any warning, and the user-provided edge list still echoes it.
"""
import json
from pathlib import Path

import pytest

from app.models import AnalysisRun, Snapshot
from app.services import cabling
from tests.package_factory import package_files
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401

ASA = """ASA Version 9.1(5)16
!
hostname {name}
!
interface {p0}
 nameif inside
 security-level 100
 ip address 10.0.10.1 255.255.255.0
 no shutdown
!
interface {p1}
 no nameif
 no security-level
 no ip address
 no shutdown
!
interface {p1}.20
 vlan 20
 nameif dmz20
 security-level 50
 ip address 10.0.20.1 255.255.255.0
!
interface {p2}
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.248
 {p2_state}
!
"""

NAMES = [dict(fw="fw-a", p0="Ethernet0", p1="Ethernet1", p2="Ethernet2", sw="sw1"),
         dict(fw="edge-fw-7", p0="GigabitEthernet0/3", p1="GigabitEthernet0/5", p2="GigabitEthernet0/9", sw="core-sw-2")]


class AsaAwareBatfish(FakeBatfish):
    """FakeBatfish plus the engine's ASA naming: nameif interfaces are canonical by nameif; Declared_Names kept."""

    def _interfaces(self):
        out = super()._interfaces()
        if self.network_dir is None:
            return out
        for path in sorted((self.network_dir / "configs").glob("*.cfg")):
            text = path.read_text(encoding="utf-8")
            if not text.startswith("ASA Version"):
                continue
            node = next(line.split(None, 1)[1].strip().lower() for line in text.splitlines() if line.lower().startswith("hostname "))
            rows = {}
            current, nameif, shut = None, None, False
            blocks = []
            for line in text.splitlines() + ["!"]:
                if line.startswith("interface "):
                    current, nameif, shut = line.split(None, 1)[1].strip(), None, False
                elif line.strip() == "!" and current:
                    blocks.append((current, nameif, shut)); current = None
                elif current and line.strip().startswith("nameif "):
                    nameif = line.split(None, 1)[1].strip()
                elif current and line.strip() == "shutdown":
                    shut = True
            for physical, nameif, shut in blocks:
                canonical = nameif or physical
                rows[canonical] = {"Interface": f"{node}[{canonical}]", "Admin_Up": not shut, "Active": not shut,
                                   "Declared_Names": [physical, nameif] if nameif else [physical],
                                   "Primary_Address": None, "All_Prefixes": []}
            out[node] = rows
        return out


class NoAliasBatfish(AsaAwareBatfish):
    """An engine that does not expose Declared_Names at all."""

    def _interfaces(self):
        out = super()._interfaces()
        for rows in out.values():
            for row in rows.values():
                row.pop("Declared_Names", None)
        return out


def asa_package(n, *, cable_names="physical", outside_shut=False, extra_cables=()):
    files = package_files()
    files["package/network/configs/fw.cfg"] = ASA.format(name=n["fw"].upper(), p0=n["p0"], p1=n["p1"], p2=n["p2"],
                                                        p2_state="shutdown" if outside_shut else "no shutdown")
    files["package/network/configs/sw1.cfg"] = (f"hostname {n['sw'].upper()}\n!\ninterface GigabitEthernet0/1\n switchport mode access\n!\n"
                                                "interface GigabitEthernet0/2\n switchport mode access\n!\n"
                                                "interface GigabitEthernet0/3\n switchport mode access\n!\n"
                                                "interface GigabitEthernet0/24\n switchport mode trunk\n!\nend\n")
    inside = n["p0"] if cable_names == "physical" else "inside"
    edges = [{"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/1"}, "node2": {"hostname": "pc-a", "interfaceName": "GigabitEthernet0/0"}},
             {"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/2"}, "node2": {"hostname": "srv-1", "interfaceName": "GigabitEthernet0/0"}},
             {"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/24"}, "node2": {"hostname": n["fw"], "interfaceName": inside}},
             *extra_cables]
    files["package/network/batfish/layer1_topology.json"] = {"edges": edges}
    assets = files["package/assets.json"]["assets"]
    for a in assets:
        if a["id"] == "sw1":
            a.update(id=n["sw"], display_name=n["sw"].upper(), batfish_node=n["sw"], config_file="network/configs/sw1.cfg",
                     interfaces=["GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/3", "GigabitEthernet0/24"])
    assets.append({"id": n["fw"], "display_name": n["fw"].upper(), "batfish_node": n["fw"], "config_file": "network/configs/fw.cfg",
                   "role": "firewall", "interfaces": [n["p0"], n["p1"], f"{n['p1']}.20", n["p2"], "inside", "dmz20", "outside"]})
    files["package/requirements.json"]["interfaces"][0]["asset_id"] = n["sw"]
    files["package/evidence/interfaces.json"]["records"][0]["asset_id"] = n["sw"]
    return files


def run_once(client, make_user, fake, bf, files, email="analyst@example.com"):
    fake["bf"] = bf
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    assert snapshot.get("package_check", {}).get("result") != "blocked", snapshot
    run = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()
    out = client.get(f"/runs/{run['id']}").json()
    return headers, snapshot, out


# ------------------------------------------------------------------ pure rules
def test_resolve_prefers_exact_then_case_then_unique_declared_name_and_never_guesses():
    rows = [{"Interface": "fw[inside]", "Declared_Names": ["Ethernet0", "inside"], "Active": True, "Admin_Up": True},
            {"Interface": "fw[dmz]", "Declared_Names": ["Ethernet1", "dmz"], "Active": True, "Admin_Up": True},
            {"Interface": "fw[Ethernet4]", "Declared_Names": ["Ethernet4"], "Active": True, "Admin_Up": True},
            {"Interface": "fw[twin]", "Declared_Names": ["Ethernet5", "twin", "Ethernet4"], "Active": True, "Admin_Up": True}]
    engine, alias = cabling.engine_interfaces(rows)
    assert alias is True
    r = lambda name: cabling.resolve_endpoint("FW", name, engine, alias)
    assert r("inside")["basis"] == "exact"
    assert (r("INSIDE")["basis"], r("INSIDE")["engine_name"]) == ("case", "inside")
    assert (r("Ethernet0")["basis"], r("Ethernet0")["engine_name"]) == ("declared", "inside")
    assert r("Ethernet4")["basis"] == "exact"                        # exact wins over the declared name on 'twin'
    assert r("Ethernet 0")["basis"] == "unknown"                     # no punctuation/space normalisation
    assert r("Eth0")["basis"] == "unknown"                           # no abbreviation expansion
    assert r("Ethernet0/0")["basis"] == "unknown"
    assert r("ethernet 4")["basis"] == "unknown"                     # near-miss of a canonical name is not a case match
    assert r("Ethernet-4")["basis"] == "unknown"
    assert r("x")["basis"] == "unknown" and cabling.resolve_endpoint("other", "inside", engine, alias)["basis"] == "unknown_device"


def test_ambiguous_declared_names_block_and_missing_declared_names_are_said():
    rows = [{"Interface": "fw[inside]", "Declared_Names": ["Ethernet0", "inside"]},
            {"Interface": "fw[inside2]", "Declared_Names": ["Ethernet0", "inside2"]}]
    engine, alias = cabling.engine_interfaces(rows)
    amb = cabling.resolve_endpoint("fw", "Ethernet0", engine, alias)
    assert amb["basis"] == "ambiguous" and amb["candidates"] == ["inside", "inside2"]
    msgs = cabling.problem_messages([amb])
    assert msgs[0]["code"] == "cable_endpoint_ambiguous" and "inside, inside2" in msgs[0]["message"]
    engine2, alias2 = cabling.engine_interfaces([{"Interface": "fw[inside]"}])
    assert alias2 is False
    res = cabling.resolve_endpoint("fw", "Ethernet0", engine2, alias2)
    assert res["basis"] == "alias_unavailable"
    assert cabling.problem_messages([res])[0]["code"] == "cable_alias_unavailable"


def test_binding_uses_unordered_pairs_and_explains_inactive_only_when_the_engine_says_so():
    rows = [{"Interface": "a[e1]", "Active": True, "Admin_Up": True}, {"Interface": "b[e1]", "Active": True, "Admin_Up": True},
            {"Interface": "a[e2]", "Active": False, "Admin_Up": False}, {"Interface": "b[e2]", "Active": True, "Admin_Up": True},
            {"Interface": "a[e3]", "Active": True, "Admin_Up": True}, {"Interface": "b[e3]", "Active": True, "Admin_Up": True}]
    edges = [{"node1": {"hostname": "a", "interfaceName": "e1"}, "node2": {"hostname": "b", "interfaceName": "e1"}},
             {"node1": {"hostname": "a", "interfaceName": "e2"}, "node2": {"hostname": "b", "interfaceName": "e2"}},
             {"node1": {"hostname": "a", "interfaceName": "e3"}, "node2": {"hostname": "b", "interfaceName": "e3"}},
             {"node1": {"hostname": "a", "interfaceName": "e9"}, "node2": {"hostname": "b", "interfaceName": "e1"}}]
    effective = [{"Interface": "b[e1]", "Remote_Interface": "a[e1]"}]     # reverse direction only
    out = cabling.binding(edges, effective, rows)
    assert out["bound"] == ["a[e1] -- b[e1]"]
    assert out["inactive"] == [{"cable": "a[e2] -- b[e2]", "inactive_ends": ["a[e2]"]}]
    reasons = {u["cable"]: u["reason"] for u in out["unbound"]}
    assert "both ends are active" in reasons["a[e3] -- b[e3]"]
    assert "no state for a[e9]" in reasons["a[e9] -- b[e1]"]          # unknown state never passes as inactive
    assert cabling.binding_messages(out)[0]["code"] == "cable_unbound"


# ------------------------------------------------------------------ end to end through the analysis
@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_physical_asa_port_is_translated_once_staged_and_bound(client, make_user, fake, settings, db_factory, n):
    bf = AsaAwareBatfish()
    headers, snapshot, run = run_once(client, make_user, fake, bf, asa_package(n))
    assert run["status"] == "done", run
    cab = run["cabling"]
    assert cab["translations"] == [{"device": n["fw"], "from": n["p0"], "to": "inside", "basis": "declared"}]
    assert cab["unresolved"] == [] and cab["unbound"] == [] and cab["inactive"] == []
    assert len(cab["bound"]) == 3 and cab["snapshot_used"] == "original-cabled"
    # loaded exactly twice: the untouched package, then the staged copy under its own name
    assert [(s, p.name) for _, s, p in bf.loaded] == [("original", "network"), ("original-cabled", "network")]
    staged = Path(settings.data_dir) / cab["staged"]["path"] / "network" / "batfish" / "layer1_topology.json"
    staged_edges = json.loads(staged.read_text())["edges"]
    assert staged_edges[2]["node2"]["interfaceName"] == "inside" and len(staged_edges) == 3
    # the uploaded package is untouched
    with db_factory() as db:
        row = db.get(AnalysisRun, run["id"])
        upload = Path(settings.data_dir) / db.get(Snapshot, row.snapshot_id).storage_path
        assert row.batfish_snapshot == "original-cabled"
    original = json.loads((upload / "network" / "batfish" / "layer1_topology.json").read_text())["edges"]
    assert original[2]["node2"]["interfaceName"] == n["p0"]


@pytest.mark.parametrize("n", NAMES, ids=["demo", "renamed"])
def test_nameif_cables_need_no_translation_and_no_second_load(client, make_user, fake, n):
    bf = AsaAwareBatfish()
    headers, snapshot, run = run_once(client, make_user, fake, bf, asa_package(n, cable_names="nameif"))
    assert run["status"] == "done" and run["cabling"]["translations"] == [] and run["cabling"]["staged"] is None
    assert [s for _, s, _ in bf.loaded] == ["original"] and run["cabling"]["snapshot_used"] == "original"


def test_subinterface_cable_on_the_parent_port_stays_one_cable_and_a_subinterface_name_resolves_to_its_nameif(client, make_user, fake):
    n = NAMES[0]
    extra = [{"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/3"}, "node2": {"hostname": n["fw"], "interfaceName": n["p1"]}}]
    bf = AsaAwareBatfish()
    _, _, run = run_once(client, make_user, fake, bf, asa_package(n, extra_cables=extra))
    assert run["status"] == "done"
    assert [t["from"] for t in run["cabling"]["translations"]] == [n["p0"]]        # the parent port is exact: untouched
    assert len(run["cabling"]["bound"]) == 4
    extra2 = [{"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/3"}, "node2": {"hostname": n["fw"], "interfaceName": f"{n['p1']}.20"}}]
    _, _, run2 = run_once(client, make_user, fake, AsaAwareBatfish(), asa_package(n, extra_cables=extra2), email="b@example.com")
    assert run2["status"] == "done"
    assert {(t["from"], t["to"]) for t in run2["cabling"]["translations"]} == {(n["p0"], "inside"), (f"{n['p1']}.20", "dmz20")}


def test_unknown_and_ambiguous_endpoints_block_the_run_with_the_engine_names(client, make_user, fake):
    n = NAMES[0]
    extra = [{"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/3"}, "node2": {"hostname": n["fw"], "interfaceName": "Ethernet9"}}]
    files = asa_package(n, extra_cables=extra)
    files["package/assets.json"]["assets"][-1]["interfaces"].append("Ethernet9")
    _, _, run = run_once(client, make_user, fake, AsaAwareBatfish(), files)
    assert run["status"] == "blocked"
    [problem] = [p for p in run["parse_gate"]["problems"] if p["code"] == "cable_endpoint_unknown"]
    assert "fw-a has no interface Ethernet9" in problem["message"] and "inside" in problem["message"]
    assert run["cabling"]["staged"] is None                      # nothing is translated while an endpoint is unresolved

    class Ambiguous(AsaAwareBatfish):
        def _interfaces(self):
            out = super()._interfaces()
            out[n["fw"]]["dmz20"]["Declared_Names"] = [n["p0"], "dmz20"]   # two interfaces now declare Ethernet0
            return out
    _, _, run2 = run_once(client, make_user, fake, Ambiguous(), asa_package(n), email="c@example.com")
    assert run2["status"] == "blocked"
    [p2] = [p for p in run2["parse_gate"]["problems"] if p["code"] == "cable_endpoint_ambiguous"]
    assert "dmz20, inside" in p2["message"]


def test_without_declared_names_a_physical_name_is_reported_not_assumed(client, make_user, fake):
    n = NAMES[0]
    _, _, run = run_once(client, make_user, fake, NoAliasBatfish(), asa_package(n))
    assert run["status"] == "blocked" and run["cabling"]["alias_available"] is False
    assert any(p["code"] == "cable_alias_unavailable" for p in run["parse_gate"]["problems"])
    _, _, ok = run_once(client, make_user, fake, NoAliasBatfish(), asa_package(n, cable_names="nameif"), email="d@example.com")
    assert ok["status"] == "done" and ok["cabling"]["translations"] == []    # exact names still work without aliases


def test_a_cable_to_a_shut_interface_is_reported_inactive_and_does_not_block(client, make_user, fake):
    n = NAMES[0]
    extra = [{"node1": {"hostname": n["sw"], "interfaceName": "GigabitEthernet0/3"}, "node2": {"hostname": n["fw"], "interfaceName": n["p2"]}}]

    class DropsShut(AsaAwareBatfish):
        def _effective_edges(self):          # the engine derives no edge for an inactive interface
            known = self._interfaces()
            return [r for r in super()._effective_edges()
                    if all(known[a][b].get("Active") for a, b in (cabling._split(r["Interface"]), cabling._split(r["Remote_Interface"])))]
    _, _, run = run_once(client, make_user, fake, DropsShut(), asa_package(n, outside_shut=True, extra_cables=extra))
    assert run["status"] == "done"
    assert run["cabling"]["inactive"] == [{"cable": f"{n['sw']}[GigabitEthernet0/3] -- {n['fw']}[outside]", "inactive_ends": [f"{n['fw']}[outside]"]}]
    assert run["cabling"]["unbound"] == []


def test_both_ends_active_but_no_effective_edge_blocks(client, make_user, fake):
    n = NAMES[0]

    class SilentDrop(AsaAwareBatfish):
        def _effective_edges(self):
            return [r for r in super()._effective_edges() if "inside" not in r["Interface"] + r["Remote_Interface"]]
    _, _, run = run_once(client, make_user, fake, SilentDrop(), asa_package(n, cable_names="nameif"))
    assert run["status"] == "blocked"
    [p] = [p for p in run["parse_gate"]["problems"] if p["code"] == "cable_unbound"]
    assert "both ends are active" in p["message"]


def test_ios_only_package_is_untouched(client, make_user, fake):
    bf = FakeBatfish()
    _, _, run = run_once(client, make_user, fake, bf, package_files())
    assert run["status"] == "done"
    assert run["cabling"]["translations"] == [] and run["cabling"]["staged"] is None and len(run["cabling"]["bound"]) == 2
    assert [s for _, s, _ in bf.loaded] == ["original"]


def test_path_tests_simulations_and_apply_use_the_cabled_snapshot(client, make_user, fake, db_factory):
    n = NAMES[0]

    class Recording(AsaAwareBatfish):
        """Records which snapshot each path test uses; REQ-01 fails while sw1 Gi0/2 is shut in the loaded files."""
        def __init__(self):
            super().__init__(); self.used = []
        def use_snapshot(self, network, snapshot):
            self.used.append(snapshot); super().use_snapshot(network, snapshot)
        def reachability(self, src, dst, start, protocol, port):
            shut = "\n shutdown" in (self.network_dir / "configs" / "sw1.cfg").read_text()
            if not shut:
                return [{"disposition": "ACCEPTED", "hops": [], "text": "ok"}]
            return [{"disposition": "NEIGHBOR_UNREACHABLE", "text": "x", "hops": [
                {"node": n["sw"], "steps": [{"action": "TRANSMITTED", "input_interface": None, "output_interface": "GigabitEthernet0/2",
                                             "filter": None, "filter_type": None, "routes": [], "next_hop": None}]}]}]
    bf = Recording()
    files = asa_package(n)
    files["package/network/configs/sw1.cfg"] = files["package/network/configs/sw1.cfg"].replace(
        "interface GigabitEthernet0/2\n switchport mode access\n", "interface GigabitEthernet0/2\n switchport mode access\n shutdown\n")
    headers, snapshot, run = run_once(client, make_user, fake, bf, files)
    assert run["status"] == "done" and run["cabling"]["snapshot_used"] == "original-cabled"
    # path test on the original run → the engine is pointed at the cabled snapshot
    r = client.post(f"/runs/{run['id']}/paths", headers=headers, json={"source": "pc-a", "destination": "srv-1", "protocol": "TCP", "port": 443})
    assert r.status_code == 200, r.text
    assert bf.used[-1] == "original-cabled"
    # simulation: the candidate copy carries the physical names too → its own run is translated to candidate-cabled
    finding = next(f for f in client.get(f"/runs/{run['id']}/findings").json() if f["type"] in ("port_shutdown", "connectivity_failure"))
    c = client.post(f"/findings/{finding['id']}/candidates", headers=headers,
                    json={"change": {"type": "no_shutdown", "device": n["sw"], "interface": "GigabitEthernet0/2"}}).json()
    client.post(f"/candidates/{c['id']}/simulate", headers=headers)
    with db_factory() as db:
        crun = db.query(AnalysisRun).filter(AnalysisRun.candidate_id == c["id"]).one()
        assert crun.status == "done" and crun.batfish_snapshot == "candidate-cabled"
        assert crun.parse_report["cabling"]["translations"][0]["to"] == "inside"
        crun_id = crun.id
    r2 = client.post(f"/runs/{crun_id}/paths", headers=headers, json={"source": "pc-a", "destination": "srv-1", "protocol": "TCP", "port": 443})
    assert r2.status_code == 200 and bf.used[-1] == "candidate-cabled"
    # apply → the new version's fresh analysis goes through the same path
    applied = client.post(f"/candidates/{c['id']}/apply", headers=headers).json()
    v1run = client.get(f"/runs/{applied['run']['id']}").json()
    assert v1run["status"] == "done" and v1run["cabling"]["snapshot_used"] == "original-cabled"
    assert v1run["cabling"]["translations"] == [{"device": n["fw"], "from": n["p0"], "to": "inside", "basis": "declared"}]
