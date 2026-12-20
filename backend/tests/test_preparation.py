"""Prepared forwarding-analysis copy (services/preparation.py) and its place in every run.

The fake engine below behaves as the r1 validation report and the public FortiOS grammar describe: a warning for each
management line it cannot read, `set schedule "always"` warnings, the auto-install block reported line by line, unknown
`config system …` blocks reported, lexer-ignored blocks silent. The live probes (test_preparation_batfish_live.py)
confirm that behaviour on the real engine."""
import hashlib
import json
import re
from pathlib import Path

import pytest

from app.models import AnalysisRun, Snapshot
from app.services import preparation
from app.services.analysis import tree_hash
from app.services.interface_facts import fortios_interfaces
from tests.package_factory import package_files
from tests.test_analysis_api import FakeBatfish, fake, sign_in_and_upload  # noqa: F401

MGMT = re.compile(r"^\s*(set|unset|append|unselect|select|clear) (admintimeout|admin-lockout-threshold|admin-lockout-duration|strong-crypto|allowaccess)\b")
KNOWN_SYSTEM = {"global", "interface", "zone", "replacemsg"}
IGNORED = {s.split(" ", 1)[1] for s in preparation.ENGINE_IGNORED_SECTIONS if s.startswith("system ")}


class FortiAwareBatfish(FakeBatfish):
    """FakeBatfish plus FortiOS: interfaces by their names, and parse warnings computed from the loaded files."""

    def _interfaces(self):
        out = super()._interfaces()
        if self.network_dir is None:
            return out
        for path in sorted((self.network_dir / "configs").glob("*.cfg")):
            text = path.read_text(encoding="utf-8")
            m = re.search(r'^\s*set hostname "([^"]+)"', text, re.M)
            if not m:
                continue
            node = m.group(1).lower()
            for name, d in fortios_interfaces(text).items():
                out.setdefault(node, {})[name] = {"Interface": f"{node}[{name}]", "Admin_Up": not d.get("shutdown"),
                                                  "Active": not d.get("shutdown"), "Declared_Names": [name],
                                                  "Primary_Address": d.get("ip"), "All_Prefixes": [d["ip"]] if d.get("ip") else []}
        return out

    def _warnings(self):
        rows = []
        if self.network_dir is None:
            return rows
        for path in sorted((self.network_dir / "configs").glob("*.cfg")):
            text = path.read_text(encoding="utf-8")
            if "set hostname" not in text:
                continue
            unknown_block = False
            for n, line in enumerate(text.splitlines(), start=1):
                s = line.strip()
                if s.startswith("config system "):
                    sub = s.split(" ", 2)[2]
                    unknown_block = sub not in KNOWN_SYSTEM and sub not in IGNORED
                    if unknown_block:
                        rows.append({"Filename": f"configs/{path.name}", "Line": n, "Text": s, "Comment": "This syntax is unrecognized"})
                    continue
                if unknown_block:
                    rows.append({"Filename": f"configs/{path.name}", "Line": n, "Text": s, "Comment": "This syntax is unrecognized"})
                    if s == "end":
                        unknown_block = False
                    continue
                if s == 'set schedule "always"' or MGMT.match(s):
                    rows.append({"Filename": f"configs/{path.name}", "Line": n, "Text": s, "Comment": "This syntax is unrecognized"})
        return rows

    def question(self, name, **kwargs):
        if name == "parseWarning":
            return self._warnings()
        return super().question(name, **kwargs)


class Recording(FortiAwareBatfish):
    def __init__(self):
        super().__init__(); self.used = []

    def use_snapshot(self, network, snapshot):
        self.used.append(snapshot); super().use_snapshot(network, snapshot)


FGT = """config system global
    set hostname "{host}"
{globals}end
config system interface
    edit "port1"
        set vdom "root"
        set ip 203.0.113.9 255.255.255.0
{p1}        set type physical
    next
    edit "port2"
        set vdom "root"
        set ip 10.0.10.1 255.255.255.0
{p2}        set type physical
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 203.0.113.1
        set device "port1"
    next
end
config firewall address
    edit "all"
        set subnet 0.0.0.0 0.0.0.0
    next
end
config firewall service custom
    edit "HTTPS_443"
        set tcp-portrange 443
    next
end
config firewall policy
    edit 10
        set name "out"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS_443"
        set schedule "always"
    next
end
{tail}"""
ENRICHED_GLOBALS = "    set admintimeout 5\n    set admin-lockout-threshold 10\n    set admin-lockout-duration 60\n    set strong-crypto disable\n"
AUTO_INSTALL = "\nconfig system auto-install\n    set auto-install-config enable\n    set auto-install-image enable\nend\n"


def fortigate_package(host="edge-fgt", enriched=True, globals_=None, p1="        set allowaccess ping https ssh http telnet\n",
                      p2="        set allowaccess ping https ssh\n", tail=None, cable_port="port2"):
    files = package_files()
    cfg = FGT.format(host=host.upper(), globals=(globals_ if globals_ is not None else (ENRICHED_GLOBALS if enriched else "")),
                     p1=p1 if enriched else "", p2=p2 if enriched else "", tail=(tail if tail is not None else (AUTO_INSTALL if enriched else "")))
    files["package/network/configs/fw.cfg"] = cfg
    files["package/assets.json"]["assets"].append({"id": host, "display_name": host.upper(), "batfish_node": host, "role": "firewall",
                                                   "config_file": "network/configs/fw.cfg",
                                                   "interfaces": ["port1", "port2"] + ([cable_port] if cable_port not in ("port1", "port2") else [])})
    files["package/assets.json"]["assets"][2]["interfaces"].append("GigabitEthernet0/24")
    files["package/network/configs/sw1.cfg"] = files["package/network/configs/sw1.cfg"].replace(
        "!\nend\n", "!\ninterface GigabitEthernet0/24\n switchport mode trunk\n!\nend\n")
    files["package/network/batfish/layer1_topology.json"]["edges"].append(
        {"node1": {"hostname": "sw1", "interfaceName": "GigabitEthernet0/24"}, "node2": {"hostname": host, "interfaceName": cable_port}})
    return files


def run_once(client, make_user, fake, bf, files, email="analyst@example.com"):
    fake["bf"] = bf
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    assert snapshot.get("package_check", {}).get("result") != "blocked", snapshot
    run = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()
    return headers, snapshot, client.get(f"/runs/{run['id']}").json()


def upload_dir(db_factory, settings, snapshot_id) -> Path:
    return Path(settings.data_dir) / db_factory().get(Snapshot, snapshot_id).storage_path / "network"


# ------------------------------------------------------------------ pure rules: eligibility and value validation
GLOBAL = 'config system global\n    set hostname "X"\n{line}\nend\n'


@pytest.mark.parametrize("line,eligible", [
    ("    set admintimeout 5", True), ("    set admintimeout 480", True), ("    set admintimeout 0", False), ("    set admintimeout 481", False),
    ("    set admintimeout banana", False), ("    set admintimeout 5 10", False), ('    set admintimeout "5"', True),
    ("    set admin-lockout-threshold 3", True), ("    set admin-lockout-threshold 11", False), ("    set admin-lockout-threshold -1", False),
    ("    set admin-lockout-duration 900", True), ("    set admin-lockout-duration 0", False), ("    set admin-lockout-duration 2147483648", False),
    ("    set strong-crypto enable", True), ("    set strong-crypto disable", True), ("    set strong-crypto on", False), ("    set strong-crypto", False),
    ("    unset strong-crypto", False), ("    unset admintimeout", False), ("    append admintimeout 5", False),
])
def test_global_settings_are_eligible_only_in_their_exact_valid_form(line, eligible):
    text = GLOBAL.format(line=line)
    prepared, excluded, _ignored, reason = preparation.prepare_text(text)
    assert bool(excluded) is eligible, (line, reason)
    if eligible:
        assert excluded[0]["lines"] == [3] and prepared.splitlines()[2] == "" and prepared.splitlines()[1] == '    set hostname "X"'
    else:
        assert prepared == text


IFACE = 'config system global\n    set hostname "X"\nend\nconfig system interface\n    edit "port1"\n        set vdom "root"\n{line}\n    next\nend\n'


@pytest.mark.parametrize("line,eligible", [
    ("        set allowaccess https ssh", True), ("        set allowaccess ping https ssh snmp http telnet fgfm radius-acct probe-response fabric ftm speed-test", True),
    ("        unset allowaccess", True), ("        set allowaccess https web", False), ("        set allowaccess", False),
    ("        set allowaccess https https", False), ("        append allowaccess telnet", False), ("        unselect allowaccess telnet", False),
    ("        set allowaccess HTTPS", False),
])
def test_allowaccess_forms(line, eligible):
    text = IFACE.format(line=line)
    _prepared, excluded, _ignored, _reason = preparation.prepare_text(text)
    assert bool(excluded) is eligible, line


def test_a_repeated_key_in_one_block_is_ambiguous_and_both_lines_stay():
    text = GLOBAL.format(line="    set admintimeout 5\n    set admintimeout 10")
    assert preparation.plan_exclusions(preparation.parse(text)) == []          # not even planned
    prepared, excluded, _, _ = preparation.prepare_text(text)
    assert excluded == [] and prepared == text


def test_a_wrong_plan_is_stopped_by_verification_and_leaves_the_text_untouched(monkeypatch):
    text = IFACE.format(line="        set allowaccess https")
    bad_plan = [{"line": 5, "kind": "setting", "section": "system interface", "scope": None, "edit": None, "key": "edit",
                 "note": "x", "lines": [5]}]                                        # line 5 is `edit "port1"`
    monkeypatch.setattr(preparation, "plan_exclusions", lambda config, cabled=frozenset(): bad_plan)
    prepared, excluded, _, reason = preparation.prepare_text(text)
    assert prepared == text and excluded == [] and reason.startswith("verification failed")


def test_same_key_outside_its_section_is_never_touched():
    text = ('config system global\n    set hostname "X"\nend\nconfig firewall policy\n    edit 1\n        set admintimeout 5\n'
            '        set allowaccess https\n        set action accept\n    next\nend\nconfig router static\n    edit 1\n        set strong-crypto enable\n    next\nend\n')
    prepared, excluded, _, _ = preparation.prepare_text(text)
    assert excluded == [] and prepared == text


@pytest.mark.parametrize("block,eligible", [
    ("config system auto-install\n    set auto-install-config disable\n    set auto-install-image disable\nend\n", True),
    ("config system auto-install\n    set auto-install-image enable\nend\n", True),
    ("config system auto-install\n    set auto-install-config maybe\nend\n", False),
    ("config system auto-install\n    set auto-install-config disable\n    set default-image-file \"image.out\"\nend\n", True),   # version 3: the two file names
    ("config system auto-install\n    set auto-install-config disable\n    set default-image-file \"../x\"\nend\n", False),         # not a plain file name
    ("config system auto-install\n    set auto-install-config disable\n    set usb-port 2\nend\n", False),                          # an unlisted key
    ("config system auto-install\n    set auto-install-config disable\n    set auto-install-config enable\nend\n", False),
    ("config system auto-install\nend\n", False),
])
def test_auto_install_block_is_blanked_whole_only_when_it_holds_exactly_the_two_known_settings(block, eligible):
    text = GLOBAL.format(line="    set admintimeout 5") + block
    prepared, excluded, _, reason = preparation.prepare_text(text)
    sections = [e for e in excluded if e["kind"] == "section"]
    assert bool(sections) is eligible, (block, reason)
    if eligible:
        start = 5
        assert sections[0]["lines"] == list(range(start, start + block.count("\n")))
        assert all(prepared.splitlines()[n - 1] == "" for n in sections[0]["lines"])
    assert [e for e in excluded if e["kind"] == "setting"][0]["lines"] == [3]   # the global line is still prepared


def test_structural_problems_leave_the_file_untouched_with_a_reason():
    text = 'config system global\n    set hostname "X"\n    set admintimeout 5\n'       # no end
    prepared, excluded, _, reason = preparation.prepare_text(text)
    assert prepared == text and excluded == [] and "not read reliably" in reason and "section not closed" in reason
    text2 = GLOBAL.format(line="    set admintimeout 5") + "end\n"                   # stray end
    assert preparation.prepare_text(text2)[1] == []


def test_vdom_mode_exports_are_not_prepared_in_this_version():
    text = 'config global\nconfig system global\n    set hostname "X"\n    set admintimeout 5\nend\nend\n'
    prepared, excluded, _, reason = preparation.prepare_text(text)
    assert prepared == text and excluded == [] and "VDOM" in reason


def test_unknown_families_and_modelled_syntax_stay_and_ignored_blocks_are_only_reported():
    text = (GLOBAL.format(line="    set admintimeout 5") + 'config system ntp\n    set ntpsync enable\nend\n'
            'config system admin\n    edit "admin"\n        set trusthost1 10.0.0.0 255.0.0.0\n    next\nend\n'
            'config firewall address6\n    edit "v6"\n        set ip6 ::/0\n    next\nend\n')
    prepared, excluded, ignored, reason = preparation.prepare_text(text)
    assert reason is None and [e["key"] for e in excluded] == ["admintimeout"]
    assert ignored == [{"section": "system admin", "line": 8}, {"section": "firewall address6", "line": 13}]
    kept = prepared.splitlines()
    assert kept[4] == "config system ntp" and kept[8] == '    edit "admin"' and kept[9] == "        set trusthost1 10.0.0.0 255.0.0.0"


def test_verification_catches_a_changed_line_a_missing_blank_and_a_structure_change():
    text = GLOBAL.format(line="    set admintimeout 5")
    excluded = [{"line": 3, "kind": "setting", "lines": [3]}]
    good = preparation.blank_lines(text, {3})
    assert preparation.verify(text, good, excluded) is None
    assert "should be empty" in preparation.verify(text, text, excluded)
    assert "line 2 changed" in preparation.verify(text, good.replace('"X"', '"Y"'), excluded)
    assert "line count" in preparation.verify(text, good + "\n", excluded)
    # a plan that (wrongly) blanks a structural line passes the text check but not the model check
    iface = IFACE.format(line="        set allowaccess https")
    bad_plan = [{"line": 5, "kind": "setting", "lines": [5]}]           # line 5 is `edit "port1"`
    problem = preparation.verify(iface, preparation.blank_lines(iface, {5}), bad_plan)
    assert problem is not None and ("parser problems" in problem or "structure differs" in problem)
    # and a plan that blanks a setting the catalogue never approved still verifies textually but is never planned
    assert preparation.verify(iface, preparation.blank_lines(iface, {6}), [{"line": 6, "kind": "setting", "lines": [6]}]) is None
    assert preparation.plan_exclusions(preparation.parse(iface)) and all(e["key"] == "allowaccess" for e in preparation.plan_exclusions(preparation.parse(iface)))


def test_prepare_network_writes_a_copy_only_when_needed_and_refuses_unsafe_targets(tmp_path):
    src = tmp_path / "pkg" / "network"
    (src / "configs").mkdir(parents=True)
    (src / "configs" / "fw.cfg").write_text(GLOBAL.format(line="    set admintimeout 5"))
    (src / "configs" / "r1.cfg").write_text("hostname R1\n!\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n!\nend\n")
    (src / "batfish").mkdir(); (src / "batfish" / "layer1_topology.json").write_text('{"edges": []}')
    before = tree_hash(src)
    with pytest.raises(ValueError):
        preparation.prepare_network(src, src)
    with pytest.raises(ValueError):
        preparation.prepare_network(src, src / "configs" / "x")
    with pytest.raises(ValueError):
        preparation.prepare_network(src, tmp_path)                 # the target would contain the source
    target = tmp_path / "staging" / "run_1" / "prepared" / "network"
    record = preparation.prepare_network(src, target)
    assert record["applied"] is True and record["excluded_lines"] == 1 and record["version"] == preparation.PREPARATION_VERSION == 3
    assert (target / "configs" / "fw.cfg").read_text().splitlines()[2] == "" and (target / "configs" / "r1.cfg").read_text().startswith("hostname R1")
    assert (target / "batfish" / "layer1_topology.json").exists()
    assert json.loads((target.parent / "PREPARATION.json").read_text())["prepared_hash"] == record["prepared_hash"] == tree_hash(target)
    fw = next(f for f in record["files"] if f["file"] == "fw.cfg")
    assert fw["prepared"] and fw["original_sha256"] != fw["prepared_sha256"] and fw["excluded"][0]["key"] == "admintimeout"
    assert next(f for f in record["files"] if f["file"] == "r1.cfg")["fortios"] is False
    assert tree_hash(src) == before                                 # the source is untouched
    with pytest.raises(FileExistsError):
        preparation.prepare_network(src, target)
    # nothing to prepare → nothing written
    (src / "configs" / "fw.cfg").write_text(GLOBAL.format(line="    set timezone 04"))
    clean = tmp_path / "staging" / "run_2" / "prepared" / "network"
    record = preparation.prepare_network(src, clean)
    assert record["applied"] is False and record["path"] is None and not clean.exists()


# ------------------------------------------------------------------ in a run
@pytest.mark.parametrize("host", ["edge-fgt", "fw-branch-7"])
def test_enriched_package_is_prepared_loaded_under_its_own_name_and_passes_the_unchanged_gate(client, make_user, fake, settings, db_factory, host):
    bf = FortiAwareBatfish()
    headers, snapshot, run = run_once(client, make_user, fake, bf, fortigate_package(host))
    src = upload_dir(db_factory, settings, snapshot["id"])
    before = tree_hash(src)
    assert run["status"] == "done", run["parse_gate"]
    assert run["parse_gate"]["gate"] == "passed" and run["parse_gate"]["known_warnings"] == 1
    assert [(s, p.name) for _, s, p in bf.loaded] == [("original-prepared", "network")]
    prep = run["preparation"]
    assert prep["applied"] is True and prep["version"] == preparation.PREPARATION_VERSION == 3 and prep["snapshot_used"] == "original-prepared"
    assert prep["source"] == {"kind": "original", "snapshot_id": snapshot["id"], "version_id": prep["source"]["version_id"],
                              "candidate_id": None, "run_id": run["id"], "network_hash": run["input_hash"],
                              "storage_path": db_factory().get(Snapshot, snapshot["id"]).storage_path}
    assert prep["source"]["version_id"] is not None and prep["prepared_hash"] != run["input_hash"]
    fw = next(f for f in prep["files"] if f["file"] == "fw.cfg")
    assert [(e["key"], e["lines"]) for e in fw["excluded"]] == [
        ("admintimeout", [3]), ("admin-lockout-threshold", [4]), ("admin-lockout-duration", [5]), ("strong-crypto", [6]),
        ("allowaccess", [12]), ("allowaccess", [18]), (None, [52, 53, 54, 55])]
    assert "cryptographic behaviour is not modelled or verified" in next(e["note"] for e in fw["excluded"] if e["key"] == "strong-crypto")
    assert prep["excluded_lines"] == 7 and all(not f["prepared"] for f in prep["files"] if f["file"] != "fw.cfg")
    # the copy sits under this run's staging folder, is what the engine loaded, and the upload is byte-identical
    prepared_dir = Path(settings.data_dir) / prep["path"] / "network"
    assert prepared_dir.resolve() == bf.loaded[0][2].resolve() and prepared_dir.resolve().is_relative_to((Path(settings.data_dir) / "staging" / f"run_{run['id']}").resolve())
    lines = (prepared_dir / "configs" / "fw.cfg").read_text().splitlines()
    assert lines[2] == lines[11] == lines[51] == "" and lines[1] == f'    set hostname "{host.upper()}"'
    assert len(lines) == len(src.joinpath("configs", "fw.cfg").read_text().splitlines())
    assert tree_hash(src) == before and json.loads((prepared_dir.parent / "PREPARATION.json").read_text())["applied"] is True
    with db_factory() as db:
        assert db.get(AnalysisRun, run["id"]).batfish_snapshot == "original-prepared"


def test_without_preparation_the_same_package_would_block(client, make_user, fake, monkeypatch):
    """The fake engine rejects the management lines exactly like the real one did in the r1 report."""
    monkeypatch.setattr(preparation, "plan_exclusions", lambda config, cabled=frozenset(): [])
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), fortigate_package())
    assert run["status"] == "blocked" and run["preparation"]["applied"] is False
    messages = [p["message"] for p in run["parse_gate"]["problems"]]
    assert any("set admintimeout 5" in m and "line 3" in m and "Compliance page" in m for m in messages)
    assert any("config system auto-install" in m for m in messages)


def test_nothing_is_prepared_or_copied_when_no_management_line_is_present(client, make_user, fake, settings):
    bf = FortiAwareBatfish()
    _h, _s, run = run_once(client, make_user, fake, bf, fortigate_package(enriched=False))
    assert run["status"] == "done" and run["preparation"]["applied"] is False and run["preparation"]["path"] is None
    assert run["preparation"]["snapshot_used"] == "original" and [(s, p.name) for _, s, p in bf.loaded] == [("original", "network")]
    assert not (Path(settings.data_dir) / "staging" / f"run_{run['id']}").exists()
    # plain IOS package: same
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), package_files(), email="two@example.com")
    assert run["status"] == "done" and run["preparation"]["applied"] is False and all(not f["fortios"] for f in run["preparation"]["files"])


def test_an_invalid_value_stays_and_blocks_with_an_accurate_message(client, make_user, fake):
    files = fortigate_package(globals_=ENRICHED_GLOBALS.replace("set admintimeout 5", "set admintimeout banana"))
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), files)
    assert run["status"] == "blocked"
    [problem] = run["parse_gate"]["problems"]
    assert "configs/fw.cfg line 3: set admintimeout banana" in problem["message"] and "does not handle in this form" in problem["message"]
    prep = run["preparation"]
    fw = next(f for f in prep["files"] if f["file"] == "fw.cfg")
    assert prep["applied"] is True and "admintimeout" not in [e["key"] for e in fw["excluded"]] and len(fw["excluded"]) == 6


def test_append_allowaccess_stays_and_blocks(client, make_user, fake):
    files = fortigate_package(p1="        set allowaccess https ssh\n        append allowaccess telnet\n")
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), files)
    assert run["status"] == "blocked"
    assert any("append allowaccess telnet" in p["message"] and "line 13" in p["message"] for p in run["parse_gate"]["problems"])


def test_a_malformed_file_is_left_untouched_and_the_engine_reports_it(client, make_user, fake):
    files = fortigate_package()
    files["package/network/configs/fw.cfg"] = files["package/network/configs/fw.cfg"].replace("config firewall policy\n", "config firewall policy\nend\n", 1)
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), files)
    assert run["status"] == "blocked"
    fw = next(f for f in run["preparation"]["files"] if f["file"] == "fw.cfg")
    assert fw["prepared"] is False and "not read reliably" in fw["reason"]


def test_unknown_system_block_blocks_and_ignored_blocks_are_reported_not_prepared(client, make_user, fake):
    tail = AUTO_INSTALL + 'config system admin\n    edit "admin"\n        set trusthost1 10.0.0.0 255.0.0.0\n    next\nend\n'
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), fortigate_package(tail=tail))
    assert run["status"] == "done"
    fw = next(f for f in run["preparation"]["files"] if f["file"] == "fw.cfg")
    assert fw["ignored_sections"] == [{"section": "system admin", "line": 56}]
    assert "system admin" not in [e["section"] for e in fw["excluded"]]
    tail2 = AUTO_INSTALL + "config system ntp\n    set ntpsync enable\nend\n"
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), fortigate_package(tail=tail2), email="b@example.com")
    assert run["status"] == "blocked" and any("config system ntp" in p["message"] for p in run["parse_gate"]["problems"])


def test_preparation_and_cable_translation_compose_without_touching_the_upload(client, make_user, fake, settings, db_factory):
    bf = FortiAwareBatfish()
    files = fortigate_package(cable_port="Port2")      # case-variant cable name → translation → second staged copy
    headers, snapshot, run = run_once(client, make_user, fake, bf, files)
    assert run["status"] == "done", run["parse_gate"]
    assert [(s, p.name) for _, s, p in bf.loaded] == [("original-prepared", "network"), ("original-prepared-cabled", "network")]
    assert run["preparation"]["snapshot_used"] == run["cabling"]["snapshot_used"] == "original-prepared-cabled"
    root = Path(settings.data_dir) / "staging" / f"run_{run['id']}"
    prepared, cabled = root / "prepared" / "network", root / "network"
    assert prepared.is_dir() and cabled.is_dir() and bf.loaded[1][2].resolve() == cabled.resolve()
    assert (cabled / "configs" / "fw.cfg").read_text() == (prepared / "configs" / "fw.cfg").read_text()   # blanks carried over
    edges = json.loads((cabled / "batfish" / "layer1_topology.json").read_text())["edges"]
    assert edges[2]["node2"]["interfaceName"] == "port2" and run["cabling"]["translations"][0]["basis"] == "case"
    src = upload_dir(db_factory, settings, snapshot["id"])
    assert json.loads((src / "batfish" / "layer1_topology.json").read_text())["edges"][2]["node2"]["interfaceName"] == "Port2"
    assert "set admintimeout 5" in (src / "configs" / "fw.cfg").read_text()
    assert run["cabling"]["staged"]["hash"] == tree_hash(cabled) and run["preparation"]["prepared_hash"] == tree_hash(prepared)


def test_stage_refuses_to_delete_its_own_source(tmp_path):
    from app.services import cabling
    root = tmp_path / "staging" / "run_9"
    (root / "network" / "configs").mkdir(parents=True)
    (root / "network" / "batfish").mkdir(); (root / "network" / "batfish" / "layer1_topology.json").write_text('{"edges": []}')
    with pytest.raises(ValueError):
        cabling.stage(root / "network", root, [])
    with pytest.raises(ValueError):
        cabling.stage(root / "network" / "configs", root, [])
    with pytest.raises(ValueError):
        cabling.stage(tmp_path / "elsewhere", tmp_path / "notstaging" / "run_1", [])
    other = tmp_path / "pkg" / "network"; (other / "batfish").mkdir(parents=True); (other / "batfish" / "layer1_topology.json").write_text('{"edges": []}')
    assert cabling.stage(other, root, []).resolve() == (root / "network").resolve()


def test_path_tests_simulation_and_apply_use_the_prepared_snapshot(client, make_user, fake, db_factory, settings):
    bf = Recording()
    files = fortigate_package()
    files["package/network/configs/sw1.cfg"] = files["package/network/configs/sw1.cfg"].replace(
        "interface GigabitEthernet0/2\n switchport mode access\n", "interface GigabitEthernet0/2\n switchport mode access\n shutdown\n")
    reach = bf.reachability
    def reachability(src, dst, start, protocol, port):
        if "\n shutdown" in (bf.network_dir / "configs" / "sw1.cfg").read_text():
            return [{"disposition": "NEIGHBOR_UNREACHABLE", "text": "x", "hops": [
                {"node": "sw1", "steps": [{"action": "TRANSMITTED", "input_interface": None, "output_interface": "GigabitEthernet0/2",
                                           "filter": None, "filter_type": None, "routes": [], "next_hop": None}]}]}]
        return reach(src, dst, start, protocol, port)
    bf.reachability = reachability
    headers, snapshot, run = run_once(client, make_user, fake, bf, files)
    assert run["status"] == "done" and run["preparation"]["snapshot_used"] == "original-prepared"
    r = client.post(f"/runs/{run['id']}/paths", headers=headers, json={"source": "pc-a", "destination": "srv-1", "protocol": "TCP", "port": 443})
    assert r.status_code == 200 and bf.used[-1] == "original-prepared"
    finding = next(f for f in client.get(f"/runs/{run['id']}/findings").json() if f["type"] in ("port_shutdown", "connectivity_failure"))
    c = client.post(f"/findings/{finding['id']}/candidates", headers=headers,
                    json={"change": {"type": "no_shutdown", "device": "sw1", "interface": "GigabitEthernet0/2"}}).json()
    client.post(f"/candidates/{c['id']}/simulate", headers=headers)
    with db_factory() as db:
        crun = db.query(AnalysisRun).filter(AnalysisRun.candidate_id == c["id"]).one()
        assert crun.status == "done" and crun.batfish_snapshot == "candidate-prepared"
        assert crun.parse_report["preparation"]["source"]["kind"] == "candidate" and crun.parse_report["preparation"]["source"]["candidate_id"] == c["id"]
        candidate_cfg = Path(settings.data_dir) / crun.parse_report["preparation"]["source"]["storage_path"] / "network" / "configs" / "fw.cfg"
        crun_id = crun.id
    assert "set admintimeout 5" in candidate_cfg.read_text()        # the candidate copy keeps the management lines
    r2 = client.post(f"/runs/{crun_id}/paths", headers=headers, json={"source": "pc-a", "destination": "srv-1", "protocol": "TCP", "port": 443})
    assert r2.status_code == 200 and bf.used[-1] == "candidate-prepared"
    applied = client.post(f"/candidates/{c['id']}/apply", headers=headers).json()
    v1run = client.get(f"/runs/{applied['run']['id']}").json()
    assert v1run["status"] == "done" and v1run["preparation"]["snapshot_used"] == "original-prepared"
    assert v1run["preparation"]["source"]["kind"] == "original" and v1run["preparation"]["source"]["version_id"] != run["preparation"]["source"]["version_id"]
    v1_cfg = Path(settings.data_dir) / v1run["preparation"]["source"]["storage_path"] / "network" / "configs" / "fw.cfg"
    assert "set admintimeout 5" in v1_cfg.read_text() and "\n shutdown" not in (v1_cfg.parent / "sw1.cfg").read_text()
    # rollback to v0 → a fresh analysis prepares v0's own files again
    v0 = next(v for v in client.get(f"/snapshots/{snapshot['id']}/versions").json() if v["number"] == 0)
    client.post(f"/versions/{v0['id']}/activate", headers=headers)
    again = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()
    again = client.get(f"/runs/{again['id']}").json()
    assert again["preparation"]["source"]["version_id"] == v0["id"] and again["preparation"]["snapshot_used"] == "original-prepared"
    assert "\n shutdown" in (Path(settings.data_dir) / again["preparation"]["source"]["storage_path"] / "network" / "configs" / "sw1.cfg").read_text()


def test_compliance_still_reads_the_unprepared_version_files(client, make_user, fake):
    headers, snapshot, run = run_once(client, make_user, fake, FortiAwareBatfish(), fortigate_package())
    assert run["status"] == "done" and run["preparation"]["applied"] is True
    v0 = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]
    out = client.post(f"/versions/{v0['id']}/compliance", headers=headers).json()
    fw = next(d for d in out["devices"] if d["asset_id"] == "edge-fgt")
    assert fw["status"] == "not_assessed" and fw["reason_code"] == "version_unknown"   # no version declared: not assessed, but READ
    # declare a version: the original lines (not the blanks) are assessed
    files = fortigate_package()
    files["package/assets.json"]["assets"][-1]["software"] = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.2.6"}
    headers2, snapshot2 = sign_in_and_upload(client, make_user, "c@example.com", files=files)
    v0b = client.get(f"/snapshots/{snapshot2['id']}/versions").json()[0]
    client.post(f"/snapshots/{snapshot2['id']}/analyse", headers=headers2)
    out = client.post(f"/versions/{v0b['id']}/compliance", headers=headers2).json()
    fw = next(d for d in out["devices"] if d["asset_id"] == "edge-fgt")
    results = {r["recommendation"]["id"]: r for r in fw["results"]}
    assert results["2.4.5"]["verdict"] == "fail" and results["2.4.5"]["evidence"][0] == {"file": "network/configs/fw.cfg", "line": 12, "text": "set allowaccess ping https ssh http telnet"}
    assert results["2.1.9"]["verdict"] == "fail" and results["2.1.7"]["verdict"] == "fail"


def test_sha_helpers_match_the_stored_hashes(tmp_path):
    src = tmp_path / "n"; (src / "configs").mkdir(parents=True)
    (src / "configs" / "fw.cfg").write_text(GLOBAL.format(line="    set admintimeout 5"))
    rec = preparation.prepare_network(src, tmp_path / "staging" / "run_3" / "prepared" / "network")
    fw = rec["files"][0]
    assert fw["original_sha256"] == hashlib.sha256((src / "configs" / "fw.cfg").read_bytes()).hexdigest()
    assert fw["prepared_sha256"] == hashlib.sha256((tmp_path / "staging" / "run_3" / "prepared" / "network" / "configs" / "fw.cfg").read_bytes()).hexdigest()


PASSWORD_BLOCK = ("\nconfig system password-policy\n    set status enable\n    set apply-to admin-password ipsec-preshared-key\n"
                  "    set minimum-length 12\n    set min-lower-case-letter 1\n    set min-upper-case-letter 1\n"
                  "    set min-non-alphanumeric 1\n    set min-number 1\n    set expire-status enable\n    set expire-day 90\n"
                  "    set reuse-password disable\nend\n")


def test_password_policy_reaches_compliance_unprepared_while_the_engine_gets_the_blanked_copy(client, make_user, fake, settings, db_factory):
    """FortiOS 6.0.3 header (never rewritten): the analysis loads the prepared copy and passes the unchanged gate;
    compliance assesses the ORIGINAL lines of the same version with the 6.0 profile."""
    files = fortigate_package(tail=AUTO_INSTALL + PASSWORD_BLOCK)
    files["package/network/configs/fw.cfg"] = "#config-version=FGT61E-6.0.3-FW-build0200-181009:opmode=0:vdom=0:user=admin\n" + files["package/network/configs/fw.cfg"]
    bf = FortiAwareBatfish()
    headers, snapshot, run = run_once(client, make_user, fake, bf, files)
    assert run["status"] == "done", run["parse_gate"]
    fw = next(f for f in run["preparation"]["files"] if f["file"] == "fw.cfg")
    block = next(e for e in fw["excluded"] if e["section"] == "system password-policy")
    src = upload_dir(db_factory, settings, snapshot["id"]) / "configs" / "fw.cfg"
    src_lines = src.read_text().splitlines()
    assert src_lines[0].startswith("#config-version=FGT61E-6.0.3") and src_lines[block["lines"][0] - 1] == "config system password-policy"
    staged = (Path(settings.data_dir) / run["preparation"]["path"] / "network" / "configs" / "fw.cfg").read_text().splitlines()
    assert all(staged[n - 1] == "" for n in block["lines"]) and staged[0] == src_lines[0] and len(staged) == len(src_lines)
    v0 = client.get(f"/snapshots/{snapshot['id']}/versions").json()[0]
    out = client.post(f"/versions/{v0['id']}/compliance", headers=headers, params={"profile_id": "cis-fgt-controls-fortios60-v1"}).json()
    dev = next(d for d in out["devices"] if d["asset_id"] == "edge-fgt")
    assert dev["status"] == "assessed" and dev["software"]["observed"]["version"] == "6.0.3"
    pwr = next(r for r in dev["results"] if r["recommendation"]["id"] == "2.2.1")
    assert pwr["verdict"] == "pass" and pwr["evidence"][2]["text"] == "set minimum-length 12"   # stronger minimum passes
    assert pwr["evidence"][0]["line"] == block["lines"][0] + 1
    assert out["assessment"]["profile"]["firmware_verification"]["controls"]["2.2.1"]["status"] == "verified"
    assert "set minimum-length 12" in src.read_text()                                          # upload untouched


def test_an_unknown_password_policy_key_keeps_the_block_and_reaches_the_gate(client, make_user, fake):
    block = PASSWORD_BLOCK.replace("    set reuse-password disable\n", "    set reuse-password disable\n    set min-change-characters 4\n")
    _h, _s, run = run_once(client, make_user, fake, FortiAwareBatfish(), fortigate_package(tail=AUTO_INSTALL + block))
    assert run["status"] == "blocked"
    fw = next(f for f in run["preparation"]["files"] if f["file"] == "fw.cfg")
    assert "system password-policy" not in [e["section"] for e in fw["excluded"]]
    assert any("config system password-policy" in p["message"] for p in run["parse_gate"]["problems"])
