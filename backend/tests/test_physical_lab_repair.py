"""Physical-lab repair: one authoritative configuration per device per twin version.

The synthetic sources below have the SHAPE of the real FortiGate-61E / FortiOS 6.0.3 lab exports (header, every section
family that appears in them, the seven interface kinds, a `system admin` entry with a password hash, certificate sections
with private keys, policies with fsso/logtraffic flags, empty routing-protocol stubs) with invented values. Every
credential-shaped value here (password hashes, `ENC` strings, key material, serial-style aliases) is made up for the
test; none is copied from a device. Nothing is read from the real packages.

Covered:
1. the builder: merge export + capture with overlap checks (a conflict, a configured routing process or a policy with a
   profile STOP the build), redactions recorded separately from omissions, every export line accounted for, line map,
   the output parses with zero problems, no secret survives in the distributable;
2. preparation version 3: role / mode / fsso / logtraffic lines and an address-less hardware-switch entry are blanked
   for the engine copy only; a hardware switch WITH an address is never touched; the full auto-install block is blanked;
3. end to end through the API with an engine fake that rejects exactly the syntax the public grammar rejects: the gate
   passes on the prepared copy, the authoritative file is unchanged, compliance reads it (verdicts rest on retained
   lines only; the redacted password is never evidence), the response carries the package's own scope record, a
   candidate / Apply / rollback chain uses each version's own file, historical evidence stays hash-checked;
4. the older projection packages are flagged by the package check and still assess as Unknown.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

import pytest

from app.services import package_provenance, parse_gate, preparation
from app.services.compliance.fortios import parse
from app.services.package_check import check_package
from tests.conftest import PASSWORD
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_preparation import IGNORED, KNOWN_SYSTEM, MGMT, FortiAwareBatfish
from tools.physical_lab import build_scoped_package as builder

# ---------------------------------------------------------------- synthetic lab-shaped sources
CERT = "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI0000000000000000"


def export_text(host: str, lan: str, peer: str, policy_first: str = "2", admin_pw: str = "SH2OBX58N/Gn0cBNnhCkzcK/pz8",
                lab_policy_direction: tuple[str, str] = ("internal1", "wan1")) -> str:
    """lab_policy_direction: (srcintf, dstintf) of the lab accept policy 2. Like the real devices, FW1 permits the flow
    outbound internal1 -> wan1 and FW2 permits it inbound wan1 -> internal1; the broad policy 1 is internal1 -> wan1 on both."""
    src_if, dst_if = lab_policy_direction
    p2 = f'''    edit 2
        set name "LAB_CLIENT_TO_SERVER"
        set uuid f88e0d94-c04b-51d3-5d83-cccd94788e5a
        set srcintf "{src_if}"
        set dstintf "{dst_if}"
        set srcaddr "LAB_CLIENT"
        set dstaddr "LAB_SERVER"
        set action accept
        set schedule "always"
        set service "LAB_WEB_8000" "PING"
        set fsso disable
    next
'''
    p1 = '''    edit 1
        set uuid 416a58c8-c043-51d3-ef0d-a589dd2e31c3
        set srcintf "internal1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic disable
    next
'''
    policies = p2 + p1 if policy_first == "2" else p1 + p2
    return f'''#config-version=FGT61E-6.0.3-FW-build0200-181009:opmode=0:vdom=0:user=admin
#conf_file_ver=100000000000001
#buildno=0200
#global_vdom=1
config system global
    set admin-lockout-duration 900
    set alias "FGT61ETK00000000"
    set hostname "{host}"
    set switch-controller enable
    set timezone 04
end
config system accprofile
    edit "prof_admin"
        set sysgrp read-write
    next
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip {peer} 255.255.255.252
        set allowaccess ping
        set type physical
        set role wan
        set snmp-index 1
    next
    edit "wan2"
        set vdom "root"
        set mode dhcp
        set allowaccess ping fgfm
        set type physical
        set role wan
        set snmp-index 2
    next
    edit "dmz"
        set vdom "root"
        set ip 10.10.10.1 255.255.255.0
        set allowaccess ping
        set type physical
        set role dmz
        set snmp-index 3
    next
    edit "modem"
        set vdom "root"
        set mode pppoe
        set type physical
        set snmp-index 4
    next
    edit "ssl.root"
        set vdom "root"
        set type tunnel
        set alias "SSL VPN interface"
        set snmp-index 5
    next
    edit "internal"
        set vdom "root"
        set type hard-switch
        set stp enable
        set role lan
        set snmp-index 6
    next
    edit "internal1"
        set vdom "root"
        set ip {lan} 255.255.255.0
        set allowaccess ping https ssh
        set type physical
        set snmp-index 7
    next
end
config system physical-switch
    edit "sw0"
        set age-val 0
    next
end
config system virtual-switch
    edit "internal"
        set physical-switch "sw0"
        config port
            edit "internal2"
            next
        end
    next
end
config system password-policy
    set status enable
    set minimum-length 12
    set min-lower-case-letter 1
    set min-upper-case-letter 1
    set min-non-alphanumeric 1
    set min-number 1
end
config system admin
    edit "admin"
        set trusthost1 10.77.10.0 255.255.255.0
        set accprofile "super_admin"
        set vdom "root"
        config gui-dashboard
            edit 1
                set name "Main"
            next
        end
        set password ENC {admin_pw}
    next
end
config system ha
    set override disable
end
config system dns
    set primary 208.91.112.53
end
config system replacemsg mail "email-av-fail"
end
config system settings
    set inspection-mode flow
end
config firewall address
    edit "autoupdate.example"
        set uuid 349e2908-c043-51d3-6858-5f274b8f3141
        set type fqdn
        set fqdn "autoupdate.example.test"
    next
    edit "all"
        set uuid 35cb55da-c043-51d3-7913-d1b54b06ae26
    next
    edit "FIREWALL_AUTH_PORTAL_ADDRESS"
        set uuid 35cb6124-c043-51d3-38ed-eb3b565c7526
        set visibility disable
    next
    edit "LAB_CLIENT"
        set uuid 71530956-c04b-51d3-559f-5157a9dcd8a2
        set subnet 10.77.10.10 255.255.255.255
    next
    edit "LAB_SERVER"
        set uuid 819e3fce-c04b-51d3-ff1f-251db1ca8289
        set subnet 10.77.20.10 255.255.255.255
    next
end
config firewall service custom
    edit "ALL"
        set category "General"
        set protocol IP
    next
    edit "HTTPS"
        set category "Web Access"
        set tcp-portrange 443
    next
    edit "PING"
        set category "Network Services"
        set protocol ICMP
        set icmptype 8
        unset icmpcode
    next
    edit "LAB_WEB_8000"
        set tcp-portrange 8000
    next
end
config firewall service group
    edit "Web Access"
        set member "DNS" "HTTP" "HTTPS"
    next
end
config vpn certificate local
    edit "Fortinet_CA_SSL"
        set password ENC InventedFixtureValue0NotFromADevi
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
{CERT}
-----END ENCRYPTED PRIVATE KEY-----"
    next
end
config vpn ssl settings
    set servercert "Fortinet_Factory"
    set port 443
end
config webfilter profile
    edit "default"
        set comment "Default web filtering."
    next
end
config firewall schedule recurring
    edit "always"
        set day sunday monday tuesday wednesday thursday friday saturday
    next
end
config firewall policy
{policies}end
config firewall ssh local-key
    edit "Fortinet_SSH_RSA2048"
        set password ENC Invented/FixtureValue2NotFromADe
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
{CERT}
-----END ENCRYPTED PRIVATE KEY-----"
    next
end
config router rip
    config redistribute "connected"
    end
end
config router static
    edit 1
        set dst 10.77.20.0 255.255.255.0
        set gateway 10.77.255.2
        set device "wan1"
    next
end
config router ospf
    config redistribute "connected"
    end
end
'''


def capture_text(host: str, export: str, lockout: str = "900") -> str:
    """A console capture in the shape of the real one: full-configuration global, auto-install, show password-policy,
    show system interface and show firewall policy (the last two copied from the export so they agree)."""
    cfg = parse(export)
    iface = cfg.find("system interface")[0]
    pol = cfg.find("firewall policy")[0]
    lines = export.split("\n")
    return (f"{host} # show full-configuration system global\r\nconfig system global\r\n    set admin-concurrent enable\r\n"
            f"    set admin-lockout-duration {lockout}\r\n    set admin-lockout-threshold 3\r\n    set admin-scp disable\r\n"
            f"    set admintimeout 5\r\n    set alias \"FGT61ETK00000000\"\r\n    set hostname \"{host}\"\r\n"
            f"    set strong-crypto enable\r\n    set switch-controller enable\r\n    set timezone 04\r\nend\r\n\r\n"
            f"{host} # show full-configuration system auto-install\r\nconfig system auto-install\r\n    set auto-install-config disable\r\n"
            f"    set auto-install-image disable\r\n    set default-config-file \"fgt_system.conf\"\r\n    set default-image-file \"image.out\"\r\nend\r\n\r\n"
            f"{host} # show password-policy\r\n\r\ncommand parse error before 'password-policy'\r\nCommand fail. Return code -61\r\n\r\n"
            f"{host} # show system password-policy\r\nconfig system password-policy\r\n    set status enable\r\n    set minimum-length 12\r\n"
            f"    set min-lower-case-letter 1\r\n    set min-upper-case-letter 1\r\n    set min-non-alphanumeric 1\r\n    set min-number 1\r\nend\r\n\r\n"
            f"{host} # show system interface\r\n" + "\r\n".join(lines[iface.line - 1: iface.end_line]) + "\r\n\r\n"
            f"{host} # show firewall policy\r\n" + "\r\n".join(lines[pol.line - 1: pol.end_line]) + "\r\n\r\n"
            f"{host} # get router info routing-table all\r\n\r\nS       10.77.20.0/24 [10/0] via 10.77.255.2, wan1\r\n\r\n{host} # \r\n")


SWITCH = """!
version 12.2
service password-encryption
!
hostname TS-SW1
!
enable secret 5 $1$fx1T$InventedFixtureHash1.N
!
username admin privilege 15 secret 5 $1$fx2T$InventedFixtureHash2.N
!
no aaa new-model
!
interface FastEthernet0/1
 description TS-FW1 wan1
 switchport access vlan 30
 switchport mode access
!
interface FastEthernet0/2
 description TS-FW2 wan1
 switchport access vlan 30
 switchport mode access
!
interface Vlan1
 no ip address
 shutdown
!
end
"""
ENDPOINT = """! Generated lab Ethernet endpoint stand-in, not a Windows configuration
hostname {host}
!
interface GigabitEthernet0/0
 ip address {ip} 255.255.255.0
 no shutdown
!
ip route 0.0.0.0 0.0.0.0 {gw}
!
end
"""


def base_package(root: Path, policy_first: str = "2") -> Path:
    """The source tree the builder reads: an older-style package (projection configs) plus the raw exports/captures."""
    base = root / "Lab_Old"
    (base / "network" / "configs").mkdir(parents=True)
    (base / "network" / "batfish").mkdir()
    (base / "evidence" / "raw").mkdir(parents=True)
    fw1 = export_text("TS-FW1", "10.77.10.1", "10.77.255.1", policy_first)
    fw2 = export_text("TS-FW2", "10.77.20.1", "10.77.255.2", "2", lab_policy_direction=("wan1", "internal1"))   # inbound at FW2
    (base / "evidence" / "raw" / "TS-FW1.conf").write_text(fw1, newline="\n")
    (base / "evidence" / "raw" / "TS-FW2.conf").write_text(fw2, newline="\n")
    (base / "evidence" / "raw" / "TS-FW1_full_settings.txt").write_bytes(capture_text("TS-FW1", fw1).encode())
    (base / "evidence" / "raw" / "TS-FW2_full_settings.txt").write_bytes(capture_text("TS-FW2", fw2).encode())
    # the old analysis projections: hostname + lab interfaces + objects + policies + routes only (what the engine accepted)
    for name, text in (("ts-fw1", fw1), ("ts-fw2", fw2)):
        (base / "network" / "configs" / f"{name}.cfg").write_text(projection_of(text), newline="\n")
    (base / "network" / "configs" / "ts-sw1.cfg").write_text(SWITCH, newline="\n")
    (base / "network" / "configs" / "lab-client.cfg").write_text(ENDPOINT.format(host="lab-client", ip="10.77.10.10", gw="10.77.10.1"))
    (base / "network" / "configs" / "lab-server.cfg").write_text(ENDPOINT.format(host="lab-server", ip="10.77.20.10", gw="10.77.20.1"))
    (base / "network" / "batfish" / "layer1_topology.json").write_text(json.dumps({"edges": [
        {"node1": {"hostname": "lab-client", "interfaceName": "GigabitEthernet0/0"}, "node2": {"hostname": "ts-fw1", "interfaceName": "internal1"}},
        {"node1": {"hostname": "ts-fw1", "interfaceName": "wan1"}, "node2": {"hostname": "ts-sw1", "interfaceName": "FastEthernet0/1"}},
        {"node1": {"hostname": "ts-sw1", "interfaceName": "FastEthernet0/2"}, "node2": {"hostname": "ts-fw2", "interfaceName": "wan1"}},
        {"node1": {"hostname": "ts-fw2", "interfaceName": "internal1"}, "node2": {"hostname": "lab-server", "interfaceName": "GigabitEthernet0/0"}}]}))
    sw = {"vendor": "Cisco", "product": "IOS", "version": "12.2(55)SE12", "provenance": "console log"}
    fos = {"vendor": "Fortinet", "product": "FortiOS", "version": "6.0.3", "provenance": "export header"}
    (base / "assets.json").write_text(json.dumps({"schema_version": 1, "assets": [
        {"id": "ts-fw1", "display_name": "TS-FW1", "batfish_node": "ts-fw1", "config_file": "network/configs/ts-fw1.cfg",
         "interfaces": ["internal1", "wan1"], "role": "firewall", "model": "FortiGate-61E", "software": fos,
         "model_type": "scoped_ethernet_analysis_projection"},
        {"id": "ts-fw2", "display_name": "TS-FW2", "batfish_node": "ts-fw2", "config_file": "network/configs/ts-fw2.cfg",
         "interfaces": ["internal1", "wan1"], "role": "firewall", "model": "FortiGate-61E", "software": fos,
         "model_type": "scoped_ethernet_analysis_projection"},
        {"id": "ts-sw1", "display_name": "TS-SW1", "batfish_node": "ts-sw1", "config_file": "network/configs/ts-sw1.cfg",
         "interfaces": ["FastEthernet0/1", "FastEthernet0/2", "Vlan1"], "role": "switch", "software": sw},
        {"id": "lab-client", "display_name": "LAB-CLIENT", "batfish_node": "lab-client", "config_file": "network/configs/lab-client.cfg",
         "interfaces": ["GigabitEthernet0/0"], "ip": "10.77.10.10", "prefix_length": 24, "zone": "Client", "model_type": "endpoint_standin"},
        {"id": "lab-server", "display_name": "LAB-SERVER", "batfish_node": "lab-server", "config_file": "network/configs/lab-server.cfg",
         "interfaces": ["GigabitEthernet0/0"], "ip": "10.77.20.10", "prefix_length": 24, "zone": "Server", "model_type": "endpoint_standin"}]}))
    (base / "manifest.json").write_text(json.dumps({"schema_version": 1, "name": "old lab package", "network_id": "lab",
                                                    "snapshot_at": "2026-11-25T13:06:28+00:00", "synthetic": True, "network_folder": "network",
                                                    "assets_file": "assets.json", "requirements_file": "requirements.json",
                                                    "evidence_files": ["evidence/services.json", "evidence/interfaces.json"]}))
    (base / "requirements.json").write_text(json.dumps({"schema_version": 1,
        "scopes": {"client": {"asset_id": "lab-client"}, "server": {"asset_id": "lab-server"}},
        "access": [{"id": "LAB-HTTP-01", "sources": ["client"], "destinations": ["server"], "ip_protocols": ["TCP"],
                    "destination_ports": [8000], "expected": "allow", "enforced_by": ["ts-fw1", "ts-fw2"]}],
        "services": [{"id": "LAB-SVC-01", "asset_id": "lab-server", "service": "lab-http", "protocol": "TCP", "port": 8000,
                      "expected_state": "running", "expected_listening": True}],
        "interfaces": []}))
    (base / "evidence" / "services.json").write_text(json.dumps({"schema_version": 1, "records": [
        {"asset_id": "lab-server", "service": "lab-http", "state": "running", "listening": True, "protocol": "TCP", "port": 8000,
         "observed_at": "2026-11-26T09:51:56+03:00", "source": "evidence/raw/client_capture.txt"}]}))
    (base / "evidence" / "interfaces.json").write_text(json.dumps({"schema_version": 1, "records": []}))
    (base / "evidence" / "raw" / "client_capture.txt").write_text("TCP/8000 succeeded, HTTP 200\n")
    return base


def projection_of(export: str) -> str:
    """The old analysis copy: original line numbers kept by blank lines; only engine-accepted lines of the lab scope."""
    cfg = parse(export)
    keep: set[int] = set()
    for sec in cfg.sections:
        if sec.path == "system global":
            keep |= {sec.line, sec.body.settings["hostname"].line, sec.end_line}
        elif sec.path == "system interface":
            keep |= {sec.line, sec.end_line}
            for name in ("wan1", "internal1"):
                b = sec.edits[name]
                keep |= {b.line, b.end_line} | {s.line for k, s in b.settings.items() if k in ("vdom", "ip", "type", "snmp-index")}
        elif sec.path in ("firewall address", "firewall service custom"):
            keep |= {sec.line, sec.end_line}
            for name in ("all", "LAB_CLIENT", "LAB_SERVER", "ALL", "PING", "LAB_WEB_8000"):
                if name in sec.edits:
                    b = sec.edits[name]
                    keep |= set(range(b.line, b.end_line + 1))
        elif sec.path in ("firewall policy", "router static"):
            keep |= set(range(sec.line, sec.end_line + 1))
            for b in sec.edits.values():
                keep -= {s.line for k, s in b.settings.items() if k in ("fsso", "logtraffic")}
    lines = export.split("\n")
    return "\n".join(l if (i in keep or l.startswith("#")) else "" for i, l in enumerate(lines, start=1))


def spec_for(base: Path, name: str = "Lab_Scoped_01", **overrides) -> dict:
    spec = {
        "package_name": name, "manifest_name": "lab scoped", "scenario": "synthetic lab shape", "base_package": base.name,
        "devices": [
            {"asset_id": "ts-fw1", "export": f"{base.name}/evidence/raw/TS-FW1.conf", "capture": f"{base.name}/evidence/raw/TS-FW1_full_settings.txt",
             "output": "network/configs/ts-fw1.cfg", "proven_engine_copy": f"{base.name}/network/configs/ts-fw1.cfg", "source_relationship": "test"},
            {"asset_id": "ts-fw2", "export": f"{base.name}/evidence/raw/TS-FW2.conf", "output": "network/configs/ts-fw2.cfg",
             "proven_engine_copy": f"{base.name}/network/configs/ts-fw2.cfg", "source_relationship": "export only"}],
        "cisco": [{"asset_id": "ts-sw1", "source": f"{base.name}/network/configs/ts-sw1.cfg", "output": "network/configs/ts-sw1.cfg"}],
        "copy": ["network/configs/lab-client.cfg", "network/configs/lab-server.cfg", "network/batfish/layer1_topology.json",
                 "requirements.json", "evidence/services.json", "evidence/interfaces.json"],
        "evidence_raw": [f"{base.name}/evidence/raw/TS-FW1_full_settings.txt", f"{base.name}/evidence/raw/client_capture.txt"],
        "retention": {"system_global_keys": ["hostname", "admintimeout", "admin-lockout-threshold", "admin-lockout-duration", "strong-crypto"],
                      "interface_scope": "all", "lab_interfaces": ["wan1", "internal1"]},
        "expected_engine_additions_basis": "test",
        "expected_engine_additions": [r'^edit "(wan2|dmz|modem|ssl\.root)"$', r'^set vdom "root"$', r"^set ip 10\.10\.10\.1 255\.255\.255\.0$",
                                      r"^set type (physical|tunnel)$", r"^set snmp-index [2-5]$", r'^set alias "SSL VPN interface"$', r"^next$",
                                      r"^config system admin$", r'^edit "admin"$', r"^set trusthost1 10\.77\.10\.0 255\.255\.255\.0$",
                                      r'^set accprofile "super_admin"$', r"^config gui-dashboard$", r"^edit 1$", r'^set name "Main"$',
                                      r"^set password ENC REDACTED_SECRET$"],
        "readme": "test package",
    }
    spec.update(overrides)
    return spec


def build(tmp_path: Path, policy_first: str = "2", **overrides) -> tuple[Path, Path, dict]:
    sources = tmp_path / "sources"
    base = base_package(sources, policy_first)
    spec = spec_for(base, **overrides)
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec))
    out = tmp_path / "out"
    zip_path = builder.build(spec_path, sources, out, "2026-11-30T08:00:00+00:00")
    return out / spec["package_name"], zip_path, spec


def nonblank(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.strip()]


# ================================================================ 1. the builder
def test_builder_reconstructs_one_authoritative_file_with_provenance_and_no_secrets(tmp_path):
    pkg, zip_path, spec = build(tmp_path)
    text = (pkg / "network/configs/ts-fw1.cfg").read_text()
    cfg = parse(text)
    assert cfg.problems == [] and cfg.header["version"] == "6.0.3"
    # retained: hostname + the four assessed global settings (three of them only the capture states), auto-install from the
    # capture, every interface entry, password policy, admin with the redacted hash, referenced objects, every policy, routes
    g = cfg.find("system global")[0].body.settings
    assert {k: v.values for k, v in g.items()} == {"admin-lockout-duration": ["900"], "admin-lockout-threshold": ["3"], "admintimeout": ["5"],
                                                   "hostname": ["TS-FW1"], "strong-crypto": ["enable"]}
    assert [s.path for s in cfg.sections] == ["system global", "system auto-install", "system interface", "system password-policy",
                                              "system admin", "firewall address", "firewall service custom", "firewall policy", "router static"]
    assert cfg.find("system interface")[0].edit_order == ["wan1", "dmz", "ssl.root", "internal1"]      # wan2/modem (dynamic) and internal (hard switch) left out, recorded
    assert cfg.find("firewall address")[0].edit_order == ["all", "LAB_CLIENT", "LAB_SERVER"]
    assert cfg.find("firewall service custom")[0].edit_order == ["ALL", "PING", "LAB_WEB_8000"]
    assert cfg.find("firewall policy")[0].edit_order == ["2", "1"] and "fsso" in cfg.find("firewall policy")[0].edits["2"].settings
    admin = cfg.find("system admin")[0].edits["admin"].settings
    assert admin["password"].values == ["ENC", "REDACTED_SECRET"] and admin["trusthost1"].values == ["10.77.10.0", "255.255.255.0"]
    # provenance record
    doc = json.loads((pkg / "transformations.json").read_text())
    assert doc["schema_version"] == 2
    rec = next(f for f in doc["files"] if f["file"] == "network/configs/ts-fw1.cfg")
    assert [s["id"] for s in rec["sources"]] == ["export", "capture"] and all(len(s["sha256"]) == 64 for s in rec["sources"])
    export_lines = (tmp_path / "sources/Lab_Old/evidence/raw/TS-FW1.conf").read_text().split("\n")
    capture_lines = (tmp_path / "sources/Lab_Old/evidence/raw/TS-FW1_full_settings.txt").read_bytes().decode().replace("\r\n", "\n").split("\n")
    out_lines = text.split("\n")
    assert len(rec["line_map"]) == rec["line_count"] == len(nonblank(text))
    for i, src, n in rec["line_map"]:
        source_line = (export_lines if src == "export" else capture_lines)[n - 1]
        assert out_lines[i - 1] == source_line or (i == rec["redactions"][0]["line"] and "REDACTED_SECRET" in out_lines[i - 1])
    assert {(i, src, n)[1] for i, src, n in rec["line_map"] if "admintimeout" in out_lines[i - 1]} == {"capture"}
    # every export line is retained or recorded as omitted, with a hash per range, and reasons are the documented ones
    accounted = {n for i, src, n in rec["line_map"] if src == "export"}
    for o in rec["omitted"]:
        if o["source"] == "export":
            accounted |= set(range(o["first_line"], o["last_line"] + 1))
            block = "\n".join(l.rstrip() for l in export_lines[o["first_line"] - 1: o["last_line"]])
            assert hashlib.sha256(block.encode()).hexdigest() == o["sha256_normalized_text"]
    assert all(n in accounted for n, l in enumerate(export_lines, start=1) if l.strip() and not l.startswith("#"))
    by_section = {o["section"]: o for o in rec["omitted"]}
    assert by_section["vpn certificate local"]["reason_code"] == "secret_material" and by_section["vpn certificate local"]["contains_secrets"]
    assert by_section["router rip"]["reason_code"] == "routing_process_unconfigured"
    assert by_section["system virtual-switch"]["reason_code"] == "hardware_switch"
    dropped = {o["edit"]: o["reason_code"] for o in rec["omitted"] if o["section"] == "system interface"}
    assert dropped == {"wan2": "dynamic_addressing_not_modelled", "modem": "dynamic_addressing_not_modelled", "internal": "hardware_switch_interface"}
    assert by_section["firewall schedule recurring"]["reason_code"] == "schedule_always"
    assert {o["key"] for o in rec["omitted"] if o["reason_code"] == "global_setting_not_retained"} == {"alias", "switch-controller", "timezone"}
    assert "admin-scp" in {o.get("key") for o in rec["omitted"] if o["reason_code"] == "capture_setting_not_retained"}
    unreferenced = [o for o in rec["omitted"] if o["reason_code"] == "not_referenced_object"]
    assert {o.get("edit") for o in unreferenced} >= {"autoupdate.example", "FIREWALL_AUTH_PORTAL_ADDRESS", "HTTPS"}
    # redactions are recorded apart from omissions and point back to the source line
    [red] = rec["redactions"]
    assert red["key"] == "password" and red["section"] == "system admin" and red["edit"] == "admin"
    assert export_lines[red["source_line"] - 1].strip().startswith("set password ENC ") and "REDACTED" not in export_lines[red["source_line"] - 1]
    assert "never evidence" in red["note"] and not any(o.get("section") == "system admin" for o in rec["omitted"])
    # overlap checks were run and the capture-only settings are attributed
    assert {c["section"] for c in rec["conflicts_checked"]} == {"system global", "system interface", "system password-policy", "firewall policy"}
    # FW2 (export only): the capture-only settings are absent, said so
    rec2 = next(f for f in doc["files"] if f["file"] == "network/configs/ts-fw2.cfg")
    g2 = parse((pkg / "network/configs/ts-fw2.cfg").read_text()).find("system global")[0].body.settings
    assert set(g2) == {"admin-lockout-duration", "hostname"} and any("admintimeout" in n for n in rec2["notes"])
    # the switch keeps its configuration, hashes replaced
    sw = (pkg / "network/configs/ts-sw1.cfg").read_text()
    assert "enable secret 5 REDACTED_SECRET" in sw and "username admin privilege 15 secret 5 REDACTED_SECRET" in sw and "$1$" not in sw
    # no secret anywhere in the distributable, raw exports not copied, captures copied
    for path in pkg.rglob("*"):
        if path.is_file():
            body = path.read_text(errors="replace")
            assert "BEGIN ENCRYPTED" not in body and "$1$" not in body and not re.search(r"ENC [A-Za-z0-9+/]{20,}", body), path
    assert not (pkg / "evidence/raw/TS-FW1.conf").exists() and (pkg / "evidence/raw/TS-FW1_full_settings.txt").exists()
    assert sorted(zipfile.ZipFile(zip_path).namelist())[0].startswith(spec["package_name"] + "/")
    assets = json.loads((pkg / "assets.json").read_text())
    fw1 = next(a for a in assets["assets"] if a["id"] == "ts-fw1")
    assert fw1["model_type"] == package_provenance.SCOPED_MODEL_TYPE and fw1["software"]["version"] == "6.0.3"
    assert (pkg / "PACKAGE_PROVENANCE.md").read_text().startswith("# Package provenance") and "REDACTED_SECRET" in (pkg / "PACKAGE_PROVENANCE.md").read_text()
    assert check_package(pkg)["result"] == "ready"


def test_builder_stops_on_a_value_conflict_a_configured_routing_process_or_a_policy_profile(tmp_path):
    sources = tmp_path / "sources"
    base = base_package(sources)
    out = tmp_path / "out"

    def attempt(mutate, name):
        mutate()
        cap.write_bytes(capture_text("TS-FW1", fw1.read_text(), lockout=lockout[0]).encode())   # a capture that matches the export
        spec_path = tmp_path / f"{name}.json"
        spec_path.write_text(json.dumps(spec_for(base, name)))
        with pytest.raises(SystemExit) as exc:
            builder.build(spec_path, sources, out, None)
        return str(exc.value)

    fw1 = base / "evidence/raw/TS-FW1.conf"
    original = fw1.read_text()
    cap = base / "evidence/raw/TS-FW1_full_settings.txt"
    lockout = ["600"]
    # 1. the capture says 600 where the export says 900: material conflict
    msg = attempt(lambda: None, "conflict")
    assert "material conflict" in msg and "admin-lockout-duration" in msg
    lockout[0] = "900"
    # 2. a configured routing process in a block the rules would otherwise omit
    msg = attempt(lambda: fw1.write_text(original.replace('config router ospf\n    config redistribute "connected"\n    end\nend',
                                                          'config router ospf\n    set router-id 1.1.1.1\n    config redistribute "connected"\n    end\nend')), "ospf")
    assert "router ospf" in msg and "routing process" in msg
    # 3. a policy that references a security profile
    msg = attempt(lambda: fw1.write_text(original.replace("        set fsso disable\n", '        set av-profile "default"\n        set fsso disable\n')), "profile")
    assert "av-profile" in msg and "outside the verified lab scope" in msg
    # 4. an unmapped section family
    msg = attempt(lambda: fw1.write_text(original.replace("config router rip\n", 'config system sdwan\n    set status enable\nend\nconfig router rip\n')), "sdwan")
    assert "sdwan" in msg
    # 5. a hardware switch a policy references, and a DHCP interface a cable ends on, must not be left out silently
    msg = attempt(lambda: fw1.write_text(original.replace('        set srcintf "internal1"\n        set dstintf "wan1"\n        set srcaddr "all"',
                                                          '        set srcintf "internal"\n        set dstintf "wan1"\n        set srcaddr "all"')), "hswref")
    assert "hardware-switch interface internal" in msg and "must stay" in msg
    fw1.write_text(original)
    topo = base / "network/batfish/layer1_topology.json"
    topo_original = topo.read_text()
    topo.write_text(topo_original.replace('"interfaceName": "internal1"}}', '"interfaceName": "wan2"}}'))
    msg = attempt(lambda: None, "dhcpcabled")
    assert "interface wan2 uses dynamic addressing" in msg
    topo.write_text(topo_original)
    # 6. the engine copy must not lose anything the proven analysis copy had
    proven = base / "network/configs/ts-fw1.cfg"
    proven.write_text(proven.read_text() + 'config system zone\n    edit "x"\n    next\nend\n')
    msg = attempt(lambda: None, "proven")
    assert "beyond the expected additions" in msg and "removed" in msg


# ================================================================ 2. preparation version 3
def test_preparation_blanks_metadata_flags_only_and_never_dynamic_addressing(tmp_path):
    pkg, _, _ = build(tmp_path)
    text = (pkg / "network/configs/ts-fw1.cfg").read_text()
    prepared, excluded, ignored, reason = preparation.prepare_text(text)
    assert reason is None and preparation.PREPARATION_VERSION == 3
    kinds = {(e["kind"], e.get("key") or e.get("edit") or e["section"]) for e in excluded}
    assert kinds >= {("setting", "role"), ("setting", "fsso"), ("setting", "logtraffic"), ("setting", "allowaccess"),
                     ("setting", "admintimeout"), ("section", "system auto-install"), ("section", "system password-policy")}
    engine = nonblank(prepared)
    assert not any(re.match(r"^(set|unset) (role|fsso|logtraffic|allowaccess|admintimeout|admin-lockout-\w+|strong-crypto)\b", l) for l in engine)
    assert "set type tunnel" in engine and 'set alias "SSL VPN interface"' in engine      # grammar-accepted lines stay
    assert [i["section"] for i in ignored] == ["system admin"]
    assert preparation.verify(text, prepared, excluded) is None and len(prepared.splitlines()) == len(text.splitlines())
    assert "set allowaccess ping https ssh" in text                                        # the authoritative text keeps its evidence
    # mutation: fsso enable is identity-based and stays for the engine to reject
    _, excluded3, _, _ = preparation.prepare_text(text.replace("set fsso disable", "set fsso enable"))
    assert not any(e.get("key") == "fsso" for e in excluded3)


IFACE = ('config system global\n    set hostname "FW"\nend\nconfig system interface\n    edit "port1"\n        set vdom "root"\n'
         '        set ip 10.1.1.1 255.255.255.0\n        set type physical\n    next\n{entry}end\n{tail}')
HARD_SWITCH = ('    edit "internal"\n        set vdom "root"\n        set allowaccess ping https ssh\n        set type hard-switch\n'
               '        set stp enable\n        set role lan\n        set snmp-index 6\n    next\n')


def excluded_of(text: str, cabled=frozenset()) -> list[dict]:
    """cabled=frozenset() = the cabling is known and nothing is cabled to this device (what prepare_network passes)."""
    prepared, excluded, _, reason = preparation.prepare_text(text, cabled)
    assert reason is None
    return excluded


def test_dynamic_addressing_is_never_blanked_and_static_mode_is(tmp_path):
    """Review of 30 Nov: `mode dhcp` / `mode pppoe` decide how the interface gets connectivity. They stay in the engine copy
    (the gate reports them), even next to an explicit ip line; only `mode static`, the default, is blanked."""
    for mode in ("dhcp", "pppoe"):
        text = IFACE.format(entry=f'    edit "wan2"\n        set vdom "root"\n        set mode {mode}\n        set ip 10.2.2.2 255.255.255.0\n'
                                  f'        set allowaccess ping\n        set type physical\n        set role wan\n    next\n', tail="")
        ex = excluded_of(text)
        assert {e["key"] for e in ex} == {"allowaccess", "role"} and f"set mode {mode}" in preparation.prepare_text(text)[0]
        gate = parse_gate.evaluate({"fileParseStatus": [{"Status": "PASSED"}], "parseWarning": [
            {"Filename": "configs/fw.cfg", "Line": 12, "Text": f"set mode {mode}", "Comment": "This syntax is unrecognized"}],
            "initIssues": [], "userProvidedLayer1Edges": [{}]}, 1, 1)
        assert gate["gate"] == "blocked" and "does not change what the policies permit" in gate["problems"][0]["message"]
    static = IFACE.format(entry='    edit "wan2"\n        set vdom "root"\n        set mode static\n        set ip 10.2.2.2 255.255.255.0\n'
                                '        set type physical\n    next\n', tail="")
    assert {e["key"] for e in excluded_of(static)} == {"mode"}


def test_hardware_switch_entry_is_excluded_only_when_the_file_and_the_cabling_show_it_inert(tmp_path):
    """Review of 30 Nov: no address is not enough. The entry stays (and blocks the gate as unsupported) when a policy, zone,
    route or any other setting names it, when member ports are defined for it, when a cable ends on it, when it carries an
    address or any unlisted key. Only the plainly inert entry is excluded."""
    inert = IFACE.format(entry=HARD_SWITCH, tail="")
    [edit] = [e for e in excluded_of(inert) if e["kind"] == "edit"]
    assert edit["edit"] == "internal" and len(edit["lines"]) == 8
    policy = ('config firewall address\n    edit "all"\n    next\nend\nconfig firewall service custom\n    edit "ALL"\n        set protocol IP\n    next\nend\n'
              'config firewall policy\n    edit 1\n        set srcintf "internal"\n        set dstintf "port1"\n        set srcaddr "all"\n'
              '        set dstaddr "all"\n        set action accept\n        set service "ALL"\n    next\nend\n')
    zone = 'config system zone\n    edit "inside"\n        set interface "internal" "port1"\n    next\nend\n'
    route = 'config router static\n    edit 1\n        set dst 10.9.0.0 255.255.0.0\n        set device "internal"\n    next\nend\n'
    members = 'config system virtual-switch\n    edit "internal"\n        set physical-switch "sw0"\n        config port\n            edit "internal2"\n            next\n        end\n    next\nend\n'
    dhcp = 'config system dhcp server\n    edit 1\n        set interface "internal"\n    next\nend\n'
    sub = 'config system interface\n    edit "v10"\n        set vdom "root"\n        set type vlan\n        set vlanid 10\n        set interface "internal"\n    next\nend\n'
    for tail, why in ((policy, "policy"), (zone, "zone"), (route, "route"), (members, "members"), (dhcp, "dhcp server"), (sub, "vlan sub-interface")):
        text = IFACE.format(entry=HARD_SWITCH, tail=tail)
        assert not any(e["kind"] == "edit" for e in excluded_of(text)), why
    assert not any(e["kind"] == "edit" for e in excluded_of(inert, cabled=frozenset({"internal"}))), "cabled"
    assert any(e["kind"] == "edit" for e in excluded_of(inert, cabled=frozenset({"port1"})))
    with_ip = IFACE.format(entry=HARD_SWITCH.replace("        set type hard-switch\n", "        set ip 192.168.1.99 255.255.255.0\n        set type hard-switch\n"), tail="")
    assert not any(e["kind"] == "edit" for e in excluded_of(with_ip))
    with_member_key = IFACE.format(entry=HARD_SWITCH.replace("        set stp enable\n", '        set member "port3"\n'), tail="")
    assert not any(e["kind"] == "edit" for e in excluded_of(with_member_key))
    # prepare_network reads the cabling itself: a cable on the switch keeps the entry in the copy
    net = tmp_path / "net"
    (net / "configs").mkdir(parents=True)
    (net / "batfish").mkdir()
    (net / "configs" / "fw.cfg").write_text(inert)
    (net / "batfish" / "layer1_topology.json").write_text(json.dumps({"edges": [
        {"node1": {"hostname": "FW", "interfaceName": "internal"}, "node2": {"hostname": "sw", "interfaceName": "Gi0/1"}}]}))
    record = preparation.prepare_network(net, tmp_path / "out" / "network")
    kinds = {e["kind"] for f in record["files"] for e in f["excluded"]}
    assert "edit" not in kinds and record["applied"] is True                  # allowaccess still blanked, the entry kept
    assert preparation.cabled_interfaces(net)["fw"] == frozenset({"internal"})


def _net(tmp_path: Path, name: str, text: str, topology: dict | None) -> Path:
    net = tmp_path / name / "network"
    (net / "configs").mkdir(parents=True)
    (net / "configs" / "fw.cfg").write_text(text)
    if topology is not None:
        (net / "batfish").mkdir()
        (net / "batfish" / "layer1_topology.json").write_text(json.dumps(topology))
    return net


def _edit_excluded(record: dict) -> bool:
    return any(e["kind"] == "edit" for f in record["files"] for e in f["excluded"])


def test_cable_safeguard_reads_the_parsed_hostname_and_disables_exclusion_without_cabling_evidence(tmp_path):
    """Review of 30 Nov (final): `set hostname TS-FW1` without quotes is valid FortiOS. The device must still be found in the
    cabling; and when the cabling cannot be established at all (no topology, unreadable topology, no hostname), no whole
    entry is excluded — never "no match, so nothing is cabled"."""
    cable_on_switch = {"edges": [{"node1": {"hostname": "TS-FW1", "interfaceName": "internal"},
                                  "node2": {"hostname": "sw", "interfaceName": "Gi0/1"}}]}
    bare = IFACE.format(entry=HARD_SWITCH, tail="").replace('set hostname "FW"', "set hostname TS-FW1")
    assert preparation.configured_hostname(parse(bare)) == "TS-FW1"
    # 1. bare hostname, cable on the hardware switch: the entry stays
    r = preparation.prepare_network(_net(tmp_path, "bare", bare, cable_on_switch), tmp_path / "o1" / "network")
    assert r["applied"] is True and not _edit_excluded(r)
    # 2. bare hostname, the cable is elsewhere: the inert entry is excluded (the device WAS found)
    elsewhere = {"edges": [{"node1": {"hostname": "ts-fw1", "interfaceName": "port1"}, "node2": {"hostname": "sw", "interfaceName": "Gi0/1"}}]}
    r = preparation.prepare_network(_net(tmp_path, "bare2", bare, elsewhere), tmp_path / "o2" / "network")
    assert _edit_excluded(r)
    # 3. no topology file: cabling not established -> no whole-entry exclusion (settings are still blanked)
    r = preparation.prepare_network(_net(tmp_path, "notopo", bare, None), tmp_path / "o3" / "network")
    assert r["applied"] is True and not _edit_excluded(r)
    # 4. unreadable / malformed topology: same
    net = _net(tmp_path, "badtopo", bare, {"edges": [{"node1": {"hostname": "TS-FW1"}, "node2": {}}]})
    assert preparation.cabled_interfaces(net) is None
    assert not _edit_excluded(preparation.prepare_network(net, tmp_path / "o4" / "network"))
    (net / "batfish" / "layer1_topology.json").write_text("{not json")
    assert preparation.cabled_interfaces(net) is None
    # 5. no hostname in the file: the device cannot be looked up -> no whole-entry exclusion
    nohost = bare.replace("    set hostname TS-FW1\n", "")
    assert preparation.configured_hostname(parse(nohost)) is None
    r = preparation.prepare_network(_net(tmp_path, "nohost", nohost, elsewhere), tmp_path / "o5" / "network")
    assert not _edit_excluded(r)
    # 6. prepare_text without cabling information never excludes an entry either
    assert not any(e["kind"] == "edit" for e in preparation.prepare_text(bare)[1])


# ================================================================ 3. end to end through the API
INTERFACE_META = re.compile(r"^\s*set (role|mode|stp|fsso|logtraffic)\b")


class LabAwareBatfish(FortiAwareBatfish):
    """Rejects what the public FortiOS grammar rejects (management lines, interface metadata, policy flags, a hard-switch
    type and therefore its entry, unknown system blocks) and answers the lab flow from FW1's policy order in the LOADED files."""

    def _warnings(self):
        rows = super()._warnings()
        for path in sorted((self.network_dir / "configs").glob("*.cfg")):
            text = path.read_text(encoding="utf-8")
            if "set hostname" not in text:
                continue
            for n, line in enumerate(text.splitlines(), start=1):
                s = line.strip()
                if INTERFACE_META.match(line) or s == "set type hard-switch":
                    rows.append({"Filename": f"configs/{path.name}", "Line": n, "Text": s, "Comment": "This syntax is unrecognized"})
                if s == "set type hard-switch":
                    rows.append({"Filename": f"configs/{path.name}", "Line": n, "Text": 'edit "internal"',
                                 "Comment": "Interface edit block ignored: interface must be set"})
        return sorted(rows, key=lambda r: (r["Filename"], r["Line"]))

    # The lab flow client -> server crosses FW1 outbound (internal1 -> wan1) and FW2 inbound (wan1 -> internal1). Each firewall
    # is evaluated like FortiOS does: first policy whose interface pair, addresses and service match wins; no match = deny.
    HOPS = (("ts-fw1", "internal1", "wan1"), ("ts-fw2", "wan1", "internal1"))
    ADDR = {"all": True, "LAB_CLIENT": "10.77.10.10", "LAB_SERVER": "10.77.20.10"}

    def _policy_decision(self, node: str, in_if: str, out_if: str, src: str, dst: str, port) -> str | None:
        pol = parse((self.network_dir / "configs" / f"{node}.cfg").read_text()).find("firewall policy")[0]
        for pid in pol.edit_order:
            st = pol.edits[pid].settings
            v = lambda k: st[k].values if k in st else []
            if v("srcintf") != [in_if] or v("dstintf") != [out_if]:
                continue
            if not all(self.ADDR.get(a) in (True, src) for a in v("srcaddr")) or not all(self.ADDR.get(a) in (True, dst) for a in v("dstaddr")):
                continue
            if not ("ALL" in v("service") or (port == 8000 and "LAB_WEB_8000" in v("service"))):
                continue
            return "accept" if v("action") == ["accept"] else "deny"      # FortiOS: no action line means deny
        return None

    def reachability(self, src, dst, start, protocol, port):
        for node, in_if, out_if in self.HOPS:
            if self._policy_decision(node, in_if, out_if, src, dst, port) != "accept":
                return [{"disposition": "DENIED_OUT", "hops": [], "text": f"denied at {node} {in_if}->{out_if}"}]
        return [{"disposition": "ACCEPTED", "hops": [], "text": "lab"}]


def sign_in(client, make_user, email="analyst@example.com"):
    from app.core.security import CSRF_COOKIE, CSRF_HEADER
    make_user(email)
    assert client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    return {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}


def upload_zip(client, headers, zip_path: Path):
    response = client.post("/snapshots", headers=headers, files={"file": (zip_path.name, zip_path.read_bytes(), "application/zip")})
    assert response.status_code == 201, response.text
    snapshot = response.json()
    assert snapshot["status"] == "ready", snapshot
    return snapshot


def analyse(client, headers, snapshot_id):
    run_id = client.post(f"/snapshots/{snapshot_id}/analyse", headers=headers).json()["id"]
    run = client.get(f"/runs/{run_id}").json()
    assert run["status"] == "done", run
    return run


def results_of(payload, asset_id):
    device = next(d for d in payload["devices"] if d["asset_id"] == asset_id)
    return device, {r["recommendation"]["id"]: r for r in device["results"]}


def test_scoped_package_end_to_end_gate_compliance_candidate_apply_and_rollback(client, make_user, fake, settings, db_factory):
    pkg, zip_path, _ = build(Path(settings.data_dir).parent / "build", policy_first="1")   # fault order: 1 before 2
    fake["bf"] = LabAwareBatfish()
    headers = sign_in(client, make_user)
    snapshot = upload_zip(client, headers, zip_path)
    from sqlalchemy import select
    from app.models import Snapshot
    stored = db_factory().scalar(select(Snapshot))
    uploaded = Path(settings.data_dir) / stored.storage_path / "network/configs/ts-fw1.cfg"
    uploaded_hash = hashlib.sha256(uploaded.read_bytes()).hexdigest()
    assert uploaded_hash == hashlib.sha256((pkg / "network/configs/ts-fw1.cfg").read_bytes()).hexdigest()

    # -- analysis: the engine gets the prepared copy, the gate passes, the uploaded file is untouched
    run = analyse(client, headers, snapshot["id"])
    assert run["parse_gate"]["gate"] == "passed" and run["parse_gate"]["known_warnings"] == 4
    prep = run["preparation"]
    assert prep["applied"] is True and prep["version"] == 3 and prep["snapshot_used"] == "original-prepared"
    fw1_prep = next(f for f in prep["files"] if f["file"] == "ts-fw1.cfg")
    assert {e["kind"] for e in fw1_prep["excluded"]} == {"setting", "section"} and fw1_prep["ignored_sections"] == [{"section": "system admin", "line": 57}]
    assert hashlib.sha256(uploaded.read_bytes()).hexdigest() == uploaded_hash
    loaded_dir = fake["bf"].loaded[-1][2]
    assert "prepared" in str(loaded_dir) and "set role wan" not in (loaded_dir / "configs/ts-fw1.cfg").read_text()
    reqs = {r["code"]: r["status"] for r in client.get(f"/runs/{run['id']}/requirements").json()}
    assert reqs["LAB-HTTP-01"] == "fail"                                   # the fault, read from the policy order

    # -- compliance on v0 reads the authoritative file: verdicts rest on retained lines only
    [v0] = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    payload = client.post(f"/versions/{v0['id']}/compliance", headers=headers, params={"profile_id": "cis-fgt-controls-fortios60-v1"}).json()
    dev1, r1 = results_of(payload, "ts-fw1")
    assert dev1["status"] == "assessed" and dev1["config_sha256"] == uploaded_hash
    assert {k: v["verdict"] for k, v in r1.items()} == {"2.1.7": "pass", "2.1.9": "pass", "2.2.1": "unknown", "2.2.2": "pass", "2.4.4": "pass",
                                                       "2.4.5": "unknown", "3.2": "pass"}
    assert r1["3.2"]["reason_code"] == "no_permitting_policy_uses_all" and r1["3.2"]["params"]["excluded"][0]["policy"] == "1"   # deny by documented default, reported apart
    assert r1["2.4.4"]["evidence"] == [{"file": "network/configs/ts-fw1.cfg", "line": 8, "text": "set admintimeout 5"}]
    assert {i["interface"] for i in r1["2.4.5"]["params"]["interfaces"]} == {"ssl.root"}   # unstated, never a pass
    assert all("REDACTED" not in e["text"] for r in r1.values() for e in r["evidence"] if e["text"])   # the redaction is nobody's evidence
    scope = dev1["config_scope"]
    assert scope["label"].startswith("Scoped lab configuration") and [s["id"] for s in scope["sources"]] == ["export", "capture"]
    assert scope["redactions"] == [{"line": 67, "section": "system admin", "edit": "admin", "key": "password"}] and scope["line_map"] is True
    assert scope["omitted_by_reason"]["secret_material"] == 2 and scope["engine_copy_delta"]["removals"] == []
    dev2, r2 = results_of(payload, "ts-fw2")
    assert {r2[k]["verdict"] for k in ("2.1.7", "2.1.9", "2.2.2", "2.4.4")} == {"unknown"}            # export only: not stated
    assert [s["id"] for s in dev2["config_scope"]["sources"]] == ["export"]
    assert check_package(Path(settings.data_dir) / stored.storage_path)["configuration_scope"]["ts-fw1"]["redactions"][0]["key"] == "password"

    # -- a candidate built on v0 moves policy 2 above policy 1; its copy carries the provenance; simulate verifies it
    [finding] = [f for f in client.get(f"/runs/{run['id']}/findings").json()]
    change = {"type": "firewall_policy", "device": "ts-fw1", "operation": "move_policy", "policy_id": "2", "before": "1"}
    cand = client.post(f"/findings/{finding['id']}/candidates", headers=headers, json={"change": change}).json()
    assert cand["validation"] == "valid", cand
    from app.models import Candidate
    cand_pkg = Path(settings.data_dir) / db_factory().get(Candidate, cand["id"]).storage_path
    assert (cand_pkg / "transformations.json").exists() and (cand_pkg / "PACKAGE_PROVENANCE.md").exists()
    assert hashlib.sha256(uploaded.read_bytes()).hexdigest() == uploaded_hash                     # v0 untouched by the candidate
    client.post(f"/candidates/{cand['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{cand['id']}").json()
    assert view["result_state"] == "verified" and view["comparison"]["verdict"] == "fix_works"
    assert fake["bf"].loaded[-1][1] == "candidate-prepared"

    # -- Apply: v1 has its own file (moved blocks), starts Not assessed, assesses from ITS file; v0 keeps its evidence
    applied = client.post(f"/candidates/{cand['id']}/apply", headers=headers).json()
    v1 = applied["version"]
    assert v1["number"] == 1 and client.get(f"/versions/{v1['id']}/compliance").json()["status"] == "not_assessed"
    v1_zip = zipfile.ZipFile(__import__("io").BytesIO(client.get(f"/versions/{v1['id']}/package").content))
    v1_text = v1_zip.read("network/configs/ts-fw1.cfg").decode()
    assert parse(v1_text).find("firewall policy")[0].edit_order == ["2", "1"] and "transformations.json" in v1_zip.namelist()
    v1_hash = hashlib.sha256(v1_text.encode()).hexdigest()
    assert v1_hash != uploaded_hash
    run1 = client.get(f"/runs/{applied['run']['id']}").json()
    assert run1["status"] == "done" and {r["code"]: r["status"] for r in client.get(f"/runs/{run1['id']}/requirements").json()}["LAB-HTTP-01"] == "pass"
    # the clean order (lab accept 2, then the catch-all deny 1) raises no hypothetical "if policy 2 changes" advisory (2 Dec)
    assert [f["type"] for f in client.get(f"/runs/{run1['id']}/findings").json()] == []
    assert finding["type"] != "policy_order_concern"                            # the fault run's finding is the real block, not an advisory
    p1 = client.post(f"/versions/{v1['id']}/compliance", headers=headers, params={"profile_id": "cis-fgt-controls-fortios60-v1"}).json()
    d1, rr1 = results_of(p1, "ts-fw1")
    assert d1["config_sha256"] == v1_hash and rr1["3.2"]["verdict"] == "pass" and rr1["3.2"]["params"]["excluded"][0]["policy"] == "1"
    assert [e["line"] for e in rr1["3.2"]["evidence"]] != [e["line"] for e in r1["3.2"]["evidence"]]   # the moved block: v1's own line numbers
    assert all(e["text"] for e in rr1["3.2"]["evidence"]) and d1["config_scope"]["redactions"][0]["key"] == "password"
    old = client.get(f"/versions/{v0['id']}/compliance").json()
    d0, rr0 = results_of(old, "ts-fw1")
    assert d0["config_sha256"] == uploaded_hash and d0["evidence_available"] is True and rr0["2.4.4"]["evidence"][0]["text"] == "set admintimeout 5"
    assert client.get(f"/snapshots/{snapshot['id']}/compliance").json()["assessment"]["id"] == p1["assessment"]["id"]   # active = v1

    # -- rollback to v0: the active pointer moves, v0's assessment and evidence come back, nothing is rewritten
    assert client.post(f"/versions/{v0['id']}/activate", headers=headers).json()["active"] is True
    active = client.get(f"/snapshots/{snapshot['id']}/compliance").json()
    assert active["assessment"]["id"] == payload["assessment"]["id"] and results_of(active, "ts-fw1")[0]["config_sha256"] == uploaded_hash
    assert hashlib.sha256(uploaded.read_bytes()).hexdigest() == uploaded_hash
    # v1 still serves its own assessment from its own file
    again = client.get(f"/versions/{v1['id']}/compliance").json()
    assert again["assessment"]["id"] == p1["assessment"]["id"] and results_of(again, "ts-fw1")[0]["evidence_available"] is True


# ================================================================ 4. the older projection packages
def test_projection_packages_are_flagged_and_assess_as_unknown(client, make_user, fake, settings, tmp_path):
    base = base_package(tmp_path / "sources")
    report = check_package(base)
    codes = [i["code"] for i in report["issues"]]
    assert report["result"] == "ready" and codes.count("projection_config") == 2 and report["configuration_scope"] == {}
    from tests.package_factory import make_zip
    files = {f"package/{p.relative_to(base).as_posix()}": (p.read_text() if p.suffix != ".json" else json.loads(p.read_text()))
             for p in base.rglob("*") if p.is_file() and "evidence/raw" not in p.as_posix()}
    headers = sign_in(client, make_user)
    response = client.post("/snapshots", headers=headers, files={"file": ("old.zip", make_zip(files), "application/zip")})
    assert response.status_code == 201, response.text
    snapshot = response.json()
    assert any(i["code"] == "projection_config" for i in snapshot["package_check"]["issues"])
    [v0] = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    payload = client.post(f"/versions/{v0['id']}/compliance", headers=headers, params={"profile_id": "cis-fgt-controls-fortios60-v1"}).json()
    dev, r = results_of(payload, "ts-fw1")
    assert {k: v["verdict"] for k, v in r.items() if k != "3.2"} == dict.fromkeys(["2.1.7", "2.1.9", "2.2.1", "2.2.2", "2.4.4", "2.4.5"], "unknown")
    assert r["3.2"]["verdict"] == "pass" and dev["config_scope"] is None      # the policies were kept intact; every hardening line was stripped


# ================================================================ 5. the fixture's own directions (laptop finding of 30 Nov)
def test_fake_engine_denies_when_fw2_lacks_the_inbound_permission(tmp_path):
    """The live engine denied the lab flow at FW2 when the synthetic FW2 carried FW1's outbound policy. The fake must catch the
    same mismatch: FW2 with internal1 -> wan1 only -> DENIED at ts-fw2; FW2 with wan1 -> internal1 (as the real device) -> ACCEPTED."""
    net = tmp_path / "network"
    (net / "configs").mkdir(parents=True)
    (net / "configs" / "ts-fw1.cfg").write_text(export_text("TS-FW1", "10.77.10.1", "10.77.255.1", "2"))
    (net / "configs" / "ts-fw2.cfg").write_text(export_text("TS-FW2", "10.77.20.1", "10.77.255.2", "2"))      # wrong: FW1's direction
    bf = LabAwareBatfish()
    bf.network_dir = net
    [wrong] = bf.reachability("10.77.10.10", "10.77.20.10", "lab-client", "TCP", 8000)
    assert wrong["disposition"] == "DENIED_OUT" and "ts-fw2 wan1->internal1" in wrong["text"]
    (net / "configs" / "ts-fw2.cfg").write_text(export_text("TS-FW2", "10.77.20.1", "10.77.255.2", "2", lab_policy_direction=("wan1", "internal1")))
    assert bf.reachability("10.77.10.10", "10.77.20.10", "lab-client", "TCP", 8000)[0]["disposition"] == "ACCEPTED"
    # the fault order on FW1 is still denied at FW1
    (net / "configs" / "ts-fw1.cfg").write_text(export_text("TS-FW1", "10.77.10.1", "10.77.255.1", "1"))
    assert "ts-fw1" in bf.reachability("10.77.10.10", "10.77.20.10", "lab-client", "TCP", 8000)[0]["text"]
    # and the fixture base_package() carries the per-firewall directions
    base = base_package(tmp_path / "src")
    def direction(name):
        pol = parse((base / "evidence/raw" / name).read_text()).find("firewall policy")[0].edits["2"].settings
        return pol["srcintf"].values[0], pol["dstintf"].values[0]
    assert direction("TS-FW1.conf") == ("internal1", "wan1") and direction("TS-FW2.conf") == ("wan1", "internal1")
