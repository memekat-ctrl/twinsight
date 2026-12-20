"""Builds small, valid snapshot packages for tests (3 devices, 2 cables), so tests prove
the checks read the package instead of expecting the baseline's 12 devices and 11 cables."""
import copy
import io
import json
import zipfile

BASE = {
    "manifest.json": {
        "schema_version": 1, "name": "Test package", "network_id": "test-net",
        "snapshot_at": "2026-10-14T09:00:00+03:00", "synthetic": True, "network_folder": "network",
        "assets_file": "assets.json", "requirements_file": "requirements.json",
        "evidence_files": ["evidence/services.json", "evidence/interfaces.json"],
    },
    "assets.json": {"schema_version": 1, "assets": [
        {"id": "pc-a", "display_name": "PC-A", "batfish_node": "pc-a", "config_file": "network/configs/pc-a.cfg",
         "interfaces": ["GigabitEthernet0/0"], "ip": "10.0.10.10", "prefix_length": 24, "zone": "Users"},
        {"id": "srv-1", "display_name": "SRV-1", "batfish_node": "srv-1", "config_file": "network/configs/srv-1.cfg",
         "interfaces": ["GigabitEthernet0/0"], "ip": "10.0.10.20", "prefix_length": 24, "zone": "Servers"},
        {"id": "sw1", "display_name": "SW1", "batfish_node": "sw1", "config_file": "network/configs/sw1.cfg",
         "interfaces": ["GigabitEthernet0/1", "GigabitEthernet0/2"], "zone": "Internal"},
    ]},
    "requirements.json": {
        "schema_version": 1,
        "scopes": {"users": {"prefix": "10.0.10.10/32"}, "srv-1": {"prefix": "10.0.10.20/32"}},
        "access": [{"id": "REQ-01", "sources": ["users"], "destinations": ["srv-1"], "ip_protocols": ["TCP"],
                    "destination_ports": [443], "expected": "allow", "enforced_by": []}],
        "services": [{"id": "SVC-01", "asset_id": "srv-1", "service": "web", "protocol": "TCP", "port": 443,
                      "expected_state": "running", "expected_listening": True}],
        "interfaces": [{"id": "IF-01", "asset_id": "sw1", "interface": "GigabitEthernet0/2",
                        "expected_admin_state": "up", "expected_oper_state": "up"}],
    },
    "network/batfish/layer1_topology.json": {"edges": [
        {"node1": {"hostname": "sw1", "interfaceName": "GigabitEthernet0/1"},
         "node2": {"hostname": "pc-a", "interfaceName": "GigabitEthernet0/0"}},
        {"node1": {"hostname": "sw1", "interfaceName": "GigabitEthernet0/2"},
         "node2": {"hostname": "srv-1", "interfaceName": "GigabitEthernet0/0"}},
    ]},
    "evidence/services.json": {"schema_version": 1, "records": [
        {"asset_id": "srv-1", "service": "web", "state": "running", "listening": True, "protocol": "TCP",
         "port": 443, "observed_at": "2026-10-14T09:00:00+03:00", "source": "test"}]},
    "evidence/interfaces.json": {"schema_version": 1, "records": [
        {"asset_id": "sw1", "interface": "GigabitEthernet0/2", "admin_state": "up", "oper_state": "up",
         "observed_at": "2026-10-14T09:00:00+03:00", "source": "test"}]},
    "network/configs/pc-a.cfg": "hostname PC-A\n!\ninterface GigabitEthernet0/0\n ip address 10.0.10.10 255.255.255.0\n!\nend\n",
    "network/configs/srv-1.cfg": "hostname SRV-1\n!\ninterface GigabitEthernet0/0\n ip address 10.0.10.20 255.255.255.0\n!\nend\n",
    "network/configs/sw1.cfg": "hostname SW1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n!\ninterface GigabitEthernet0/2\n switchport mode access\n!\nend\n",
}


def package_files(prefix: str = "package/") -> dict[str, object]:
    """A fresh, editable copy of the valid package, keyed by path inside the ZIP."""
    return {prefix + k: copy.deepcopy(v) for k, v in BASE.items()}


def write_tree(root, files: dict[str, object]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


def make_zip(files: dict[str, object]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content if isinstance(content, str) else json.dumps(content))
    return buffer.getvalue()
