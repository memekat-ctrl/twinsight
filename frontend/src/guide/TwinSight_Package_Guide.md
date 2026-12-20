# TwinSight Network Package Guide
### How to build the `.zip` TwinSight analyses, what goes in it, and how it is checked

## 1. What a package is

A **network package** is one captured network environment, zipped: the device configurations, the cabling between them, an inventory of the devices, the rules the network is supposed to follow, and (optionally) recorded observations of services and interfaces. TwinSight uploads it, checks it, hands the configurations and cabling to the analysis engine, and compares what the engine finds against the rules.

One package = one snapshot of one network at one moment. A later capture of the same network is a second package, uploaded as a second snapshot.

**Limits:** the zip may be at most 20 MB, contain at most 2 000 entries, and unpack to at most 100 MB. Paths inside it must stay inside it (no `..`, no absolute paths).

## 2. Folder layout

```
my-network/                     ← any folder name; must contain exactly one manifest.json
├── manifest.json               ← names the package and points to the other files
├── assets.json                 ← the device inventory
├── requirements.json           ← what must be allowed / denied / running / up
├── transformations.json        ← OPTIONAL: provenance of reconstructed configs
├── network/                    ← everything in here goes to the analysis engine
│   ├── configs/
│   │   ├── fw-edge.cfg         ← one .cfg per device
│   │   ├── core-sw.cfg
│   │   └── ...
│   └── batfish/
│       └── layer1_topology.json   ← the cables
└── evidence/                   ← OPTIONAL
    ├── services.json
    └── interfaces.json
```

The folder name does not matter and the files may sit at the top of the zip or inside one folder — TwinSight finds the package root by locating `manifest.json`. **There must be exactly one `manifest.json`** in the whole zip.

## 3. The files

### 3.1 `manifest.json` — the package's identity

```json
{
  "schema_version": 1,
  "name": "GulfTech HQ — December capture",
  "network_id": "gulftech-hq",
  "snapshot_id": "2026-12-05",
  "snapshot_at": "2026-12-05T09:00:00+03:00",
  "synthetic": false,
  "network_folder": "network",
  "assets_file": "assets.json",
  "requirements_file": "requirements.json",
  "evidence_files": ["evidence/services.json", "evidence/interfaces.json"]
}
```

| Field | Required | Meaning |
|---|---|---|
| `schema_version` | yes | Must be `1`. |
| `name` | yes | Shown in the snapshot selector. |
| `network_id`, `snapshot_id`, `snapshot_at` | recommended | Which network, which capture, when. `snapshot_at` is ISO-8601 with timezone. |
| `synthetic` | recommended | `true` for lab/invented networks, `false` for a real capture. |
| `network_folder` | no | Defaults to `network`. |
| `assets_file`, `requirements_file` | no | Default to `assets.json`, `requirements.json`. |
| `evidence_files` | no | List of evidence files; leave out or empty if you have none. |

### 3.2 `assets.json` — the device inventory

```json
{
  "schema_version": 1,
  "assets": [
    {
      "id": "fw-edge",
      "display_name": "FW-EDGE",
      "batfish_node": "fw-edge",
      "role": "firewall",
      "config_file": "network/configs/fw-edge.cfg",
      "interfaces": ["port1", "port2", "port3", "vlan10", "vlan20"]
    },
    {
      "id": "web-s",
      "display_name": "WEB-S",
      "batfish_node": "web-s",
      "role": "web_server",
      "config_file": "network/configs/web-s.cfg",
      "interfaces": ["GigabitEthernet0/0"],
      "ip": "10.10.30.10",
      "prefix_length": 24,
      "gateway": "10.10.30.1",
      "zone": "Application",
      "model_note": "Cisco IOS stand-in; not an application server simulation",
      "model_type": "cisco_ios_endpoint_standin"
    }
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | TwinSight's identifier; unique; used in requirements and evidence. |
| `display_name` | yes | What the screen shows. |
| `batfish_node` | yes | **Must equal the hostname inside the config file** (lower-case). Two assets cannot share one. |
| `config_file` | yes | Path inside the package. |
| `interfaces` | yes | The interface names this device has. Cables, interface requirements and interface evidence may only refer to names in this list. |
| `role` | recommended | `firewall`, `router`, `switch`, `web_server`, `application_server`, `database_server`, `user_pc`, `external_test_host`, … (free text, used for display and grouping). |
| `ip`, `prefix_length`, `gateway` | endpoints only | Giving an `ip` makes the asset an **endpoint** (a host). Firewalls, routers and switches have **no** `ip` field — they are addressed through their interfaces. |
| `zone` | optional | Inventory zone. Network devices usually sit between zones and have none. |
| `model_type`, `model_note` | optional | Documents that a host is modelled by a Cisco IOS stand-in config (see 4.2). |

### 3.3 `network/configs/*.cfg` — the device configurations

One file per device, **extension `.cfg`** (other extensions are ignored with a warning). The file must contain the device's hostname in the vendor's own syntax, and it must match `batfish_node`:

| Vendor | Hostname line TwinSight looks for |
|---|---|
| Cisco IOS / IOS-XE, Cisco ASA | `hostname core-sw` |
| FortiOS (FortiGate) | `set hostname "fw-edge"` |

These are real configuration exports (`show running-config`, FortiGate backup), not scripts. TwinSight has been exercised with Cisco IOS switches/routers, Cisco ASA, FortiOS firewalls and IOS endpoint stand-ins. Whatever the engine cannot parse is reported after upload in the parse step; a package can still be analysed with partial parsing, but the affected device's results are marked accordingly.

### 3.4 `network/batfish/layer1_topology.json` — the cables

```json
{
  "edges": [
    { "node1": { "hostname": "web-s",   "interfaceName": "GigabitEthernet0/0" },
      "node2": { "hostname": "core-sw", "interfaceName": "GigabitEthernet0/1" } }
  ]
}
```

One entry per physical cable, both ends named. Rules: every `hostname` must be a `batfish_node` in `assets.json`; every `interfaceName` must be in that asset's `interfaces` list; a port may appear in only one cable; the list may not be empty. **The cabling file is required** — without it the analysis pairs interfaces by subnet only, and VLAN faults can look healthy.

A listed cable says the ports are connected, not that the link works: a port can be shut down or a VLAN missing. That is exactly what the analysis finds.

### 3.5 `requirements.json` — what the network must do

```json
{
  "schema_version": 1,
  "scopes": {
    "external": { "prefix": "203.0.113.0/24" },
    "it":       { "prefix": "10.10.10.0/24", "exclude_ips": ["10.10.10.1"] },
    "web-s":    { "asset_id": "web-s" },
    "fw-mgmt":  { "asset_id": "fw-edge", "address": "10.10.0.1" }
  },
  "access": [
    { "id": "REQ-01", "sources": ["external"], "destinations": ["web-s"],
      "ip_protocols": ["TCP"], "destination_ports": [443], "expected": "allow",
      "enforced_by": ["fw-edge"] },
    { "id": "REQ-02", "sources": ["it"], "destinations": ["fw-mgmt"],
      "ip_protocols": ["TCP"], "destination_ports": [22], "expected": "allow",
      "intent": "service" },
    { "id": "REQ-03", "sources": ["external"], "destinations": ["it"],
      "ip_protocols": "any", "destination_ports": "any", "expected": "deny" }
  ],
  "services": [
    { "id": "SVC-01", "asset_id": "web-s", "service": "web", "protocol": "TCP", "port": 443,
      "expected_state": "running", "expected_listening": true }
  ],
  "interfaces": [
    { "id": "IF-01", "asset_id": "core-sw", "interface": "GigabitEthernet0/24",
      "expected_admin_state": "up", "expected_oper_state": "up" }
  ],
  "default_new_connection_action": "deny",
  "notes": ["Requirements agreed with the network owner on 2026-12-01."]
}
```

**Scopes** name the places traffic comes from or goes to. Three kinds:

| Scope kind | Shape | Used as |
|---|---|---|
| A network | `{"prefix": "10.10.10.0/24", "exclude_ips": [...]}` | source or destination. If modelled hosts exist in it, they are tested; otherwise TwinSight injects sample addresses at the gateway. |
| An endpoint | `{"asset_id": "web-s"}` (asset **with** an `ip`) | source or destination; exact. |
| A network device itself | `{"asset_id": "fw-edge", "address": "10.10.0.1"}` (asset **without** an `ip`) | **destination only** — "can X reach the firewall's own address". The address must be one the device actually has in the analysed configs. |

**Access requirements** (`access`): `id` (unique), `sources` and `destinations` (scope names), `ip_protocols` (`"any"` or a list from `TCP`/`UDP`/`ICMP`), `destination_ports` (`"any"` or a list of 1–65535), `expected` (`allow` or `deny`). Optional: `enforced_by` (which devices should enforce it — informational), `intent` (`reach` or `service`, only for device targets: reach the device vs. use a management service on it).

**Service requirements** (`services`): a service on an endpoint should be `running` and `listening` on a protocol/port. Checked against evidence, not by the analysis engine.

**Interface requirements** (`interfaces`): an interface should be admin/oper `up` or `down`. The interface must be in the asset's `interfaces` list.

### 3.6 `evidence/services.json`, `evidence/interfaces.json` — optional observations

```json
{ "schema_version": 1, "records": [
  { "asset_id": "web-s", "service": "web", "state": "running", "listening": true,
    "protocol": "TCP", "port": 443, "observed_at": "2026-12-05T09:00:00+03:00",
    "source": "ops-monitoring-export", "synthetic": false }
]}
```
```json
{ "schema_version": 1, "records": [
  { "asset_id": "core-sw", "interface": "GigabitEthernet0/24", "admin_state": "up",
    "oper_state": "up", "observed_at": "2026-12-05T09:00:00+03:00",
    "source": "show-interfaces-export", "synthetic": false }
]}
```

Every record needs `asset_id` (known) and `observed_at`; interface records need an `interface` from that asset's list. **Missing evidence never counts as a failure** — service and interface checks without evidence are reported as *unknown*. Evidence and configuration are different kinds of proof from different moments: an older observation saying a port was up does not override a newer configuration that says `shutdown`.

### 3.7 `transformations.json` — optional provenance (schema 2)

If a configuration file is **not** a complete device export — for example a scoped reconstruction of a lab firewall with secrets redacted and unrelated sections omitted — this file says so: for each such config, the recorded sources (file, hash, kind), the omitted ranges and why, which values were redacted (marker `REDACTED_SECRET`), and a line map back to the source. TwinSight shows this in the Compliance response and the package check so a reader can tell a reconstruction from an authoritative export. It never changes a verdict. A config declared as an *analysis projection* (`model_type: scoped_ethernet_analysis_projection`) makes Compliance results *Unknown* for that device, on purpose.

## 4. Modelling decisions you have to make

### 4.1 What counts as a device and what counts as a host
Firewalls, routers and switches: no `ip` in `assets.json`; their addresses come from their configs. Servers, PCs, test hosts: give `ip`, `prefix_length`, `gateway`. A FortiOS config on an asset that also has a host `ip` is a warning — it will be treated as an endpoint.

### 4.2 Endpoints are modelled, not run
A server in the package is a small Cisco IOS config with one interface, one address and a default route (`model_type: cisco_ios_endpoint_standin`). TwinSight models how it is reached; it does not run a web server or database. Whether the service is actually running comes from evidence.

### 4.3 Secrets
Strip passwords, SNMP communities, PSKs and certificates from configs before packaging, or replace them with `REDACTED_SECRET` and record it in `transformations.json`. A redacted value proves only that a secret was there, never whether it was strong or weak.

## 5. Build procedure

1. **Export** each device's running configuration to `network/configs/<hostname>.cfg`. Check the hostname line is present and lower-case matches the filename you will use as `batfish_node`.
2. **List the cables** in `layer1_topology.json`, both ends, using the exact interface names from the configs.
3. **Write `assets.json`**: one entry per config file; copy the interface names from each config; add `ip`/`gateway` for endpoints only.
4. **Write `requirements.json`**: define scopes first, then the access rules the owner actually cares about, then any service/interface expectations.
5. **Add evidence** if you have monitoring exports; otherwise omit `evidence_files` (you'll get *unknown* for those checks, not failures).
6. **Write `manifest.json`** last, pointing at everything.
7. **Zip the folder** (the folder itself or its contents — both work). Keep it under 20 MB.
8. **Upload** on the Overview page. TwinSight runs the static check and shows every problem at once; fix all `error` items, re-zip, re-upload. `warning` items let analysis run but reduce completeness.

## 6. What the checker enforces (so you can fix problems before uploading)

**Errors — the package is blocked until fixed**

| Code | Meaning |
|---|---|
| `unsupported_version` | `schema_version` is not 1. |
| `manifest_field` | `manifest.json` has no `name`. |
| `missing_file` / `invalid_json` / `unsafe_reference` | A referenced file is missing, not JSON, or points outside the package. |
| `missing_network` / `missing_configs` / `no_configs` | No `network/`, no `network/configs/`, or no `.cfg` files. |
| `missing_cabling` / `cabling_format` / `no_cables` | No `layer1_topology.json`, wrong shape, or empty. |
| `assets_format` / `asset_field` / `duplicate_asset` / `duplicate_node` | `assets` list missing; an asset lacks `id`, `display_name`, `batfish_node`, `config_file` or `interfaces`; duplicate ids or hostnames. |
| `missing_config` / `no_hostname` / `hostname_mismatch` | Config file absent, has no hostname line, or its hostname ≠ `batfish_node`. |
| `bad_ip` | An endpoint `ip`/`prefix_length` is invalid. |
| `cable_unknown_device` / `cable_unknown_port` / `port_reused` | A cable end names an unknown device or an interface not in its list, or a port is cabled twice. |
| `scope_field` | A device-target scope has a bad address, or `address` given for an endpoint. |
| `duplicate_requirement` / `unknown_scope` / `requirement_field` | Duplicate id; unknown scope name; bad `expected`, `intent`, `ip_protocols` or `destination_ports`. |
| `unknown_asset` / `unknown_interface` | A service/interface requirement or evidence record names an unknown asset or interface. |
| `evidence_format` / `evidence_field` | Evidence file has no `records` list, or a record has no `observed_at`. |

**Warnings — analysis runs, results less complete**

| Code | Meaning |
|---|---|
| `ignored_files` | Non-`.cfg` files in `configs/` are skipped. |
| `undescribed_config` | A `.cfg` file has no asset entry — it is loaded by the analysis engine but invisible to requirements and the map. |
| `no_evidence` | No services/interfaces evidence: those checks will be *unknown*. |
| `projection_config` | A config is declared an analysis projection: Compliance will be *Unknown* for it. |
| `endpoint_with_device_config` | A FortiOS config on an asset with a host `ip`. |

The static check does not prove the engine can parse the configs; that happens in the next step after upload.

## 7. A prompt you can give your own AI assistant

Paste this, then attach your configs or describe your network. It produces the JSON files; you still review them.

```
I am preparing a network package for TwinSight, a network digital-twin tool. Build the package files
from the information I give you, following these rules exactly:

FILES: manifest.json, assets.json, requirements.json, network/configs/<hostname>.cfg (one per device,
I will supply the configs), network/batfish/layer1_topology.json, and optionally evidence/services.json
and evidence/interfaces.json. All JSON files have "schema_version": 1.

manifest.json: name, network_id, snapshot_id, snapshot_at (ISO-8601 with timezone), synthetic (true/false),
network_folder "network", assets_file "assets.json", requirements_file "requirements.json",
evidence_files (list, may be empty).

assets.json: {"schema_version":1,"assets":[...]} — per device: id (unique, lower-case), display_name,
batfish_node (must equal the hostname inside its config, lower-case), role, config_file
("network/configs/<file>.cfg"), interfaces (every interface name used in the config or in a cable).
Hosts (servers, PCs) additionally get ip, prefix_length, gateway and zone, and model_type
"cisco_ios_endpoint_standin". Firewalls, routers and switches get NO ip field.

layer1_topology.json: {"edges":[{"node1":{"hostname":..,"interfaceName":..},"node2":{...}}]} — one per
cable; hostnames and interface names must match assets.json; a port appears in at most one cable.

requirements.json: "scopes" (a network: {"prefix": cidr}; a host: {"asset_id": id}; a network device's
own address: {"asset_id": id, "address": ip} — destination only), then "access" rules with id, sources,
destinations (scope names), ip_protocols ("any" or list of TCP/UDP/ICMP), destination_ports ("any" or
list of integers), expected ("allow"/"deny"), optional enforced_by and intent ("reach"/"service");
"services" (id, asset_id, service, protocol, port, expected_state, expected_listening); "interfaces"
(id, asset_id, interface, expected_admin_state, expected_oper_state); default_new_connection_action; notes.

Also produce, for each host, a minimal Cisco IOS stand-in config: hostname, one interface with the
address, a default route to the gateway. Do not invent requirements I did not state; ask me if a scope,
port or expectation is unclear. Replace any secret in the configs with REDACTED_SECRET.

Here is my network: ...
```
