# Physical-lab package builder

`build_scoped_package.py` rebuilds the physical-lab upload packages so that each FortiGate has **one authoritative
configuration per twin version** — a *scoped lab configuration reconstructed from recorded sources* — instead of a
hand-trimmed analysis projection that compliance cannot assess. It is a repair for these lab packages, not a general
FortiGate import: every section family in the sources is either retained or omitted under a stated rule, and anything
outside those rules stops the build.

## Run (PowerShell, from `backend\`, venv active)

```powershell
# the four extracted source packages sit side by side in one folder, e.g. C:\Lab\sources\TwinSight_Physical_Lab_Network_04\...
python -m tools.physical_lab.build_scoped_package --spec tools\physical_lab\specs\hardened_05.json `
    --sources C:\Lab\sources --out C:\Lab\built
python -m tools.physical_lab.build_scoped_package --spec tools\physical_lab\specs\policy_order_02.json `
    --sources C:\Lab\sources --out C:\Lab\built
```

Pass `--snapshot-at 2026-11-30T08:00:00+00:00` to reproduce a byte-identical package (the manifest time is the only
non-deterministic field). The builder refuses to overwrite an existing output folder.

## What a spec says

- `base_package`: the earlier package whose assets, cabling, requirements and evidence records are copied unchanged.
- `devices[]`: per FortiGate the `export` (`show` export, required), an optional `capture` (console capture with
  `show full-configuration system global` / `auto-install`, `show system password-policy` / `interface`, `show firewall
  policy`), the output path, the proven analysis copy for the engine-delta check, and the stated source relationship.
- `cisco[]`: switch configurations copied with password hashes replaced by `REDACTED_SECRET`.
- `retention.system_global_keys`: the system-global settings kept (hostname + the settings the selected controls assess).
- `retention.interface_scope`: `all` (default) keeps every interface entry; `lab` keeps only `lab_interfaces` (fallback
  if the live gate ever rejects the extra entries — not expected, see the live test).
- `expected_engine_additions`: regexes for the only lines the prepared engine copy may contain beyond the proven copy.
- `evidence_raw`: non-secret captures copied into `evidence/raw/`; the raw `.conf` exports and console logs are never copied.

## What stops the build

A value disagreement between export and capture on any shared key; an exported key the capture does not print; a
routing-protocol block with a `set` line; any forwarding-relevant family (VPN tunnels, zones, VIPs, IP pools, SD-WAN,
policy routes, local-in/DoS/proxy policies, DHCP servers …) present with content; a policy using a key outside
`POLICY_KEYS` (profiles, NAT, users, shaping); a schedule other than `always` or an `always` that does not cover seven
days; a section family not in `FAMILIES`; a reconstructed file that does not parse cleanly or that preparation refuses;
an engine copy that lost a proven line or gained an unexpected one; any secret-looking text left in the distributable;
a package that fails the static package check.

## Output

`<name>/` and `<name>.zip` with `network/configs/*.cfg`, `assets.json` (`model_type: scoped_lab_configuration`),
`manifest.json`, `transformations.json` (schema 2: sources with hashes, line map, omitted ranges with hashes and reason
codes, redactions, overlap checks, preparation preview, engine-copy delta), `PACKAGE_PROVENANCE.md`, `README.txt`,
`FILE_SHA256.json`. The compliance response (`devices[].config_scope`) and the package check
(`configuration_scope`) read `transformations.json`; display is deferred to the next UI slice.
