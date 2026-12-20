# TwinSight S9 — combined S2–S8 faults

This is a synthetic APPLICATION UPLOAD PACKAGE, not a frontend/backend update.
Upload the ZIP itself using Home → Upload & validate → Run analysis.
Do not extract it over your TwinSight source code.

S1 remains the healthy reference. This package contains all seven deliberate faults from S2 through S8 in the same 12-device network. The requirements, assets and 11 physical cables are unchanged.

## Faults present

| Original scenario | Deliberate change in this package |
|---|---|
| S2 | I-FW policy 40, allow-app-db: action accept → deny for APP-S → DB-S TCP/1433. |
| S3 | I-FW policy 50: SSH source IT-PC → IT-NET, widening the permitted source. |
| S4 | P-FW static route edit 4 to 10.10.30.0/24 through 10.0.0.6 on port2 is removed. |
| S5 | SW2 GigabitEthernet0/24 trunk allowed VLANs: 30,40 → 30. |
| S6 | WEB-S web TCP/443 observation: state stopped, listening false. This is a synthetic recorded observation, not a live service measurement. |
| S7 | SW2 GigabitEthernet0/2, connected to DB-S: no shutdown → shutdown. |
| S8 | Policy 5, broad-internal-allow-all, is physically first in I-FW's policy section. It accepts all IPv4 sources/destinations and all IP services between vlan10, vlan20, vlan30 and vlan40. Explicit all-address and ALL-service objects are defined. |

Only manifest.json, i-fw.cfg, p-fw.cfg, sw2.cfg and evidence/services.json differ from the healthy reference. No expected-result sheet is supplied to the analysis engine.

## Important: faults interact

Do not expect seven separate findings simply because there are seven injected faults.

- Policy 5 precedes policy 40. Where applicable it can permit traffic before policy 40's deny is reached. S2's configuration fault remains present but can be masked by S8.
- Policy 5 also precedes policy 50. It can mask the narrower attribution of S3's unwanted SSH access.
- VLAN 40 is missing AND the DB access port is shut down. Either can interrupt the database path. The run may identify one supported primary diagnosis rather than expose both at once.
- Permitting traffic at a firewall does not guarantee delivery to DB-S. Its network path remains disrupted.
- WEB-S's recorded service problem is separate from configuration-modelled reachability. A working modelled network path does not prove its web service is running.
- Older interface observations are retained from the healthy reference (14 October). In particular, a recorded 'up' value does not override the newly uploaded shutdown configuration. Interface-record checks and configuration diagnosis use different evidence sources.

The combined snapshot is dated 29 October, and WEB-S's stopped observation is a synthetic observation at that time. Other retained observations keep their original timestamps and provenance.

## What to inspect after analysing

1. Home: confirm package validation and Batfish parsing complete. A deliberate network fault should produce analysis results, not a malformed ZIP error.
2. Alerts: inspect the findings and their evidence. Do not infer the finding count from the seven injections.
3. Requirements: inspect REQ-04, REQ-05, REQ-07, REQ-08, REQ-16, REQ-17 and SVC-01, alongside the controls.
4. Network: test APP-S → DB-S TCP/1433, WEB-S → APP-S TCP/8443, HR-PC → APP-S TCP/22, and IT-PC → APP-S TCP/22. Record the actual outcomes rather than assuming a specific disposition.
5. TwinSight AI: ask what the current run found, which evidence supports each diagnosis, and which problems could mask others. Treat its explanation as an interpretation of the supplied facts.
6. Simulation Lab: a valid single change may leave a requirement failing because another fault remains. That is useful evidence of an incomplete fix.

Separate candidate simulations do not automatically accumulate changes. To investigate faults progressively, use explicitly prepared cumulative repair packages, or a multi-change workflow only if the app actually supports it. Do not treat independent candidate fixes as if they were applied together.

## Validation performed before delivery

- All seven intended fault mutations verified in the files.
- Healthy source package hashes unchanged.
- Exactly 12 device configuration files and 11 cable entries retained.
- All 17 access, 3 service and 6 interface requirements preserved unchanged.
- Existing application static package checker: READY, no errors or warnings.
- The combined configuration has NOT been run through Batfish here. Actual flow outcomes, diagnoses, counts and candidate results are pending your analysis.

This synthetic package does not deploy or modify any real network device.
