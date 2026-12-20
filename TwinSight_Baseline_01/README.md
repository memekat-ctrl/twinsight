# TwinSight synthetic baseline 01

This is package data plus independent diagnostic scripts, not the final application.
The full network has NOT yet been evaluated against your live Batfish container.
Original prototype files are not used or modified. Use a separate folder.

## Contents
- package/: the upload package. Load package/network/ into Batfish.
- 12 configurations: RT1, P-FW, I-FW, SW1/2/3, and six Cisco endpoint stand-ins.
- 11 explicit physical cables; exact interfaces, lowercase cabling node names.
- requirements.json: 17 access requirements, three service expectations, six interface expectations.
- evidence/: timestamped synthetic structured observations, NOT captured live command output.
- security/: deliberately empty placeholder for future work.
- tests/scenarios.json: injected faults and expected test behavior; NEVER feed to the runtime or LLM.
- checks/: isolated built-in object compatibility test, derived from the supplied successful VLAN test.
- check_snapshot.py: supplied diagnostic with its Batfish network name isolated.

## Run (PowerShell, existing venv activated)
Unzip this folder alongside prototype, not inside its snapshots.
From CyberDigitalTwin:

    cd TwinSight_Baseline_01
    python validate_package.py
    python run_live_checks.py builtins
    python run_live_checks.py baseline

If Batfish is unavailable, check docker ps / docker start batfish.
These checks use a separate Batfish network: twinsight_baseline_01_checks.
Snapshot names in that testing network are overwritten on rerun.

For a detailed single baseline path:

    python check_snapshot.py package/network --src 10.10.30.10 --dst 10.10.40.10 --start app-s --port 1433

## Built-in all/ALL test
Two copies use a first rule with built-in address all and service ALL, on VLAN 10/20.
The allow copy should ACCEPT TCP22, TCP443, UDP53 and ICMP at HR-PC.
The deny copy should DENY_OUT those same probes. Inspect policy traces and warnings.
The baseline itself uses explicitly defined address/service objects, not those built-ins.
S8 must not rely on built-ins until compatibility is confirmed in your installed version.
TCP+UDP custom services alone do not cover all IP protocols.

## Limits and evidence
- Cisco endpoint configs model IP endpoints, not Linux/Windows apps or real listening services.
- Forward ACCEPTED is modeled arrival, not live HTTPS/SQL/SSH health or a validated two-way session.
- Broad deny checks here are samples, not proof of all hosts/protocols/ports. Empty queries are not passes.
- Expected default deny depends on FortiOS conversion; verify with live outputs.
- set schedule "always" is retained as vendor config syntax. Its known parser warning must be recorded;
  time-based policy semantics are not validated. Review all OTHER warnings; don't suppress them.
- Service/interface JSON records are explicit synthetic fixtures. Missing records mean unknown.
- Interface down records do not identify a physical cause such as unplugging.
- Endpoints have their own hostnames/IPs but no forwarding filters. Do not mistake them for real routers.
- Generic package import, JSON schemas, freshness rules, attack engine, endpoint generator and application
  backend are future implementation; these files establish a documented initial format.
- Selected replies/stateful FortiGate handling have not been validated by this check script.

## Requirement enforcement
The intended flows are allowed at each firewall crossed. Forbidden flows generally rely on implicit default
cross-zone denial rather than explicit deny rules. enforced_by records the relevant firewall boundaries;
it does not claim that each downstream firewall was reached when an earlier one stopped the packet.

## Scenario implementation status
S1 baseline awaits live confirmation. S2-S8 are planned, not generated fault/candidate snapshots here.
S4 removes a specific route but the remaining default route can produce a block or loop: inspect the trace.
S5 VLAN and S7 administrative shutdown candidate repairs require full-baseline validation.
The empty security/ folder adds no attack-path capability.
