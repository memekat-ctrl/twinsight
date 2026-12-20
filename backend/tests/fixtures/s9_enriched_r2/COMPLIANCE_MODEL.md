# Synthetic compliance fixture

This is a network upload package, not a software patch. It is derived from S9,
not S9b. Keep the original export. The original COMBINED_SCENARIO_README.md is
historical documentation of that source; this file describes the additions.

Two synthetic FortiGate configurations declare FortiOS 7.2.6 as a test target.
No physical hardware model, real firmware observation or recommended upgrade
is implied. The added `software` asset metadata is documentation for the new
fixture; the existing app does not yet use it for compliance assessment.

Reference: CIS Fortigate 7.0.x Benchmark v1.4.1, tested on FortiOS 7.2.6.
Selected recommendations: 2.1.7, 2.1.9 (Level 2), 2.2.2, 2.4.4, 2.4.5, 3.2
(Level 1). This is a selected mixed-level subset, not full CIS compliance.
No CIS PDF is embedded. No compliance verdicts are embedded.

CURRENT COMPATIBILITY: DRAFT ONLY. Live validation on Batfish 2026.08.27
reports the new management settings as unrecognized. TwinSight's unchanged
parse gate correctly blocks this package. Do not use it as a ready demo upload.
The compliance implementation must preserve source evidence and explicitly
separate configuration assessment from unsupported forwarding analysis.

Added settings: USB auto installation, strong encryption, login retry/lockout,
idle timeout, and interface administrative access. Original policies (including
the ALL-service policy), routes, VLANs, addresses, shutdown settings, cabling,
requirements and dated service/interface observations are preserved.

The synthetic snapshot date describes this constructed fixture; retained
observations keep their own original dates. Configured management access is
not proof that a live management service or outside reachability was tested.

Only the two firewalls have declared software versions. Endpoint IOS configs
are stand-ins and must not be treated as actual Cisco routers for CIS audits.
Missing details in the other devices remain unknown.

Expected test outcomes and validation reports are kept outside this upload.
The Compliance analysis module is not implemented yet. Uploading this ZIP to
the current app will not create CIS results.

## Scope of this fixture (r2, 22 November 2026)

This is a CONSTRUCTED SYNTHETIC FIXTURE for backend compliance tests. It is not
a complete device export and imitates neither `show` nor
`show full-configuration` output:

- Some default values are written explicitly (I-FW `admintimeout 5`, P-FW
  `strong-crypto enable`) and most others are not written at all. A setting
  that is absent from these files is "not stated", not "at its default".
  Interfaces without an `allowaccess` line therefore have no stated
  administrative access, which an assessment reports as Unknown, not as a pass.
- There is no `#config-version=` header line, so no firmware version is
  observed from the configuration text. The only version information is the
  declared `software` object in assets.json, labelled synthetic.
- No `config system admin`, no `unset` lines, no VDOM wrapper
  (`config global` / `config vdom`). A real FortiGate export may contain all
  three.
- `config system auto-install` is written at the end of each firewall file.
  Real exports keep system sections together near the top. It was left in
  place because the engine warnings in the separate validation report were
  recorded against that position (lines 186-189 and 128-131 of r1).
- The manifest `snapshot_at` (22 November) is the date of this constructed
  fixture; retained observations keep their original October dates.
- The custom service named "ALL" (protocol IP) on I-FW stands in for the
  predefined FortiOS service of that name.

Change from r1: inside each interface block the `set allowaccess` line now
follows `set vdom` and `set ip`, as in a real export. Values are unchanged.
This changes the `allowaccess` line numbers by +2 relative to the r1
validation report (I-FW port1: line 12; P-FW port2: line 17). No other file
differs from r1. r2 has not been loaded into the engine.
