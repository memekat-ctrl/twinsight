# TwinSight backend

FastAPI backend for TwinSight: settings, `/health`, the database, sign-in (users, sessions, audit log), and snapshot package upload with a safety and consistency check.
`TwinSight_Baseline_01/` (next to this folder) stays untouched as the tested reference.

## First-time setup (Windows PowerShell)

```
cd backend
..\..\.venv\Scripts\Activate.ps1          # your venv lives in CyberDigitalTwin\.venv
python -m pip install -r requirements-dev.txt
copy .env.example .env
```

## Create the first admin (once)

There is no sign-up page. Create accounts from the command line; the password prompt is hidden:

```
python -m app.cli create-user --email you@example.com --role admin
```

Passwords need at least 12 characters. The database file is `backend/data/twinsight.db` (ignored by Git).

## Windows: a compiled file is blocked

Windows (Smart App Control or a company Application Control policy) can refuse to load compiled
library files (`.pyd`). It shows up as:

```
ImportError: DLL load failed ...: An Application Control policy has blocked this file.
```

This has happened with SQLAlchemy. SQLAlchemy also publishes a pure-Python build of the same version,
with no compiled files at all. Install it after `pip install -r requirements-dev.txt`:

```
python -m pip download --no-deps --only-binary=:all: --platform any --python-version 3.14 SQLAlchemy==2.1.5 -d $env:TEMP\twinsight_wheels
python -m pip install --force-reinstall --no-deps $env:TEMP\twinsight_wheels\sqlalchemy-2.1.5-py3-none-any.whl
python -c "from sqlalchemy.util._has_cython import HAS_CYEXTENSION; print(HAS_CYEXTENSION)"
```

The last line must print `False`. A fresh `pip install -r requirements.txt` brings the compiled build back,
so repeat these steps after reinstalling. If a different file is blocked, note its name: the fix depends on
the library.

## Run

```
python -m uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000/health (interactive docs: http://127.0.0.1:8000/docs).

Sign-in endpoints: `POST /auth/login`, `POST /auth/logout` (needs the `X-CSRF-Token` header), `GET /auth/me`.

Snapshot endpoints (signed in): `POST /snapshots` (upload a package ZIP; needs `X-CSRF-Token`), `GET /snapshots`, `GET /snapshots/{id}`.
Users see only their own snapshots; admins see all. Uploaded packages are stored under `backend/data/snapshots/` (ignored by Git).

### What the upload check does

1. **Safety, before unpacking:** size limit, total unpacked size (zip bombs), number of files, no paths escaping the folder, no links, no duplicates.
2. **Package consistency (static):** required files, valid JSON, hostnames match `assets.json`, every cable end is a known device port, requirements and evidence refer to known assets. Counts come from the package itself.
3. **Result:** `ready`, or `blocked` with every problem listed. Unsafe ZIPs are refused and nothing is stored.

This check does not run Batfish; parsing is checked by the analysis run below.

### Analysis runs (Batfish)

`POST /snapshots/{id}/analyse` (needs `X-CSRF-Token`) starts a run in the background; follow it with `GET /runs/{run_id}` or `GET /snapshots/{id}/runs`.
Each run loads the snapshot's `network/` folder into its own new Batfish network and applies the **parse gate**:

- every config was read (`PASSED` or `PARTIALLY_UNRECOGNIZED`), as many as the package declares;
- Batfish read the same number of cables as the package declares;
- the only tolerated warning is the exact line `set schedule "always"` reported as unrecognised syntax. Anything else, such as "Policy edit block ignored", **blocks** the run.

Run statuses: `queued`, `running`, `done` (gate passed), `blocked` (results would not be trustworthy), `failed` (for example, Batfish unreachable).
When the gate passes, every access requirement is checked with Batfish traffic questions:

- host scopes test that exact endpoint; network scopes test the modelled hosts inside them (a **sample**);
  a network with no modelled host left (e.g. "IT minus IT-PC") is tested with addresses injected at its gateway;
- "any" protocols/ports use the tested probe set (TCP 22/443/1433, UDP 53, ICMP) and are labelled **sample**;
- results are `pass`, `fail` or `unknown` (Batfish returned nothing, or there was nothing to test).

Service and interface requirements are checked against the recorded evidence (Python). A missing or
duplicated record means **unknown**; a recorded state is reported with its time and source, never as a live test.

Findings (`GET /runs/{id}/findings`, `GET /findings/{id}`) say only what the evidence shows. Each rule fires only
when its facts are present; otherwise the symptom is reported without a guessed cause.

| Type | When |
|---|---|
| `policy_deny` | required traffic is denied and Batfish names the deny policy |
| `missing_route` | denied after leaving through the default route, no more specific route exists, and a direct neighbour owns the destination network through another interface (names the route to restore) |
| `no_policy_permits` | denied, no named policy matched, and the missing-route facts are not all present |
| `port_shutdown` | the destination's interface or switch port is shut down in the configuration |
| `missing_vlan` | all three facts: failure on a gateway VLAN interface, destination port in that VLAN, trunk to the gateway not carrying it |
| `connectivity_failure` | any other failure: symptom only |
| `excess_access` | forbidden traffic gets through; violations naming the same permitting policy are grouped |
| `broad_rule` | a firewall policy (or ACL line) accepts any source, destination and service; linked to the violations it causes |
| `service_stopped` | a service is recorded stopped or not listening; says whether the network paths to it pass |
| `interface_recorded_down` | an interface is recorded down; no cause is inferred |

Requirement results (access, service, interface): `GET /runs/{id}/requirements`.

### Overview

`GET /snapshots/{id}/overview` returns, in one call: the snapshot, the package-check summary, the latest
run (any status) and the latest completed run, requirement counts (total and by kind) with coverage, and
finding counts by type with the five latest findings. Counts always come from the named completed run.

### AI (Groq)

Needs `TWINSIGHT_GROQ_API_KEY` in `backend/.env` (never in Git or chat). Default model `qwen/qwen3.8-27b`;
budgets and parameters are settings (see `.env.example`).

- `POST /findings/{id}/explain` (needs `X-CSRF-Token`): an on-demand explanation built ONLY from that finding's
  stored evidence (no configs). Two sections, WHAT HAPPENED and SUGGESTED NEXT STEP. An automatic checker looks for
  the wrong format, judgement words, contradicting wording, a missing policy/route/VLAN/interface, invented
  addresses, a missing requirement and claims that a change was applied. One retry is made with the problems
  listed; remaining problems are returned, never hidden. Every attempt is stored: `GET /findings/{id}/explanations`.
- `POST /snapshots/{id}/chat` (needs `X-CSRF-Token`): AI Analyst questions about one completed run, answered from
  its requirement results and findings, with the recent conversation. Answers are checked for invented addresses,
  judgement words and "applied" claims. `GET /snapshots/{id}/chat/{conversation_id}` returns your conversation.
- Groq rate limits are waited out once (up to `TWINSIGHT_LLM_RATE_LIMIT_MAX_WAIT_SECONDS`); other failures give a
  clear 503 message. The key never appears in messages or logs.
- Optional real test (a few hundred tokens): `$env:TWINSIGHT_LLM_LIVE_TEST="1"; python -m pytest tests/test_ai_live.py -s`

### Simulation Lab

Test a proposed fix on a COPY of the snapshot and compare it with the exact run it came from (`base_run_id`).
Nothing is ever applied to a device, and passing in simulation never marks the original finding resolved.

- `POST /findings/{id}/candidates` (needs `X-CSRF-Token`) with one structured change:

| `type` | Example |
|---|---|
| `firewall_policy` | `{"device": "i-fw", "operation": "set_action", "policy_id": "40", "action": "accept"}` (also `set_source`, `delete_policy`) |
| `static_route` | `{"device": "p-fw", "network": "10.10.30.0/24", "gateway": "10.0.0.6", "interface": "port2"}` |
| `trunk_vlan` | `{"device": "sw2", "interface": "GigabitEthernet0/24", "vlan": 40}` |
| `no_shutdown` | `{"device": "sw2", "interface": "GigabitEthernet0/2"}` |
| `assume_service` | `{"asset_id": "web-s", "service": "web"}`: evidence only, results are **projected** |

  The change is checked against the real config; anything that does not match is **rejected** with reasons and
  nothing is written. A valid change is applied to a new copy; the diff is returned.
- `POST /candidates/{id}/simulate` runs the full analysis on the copy. `GET /candidates/{id}` shows the
  comparison: fixed, still failing, newly failing, newly unknown, new findings, and a verdict
  (`fix_works`, `fix_has_side_effects`, `fix_incomplete`). Config fixes are **verified** by Batfish.
- `GET /candidates/{id}/export?format=report|diff` downloads a Markdown report or the configuration diff.
- `POST /findings/{id}/candidates/ai` (needs `X-CSRF-Token`): the AI proposes ONE change. It sees the finding's
  facts and the real names Python extracted from the configs (never raw config text), may only use the change
  types allowed for that finding type, and must reply in the strict JSON format (one retry with the errors).
  The proposal then goes through the same real-config validation. Simulation is always started by a human.
  `GET /candidates/{id}/proposal-log` shows every prompt, reply and problem.
- Optional real test (Groq tokens + Batfish time):
  `$env:TWINSIGHT_LLM_LIVE_TEST="1"; python -m pytest tests/test_ai_propose_live.py -s`

### Path explanation and remediation (Network page)

`POST /runs/{run_id}/paths/explain` (needs `X-CSRF-Token`), body
`{"source": "app-s", "destination": "db-s", "protocol": "TCP", "port": 1433, "kind": "explanation" | "remediation"}`.
The server checks ownership and that the run is completed, **re-tests the path itself**, and gives the AI only that
evidence (policy ACTION and Batfish DISPOSITION are labelled separately; intended access comes from this run's
requirement results for the exact flow). Each kind has its own 3-part format and checks, with one retry. Every attempt
is stored in the `path_explanations` table, never in chat history. The response includes the evidence used, so the
page can update if the path result changed.

### Network page data

- `GET /snapshots/{id}/topology[?run_id=]`: devices, cables and zones from the package; fault markers from ONE
  identified run (`markers_run`), by default the latest completed run. Before any analysis there are no markers.
- `POST /runs/{run_id}/paths` (needs `X-CSRF-Token`): test one flow, e.g.
  `{"source": "app-s", "destination": "db-s", "protocol": "TCP", "port": 1433}`. Returns the flow, the outcome
  (`accepted`, `failed` or `unknown`), the hops and, for a firewall deny, the deciding policy. `unknown` keeps
  Batfish's reason. It is a modelled forward flow, not a live test.

Existing databases gain new nullable columns automatically at startup (additive only); proper migrations come before any non-additive change.

### Real Batfish tests

`tests/test_batfish_live.py` runs only when Batfish is reachable on localhost:9996 and `TwinSight_Baseline_01/` sits next to `backend/`; otherwise it is skipped.
It includes end-to-end runs (upload, analyse, results, findings) for the baseline and scenarios S2 to S8. The expected answers live only in that test file.

```
python -m pytest -v -k batfish_live
```

- `"status": "ok"`: the backend runs and the Batfish port answers.
- `"status": "degraded"`: the backend runs, but Batfish is not reachable (for example the container is stopped: `docker start batfish`).

## Test

```
python -m pytest
```

The tests do not need Batfish (a temporary local listener stands in for it) and use a throwaway database, never `backend/data/`.
