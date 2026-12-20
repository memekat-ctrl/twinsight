# TwinSight

TwinSight is a **cyber digital twin for network configuration analysis**. You upload a package describing a network
(device configurations, cabling, assets, access requirements and recorded evidence) and TwinSight builds an offline
model of it, checks the requirements against that model, diagnoses why a requirement fails, explains the finding in
plain language, and lets you test a proposed fix on a copy before anything is changed.

Nothing is ever deployed to a real device: every result is a simulation on the uploaded configuration.

This is a BSc capstone project at **Bahrain Polytechnic**, developed during an industry placement at
**Bapco Energies**. The packages and test fixtures in this repository are synthetic; no production configuration is
included.

## What it does

- **Package check and analysis** – validates an uploaded package, then analyses the network with Batfish and reports
  each access requirement as pass, fail or unknown.
- **Diagnosis** – identifies the deciding rule, route, VLAN or interface behind a failure, and keeps what is confirmed
  apart from what is only possible.
- **Network map and path analysis** – an interactive topology with the modelled path of any tested flow.
- **Simulation Lab** – applies a candidate change to a copy of the configuration, re-runs the analysis and gives a
  verdict on whether the fix works, is incomplete, has side effects or needs review.
- **Working twin** – applied fixes accumulate as versions that can be compared, downloaded and rolled back.
- **Compliance** – deterministic checks of FortiOS and Cisco ASA configuration text against selected benchmark
  recommendations.
- **TwinSight AI** – explanations and chat grounded in the stored analysis, with automated checks on every answer.

## Stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, SQLAlchemy, SQLite |
| Network analysis | Batfish, through pybatfish |
| Frontend | React 19, TypeScript, Vite, Cytoscape.js |
| Language model | Groq LLM API |
| Tests | pytest (backend), Vitest and Testing Library (frontend) |
| Deployment | Docker Compose: Batfish, the backend, and the built frontend served by nginx |

## Running it

See **[DOCKER.md](DOCKER.md)**: one `docker compose up` starts Batfish, the backend and the frontend. You need Docker
and a Groq API key, which goes in a local `.env` file copied from `.env.example`. The `.env` file is never committed.

For development without Docker, see [backend/README.md](backend/README.md) and
[frontend/README.md](frontend/README.md).

## Repository layout

| Path | Contents |
|---|---|
| `backend/app/` | API routes, services (analysis, diagnosis, simulation, compliance, AI), models and schemas |
| `backend/tests/` | Backend test suite and fixtures |
| `backend/tools/physical_lab/` | Builder for the laboratory upload packages |
| `frontend/src/` | Pages, components, API client and the frontend test suite |
| `frontend/src/guide/` | The user guide and the package guide, also shown inside the app |
| `docs/pseudocode/` | Pseudocode for the two core algorithms |
| `TwinSight_Baseline_01/` | The synthetic baseline package, its fault scenarios and the scripts that check them |

## Guides and pseudocode

- **User guide:** [frontend/src/guide/TwinSight_User_Guide.md](frontend/src/guide/TwinSight_User_Guide.md)
- **Package guide** (how to build an upload package):
  [frontend/src/guide/TwinSight_Package_Guide.md](frontend/src/guide/TwinSight_Package_Guide.md)
- **Requirement verdict** – how one requirement is judged from its tested flows:
  [docs/pseudocode/check_requirement.txt](docs/pseudocode/check_requirement.txt)
- **Candidate verdict** – how a simulated fix is assessed:
  [docs/pseudocode/assess.txt](docs/pseudocode/assess.txt)

Both guides are also available from the Guide page of the running application.

## Tests

| Suite | Tests | Command |
|---|---|---|
| Backend | 1,187 | `python -m pytest -q` in `backend/` |
| Frontend | 492 | `npx vitest run` in `frontend/` |

Backend tests whose names contain `batfish_live` need a running Batfish container; the rest run without it
(`python -m pytest -q -k "not batfish_live"`).
