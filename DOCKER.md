# Running TwinSight with Docker Compose

Three services from one command: **Batfish** (`batfish/allinone`), the **FastAPI backend**, and the **built frontend
served by nginx**. The browser talks only to nginx; `/api/...` is forwarded to the backend with the `/api` prefix
removed, exactly like the Vite dev proxy, so cookies stay same-origin. Baseline: the submission build.

Files added at the repo root and in the two app folders:

```
docker-compose.yml        backend/Dockerfile        frontend/Dockerfile
.env.example              backend/.dockerignore     frontend/nginx.conf
DOCKER.md                                           frontend/.dockerignore
```

Nothing in `backend/app` or `frontend/src` changes.

## 1. Build and start

```
cd twinsight
copy .env.example .env            # PowerShell; on macOS/Linux: cp .env.example .env
notepad .env                      # fill in TWINSIGHT_GROQ_API_KEY; for a plain-HTTP local demo uncomment TWINSIGHT_COOKIE_SECURE=false
docker compose up --build -d
docker compose ps                 # wait until batfish and backend are "healthy" (first Batfish start: 1–3 minutes)
```

First build downloads the Batfish image (~1 GB) and builds the backend (Python 3.14) and the frontend
(`npm ci`, `npm run build` → `dist/`). The UI is at **http://localhost:8080** (change with `TWINSIGHT_WEB_PORT`).

Why `TWINSIGHT_COOKIE_SECURE=false` locally: the session cookie is `Secure` by default, and browsers do not send a
Secure cookie over plain HTTP, so login would appear to succeed and immediately forget you. Behind HTTPS leave it unset.

## 2. Create the first admin (once)

There is no sign-up page. Run the CLI inside the backend container (the password prompt is hidden):

```
docker compose exec backend python -m app.cli create-user --email you@example.com --role admin
```

Passwords need at least 12 characters. The account is written to the SQLite file on the `twinsight-data` volume.

## 3. Verify

Health, through nginx (same path the UI uses):

```
curl http://localhost:8080/api/health
```

Expected `{"status": "ok"}` with Batfish reachable (administrators can see the version and engine address at
`/api/health/details` after signing in); `"degraded"` means the backend is up but cannot reach Batfish
(check `docker compose logs batfish`).

Login: open http://localhost:8080, sign in with the admin account, upload a package (for example `GulfTech_r6_baseline.zip`),
run the analysis. The request path in the browser's network tab is `/api/...` on the same origin; the backend sees it
without the prefix.

Further accounts: after the first administrator (the `create-user` command above), use **Manage Users** in the app
(administrators only): add a password account as Analyst or Administrator, change roles, deactivate (signs the person
out everywhere and blocks password and Google sign-in) or reactivate. An administrator cannot demote or deactivate
their own account, and the last active administrator cannot be demoted or deactivated by anyone. The initial password
you hand over keeps working after the first sign-in.

Sign in with Google (optional): put `TWINSIGHT_GOOGLE_CLIENT_ID`, `TWINSIGHT_GOOGLE_CLIENT_SECRET` and
`TWINSIGHT_PUBLIC_BASE_URL` in `.env` (see `.env.example`) and `docker compose up -d --build backend web`. By default
Google only signs in to accounts an administrator created and the user has connected from the account menu — an unknown
Google account is told to ask the administrator. For a local demo of first-time Google sign-up add
`TWINSIGHT_GOOGLE_AUTO_CREATE=true` to `.env` and recreate the backend (`docker compose up -d backend`); a new Google
user then gets an Analyst account with an empty workspace. Leave it unset on any shared or company instance: one
TwinSight instance is one organisation, and an Administrator can see every snapshot on it.

Persistence (users, snapshots, runs, candidates all live under `/data` on the named volume):

```
docker compose down              # stops and removes the containers, keeps the volumes
docker compose up -d
```

Sign in again: the account, the uploaded snapshot and its runs are still there. `docker volume ls` shows
`twinsight_twinsight-data` and `twinsight_batfish-data`. Only `docker compose down -v` deletes them — don't, unless you
want a clean slate.

## 4. Everyday commands

```
docker compose logs -f backend          # backend log (analysis, AI calls)
docker compose up --build -d web        # rebuild the frontend after a UI change
docker compose up --build -d backend    # rebuild the backend after a code change
docker compose restart batfish          # if Batfish wedges
docker compose down                     # stop everything, keep data
```

The existing local workflow can continue using your standalone Batfish on localhost. The Compose backend uses its own Batfish on the internal Docker network.

## 5. Notes and limits

- **HTTPS** is not terminated here. For a real deployment put a TLS proxy (Caddy, nginx with certificates, a corporate
  reverse proxy) in front of port 8080 and leave `TWINSIGHT_COOKIE_SECURE` at its default `true`.
- The backend container runs as root in the image; fine for a lab, not for production hardening.
- The interactive API docs (`/api/docs`, `/api/redoc`, `/api/openapi.json`) are off by default; set
  `TWINSIGHT_EXPOSE_DOCS=true` in `.env` and recreate the backend to turn them on for development.
- nginx sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy:
  strict-origin-when-cross-origin` and a same-origin `Content-Security-Policy` (see `frontend/nginx.conf`); styles
  also allow `'unsafe-inline'` because the map library sets inline styles on its canvases, scripts do not. HSTS is
  deliberately not sent while TwinSight runs on plain http; add it at the TLS proxy.
- Batfish memory: on an 8 GB laptop uncomment `mem_limit: 4g` for the `batfish` service.
- `docker compose exec backend python -m pytest` would need the tests in the image; they are excluded by
  `.dockerignore` to keep it small — run tests from the venv as before.
- Verified here: YAML and `docker compose config` render cleanly. **Not verified here**: image builds and a live run
  (no Docker daemon in the build workspace) — the first `docker compose up --build` on your laptop is the test.
  The usual first-run fixes, if any, are a wheel missing for Python 3.14 (switch the backend base image to
  `python:3.13-slim`) or a Node version mismatch (the frontend needs Node ≥ 22.12; the image is `node:22-alpine`).
