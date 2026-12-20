# TwinSight frontend

React + TypeScript + Vite. It talks only to the TwinSight backend, through `/api` (the dev server forwards it to
`http://localhost:8000`), so the session cookie and CSRF token work without opening CORS.

## First time

Needs Node.js 22.12 or newer and **npm 11 or newer** (`node --version`, `npm --version`).
npm 10 crashes on this project with "Cannot read properties of null (reading 'edgesOut')"; `.npmrc` makes it
stop early with a clear "Unsupported engine" message instead. To upgrade npm: `npm install -g npm@11`.
Then, in this folder:

```
npm install
```

## Run

1. Start Batfish (Docker) and the backend, in `backend/` with the venv active:
   ```
   python -m uvicorn app.main:app --port 8000
   ```
2. In `frontend/`:
   ```
   npm run dev
   ```
3. Open http://localhost:5173 and sign in with a user created by `python -m app.cli create-user` (in `backend/`).

## Check

```
npm run typecheck
npm test
npm run build
```

## Build status

| Build | Pages |
|---|---|
| 1 | Login, app shell (sidebar, snapshot switcher, findings badge, account menu) |
| 2 | Home: upload, package check, Batfish analysis with live status, results of the latest completed run |
| 3 | Network: topology by cabling, fault markers from a named run, path testing |
| 4 | Alerts and finding detail |
| 5 | Simulation Lab: before/after map, proposals (AI or by hand), comparison, exports |
| 6 | Inventory: devices, recorded evidence, connections (functional) |
| 7 | TwinSight AI: chat grounded in one named run, with checked answers and evidence links |
