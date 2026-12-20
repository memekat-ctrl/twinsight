"""TwinSight backend entry point.

Run from the backend folder:
    python -m uvicorn app.main:app --reload
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app import __version__
from app.api.ai import router as ai_router
from app.api.auth import router as auth_router
from app.api.google_auth import router as google_auth_router
from app.api.compliance import router as compliance_router
from app.api.health import router as health_router
from app.api.runs import router as runs_router
from app.api.simulation import router as simulation_router
from app.api.twin import router as twin_router
from app.api.snapshots import router as snapshots_router
from app.api.topology import router as topology_router
from app.api.users import router as users_router
from app.core.config import get_settings
from app.core.database import init_db

UPLOAD_PATH = "/snapshots"
MULTIPART_OVERHEAD = 1024 * 1024  # room for form boundaries and headers


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


_docs = get_settings().expose_docs   # TWINSIGHT_EXPOSE_DOCS=true turns the interactive docs on
app = FastAPI(title="TwinSight API", version=__version__, lifespan=lifespan,
              docs_url="/docs" if _docs else None, redoc_url="/redoc" if _docs else None,
              openapi_url="/openapi.json" if _docs else None)


@app.middleware("http")
async def limit_upload_size(request: Request, call_next):
    """Refuse oversized uploads from the declared length, before the body is read."""
    if request.method == "POST" and request.url.path == UPLOAD_PATH:
        length = request.headers.get("content-length")
        limit = get_settings().max_upload_mb * 1024 * 1024 + MULTIPART_OVERHEAD
        if length is None or not length.isdigit():
            return JSONResponse({"detail": "Upload size must be declared."}, status_code=411)
        if int(length) > limit:
            return JSONResponse({"detail": "The upload is too large."}, status_code=413)
    return await call_next(request)


app.include_router(health_router)
app.include_router(auth_router)
app.include_router(google_auth_router)
app.include_router(users_router)
app.include_router(snapshots_router)
app.include_router(runs_router)
app.include_router(topology_router)
app.include_router(ai_router)
app.include_router(simulation_router)
app.include_router(twin_router)
app.include_router(compliance_router)
