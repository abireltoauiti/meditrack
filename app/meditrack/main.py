"""Point d'entrée de MediTrack : API + interface web statique."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import insert, literal, select

from . import config, db
from .observability import logger, observability_middleware, setup_logging
from .routes import admin, appointments, auth, patients, records
from .security import hash_password


def bootstrap_admin():
    """Crée le compte administrateur initial s'il est configuré et absent."""
    if not (config.ADMIN_EMAIL and config.ADMIN_PASSWORD):
        return
    with db.get_engine().begin() as conn:
        exists = conn.execute(
            select(db.users.c.id).where(db.users.c.email == config.ADMIN_EMAIL.lower())
        ).first()
        if exists is None:
            conn.execute(
                insert(db.users).values(
                    email=config.ADMIN_EMAIL.lower(),
                    password_hash=hash_password(config.ADMIN_PASSWORD),
                    full_name="Administrateur",
                    role="admin",
                    disabled=False,
                    created_at=db.now(),
                )
            )


setup_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    bootstrap_admin()
    yield


app = FastAPI(
    title="MediTrack",
    debug=config.DEBUG,
    lifespan=lifespan,
    docs_url="/docs" if config.EXPOSE_OPENAPI else None,
    redoc_url=None,
    openapi_url="/openapi.json" if config.EXPOSE_OPENAPI else None,
)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


app.middleware("http")(observability_middleware)


@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception):
    logger.error("unhandled_error", exc_info=exc, extra={"fields": {"event": "app.error"}})
    # Réponse générique : ni trace, ni requête SQL, ni type d'exception côté client.
    return JSONResponse({"detail": "Erreur interne"}, status_code=500)

for module in (auth, records, appointments, patients, admin):
    app.include_router(module.router)


@app.get("/health", include_in_schema=False)
def health():
    with db.get_engine().connect() as conn:
        conn.execute(select(literal(1)))
    return {"status": "ok"}


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
