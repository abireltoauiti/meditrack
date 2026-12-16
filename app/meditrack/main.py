"""Point d'entrée de MediTrack : API + interface web statique."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from sqlalchemy import insert, select, text

from . import config, db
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
                    created_at=db.now(),
                )
            )


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    bootstrap_admin()
    yield


app = FastAPI(title="MediTrack", debug=config.DEBUG, lifespan=lifespan)

for module in (auth, records, appointments, patients, admin):
    app.include_router(module.router)


@app.get("/health", include_in_schema=False)
def health():
    with db.get_engine().connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status": "ok"}


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
