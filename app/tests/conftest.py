"""Fixtures communes : base SQLite en mémoire, client HTTP, comptes de test.

Les secrets ci-dessous sont générés à chaque exécution : aucun secret n'est écrit dans le dépôt.
"""
import os
import secrets

os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("DATABASE_URL", "sqlite://")

# Mot de passe des comptes de test, différent à chaque exécution.
PASSWORD = "Aa1-" + secrets.token_urlsafe(16)

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from meditrack import db
from meditrack.main import app
from meditrack.security import hash_password


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    db.set_engine(engine)
    db.init_db()
    with TestClient(app) as c:
        yield c
    db.metadata.drop_all(engine)


def make_user(role, email, password=None, full_name=None):
    with db.get_engine().begin() as conn:
        return conn.execute(
            db.users.insert().values(
                email=email,
                password_hash=hash_password(password or PASSWORD),
                full_name=full_name or email.split("@")[0],
                role=role,
                disabled=False,
                created_at=db.now(),
            )
        ).inserted_primary_key[0]


def login(client, email, password=None):
    res = client.post("/api/auth/login", json={"email": email, "password": password or PASSWORD})
    assert res.status_code == 200, res.text
    return {"Authorization": "Bearer " + res.json()["access_token"]}


@pytest.fixture()
def world(client):
    """Deux patients, un médecin, un administrateur, et un dossier par patient."""
    ids = {
        "alice": make_user("patient", "alice@example.test", full_name="Alice Martin"),
        "bob": make_user("patient", "bob@example.test", full_name="Bob Durand"),
        "doc": make_user("doctor", "doc@example.test", full_name="Dr Sana Trabelsi"),
        "admin": make_user("admin", "admin@example.test"),
    }
    h = {name: login(client, f"{name}@example.test") for name in ids}
    rec = {}
    for patient in ("alice", "bob"):
        res = client.post(
            "/api/records",
            headers=h["doc"],
            json={"patient_id": ids[patient], "diagnosis": f"Diagnostic {patient}", "notes": "confidentiel"},
        )
        assert res.status_code == 201, res.text
        rec[patient] = res.json()["id"]
    return {"ids": ids, "h": h, "rec": rec, "client": client}
