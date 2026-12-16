"""Tests de régression de sécurité : un test par faille du registre (docs/security/01).

Chaque test ÉCHOUE sur la version vulnérable et PASSE après le correctif correspondant.
"""
from meditrack import config
from meditrack.main import app

from .conftest import PASSWORD, login

# F1 — injection SQL dans la recherche de patients
UNION_PAYLOAD = "zzz') UNION SELECT id, email, password_hash FROM users --"


def test_f1_search_union_injection_leaks_nothing(world):
    c, h = world["client"], world["h"]
    res = c.get("/api/patients/search", params={"q": UNION_PAYLOAD}, headers=h["doc"])
    assert res.status_code == 200
    assert res.json() == [], "la charge UNION ne doit renvoyer aucune ligne"
    assert "$2b$" not in res.text, "aucune empreinte de mot de passe ne doit sortir"


def test_f1_quote_does_not_break_query(world):
    c, h = world["client"], world["h"]
    res = c.get("/api/patients/search", params={"q": "O'Brien"}, headers=h["doc"])
    assert res.status_code == 200


# F2 — accès direct au dossier médical d'un autre patient (IDOR)
def test_f2_patient_cannot_read_other_patient_record(world):
    c, h = world["client"], world["h"]
    res = c.get(f"/api/records/{world['rec']['alice']}", headers=h["bob"])
    assert res.status_code == 404
    assert "Diagnostic alice" not in res.text


def test_f2_admin_cannot_read_health_data(world):
    c, h = world["client"], world["h"]
    res = c.get(f"/api/records/{world['rec']['alice']}", headers=h["admin"])
    assert res.status_code == 404


def test_f2_other_doctor_cannot_read_record(world):
    c, h = world["client"], world["h"]
    from .conftest import make_user

    make_user("doctor", "doc2@example.test")
    h2 = login(c, "doc2@example.test")
    assert c.get(f"/api/records/{world['rec']['alice']}", headers=h2).status_code == 404


def test_f2_author_doctor_can_read_record(world):
    c, h = world["client"], world["h"]
    assert c.get(f"/api/records/{world['rec']['alice']}", headers=h["doc"]).status_code == 200


# F3 — élévation de rôle à l'inscription (affectation de masse du champ "role")
def test_f3_register_cannot_choose_role(client):
    res = client.post(
        "/api/auth/register",
        json={"email": "eve@example.test", "password": PASSWORD, "full_name": "Eve", "role": "admin"},
    )
    assert res.status_code in (201, 422)
    if res.status_code == 201:
        h = login(client, "eve@example.test")
        assert client.get("/api/auth/me", headers=h).json()["role"] == "patient"
        assert client.get("/api/admin/users", headers=h).status_code == 403


# F6 — mauvaise configuration : mode debug, documentation interactive exposée
def test_f6_debug_disabled():
    assert app.debug is False
    assert config.DEBUG is False


def test_f6_interactive_docs_not_exposed(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_f6_security_headers(client):
    res = client.get("/")
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert "default-src 'self'" in res.headers.get("content-security-policy", "")
    assert res.headers.get("x-frame-options") == "DENY"


# F5 — bibliothèque JWT : seul HS256 est accepté, un jeton « alg: none » est refusé
def test_f5_unsigned_token_refused(world):
    import base64
    import json

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    forged = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": str(world["ids"]["admin"]), "exp": 4102444800}) + "."
    res = world["client"].get("/api/auth/me", headers={"Authorization": "Bearer " + forged})
    assert res.status_code == 401


def test_f5_vulnerable_jwt_library_absent():
    import importlib.util

    assert importlib.util.find_spec("jose") is None or "python-jose" not in open(
        __import__("pathlib").Path(__file__).parents[1] / "requirements.txt"
    ).read()


# F4 — aucun secret par défaut : sans clé JWT fournie, l'application refuse de démarrer
def test_f4_app_refuses_to_start_without_secrets():
    import subprocess
    import sys
    from pathlib import Path

    env = {"PATH": "/usr/bin:/bin", "DATABASE_URL": "sqlite://"}
    out = subprocess.run(
        [sys.executable, "-c", "import meditrack.config"],
        cwd=Path(__file__).parents[1], env=env, capture_output=True, text=True,
    )
    assert out.returncode != 0
    assert "JWT_SECRET" in out.stderr


def test_f4_short_jwt_secret_refused():
    import subprocess
    import sys
    from pathlib import Path

    env = {"PATH": "/usr/bin:/bin", "DATABASE_URL": "sqlite://", "JWT_SECRET": "trop-court"}
    out = subprocess.run(
        [sys.executable, "-c", "import meditrack.config"],
        cwd=Path(__file__).parents[1], env=env, capture_output=True, text=True,
    )
    assert out.returncode != 0
