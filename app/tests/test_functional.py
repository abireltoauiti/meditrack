"""Parcours fonctionnels : ce que l'application doit savoir faire."""
from .conftest import PASSWORD, login


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_home_page_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "MediTrack" in res.text


def test_register_then_login(client):
    res = client.post(
        "/api/auth/register",
        json={"email": "new@example.test", "password": PASSWORD, "full_name": "Nour Ali"},
    )
    assert res.status_code == 201
    h = login(client, "new@example.test")
    me = client.get("/api/auth/me", headers=h).json()
    assert me["role"] == "patient"
    assert "password_hash" not in me


def test_wrong_password_refused(world):
    c = world["client"]
    res = c.post("/api/auth/login", json={"email": "alice@example.test", "password": "x" * 12})
    assert res.status_code == 401


def test_patient_books_appointment(world):
    c, h, ids = world["client"], world["h"], world["ids"]
    doctors = c.get("/api/doctors", headers=h["alice"]).json()
    assert [d["id"] for d in doctors] == [ids["doc"]]
    res = c.post(
        "/api/appointments",
        headers=h["alice"],
        json={"doctor_id": ids["doc"], "starts_at": "2027-01-15T09:30:00Z", "reason": "Contrôle"},
    )
    assert res.status_code == 201
    assert len(c.get("/api/appointments", headers=h["alice"]).json()) == 1
    assert len(c.get("/api/appointments", headers=h["doc"]).json()) == 1
    assert c.get("/api/appointments", headers=h["bob"]).json() == []


def test_patient_lists_only_own_records(world):
    c, h = world["client"], world["h"]
    mine = c.get("/api/records", headers=h["alice"]).json()
    assert [r["id"] for r in mine] == [world["rec"]["alice"]]


def test_patient_reads_own_record(world):
    c, h = world["client"], world["h"]
    res = c.get(f"/api/records/{world['rec']['alice']}", headers=h["alice"])
    assert res.status_code == 200
    assert res.json()["diagnosis"] == "Diagnostic alice"


def test_doctor_searches_patients(world):
    c, h = world["client"], world["h"]
    res = c.get("/api/patients/search", params={"q": "ali"}, headers=h["doc"])
    assert res.status_code == 200
    assert [p["full_name"] for p in res.json()] == ["Alice Martin"]


def test_patient_cannot_search(world):
    res = world["client"].get("/api/patients/search", params={"q": "a"}, headers=world["h"]["alice"])
    assert res.status_code == 403


def test_admin_creates_doctor(world):
    c, h = world["client"], world["h"]
    res = c.post(
        "/api/admin/users",
        headers=h["admin"],
        json={"email": "doc2@example.test", "password": PASSWORD + "-staff", "full_name": "Dr Ali", "role": "doctor"},
    )
    assert res.status_code == 201
    assert c.post("/api/admin/users", headers=h["doc"], json={}).status_code in (403, 422)


def test_unauthenticated_refused(client):
    assert client.get("/api/records").status_code == 401


def test_admin_disables_account_and_existing_token_dies(world):
    c, h, ids = world["client"], world["h"], world["ids"]
    assert c.get("/api/records", headers=h["bob"]).status_code == 200
    assert c.post(f"/api/admin/users/{ids['bob']}/disable", headers=h["admin"]).status_code == 200
    assert c.get("/api/records", headers=h["bob"]).status_code == 401          # jeton déjà émis refusé
    res = c.post("/api/auth/login", json={"email": "bob@example.test", "password": PASSWORD})
    assert res.status_code == 401                                              # reconnexion refusée
    assert c.post(f"/api/admin/users/{ids['bob']}/enable", headers=h["admin"]).status_code == 200
    assert c.post(f"/api/admin/users/{ids['bob']}/disable", headers=h["doc"]).status_code == 403
