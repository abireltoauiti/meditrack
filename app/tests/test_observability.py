"""Journaux structurés : contenu utile à la détection, aucune donnée sensible."""
import json

import pytest

from meditrack import observability

from .conftest import PASSWORD, login


@pytest.fixture()
def logs(capsys):
    def read():
        out = capsys.readouterr().out
        return [json.loads(line) for line in out.splitlines() if line.startswith("{")]

    return read


def test_every_request_has_correlation_id(world, logs):
    c = world["client"]
    logs()
    res = c.get("/api/records", headers={**world["h"]["alice"], "X-Correlation-ID": "demo-1234-abcd"})
    assert res.headers["x-correlation-id"] == "demo-1234-abcd"
    entries = [e for e in logs() if e.get("event") == "http.request"]
    assert entries[-1]["correlation_id"] == "demo-1234-abcd"
    assert entries[-1]["route"] == "/api/records"
    assert entries[-1]["user_id"] == world["ids"]["alice"]


def test_invalid_correlation_id_replaced(client):
    res = client.get("/health", headers={"X-Correlation-ID": "<script>"})
    assert res.headers["x-correlation-id"] != "<script>"


def test_injection_attempt_logged_without_value(world, logs):
    c = world["client"]
    logs()
    c.get("/api/patients/search", params={"q": "x' UNION SELECT password_hash FROM users --"}, headers=world["h"]["doc"])
    events = [e for e in logs() if e.get("event") == "security.injection_attempt"]
    assert events and events[0]["param"] == "q" and events[0]["pattern"] == "sql"
    assert events[0]["user_id"] is None or isinstance(events[0]["user_id"], int)
    raw = json.dumps(events)
    assert "UNION" not in raw and "password_hash" not in raw


def test_access_denied_logged(world, logs):
    c = world["client"]
    logs()
    c.get(f"/api/records/{world['rec']['alice']}", headers=world["h"]["bob"])
    events = [e for e in logs() if e.get("event") == "security.access_denied"]
    assert events[0]["user_id"] == world["ids"]["bob"]
    assert events[0]["resource"] == "medical_record"
    assert "Diagnostic" not in json.dumps(events)


def test_failed_login_logged_without_email_or_password(world, logs):
    c = world["client"]
    logs()
    c.post("/api/auth/login", json={"email": "alice@example.test", "password": "wrong-" + PASSWORD})
    events = [e for e in logs() if e.get("event") == "security.auth_failed"]
    assert events[0]["account_ref"] == observability.account_ref("alice@example.test")
    raw = json.dumps(events)
    assert "alice@example.test" not in raw and PASSWORD not in raw


def test_no_token_in_logs(world, logs):
    c = world["client"]
    logs()
    h = login(c, "alice@example.test")
    c.get("/api/auth/me", headers=h)
    token = h["Authorization"].split()[1]
    assert token not in json.dumps(logs())
