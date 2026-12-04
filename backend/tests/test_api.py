from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
KEY = {"X-API-Key":"dev-change-me"}

def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

def test_check_requires_key():
    r = client.post("/api/check", json={"url":"https://example.org"})
    assert r.status_code == 401

def test_check_url():
    r = client.post("/api/check", headers=KEY, json={"url":"https://example.org"})
    assert r.status_code == 200
    assert r.json()["verdict"] in ("phishing","legitimate")

def test_allowlist_override():
    client.post("/api/lists", headers=KEY, json={"domain":"my-safe-test.example","list_type":"allow","note":"test"})
    r = client.post("/api/check", headers=KEY, json={"url":"https://my-safe-test.example/login"})
    assert r.json()["verdict"] == "legitimate"
    assert r.json()["override"] == "allowlist"
