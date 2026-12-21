from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from supplyguard.lab import VARIANTS, FakeVerifier
from supplyguard_api.main import create_app

FAKE = FakeVerifier()
BY = {v.name: v for v in VARIANTS}
TOK = {"dep": "d" * 32, "ing": "i" * 32, "camila": "c" * 32, "laura": "l" * 32}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SUPPLYGUARD_DEPLOYER_TOKEN", TOK["dep"])
    monkeypatch.setenv("SUPPLYGUARD_INGEST_TOKEN", TOK["ing"])
    monkeypatch.setenv("SUPPLYGUARD_ANALYSTS", f"camila={TOK['camila']},laura={TOK['laura']}")
    return TestClient(create_app(f"sqlite:///{tmp_path / 't.db'}", verifier=FAKE))


def h(who):
    return {"Authorization": f"Bearer {TOK[who]}"}


def admit(c, name, who="dep"):
    return c.post("/api/admission", json={"image": FAKE.ref(BY[name])}, headers=h(who))


def test_admission_requires_deployer_token(client):
    assert client.post("/api/admission", json={"image": FAKE.ref(BY["buena"])}).status_code == 401
    assert admit(client, "buena", who="camila").status_code == 401
    r = admit(client, "buena")
    assert r.status_code == 200 and r.json()["allowed"]
    assert admit(client, "sin-firma").json()["failed"] == ["firma", "sbom", "procedencia"]
    s = client.get("/api/summary").json()
    assert (s["decisions"], s["allowed"], s["denied"]) == (2, 1, 1) and s["by_rule"]["firma"] == 1
    d = client.get(f"/api/decisions/{r.json()['id']}").json()
    assert len(d["rules"]) == 8 and d["requested_by"] == "despliegue"


def test_vex_exception_flow(client):
    name = "vulnerable-con-excepcion"
    assert admit(client, name).json()["failed"] == ["vulnerabilidades"]
    body = {"digest": FAKE.digests[name], "advisory": "ACME-2026-0001", "justification": "vulnerable_code_not_in_execute_path",
            "reason": "El módulo de PDF no se usa en la tienda.", "expires_on": str(date.today() + timedelta(days=30))}
    assert client.post("/api/exceptions", json=body).status_code == 401
    assert client.post("/api/exceptions", json={**body, "advisory": "CVE-0000-1"}, headers=h("camila")).status_code == 422
    assert client.post("/api/exceptions", json={**body, "justification": "confía"}, headers=h("camila")).status_code == 422
    too_long = str(date.today() + timedelta(days=91))
    assert client.post("/api/exceptions", json={**body, "expires_on": too_long}, headers=h("camila")).status_code == 422
    assert client.post("/api/exceptions", json={**body, "expires_on": str(date.today())}, headers=h("camila")).status_code == 422
    r = client.post("/api/exceptions", json=body, headers=h("camila"))
    assert r.status_code == 201 and r.json()["approved_by"] == "camila"
    assert client.post("/api/exceptions", json=body, headers=h("laura")).status_code == 409
    assert admit(client, name).json()["allowed"]
    assert admit(client, "vulnerable").json()["failed"] == ["vulnerabilidades"]   # la excepción no se contagia
    eid = r.json()["id"]
    assert client.post(f"/api/exceptions/{eid}/revoke", headers=h("laura")).json()["revoked_by"] == "laura"
    assert client.post(f"/api/exceptions/{eid}/revoke", headers=h("laura")).status_code == 409
    assert not admit(client, name).json()["allowed"]
    assert [a["action"] for a in client.get("/api/audit").json()] == ["revocar_excepcion", "crear_excepcion"]


def test_kubernetes_webhook(client):
    def review(*names, uid="u1"):
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {
            "uid": uid, "namespace": "tienda",
            "object": {"spec": {"containers": [{"name": n, "image": FAKE.ref(BY[n])} for n in names]}}}}
    r = client.post("/validate", json=review("buena")).json()
    assert r["response"] == {"uid": "u1", "allowed": True} and r["kind"] == "AdmissionReview"
    r = client.post("/validate", json=review("buena", "licencia-agpl", uid="u2")).json()["response"]
    assert not r["allowed"] and r["status"]["code"] == 403 and "licencias" in r["status"]["message"]
    empty = {"request": {"uid": "u3", "object": {"spec": {}}}}
    assert client.post("/validate", json=empty).json()["response"]["allowed"] is False


def test_runs_require_ingest_and_policy_is_public(client):
    assert client.post("/api/runs", json={"label": "x", "report": {}}).status_code == 401
    assert client.post("/api/runs", json={"label": "x", "report": {"tp": 1}}, headers=h("ing")).status_code == 201
    assert client.get("/api/summary").json()["latest_run"]["report"] == {"tp": 1}
    p = client.get("/api/policy").json()
    assert p["trusted_keys"] == ["cosign.pub"] and len(p["rules"]) == 8
