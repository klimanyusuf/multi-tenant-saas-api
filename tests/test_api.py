import json
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from saas import main
from saas.security import issue_token, sign_webhook, verify_webhook, WebhookRejected

SECRET = main.JWT_SECRET
WH = main.WEBHOOK_SECRET
client = TestClient(main.app)


def auth(tenant, role="admin", user="u1"):
    return {"Authorization": f"Bearer {issue_token(SECRET, user, tenant, role)}"}


def test_missing_or_bad_token_is_401():
    assert client.get("/v1/projects").status_code == 401
    assert client.get("/v1/projects", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_expired_token_is_401():
    expired = jwt.encode({"sub": "u", "tid": "t", "role": "admin", "exp": int(time.time()) - 5},
                         SECRET, algorithm="HS256")
    assert client.get("/v1/projects", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_alg_none_token_is_rejected():
    forged = jwt.encode({"sub": "u", "tid": "acme", "role": "admin", "exp": int(time.time()) + 60},
                        key=None, algorithm="none")
    assert client.get("/v1/projects", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_member_cannot_create_projects():
    r = client.post("/v1/projects", json={"name": "x"}, headers=auth("acme", role="member"))
    assert r.status_code == 403


def test_tenant_isolation_returns_404_not_403():
    created = client.post("/v1/projects", json={"name": "secret-acme"}, headers=auth("iso-acme")).json()
    own = client.get(f"/v1/projects/{created['id']}", headers=auth("iso-acme"))
    other = client.get(f"/v1/projects/{created['id']}", headers=auth("iso-globex"))
    assert own.status_code == 200
    assert other.status_code == 404  # identical to "does not exist": no existence leak


def test_listing_never_includes_other_tenants():
    client.post("/v1/projects", json={"name": "l-a"}, headers=auth("list-a"))
    client.post("/v1/projects", json={"name": "l-b"}, headers=auth("list-b"))
    names = {p["name"] for p in client.get("/v1/projects", headers=auth("list-a")).json()["items"]}
    assert "l-b" not in names and "l-a" in names


def test_keyset_pagination_has_no_duplicates():
    tenant = "page-t"
    for i in range(7):
        client.post("/v1/projects", json={"name": f"p{i}"}, headers=auth(tenant))
    seen, cursor = [], 0
    while True:
        page = client.get(f"/v1/projects?limit=3&after={cursor}", headers=auth(tenant)).json()
        seen += [p["id"] for p in page["items"]]
        if page["next_cursor"] is None:
            break
        cursor = page["next_cursor"]
    assert len(seen) == len(set(seen)) == 7


def test_webhook_signature_and_replay_window():
    body = json.dumps({"id": "evt_1", "tenant_id": "acme", "type": "paid"}).encode()
    now = int(time.time())
    header = sign_webhook(WH, body, now)
    verify_webhook(WH, body, header)  # fresh and correct
    with pytest.raises(WebhookRejected):
        verify_webhook(WH, body, sign_webhook(WH, body, now - 3600))  # replayed
    with pytest.raises(WebhookRejected):
        verify_webhook(WH, body + b" ", header)  # tampered body
    with pytest.raises(WebhookRejected):
        verify_webhook(WH, body, "garbage")


def test_webhook_is_idempotent_on_redelivery():
    body = json.dumps({"id": "evt_dup", "tenant_id": "acme", "type": "paid"}).encode()
    h = {"X-Signature": sign_webhook(WH, body, int(time.time()))}
    first = client.post("/v1/webhooks/payments", content=body, headers=h).json()
    second = client.post("/v1/webhooks/payments", content=body, headers=h).json()
    assert first["duplicate"] is False and second["duplicate"] is True


def test_webhook_rejects_bad_signature():
    body = b'{"id":"evt_x","tenant_id":"acme"}'
    r = client.post("/v1/webhooks/payments", content=body, headers={"X-Signature": "t=1,v1=00"})
    assert r.status_code == 401
