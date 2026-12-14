"""Integration level: GitHub webhook security and A2A protocol endpoints."""
import hashlib
import hmac
import json

from fastapi.testclient import TestClient


def _sign(body: bytes, secret: str = "test-secret") -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _client():
    from services.orchestrator.main import app

    return TestClient(app)


def test_unsigned_webhook_rejected():
    c = _client()
    r = c.post("/webhooks/github", content=b"{}", headers={"X-GitHub-Event": "pull_request"})
    assert r.status_code == 401
    r = c.post("/webhooks/github", content=b"{}", headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=00"})
    assert r.status_code == 401


def test_signed_webhook_ignores_other_events_and_dedupes(monkeypatch):
    from services.orchestrator import webhook

    started = []
    monkeypatch.setattr(webhook.runner, "start_scan", lambda *a, **k: started.append(k) or k.get("scan_id"))
    c = _client()
    body = json.dumps({"action": "closed"}).encode()
    r = c.post("/webhooks/github", content=body, headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign(body),
                                                          "X-GitHub-Delivery": "d-0"})
    assert r.json()["status"] == "ignored"
    payload = {"action": "opened", "pull_request": {
        "number": 7, "title": "t", "html_url": "u", "user": {"login": "dev"},
        "head": {"sha": "a" * 40, "ref": "feature", "repo": {"clone_url": "https://github.com/o/r.git"}},
        "base": {"ref": "main", "repo": {"name": "r", "owner": {"login": "o"}, "clone_url": "https://github.com/o/r.git"}}}}
    body = json.dumps(payload).encode()
    headers = {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign(body), "X-GitHub-Delivery": "d-1"}
    first = c.post("/webhooks/github", content=body, headers=headers)
    second = c.post("/webhooks/github", content=body, headers=headers)
    assert first.status_code == 202 and first.json()["status"] == "accepted"
    assert second.json()["status"] == "duplicate"
    assert len(started) == 1 and started[0]["mode"] == "pr" and started[0]["pr"]["check_run_id"]


def test_a2a_agent_card_and_message_send():
    from services.pr_gate_agent.a2a_server import app

    c = TestClient(app)
    card = c.get("/.well-known/agent-card.json").json()
    assert card["name"] == "pr-gate-agent" and {s["id"] for s in card["skills"]} == {"decide_pr", "publish_result"}
    msg = {"jsonrpc": "2.0", "id": "1", "method": "message/send", "params": {"message": {
        "role": "user", "messageId": "m1", "contextId": "scan-x", "metadata": {"correlation_id": "scan-x"},
        "parts": [{"kind": "data", "data": {"skill": "decide_pr", "input": {"findings": []}}}]}}}
    task = c.post("/", json=msg).json()["result"]
    assert task["status"]["state"] == "completed" and task["contextId"] == "scan-x"
    assert task["artifacts"][0]["parts"][0]["data"]["decision"] == "APPROVE"
    assert c.post("/", json={**msg, "method": "tasks/get", "params": {"id": task["id"]}}).json()["result"]["id"] == task["id"]


def test_a2a_rejects_unsigned_calls_when_auth_enabled(monkeypatch):
    from common import a2a
    from common.config import get_settings

    monkeypatch.setattr(get_settings(), "a2a_token", "signing-key")
    from services.validator_agent.a2a_server import app

    c = TestClient(app)
    assert c.post("/", json={"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {}}).status_code == 401
    token = a2a.sign_token("validator-agent")
    ok = c.post("/", json={"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": "x"}},
                headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200
    wrong_aud = a2a.sign_token("scanner-agent")
    assert c.post("/", json={"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {}},
                  headers={"Authorization": f"Bearer {wrong_aud}"}).status_code == 401


def test_api_endpoints_respond():
    c = _client()
    for path in ("/health", "/api/config", "/api/metrics", "/api/agents", "/api/kb/search?q=sql", "/api/prs/scenarios"):
        assert c.get(path).status_code == 200, path
