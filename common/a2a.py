"""Agent2Agent (A2A) protocol: server and client (Phase 9).

Implements the A2A wire format over HTTP + JSON-RPC 2.0:
  * GET  /.well-known/agent-card.json  -> AgentCard (name, description, skills, url, security)
  * POST /  {"jsonrpc":"2.0","method":"message/send","params":{"message":{...}}}
        -> Task {id, contextId, status{state}, artifacts[{parts:[{kind:"data",data}]}]}
  * POST /  method "tasks/get" -> stored Task

A message carries one DataPart {"skill": <skill id>, "input": {...}}; the correlation id
(scan_id) travels in message.metadata and becomes the task's contextId so traces join up.
Agent-to-agent calls are authenticated with short-lived HMAC-signed internal tokens
whose audience is the callee (A2A_INTERNAL_TOKEN is the shared signing key from Key Vault).

When an agent URL is not configured the client dispatches in-process to the same skill
handlers using the same message/Task envelopes (local development and tests)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import json
import time
import uuid
from typing import Any, Callable

import httpx
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from . import telemetry
from .config import get_settings
from .logging import correlation_id, get_logger

log = get_logger("a2a")
PROTOCOL_VERSION = "0.3.0"

# agent name -> (settings attribute for URL, module exposing SKILLS and CARD)
AGENTS = {
    "scanner-agent": ("scanner_a2a_url", "services.scanner_agent.a2a_server"),
    "validator-agent": ("validator_a2a_url", "services.validator_agent.a2a_server"),
    "report-agent": ("report_a2a_url", "services.report_agent.a2a_server"),
    "report-validator-agent": ("report_validator_a2a_url", "services.report_validator_agent.a2a_server"),
    "pr-gate-agent": ("prgate_a2a_url", "services.pr_gate_agent.a2a_server"),
}


class A2AError(RuntimeError):
    pass


# ------------------------------------------------------------------ tokens
def sign_token(audience: str, issuer: str = "orchestrator", ttl: int = 300) -> str:
    key = get_settings().a2a_token
    body = base64.urlsafe_b64encode(json.dumps({"iss": issuer, "aud": audience, "exp": int(time.time()) + ttl}).encode()).decode()
    sig = hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_token(token: str, audience: str) -> bool:
    key = get_settings().a2a_token
    if not key:
        return True  # auth disabled (local dev); production sets A2A_INTERNAL_TOKEN from Key Vault
    try:
        body, sig = token.rsplit(".", 1)
        expected = hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False
        claims = json.loads(base64.urlsafe_b64decode(body.encode()))
        return claims.get("aud") == audience and claims.get("exp", 0) > time.time()
    except Exception:  # noqa: BLE001
        return False


# ------------------------------------------------------------------ envelopes
def make_card(name: str, description: str, skills: list[dict], url: str = "") -> dict:
    return {
        "protocolVersion": PROTOCOL_VERSION,
        "name": name,
        "description": description,
        "url": url or "/",
        "version": "1.0.0",
        "preferredTransport": "JSONRPC",
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": {"internalToken": {"type": "http", "scheme": "bearer",
                                              "description": "HMAC-signed internal token, audience = agent name"}},
        "security": [{"internalToken": []}],
        "skills": skills,
    }


def _message(skill: str, payload: dict, scan_id: str) -> dict:
    return {"role": "user", "kind": "message", "messageId": str(uuid.uuid4()), "contextId": scan_id,
            "parts": [{"kind": "data", "data": {"skill": skill, "input": payload}}],
            "metadata": {"correlation_id": scan_id}}


def _task(context_id: str, state: str, result: Any = None, error: str | None = None, message: dict | None = None) -> dict:
    task = {"id": str(uuid.uuid4()), "contextId": context_id, "kind": "task",
            "status": {"state": state, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
            "artifacts": [], "history": [message] if message else []}
    if result is not None:
        task["artifacts"].append({"artifactId": str(uuid.uuid4()), "name": "result",
                                  "parts": [{"kind": "data", "data": result}]})
    if error:
        task["status"]["message"] = {"role": "agent", "kind": "message", "messageId": str(uuid.uuid4()),
                                     "parts": [{"kind": "text", "text": error}]}
    return task


def execute(skills: dict[str, Callable[[dict], Any]], message: dict) -> dict:
    """Run a skill for an incoming A2A message and return a Task."""
    scan_id = (message.get("metadata") or {}).get("correlation_id") or message.get("contextId") or "-"
    token = correlation_id.set(scan_id)
    try:
        data = next((p.get("data") for p in message.get("parts", []) if p.get("kind") == "data"), None)
        if not data or data.get("skill") not in skills:
            return _task(scan_id, "rejected", error=f"unknown skill {data and data.get('skill')}", message=message)
        before = telemetry.usage(scan_id)
        result = skills[data["skill"]](data.get("input") or {})
        if hasattr(result, "model_dump"):
            result = result.model_dump(mode="json")
        task = _task(scan_id, "completed", result=result, message=None)
        after = telemetry.usage(scan_id)
        # usage spent by this agent (tokens, LLM and tool calls) travels back to the caller in task metadata
        task["metadata"] = {"usage": {k: after.get(k, 0) - before.get(k, 0) for k in after if after.get(k, 0) != before.get(k, 0)}}
        return task
    except Exception as exc:  # noqa: BLE001
        log.exception(f"skill failed: {exc}")
        return _task(scan_id, "failed", error=str(exc)[:500])
    finally:
        correlation_id.reset(token)


# ------------------------------------------------------------------ server
def build_app(card: dict, skills: dict[str, Callable[[dict], Any]]):
    from . import metrics

    app = FastAPI(title=card["name"], description=card["description"])
    metrics.install(app, card["name"])
    from . import tracing

    tracing.install(app, card["name"])
    tasks: dict[str, dict] = {}

    @app.get("/health")
    async def health():
        return {"status": "ok", "agent": card["name"]}

    @app.get("/.well-known/agent-card.json")
    @app.get("/.well-known/agent.json")
    async def agent_card(request: Request):
        return {**card, "url": str(request.base_url)}

    @app.post("/")
    async def jsonrpc(request: Request):
        auth = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not verify_token(auth, card["name"]):
            return JSONResponse(status_code=401, content={"jsonrpc": "2.0", "id": None,
                                                          "error": {"code": -32001, "message": "unauthorized"}})
        body = await request.json()
        rid, method, params = body.get("id"), body.get("method"), body.get("params") or {}
        if method == "message/send":
            task = await run_in_threadpool(execute, skills, params.get("message") or {})
            tasks[task["id"]] = task
            if len(tasks) > 500:
                tasks.pop(next(iter(tasks)))
            return {"jsonrpc": "2.0", "id": rid, "result": task}
        if method == "tasks/get":
            task = tasks.get(params.get("id"))
            if not task:
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "Task not found"}}
            return {"jsonrpc": "2.0", "id": rid, "result": task}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}}

    return app


# ------------------------------------------------------------------ client
_card_cache: dict[str, dict] = {}


def agent_url(agent: str) -> str:
    return getattr(get_settings(), AGENTS[agent][0])


def get_card(agent: str) -> dict:
    url = agent_url(agent)
    if not url:
        return importlib.import_module(AGENTS[agent][1]).CARD
    if agent not in _card_cache:
        resp = httpx.get(url.rstrip("/") + "/.well-known/agent-card.json", timeout=10)
        resp.raise_for_status()
        _card_cache[agent] = resp.json()
    return _card_cache[agent]


def _result(task: dict) -> Any:
    state = task.get("status", {}).get("state")
    if state != "completed":
        msg = task.get("status", {}).get("message", {}).get("parts", [{}])[0].get("text", state)
        raise A2AError(f"task {state}: {msg}")
    for art in task.get("artifacts", []):
        for part in art.get("parts", []):
            if part.get("kind") == "data":
                return part["data"]
    return None


def send(agent: str, skill: str, payload: dict, scan_id: str | None = None, retries: int = 1,
         timeout: float | None = None) -> Any:
    """Send a task to an agent and return its result artifact. Retries once, then raises
    (callers fail closed)."""
    scan_id = scan_id or correlation_id.get()
    url = agent_url(agent)
    timeout = timeout or get_settings().a2a_timeout
    card = get_card(agent)
    if skill not in {s["id"] for s in card.get("skills", [])}:
        raise A2AError(f"{agent} does not advertise skill {skill}")
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        with telemetry.span(scan_id, "A2A" if url else "A2A (in-process)", "orchestrator", agent, skill) as hop:
            hop["attempt"] = attempt + 1
            try:
                message = _message(skill, payload, scan_id)
                if url:
                    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "message/send",
                            "params": {"message": message}}
                    headers = {"Authorization": f"Bearer {sign_token(agent)}"} if get_settings().a2a_token else {}
                    resp = httpx.post(url.rstrip("/") + "/", json=body, headers=headers, timeout=timeout)
                    resp.raise_for_status()
                    data = resp.json()
                    if "error" in data:
                        raise A2AError(data["error"].get("message"))
                    task = data["result"]
                    remote_usage = (task.get("metadata") or {}).get("usage") or {}
                    if remote_usage:
                        telemetry.record(scan_id, **remote_usage)
                else:
                    module = importlib.import_module(AGENTS[agent][1])
                    task = execute(module.SKILLS, message)
                hop["task_id"] = task.get("id")
                hop["task_state"] = task.get("status", {}).get("state")
                return _result(task)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                hop["status"] = "error"
                hop["error"] = str(exc)[:300]
                log.warning(f"A2A {agent}.{skill} attempt {attempt + 1} failed: {exc}")
    raise A2AError(f"{agent}.{skill} failed after {retries + 1} attempts: {last_exc}")
