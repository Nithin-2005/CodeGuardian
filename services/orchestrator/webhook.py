"""GitHub webhook (Phase 10): verify the HMAC signature before doing anything, accept
only pull_request opened / synchronize / reopened, de-duplicate by delivery id, create
the 'CodeGuardian AI' check run (in_progress), enqueue the PR-mode workflow and return
quickly."""
from __future__ import annotations

import hashlib
import hmac
import json

from fastapi import APIRouter, HTTPException, Request

from common import mcp_client
from common.config import get_settings
from common.logging import get_logger
from common.models import now_iso
from common.store import get_store

from . import runner

log = get_logger("webhook")
router = APIRouter()
PR_ACTIONS = ("opened", "synchronize", "reopened")


def claim_pr_scan(owner: str, repo: str, head_sha: str, by: str) -> bool:
    """One scan per PR commit: the UI (which opens PRs itself) and the webhook both claim the head SHA;
    whoever claims it first runs the scan."""
    return get_store().insert_if_absent("deliveries", {"id": f"head-{owner}-{repo}-{head_sha}".lower(), "pk": "github",
                                                       "by": by, "received_at": now_iso()})


def verify_signature(secret: str, body: bytes, signature: str) -> bool:
    if not secret or not signature.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


@router.post("/webhooks/github", status_code=202)
async def github_webhook(req: Request):
    body = await req.body()  # hash the raw body, never a re-serialised one
    secret = get_settings().webhook_secret
    if not secret:
        raise HTTPException(status_code=503, detail="webhook secret not configured")
    if not verify_signature(secret, body, req.headers.get("X-Hub-Signature-256", "")):
        raise HTTPException(status_code=401, detail="bad signature")
    event = req.headers.get("X-GitHub-Event", "")
    delivery = req.headers.get("X-GitHub-Delivery", "")
    payload = json.loads(body or b"{}")
    if event == "ping":
        return {"status": "pong"}
    if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        return {"status": "ignored", "event": event, "action": payload.get("action")}
    if not delivery or not get_store().insert_if_absent("deliveries", {"id": delivery, "pk": "github", "received_at": now_iso()}):
        return {"status": "duplicate", "delivery": delivery}

    pr = payload["pull_request"]
    base_repo = pr["base"]["repo"]
    owner, name = base_repo["owner"]["login"], base_repo["name"]
    if not claim_pr_scan(owner, name, pr["head"]["sha"], f"webhook:{delivery}"):
        # The PR was opened from the CodeGuardian UI, which already started a scan for this commit.
        return {"status": "already_scanning", "head_sha": pr["head"]["sha"]}
    info = {"owner": owner, "repo": name, "number": pr["number"], "head_sha": pr["head"]["sha"],
            "head_ref": pr["head"]["ref"], "base_ref": pr["base"]["ref"], "title": pr.get("title", ""),
            "author": (pr.get("user") or {}).get("login"), "html_url": pr.get("html_url"), "delivery": delivery}
    scan_id = f"pr-{owner}-{name}-{pr['number']}-{pr['head']['sha'][:7]}-{delivery[:6]}".lower()
    try:
        check = mcp_client.call("github", "create_check_run", {
            "owner": owner, "repo": name, "head_sha": info["head_sha"],
            "details_url": f"{get_settings().public_base_url.rstrip('/')}/#/scans/{scan_id}"}, caller="orchestrator")
        info["check_run_id"] = check.get("id")
    except Exception as exc:  # noqa: BLE001 - the scan still runs and fails closed if publishing fails
        log.error(f"could not create check run: {exc}")
    runner.start_scan(pr["head"]["repo"]["clone_url"] if pr["head"].get("repo") else base_repo["clone_url"],
                      ref=info["head_sha"], mode="pr", pr=info, scan_id=scan_id, label=f"PR #{pr['number']}")
    return {"status": "accepted", "scan_id": scan_id}
