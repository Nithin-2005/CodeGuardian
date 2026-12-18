"""Prometheus instrumentation: metric names match the provisioned Grafana dashboard."""
import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from common import metrics


def test_metrics_endpoint_and_dashboard_metric_names():
    app = FastAPI()

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str):
        return {"id": scan_id}

    @app.get("/boom")
    def boom():
        raise RuntimeError("x")

    metrics.install(app, "test-svc")
    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/api/scans/scan-20261216-101010-abcdef").status_code == 200
    assert client.get("/boom").status_code == 500
    text = client.get("/metrics").text
    # ids are collapsed so label cardinality stays bounded
    assert 'fastapi_requests_total{app_name="test-svc",method="GET",path="/api/scans/{id}"}' in text
    assert 'fastapi_exceptions_total{app_name="test-svc",exception_type="RuntimeError",method="GET",path="/boom"}' in text
    assert 'fastapi_app_info{app_name="test-svc"} 1.0' in text

    # every metric the dashboard queries is exported
    dash = json.loads((Path(__file__).resolve().parents[1] / "monitoring/grafana/dashboards/imported/fastapi-observability.json").read_text(encoding="utf-8"))
    exprs = json.dumps(dash)
    for name in ("fastapi_requests_total", "fastapi_responses_total", "fastapi_requests_duration_seconds_bucket",
                 "fastapi_requests_in_progress", "fastapi_exceptions_total", "fastapi_app_info"):
        assert name in exprs and name in text, name
    assert "loki" not in exprs.lower()


def test_record_scan_counts_once_and_adds_tokens():
    before = metrics.SCANS.labels("pr", "completed")._value.get()
    tokens = metrics.LLM_TOKENS._value.get()
    metrics.record_scan("pr", "completed", 42.0, "BLOCK", {"critical": 1, "minor": 0}, 1000)
    metrics.record_scan(None, None, 0, None, None, 250)  # resumed run: tokens only
    assert metrics.SCANS.labels("pr", "completed")._value.get() == before + 1
    assert metrics.LLM_TOKENS._value.get() == tokens + 1250


def test_llm_and_review_metrics_are_exported():
    from prometheus_client import generate_latest

    metrics.record_llm(1.5, "ok", prompt_tokens=120, completion_tokens=30)
    metrics.record_llm(0, "budget_exceeded")
    metrics.HUMAN_REVIEWS.labels("kept_blocked").inc()
    text = generate_latest().decode()
    assert 'codeguardian_llm_tokens_by_type_total{service=' in text and 'type="prompt"' in text
    assert 'outcome="budget_exceeded"' in text and "codeguardian_llm_request_duration_seconds_bucket" in text
    assert 'codeguardian_human_reviews_total{outcome="kept_blocked"}' in text


def test_five_grafana_dashboards_link_to_each_other():
    root = Path(__file__).resolve().parent.parent / "monitoring" / "grafana"
    files = sorted((root / "dashboards" / "codeguardian").glob("*.json"))
    titles = [json.loads(f.read_text(encoding="utf-8"))["title"] for f in files]
    assert titles == ["1. Platform Health", "2. Agent Performance", "3. LLM Usage and Cost", "4. PR Gate and Quality", "5. Errors and Logs",
                      "6. Scans and Alerts"]
    provisioned = {"prometheus", "elasticsearch", "es-traces"}
    for f in files:
        d = json.loads(f.read_text(encoding="utf-8"))
        assert "codeguardian" in d["tags"]
        assert any(link["type"] == "dashboards" and link["tags"] == ["codeguardian"] and not link["asDropdown"] for link in d["links"])
        for p in d["panels"]:
            for t in p.get("targets", []):
                assert t["datasource"]["uid"] in provisioned, (f.name, p["title"])
    assert (root / "dashboards" / "imported" / "fastapi-observability.json").exists()
