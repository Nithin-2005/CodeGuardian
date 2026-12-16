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
    dash = json.loads((Path(__file__).resolve().parents[1] / "monitoring/grafana/dashboards/fastapi-observability.json").read_text(encoding="utf-8"))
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
