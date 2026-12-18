"""Observability: OpenTelemetry spans for a scan, trace ids in JSON logs, ELK/Jaeger config files."""
import json
import logging
from pathlib import Path

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from common import logging as cg_logging
from common import telemetry, tracing

ROOT = Path(__file__).resolve().parent.parent
EXPORTER = InMemorySpanExporter()


@pytest.fixture(scope="module", autouse=True)
def provider():
    p = TracerProvider()
    p.add_span_processor(SimpleSpanProcessor(EXPORTER))
    trace.set_tracer_provider(p)  # the global provider can be set once per process
    yield p


def test_json_log_lines_carry_trace_and_span_ids():
    fmt = cg_logging._JsonFormatter()
    record = logging.LogRecord("codeguardian.x", logging.INFO, __file__, 1, "hello token=abcdef123", None, None)
    assert "trace_id" not in json.loads(fmt.format(record))
    with tracing.span("unit") as s:
        out = json.loads(fmt.format(record))
        ctx = s.get_span_context()
    assert out["trace_id"] == format(ctx.trace_id, "032x") and out["span_id"] == format(ctx.span_id, "016x")
    assert "abcdef123" not in out["msg"]  # secret masking still applies


def test_hop_is_a_span_and_handled_errors_are_marked():
    EXPORTER.clear()
    with telemetry.span("scan-t", "A2A", "orchestrator", "scanner-agent", "scan_files") as hop:
        hop["status"] = "error"
        hop["error"] = "boom"
    (s,) = [s for s in EXPORTER.get_finished_spans() if s.name == "A2A scanner-agent.scan_files"]
    assert s.attributes["scan_id"] == "scan-t" and s.attributes["rpc.method"] == "scan_files"
    assert s.status.status_code == StatusCode.ERROR


def test_a_scan_is_one_trace_with_node_and_mcp_spans():
    from services.orchestrator import progress, runner

    EXPORTER.clear()
    sid = runner.start_scan("demo", wait=True)
    run = progress.get(sid)
    spans = [s for s in EXPORTER.get_finished_spans() if s.attributes.get("scan_id") == sid]
    (root,) = [s for s in spans if s.name == "scan"]
    trace_id = root.context.trace_id
    assert run["trace_id"] == format(trace_id, "032x")
    names = {s.name for s in spans if s.context.trace_id == trace_id}
    assert {"node prepare_repo", "node scan", "node validate_findings", "node build_report"} <= names
    assert any(n.startswith("MCP repo.") for n in names) and any(n.startswith("A2A") for n in names)
    assert root.attributes["codeguardian.status"] == "completed"


def test_observability_config_files_are_valid():
    ndjson = (ROOT / "monitoring/kibana/codeguardian.ndjson").read_text(encoding="utf-8").splitlines()
    objs = {o["id"]: o for o in map(json.loads, ndjson)}
    dash = objs["cg-observability"]
    for ref in dash["references"]:  # every dashboard panel points at an object in the file
        assert ref["id"] in objs
    for o in objs.values():
        for ref in o.get("references", []):
            assert ref["id"] in objs, (o["id"], ref)
    template = json.loads((ROOT / "monitoring/logstash/templates/codeguardian-logs.json").read_text(encoding="utf-8"))
    assert template["template"]["mappings"]["properties"]["trace_id"]["type"] == "keyword"


def test_access_log_lines_carry_the_request_trace_id():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from opentelemetry.instrumentation.asgi import OpenTelemetryMiddleware

    app = FastAPI()

    @app.get("/api/things/{n}")
    def thing(n: int):
        return {"n": n}

    app.add_middleware(cg_logging.AccessLogMiddleware)
    app.add_middleware(OpenTelemetryMiddleware, excluded_urls="health,metrics")
    lines = []

    class Capture(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(cg_logging._JsonFormatter().format(record)))

    access = logging.getLogger("codeguardian.access")
    handler = Capture()
    access.addHandler(handler)
    EXPORTER.clear()
    try:
        client = TestClient(app)
        assert client.get("/api/things/7").status_code == 200
        assert client.get("/api/things/x").status_code == 422
    finally:
        access.removeHandler(handler)
    ok, bad = lines
    assert ok["http_status"] == 200 and ok["url_path"] == "/api/things/7" and ok["level"] == "INFO"
    assert bad["http_status"] == 422 and bad["level"] == "WARNING"
    server_spans = {format(s.context.trace_id, "032x") for s in EXPORTER.get_finished_spans() if s.kind == trace.SpanKind.SERVER}
    assert ok["trace_id"] in server_spans and bad["trace_id"] in server_spans and ok["trace_id"] != bad["trace_id"]


def test_metric_events_are_structured_log_fields():
    lines = []

    class Capture(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(cg_logging._JsonFormatter().format(record)))

    lg = logging.getLogger("codeguardian.validator")
    handler = Capture()
    lg.addHandler(handler)
    token = cg_logging.correlation_id.set("scan-x")
    try:
        cg_logging.log_metric("validation", "validator", candidates=39, validated=37, rejected=2, seconds=1.23456, skipped=None)
    finally:
        cg_logging.correlation_id.reset(token)
        lg.removeHandler(handler)
    (line,) = lines
    assert line["msg"].startswith("METRIC validation {") and line["scan_id"] == "scan-x"
    assert line["metric"] == "validation" and line["component"] == "validator"
    assert line["candidates"] == 39 and line["seconds"] == 1.23 and "skipped" not in line


def test_scan_emits_one_metric_event_per_step():
    from services.orchestrator import runner

    seen = []

    class Capture(logging.Handler):
        def emit(self, record):
            f = getattr(record, "fields", None) or {}
            if "metric" in f:
                seen.append(f["metric"])

    root = logging.getLogger("codeguardian")
    handler = Capture()
    root.addHandler(handler)
    try:
        runner.start_scan("demo", wait=True)
    finally:
        root.removeHandler(handler)
    for step in ("scan_started", "scan_group", "validation", "report_built", "report_validation", "scan_finished"):
        assert step in seen, (step, seen)


def test_observability_endpoint_reports_tools():
    from fastapi.testclient import TestClient

    from services.orchestrator.main import app

    data = TestClient(app).get("/api/observability").json()
    assert {t["name"] for t in data["tools"]} == {"prometheus", "grafana", "kibana", "jaeger", "elasticsearch"}
