"""Generate monitoring/kibana/codeguardian.ndjson: data views, saved searches and five numbered dashboards.
Usage: python scripts/gen_kibana_objects.py monitoring/kibana/codeguardian.ndjson
Usage: python gen_kibana.py <out.ndjson>"""
import json
import sys

LOGS, SPANS, METRICS = "codeguardian-logs", "jaeger-spans", "codeguardian-metrics"
APP = "NOT service:cadvisor"  # cAdvisor logs hundreds of harmless Docker Desktop messages
RED, ORANGE, YELLOW, BLUE, GREEN, TEAL, PURPLE = "#E7664C", "#F5A35C", "#D6BF57", "#6092C0", "#54B399", "#00A69B", "#9170B8"
JAEGER = "http://localhost:16686/trace/{{value}}"
objs = []


def url_fmt(tpl):
    return {"id": "url", "params": {"urlTemplate": tpl, "labelTemplate": "{{value}}", "openLinkInCurrentTab": False}}


objs += [
    {"type": "index-pattern", "id": LOGS, "attributes": {"title": "codeguardian-logs-*", "name": "CodeGuardian logs", "timeFieldName": "@timestamp",
                                                         "fieldFormatMap": json.dumps({"trace_id": url_fmt(JAEGER)})}, "references": []},
    {"type": "index-pattern", "id": SPANS, "attributes": {"title": "jaeger-span-*", "name": "Jaeger spans (traces)", "timeFieldName": "startTimeMillis",
                                                          "fieldFormatMap": json.dumps({"traceID": url_fmt(JAEGER), "duration": {"id": "duration", "params": {
                                                              "inputFormat": "microseconds", "outputFormat": "humanizePrecise", "outputPrecision": 1}}})},
     "references": []},
    {"type": "index-pattern", "id": METRICS, "attributes": {"title": "codeguardian-metrics-*", "name": "Prometheus metrics (via Metricbeat)",
                                                            "timeFieldName": "@timestamp",
                                                            "fieldFormatMap": json.dumps({"prometheus.query.container_memory_bytes": {"id": "bytes"}})},
     "references": []},
]


# ------------------------------------------------------------------ Lens column helpers
def col(op, label, field=None, dtype="number", kql=None, params=None, bucketed=False, scale="ratio"):
    c = {"label": label, "customLabel": True, "dataType": dtype, "operationType": op, "isBucketed": bucketed, "scale": scale,
         "params": params or ({"emptyAsNull": op != "count"} if not bucketed else {})}
    c["sourceField"] = field if field else "___records___"
    if kql:
        c["filter"] = {"query": kql, "language": "kuery"}
    return c


def count(label="Count", kql=None):
    return col("count", label, kql=kql)


def metric_op(op, field, label, kql=None):
    return col(op, label, field, kql=kql)


def pct(field, label, p=95, kql=None):
    return col("percentile", label, field, kql=kql, params={"percentile": p})


def last(field, label):
    return col("last_value", label, field, kql=f"{field}: *", params={"sortField": "@timestamp", "showArrayValues": False})


def date(field="@timestamp"):
    return {"label": field, "dataType": "date", "operationType": "date_histogram", "sourceField": field, "isBucketed": True,
            "scale": "interval", "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False}}


def terms(field, order_col, size=10, label=None, other=True, dtype="string", desc=True):
    return {"label": label or f"Top values of {field}", "customLabel": bool(label), "dataType": dtype, "operationType": "terms",
            "sourceField": field, "isBucketed": True, "scale": "ordinal",
            "params": {"size": size, "orderBy": {"type": "column", "columnId": order_col}, "orderDirection": "desc" if desc else "asc",
                       "otherBucket": other, "missingBucket": False, "parentFormat": {"id": "terms"}}}


def lens(id_, title, vtype, columns, order, vis, dv=LOGS, kql=""):
    objs.append({"type": "lens", "id": id_, "attributes": {"title": title, "description": "", "visualizationType": vtype, "state": {
        "datasourceStates": {"formBased": {"layers": {"l1": {"columns": columns, "columnOrder": order, "incompleteColumns": {}}}}},
        "visualization": vis, "query": {"query": kql, "language": "kuery"}, "filters": [], "internalReferences": [], "adHocDataViews": {}}},
        "references": [{"type": "index-pattern", "id": dv, "name": "indexpattern-datasource-layer-l1"}]})
    return id_


def metric(id_, title, column, color=None, dv=LOGS, kql=""):
    vis = {"layerId": "l1", "layerType": "data", "metricAccessor": "m"}
    if color:
        vis["color"] = color
    return lens(id_, title, "lnsMetric", {"m": column}, ["m"], vis, dv, kql)


def xy(id_, title, series, columns, order, x, ys, split=None, dv=LOGS, kql="", colors=None, legend=True):
    layer = {"layerId": "l1", "accessors": ys, "position": "top", "seriesType": series, "showGridlines": False, "layerType": "data"}
    if x:
        layer["xAccessor"] = x
    if split:
        layer["splitAccessor"] = split
    if colors:
        layer["yConfig"] = [{"forAccessor": a, "color": c} for a, c in zip(ys, colors, strict=False)]
    vis = {"legend": {"isVisible": legend, "position": "right"}, "valueLabels": "hide" if x else "show", "fittingFunction": "Linear",
           "preferredSeriesType": series, "layers": [layer], "axisTitlesVisibilitySettings": {"x": False, "yLeft": False, "yRight": True}}
    return lens(id_, title, "lnsXY", columns, order, vis, dv, kql)


def donut(id_, title, field, dv=LOGS, kql="", size=6):
    return lens(id_, title, "lnsPie", {"g": terms(field, "m", size), "m": count()}, ["g", "m"],
                {"shape": "donut", "layers": [{"layerId": "l1", "primaryGroups": ["g"], "metrics": ["m"], "numberDisplay": "percent",
                                               "categoryDisplay": "default", "legendDisplay": "default", "nestedLegend": False, "layerType": "data"}]},
                dv, kql)


def table(id_, title, columns, order, dv=LOGS, kql=""):
    return lens(id_, title, "lnsDatatable", columns, order,
                {"layerId": "l1", "layerType": "data", "columns": [{"columnId": c} for c in order]}, dv, kql)


def search(id_, title, desc, columns, kql="", dv=LOGS):
    objs.append({"type": "search", "id": id_, "attributes": {
        "title": title, "description": desc, "columns": columns, "sort": [["@timestamp", "desc"]],
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": kql, "language": "kuery"}, "filter": [],
                                                                   "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": dv}]})
    return id_


# ------------------------------------------------------------------ navigation (shared by every dashboard)
KDASH = [("cg-observability", "1. Logs Overview"), ("cg-k-pipeline", "2. Scan Pipeline"), ("cg-k-errors", "3. Errors and HTTP"),
         ("cg-k-traces", "4. Traces"), ("cg-k-metrics", "5. Metrics from Prometheus")]
nav_md = ("**Kibana:** " + "  ·  ".join(f"[{t}](/app/dashboards#/view/{i})" for i, t in KDASH) +
          "\n\n**Other tools:** [CodeGuardian app ↗](http://localhost:8000/#/observability)  ·  "
          "[Grafana ↗](http://localhost:3000/d/cg-platform-health)  ·  "
          "[Jaeger traces ↗](http://localhost:16686/search?service=orchestrator&operation=scan)  ·  "
          "[Prometheus ↗](http://localhost:9090/targets)")
objs.append({"type": "visualization", "id": "cg-k-nav", "typeMigrationVersion": "8.5.0", "attributes": {
    "title": "CodeGuardian navigation", "description": "",
    "visState": json.dumps({"title": "CodeGuardian navigation", "type": "markdown", "aggs": [],
                            "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": nav_md}}),
    "uiStateJSON": "{}", "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
    "references": []})


def dashboard(id_, title, desc, layout, time_from="now-24h"):
    """layout: (object id, type, x, y, w, h); the navigation panel is added on top automatically."""
    layout = [("cg-k-nav", "visualization", 0, 0, 48, 5)] + [(o, t, x, y + 5, w, h) for o, t, x, y, w, h in layout]
    panels, refs = [], []
    for i, (oid, typ, x, y, w, h) in enumerate(layout, 1):
        pid = f"p{i}"
        cfg = {"hidePanelTitles": True} if oid.startswith(("cg-m-", "cg-k-nav")) else {}
        panels.append({"type": typ, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid,
                       "embeddableConfig": cfg, "panelRefName": f"panel_{pid}"})
        refs.append({"name": f"{pid}:panel_{pid}", "type": typ, "id": oid})
    objs.append({"type": "dashboard", "id": id_, "attributes": {
        "title": title, "description": desc, "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({"useMargins": True, "syncColors": True, "syncCursor": True, "syncTooltips": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": time_from, "timeTo": "now", "refreshInterval": {"pause": False, "value": 30000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": refs})


# ================================================================== 1. Logs Overview
ERR = "level:(ERROR or CRITICAL)"
dashboard("cg-observability", "CodeGuardian AI - 1. Logs Overview",
          "Every container's logs in one place: volume, levels and the full log table. Click a trace_id to open the trace in Jaeger.", [
              (metric("cg-m-lines", "Log lines", count("Log lines")), "lens", 0, 0, 12, 6),
              (metric("cg-m-errors", "Errors", count("Errors (CodeGuardian services)", f"{ERR} and {APP}"), RED), "lens", 12, 0, 12, 6),
              (metric("cg-m-scans", "Scans", col("unique_count", "Scans in the logs", "scan_id")), "lens", 24, 0, 12, 6),
              (metric("cg-m-traces", "Traces", col("unique_count", "Traces in the logs", "trace_id")), "lens", 36, 0, 12, 6),
              (xy("cg-v-by-service", "Log lines over time, by service", "bar_stacked", {"x": date(), "b": terms("service", "y", 12), "y": count()},
                  ["b", "x", "y"], "x", ["y"], "b"), "lens", 0, 6, 32, 14),
              (donut("cg-v-levels", "Log levels", "level"), "lens", 32, 6, 16, 14),
              (search("cg-s-logs", "CodeGuardian logs", "Every service's log lines; click a trace_id to open the trace in Jaeger.",
                      ["service", "level", "scan_id", "message", "trace_id"]), "search", 0, 20, 48, 20),
          ])

# ================================================================== 2. Scan Pipeline (METRIC events)
FIN = "metric:scan_finished"
dashboard("cg-k-pipeline", "CodeGuardian AI - 2. Scan Pipeline",
          "One structured METRIC event per scan step (scan_started, scan_group, validation, report_built, report_validation, pr_decision, "
          "scan_finished). Filter by scan_id to follow one scan step by step.", [
              (metric("cg-m-p-scans", "Scans finished", count("Scans finished", FIN), BLUE), "lens", 0, 0, 10, 6),
              (metric("cg-m-p-blocked", "PRs blocked", count("PRs blocked", "metric:pr_decision and decision:BLOCK"), RED), "lens", 10, 0, 10, 6),
              (metric("cg-m-p-findings", "Findings", metric_op("sum", "findings", "Findings reported", FIN), ORANGE), "lens", 20, 0, 10, 6),
              (metric("cg-m-p-duration", "Avg scan time", metric_op("average", "duration_seconds", "Avg scan time (s)", FIN), TEAL), "lens", 30, 0, 9, 6),
              (metric("cg-m-p-tokens", "LLM tokens", metric_op("sum", "tokens", "LLM tokens", FIN), PURPLE), "lens", 39, 0, 9, 6),
              (xy("cg-v-p-decisions", "Scans finished over time, by decision", "bar_stacked",
                  {"x": date(), "b": terms("decision", "y", 5), "y": count("Scans")}, ["b", "x", "y"], "x", ["y"], "b", kql=FIN),
               "lens", 0, 6, 24, 12),
              (xy("cg-v-p-severity", "Findings per scan by severity", "bar_stacked",
                  {"x": date(), "c": metric_op("sum", "critical", "critical"), "j": metric_op("sum", "major", "major"),
                   "n": metric_op("sum", "minor", "minor"), "i": metric_op("sum", "info", "info")},
                  ["x", "c", "j", "n", "i"], "x", ["c", "j", "n", "i"], kql=FIN, colors=[RED, ORANGE, YELLOW, BLUE]), "lens", 24, 6, 24, 12),
              (xy("cg-v-p-funnel", "Validation funnel (all scans)", "bar_horizontal",
                  {"a": metric_op("sum", "candidates", "Candidates"), "b": metric_op("sum", "validated", "Validated"),
                   "c": metric_op("sum", "rejected", "Rejected"), "d": metric_op("sum", "suppressed", "Suppressed"),
                   "e": metric_op("sum", "advisory", "Advisory")},
                  ["a", "b", "c", "d", "e"], None, ["a", "b", "c", "d", "e"], kql="metric:validation",
                  colors=[BLUE, GREEN, RED, YELLOW, PURPLE]), "lens", 0, 18, 24, 12),
              (table("cg-v-p-steps", "Time per step",
                     {"s": terms("metric", "v", 10, "Step"), "v": metric_op("average", "seconds", "Avg seconds"), "n": count("Runs")},
                     ["s", "v", "n"], kql="metric:(scan_group or validation)"), "lens", 24, 18, 24, 12),
              (table("cg-v-p-scans", "Finished scans",
                     {"id": terms("scan_id", "t", 20, "Scan", other=False), "t": metric_op("max", "@timestamp", "Finished", None) | {"dataType": "date"},
                      "d": col("last_value", "Decision", "decision", dtype="string", params={"sortField": "@timestamp", "showArrayValues": False}),
                      "f": metric_op("sum", "findings", "Findings"), "c": metric_op("sum", "critical", "Critical"),
                      "s": metric_op("sum", "duration_seconds", "Seconds"), "k": metric_op("sum", "tokens", "Tokens")},
                     ["id", "t", "d", "f", "c", "s", "k"], kql=FIN), "lens", 0, 30, 48, 12),
              (search("cg-s-pipeline", "Scan pipeline events", "Structured METRIC events, one per scan step.",
                      ["scan_id", "component", "metric", "decision", "findings", "candidates", "validated", "seconds", "duration_seconds"],
                      kql="metric:*"), "search", 0, 42, 48, 18),
          ])

# ================================================================== 3. Errors and HTTP
ACC = "logger:codeguardian.access"
dashboard("cg-k-errors", "CodeGuardian AI - 3. Errors and HTTP",
          "Problems by service (cAdvisor's harmless Docker Desktop messages excluded) and every HTTP request from the access logs.", [
              (metric("cg-m-e-errors", "Errors", count("Errors", f"{ERR} and {APP}"), RED), "lens", 0, 0, 12, 6),
              (metric("cg-m-e-warn", "Warnings", count("Warnings", f"level:WARNING and {APP}"), ORANGE), "lens", 12, 0, 12, 6),
              (metric("cg-m-e-5xx", "HTTP 5xx", count("HTTP 5xx responses", "http_status >= 500"), RED), "lens", 24, 0, 12, 6),
              (metric("cg-m-e-p95", "p95 request time", pct("duration_ms", "p95 request time (ms)", kql=ACC), TEAL), "lens", 36, 0, 12, 6),
              (xy("cg-v-e-errors", "Errors and warnings over time, by service", "bar_stacked",
                  {"x": date(), "b": terms("service", "y", 10), "y": count()}, ["b", "x", "y"], "x", ["y"], "b",
                  kql=f"level:(WARNING or ERROR or CRITICAL) and {APP}"), "lens", 0, 6, 24, 12),
              (xy("cg-v-e-http", "HTTP responses over time, by status", "bar_stacked",
                  {"x": date(), "b": terms("http_status", "y", 8, "Status") | {"dataType": "number"}, "y": count()}, ["b", "x", "y"], "x", ["y"], "b",
                  kql=ACC), "lens", 24, 6, 24, 12),
              (xy("cg-v-e-p95", "p95 request time by service (ms)", "bar_horizontal",
                  {"s": terms("service", "p", 10, "Service"), "p": pct("duration_ms", "p95 ms")}, ["s", "p"], "s", ["p"], kql=ACC, legend=False),
               "lens", 0, 18, 20, 12),
              (table("cg-v-e-endpoints", "Slowest endpoints",
                     {"u": terms("url_path", "a", 15, "Endpoint", other=False), "m": terms("http_method", "a", 3, "Method", other=False),
                      "a": metric_op("average", "duration_ms", "Avg ms"), "p": pct("duration_ms", "p95 ms"), "n": count("Requests")},
                     ["u", "m", "a", "p", "n"], kql=ACC), "lens", 20, 18, 28, 12),
              (search("cg-s-errors", "Errors and warnings", "Error and warning lines of the CodeGuardian services.",
                      ["service", "level", "scan_id", "message", "trace_id"], kql=f"level:(WARNING or ERROR or CRITICAL) and {APP}"),
               "search", 0, 30, 48, 18),
          ])

# ================================================================== 4. Traces
dashboard("cg-k-traces", "CodeGuardian AI - 4. Traces",
          "OpenTelemetry spans that Jaeger stores in Elasticsearch. Click a trace ID to open the whole trace in Jaeger.", [
              (metric("cg-m-t-spans", "Spans", count("Spans"), BLUE, dv=SPANS), "lens", 0, 0, 12, 6),
              (metric("cg-m-t-traces", "Traces", col("unique_count", "Traces", "traceID"), PURPLE, dv=SPANS), "lens", 12, 0, 12, 6),
              (metric("cg-m-t-scans", "Scans traced", count("Scans traced", "operationName:scan"), TEAL, dv=SPANS), "lens", 24, 0, 12, 6),
              (metric("cg-m-t-avg", "Avg scan span", metric_op("average", "duration", "Avg scan time", "operationName:scan"), ORANGE, dv=SPANS),
               "lens", 36, 0, 12, 6),
              (xy("cg-v-spans", "Spans over time, by service", "bar_stacked",
                  {"x": date("startTimeMillis"), "b": terms("process.serviceName", "y", 12, "Service"), "y": count("Spans")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=SPANS), "lens", 0, 6, 48, 12),
              (table("cg-v-slow", "Slowest operations (average span time)",
                     {"a": terms("operationName", "m", 15, "Operation", other=False), "s": terms("process.serviceName", "m", 1, "Service", other=False),
                      "m": metric_op("average", "duration", "Avg span time"), "c": count("Spans")}, ["a", "s", "m", "c"], dv=SPANS),
               "lens", 0, 18, 24, 14),
              (table("cg-v-t-latest", "Latest scans (click a trace ID)",
                     {"t": terms("traceID", "w", 15, "Trace ID", other=False), "w": metric_op("max", "startTimeMillis", "Started") | {"dataType": "date"},
                      "d": metric_op("max", "duration", "Duration")}, ["t", "w", "d"], dv=SPANS, kql="operationName:scan"), "lens", 24, 18, 24, 14),
          ])

# ================================================================== 5. Metrics from Prometheus
Q = "prometheus.query."
L = "prometheus.labels."
dashboard("cg-k-metrics", "CodeGuardian AI - 5. Metrics from Prometheus",
          "Prometheus metrics in Kibana: Metricbeat runs PromQL queries against Prometheus every 30 s and stores the results in Elasticsearch.", [
              (table("cg-v-m-up", "Scrape targets (1 = up)",
                     {"i": terms(f"{L}instance", "u", 15, "Target", other=False), "j": terms(f"{L}job", "u", 3, "Job", other=False),
                      "u": last(f"{Q}services_up", "Up")}, ["i", "j", "u"], dv=METRICS), "lens", 0, 0, 16, 14),
              (xy("cg-v-m-rpm", "Requests per minute, by service", "line",
                  {"x": date(), "b": terms(f"{L}app_name", "y", 10, "Service"), "y": metric_op("average", f"{Q}requests_per_min", "Requests / min")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 16, 0, 32, 14),
              (xy("cg-v-m-p95", "p95 response time, by service (seconds)", "line",
                  {"x": date(), "b": terms(f"{L}app_name", "y", 10, "Service"), "y": metric_op("average", f"{Q}p95_response_seconds", "p95 s")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 0, 14, 24, 12),
              (xy("cg-v-m-5xx", "HTTP 5xx per minute, by service", "line",
                  {"x": date(), "b": terms(f"{L}app_name", "y", 10, "Service"), "y": metric_op("average", f"{Q}errors_5xx_per_min", "5xx / min")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 24, 14, 24, 12),
              (xy("cg-v-m-mem", "Memory per container", "line",
                  {"x": date(), "b": terms(f"{L}container", "y", 18, "Container"), "y": metric_op("average", f"{Q}container_memory_bytes", "Memory")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 0, 26, 24, 13),
              (xy("cg-v-m-cpu", "CPU per container (cores)", "line",
                  {"x": date(), "b": terms(f"{L}container", "y", 18, "Container"), "y": metric_op("average", f"{Q}container_cpu_cores", "CPU cores")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 24, 26, 24, 13),
              (table("cg-v-m-alerts", "Alerts firing in Prometheus (latest sample)",
                     {"a": terms(f"{L}alertname", "n", 20, "Alert", other=False), "s": terms(f"{L}severity", "n", 3, "Severity", other=False),
                      "n": count("Samples while firing")}, ["a", "s", "n"], dv=METRICS, kql=f"{Q}alerts_firing: *"), "lens", 0, 51, 48, 10),
              (xy("cg-v-m-dec", "PR decisions (5-minute window)", "bar_stacked",
                  {"x": date(), "b": terms(f"{L}decision", "y", 5, "Decision"), "y": metric_op("max", f"{Q}pr_decisions_5m", "Decisions")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 0, 39, 24, 12),
              (xy("cg-v-m-tok", "LLM tokens by service (5-minute window)", "bar_stacked",
                  {"x": date(), "b": terms(f"{L}service", "y", 8, "Service"), "y": metric_op("max", f"{Q}llm_tokens_5m", "Tokens")},
                  ["b", "x", "y"], "x", ["y"], "b", dv=METRICS), "lens", 24, 39, 24, 12),
          ], time_from="now-3h")

with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
    for o in objs:
        o.setdefault("coreMigrationVersion", "8.8.0")
        o.setdefault("typeMigrationVersion", "7.11.0" if o["type"] == "index-pattern" else "8.9.0")
        f.write(json.dumps(o, ensure_ascii=False) + "\n")
print(len(objs), "objects,", sum(1 for o in objs if o["type"] == "dashboard"), "dashboards")
