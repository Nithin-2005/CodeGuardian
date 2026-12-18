"""Generate the six numbered CodeGuardian Grafana dashboards.
Usage: python scripts/gen_grafana_dashboards.py monitoring/grafana/dashboards/codeguardian

1. Platform Health   2. Agent Performance   3. LLM Usage and Cost   4. PR Gate and Quality   5. Errors and Logs
Each dashboard shows the other four as link buttons (Grafana "dashboards" link on the `codeguardian` tag)."""
import json
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
PROM = {"type": "prometheus", "uid": "prometheus"}
ES = {"type": "elasticsearch", "uid": "elasticsearch"}
ESTR = {"type": "elasticsearch", "uid": "es-traces"}
RED, GREEN, ORANGE, YELLOW, BLUE, TEAL, PURPLE = "#E24D42", "#56A64B", "#FF9830", "#FADE2A", "#3274D9", "#14B8A6", "#A352CC"
JAEGER_UI = "http://localhost:16686/trace/${__value.raw}"
COST_PER_1K = 0.005  # USD per 1K tokens: the same blended estimate the orchestrator uses (services/orchestrator/runner.py)
R = "$__range"
_id = [0]


def nid():
    _id[0] += 1
    return _id[0]


def steps(*pairs):
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in pairs]}


def prom(expr, legend="", instant=False, ref="A"):
    return {"refId": ref, "datasource": PROM, "expr": expr, "legendFormat": legend or "__auto", "range": not instant, "instant": instant}


def esq(query="*", metrics=None, buckets=None, ds=ES, time_field="@timestamp", ref="A"):
    return {"refId": ref, "datasource": ds, "query": query, "alias": "", "timeField": time_field,
            "metrics": metrics or [{"id": "1", "type": "count"}],
            "bucketAggs": buckets if buckets is not None else [date_hist(time_field)]}


def date_hist(field="@timestamp"):
    return {"id": "2", "type": "date_histogram", "field": field, "settings": {"interval": "auto", "min_doc_count": "0", "trimEdges": "0"}}


def terms(field, size="10", order_by="_count", bid="3"):
    return {"id": bid, "type": "terms", "field": field, "settings": {"size": size, "order": "desc", "orderBy": order_by, "min_doc_count": "1"}}


def by_name(name, color):
    return {"matcher": {"id": "byName", "options": name}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]}


def gp(x, y, w, h):
    return {"x": x, "y": y, "w": w, "h": h}


def row(title, y):
    return {"id": nid(), "type": "row", "title": title, "collapsed": False, "gridPos": gp(0, y, 24, 1), "panels": []}


def stat(title, pos, targets, unit="short", color=BLUE, desc="", decimals=0, thresholds=None, calc="lastNotNull",
         text_mode="auto", mappings=None, no_value="0"):
    return {"id": nid(), "type": "stat", "title": title, "description": desc, "gridPos": gp(*pos),
            "datasource": targets[0]["datasource"], "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "decimals": decimals, "noValue": no_value, "mappings": mappings or [],
                                         "color": {"mode": "thresholds"}, "thresholds": thresholds or steps((None, color))},
                            "overrides": []},
            "options": {"reduceOptions": {"calcs": [calc], "fields": "", "values": False}, "colorMode": "background",
                        "graphMode": "none", "textMode": text_mode, "justifyMode": "center", "orientation": "auto", "wideLayout": True}}


def series(title, pos, targets, unit="short", desc="", bars=False, stack=False, overrides=None, decimals=None):
    custom = {"drawStyle": "bars" if bars else "line", "lineWidth": 2, "fillOpacity": 70 if bars else 12, "pointSize": 5,
              "showPoints": "never", "spanNulls": True, "stacking": {"mode": "normal" if stack else "none", "group": "A"},
              "axisSoftMin": 0, "gradientMode": "opacity", "barAlignment": 0}
    defaults = {"unit": unit, "custom": custom, "color": {"mode": "palette-classic"}, "noValue": "0"}
    if decimals is not None:
        defaults["decimals"] = decimals
    return {"id": nid(), "type": "timeseries", "title": title, "description": desc, "gridPos": gp(*pos),
            "datasource": targets[0]["datasource"], "targets": targets,
            "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def pie(title, pos, targets, desc="", overrides=None):
    return {"id": nid(), "type": "piechart", "title": title, "description": desc, "gridPos": gp(*pos),
            "datasource": targets[0]["datasource"], "targets": targets,
            "fieldConfig": {"defaults": {"color": {"mode": "palette-classic"}, "noValue": "0"}, "overrides": overrides or []},
            "options": {"pieType": "donut", "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "legend": {"displayMode": "table", "placement": "bottom", "values": ["value", "percent"], "showLegend": True},
                        "displayLabels": ["percent"], "tooltip": {"mode": "single"}}}


def table(title, pos, targets, desc="", overrides=None, transformations=None, unit=None):
    defaults = {"custom": {"align": "auto", "cellOptions": {"type": "auto"}, "inspect": False}}
    if unit:
        defaults["unit"] = unit
    return {"id": nid(), "type": "table", "title": title, "description": desc, "gridPos": gp(*pos),
            "datasource": targets[0]["datasource"], "targets": targets, "transformations": transformations or [],
            "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False, "reducer": ["sum"]}}}


def logs(title, pos, query):
    return {"id": nid(), "type": "logs", "title": title, "gridPos": gp(*pos), "datasource": ES,
            "targets": [{"refId": "A", "datasource": ES, "query": query, "timeField": "@timestamp",
                         "metrics": [{"id": "1", "type": "logs", "settings": {"limit": "500"}}], "bucketAggs": []}],
            "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True,
                        "prettifyLogMessage": False, "dedupStrategy": "none", "showCommonLabels": False, "showLabels": False}}


def text(title, pos, md):
    return {"id": nid(), "type": "text", "title": title, "gridPos": gp(*pos), "options": {"mode": "markdown", "content": md}}


def dashboard(uid, title, desc, panels, variables=None, time_from="now-6h", refresh="30s"):
    return {"uid": uid, "title": title, "description": desc, "tags": ["codeguardian"], "editable": True, "schemaVersion": 39,
            "time": {"from": time_from, "to": "now"}, "refresh": refresh, "timezone": "browser", "graphTooltip": 1,
            "links": [{"title": "CodeGuardian AI", "type": "dashboards", "tags": ["codeguardian"], "asDropdown": False,
                       "includeVars": False, "keepTime": True, "targetBlank": False, "icon": "apps"}] + EXTERNAL_LINKS,
            "templating": {"list": variables or []}, "annotations": {"list": []}, "panels": panels}


# the other tools, as buttons on every dashboard (they open in a new tab)
EXTERNAL_LINKS = [{"title": t, "type": "link", "url": u, "icon": "external link", "targetBlank": True, "keepTime": False,
                   "includeVars": False, "asDropdown": False, "tags": [], "tooltip": tip} for t, u, tip in [
    ("CodeGuardian app", "http://localhost:8000/#/observability", "The CodeGuardian web app"),
    ("Kibana logs", "http://localhost:5601/app/dashboards#/view/cg-observability", "Logs and scan METRIC events (ELK)"),
    ("Jaeger traces", "http://localhost:16686/search?service=orchestrator&operation=scan", "Distributed traces"),
    ("Prometheus alerts", "http://localhost:9090/alerts", "Alert rules and firing alerts"),
    ("Prometheus", "http://localhost:9090/targets", "Scrape targets and PromQL")]]
DEC = [by_name("BLOCK", RED), by_name("APPROVE", GREEN), by_name("APPROVE_WITH_WARNINGS", ORANGE)]
SEV = [by_name("critical", RED), by_name("major", ORANGE), by_name("minor", YELLOW), by_name("info", BLUE)]
STATUS = [by_name("200", GREEN), by_name("202", TEAL), by_name("304", BLUE), by_name("400", ORANGE), by_name("404", ORANGE),
          by_name("422", ORANGE), by_name("500", RED), by_name("502", RED)]
AG = 'app_name=~".*-agent"'
MC = 'app_name=~".*-mcp"'
dashboards = {}

# ================================================================ 1. Platform Health
_id[0] = 0
SVC = 'app_name=~"$service"'
INST = 'instance=~"(${service:regex}):8000"'
service_var = {"name": "service", "label": "Service", "type": "query", "datasource": PROM,
               "query": {"query": "label_values(fastapi_app_info, app_name)", "refId": "service"},
               "definition": "label_values(fastapi_app_info, app_name)", "multi": True, "includeAll": True,
               "current": {"selected": True, "text": ["All"], "value": ["$__all"]}, "refresh": 2, "sort": 1, "options": []}
UPMAP = [{"type": "value", "options": {"0": {"text": "DOWN", "color": RED, "index": 0}, "1": {"text": "UP", "color": GREEN, "index": 1}}}]
p = [
    row("Right now", 0),
    stat("Services up", (0, 1, 4, 4), [prom(f'sum(up{{job="codeguardian", {INST}}})', instant=True)], color=GREEN),
    stat("Services down", (4, 1, 4, 4), [prom(f'count(up{{job="codeguardian", {INST}}} == 0) or vector(0)', instant=True)],
         thresholds=steps((None, GREEN), (1, RED))),
    stat("Requests / min", (8, 1, 4, 4), [prom(f'sum(rate(fastapi_requests_total{{{SVC}, path!="/metrics"}}[5m])) * 60', instant=True)],
         color=BLUE, decimals=1),
    stat("5xx error rate", (12, 1, 4, 4),
         [prom(f'100 * (sum(rate(fastapi_responses_total{{{SVC}, status_code=~"5.."}}[5m])) or vector(0)) / '
               f'clamp_min(sum(rate(fastapi_responses_total{{{SVC}}}[5m])), 1e-9)', instant=True)],
         unit="percent", decimals=1, thresholds=steps((None, GREEN), (1, ORANGE), (5, RED))),
    stat("p95 response time", (16, 1, 4, 4),
         [prom(f'histogram_quantile(0.95, sum by (le) (rate(fastapi_requests_duration_seconds_bucket{{{SVC}, path!="/metrics"}}[5m])))', instant=True)],
         unit="s", decimals=2, thresholds=steps((None, GREEN), (2, ORANGE), (10, RED))),
    stat("Containers running", (20, 1, 4, 4), [prom('count(container_memory_working_set_bytes{name=~"codeguardianai-.*"})', instant=True)],
         color=TEAL, desc="All containers of the compose project, measured by cAdvisor."),
    {"id": nid(), "type": "stat", "title": "Service status", "gridPos": gp(0, 5, 24, 4), "datasource": PROM,
     "targets": [prom(f'label_replace(up{{job="codeguardian", {INST}}}, "service", "$1", "instance", "(.*):8000")', "{{service}}", instant=True)],
     "fieldConfig": {"defaults": {"mappings": UPMAP, "color": {"mode": "thresholds"}, "thresholds": steps((None, RED), (1, GREEN))}, "overrides": []},
     "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background", "graphMode": "none",
                 "textMode": "value_and_name", "justifyMode": "center", "orientation": "vertical", "wideLayout": True}},
    row("Traffic and response times", 9),
    series("Requests per second, by service", (0, 10, 12, 8),
           [prom(f'sum by (app_name) (rate(fastapi_requests_total{{{SVC}, path!="/metrics"}}[$__rate_interval]))', "{{app_name}}")], unit="reqps"),
    series("p95 response time, by service", (12, 10, 12, 8),
           [prom(f'histogram_quantile(0.95, sum by (le, app_name) (rate(fastapi_requests_duration_seconds_bucket{{{SVC}, path!="/metrics"}}[$__rate_interval])))',
                 "{{app_name}}")], unit="s"),
    series("Responses by status class", (0, 18, 12, 8),
           [prom(f'sum by (class) (label_replace(rate(fastapi_responses_total{{{SVC}, path!="/metrics"}}[$__rate_interval]), "class", "${{1}}xx", "status_code", "(.).*"))',
                 "{{class}}")], unit="reqps", stack=True,
           overrides=[by_name("2xx", GREEN), by_name("3xx", BLUE), by_name("4xx", ORANGE), by_name("5xx", RED)]),
    series("Requests in progress, by service", (12, 18, 12, 8),
           [prom(f'sum by (app_name) (fastapi_requests_in_progress{{{SVC}}})', "{{app_name}}")]),
    row("Containers (cAdvisor): the whole stack", 26),
    series("CPU per container", (0, 27, 12, 8),
           [prom('sum by (c) (label_replace(rate(container_cpu_usage_seconds_total{name=~"codeguardianai-.*"}[$__rate_interval]), "c", "$1", "name", "codeguardianai-(.*)-1"))',
                 "{{c}}")], unit="percentunit"),
    series("Memory per container", (12, 27, 12, 8),
           [prom('sum by (c) (label_replace(container_memory_working_set_bytes{name=~"codeguardianai-.*"}, "c", "$1", "name", "codeguardianai-(.*)-1"))', "{{c}}")],
           unit="bytes"),
    series("Network received per container", (0, 35, 12, 7),
           [prom('sum by (c) (label_replace(rate(container_network_receive_bytes_total{name=~"codeguardianai-.*"}[$__rate_interval]), "c", "$1", "name", "codeguardianai-(.*)-1"))',
                 "{{c}}")], unit="Bps"),
    series("Network sent per container", (12, 35, 12, 7),
           [prom('sum by (c) (label_replace(rate(container_network_transmit_bytes_total{name=~"codeguardianai-.*"}[$__rate_interval]), "c", "$1", "name", "codeguardianai-(.*)-1"))',
                 "{{c}}")], unit="Bps"),
]
dashboards["1-platform-health.json"] = dashboard(
    "cg-platform-health", "1. Platform Health",
    "Is CodeGuardian up and responsive? Service status, traffic, error rate, response times and container resources.",
    p, variables=[service_var], time_from="now-3h")

# ================================================================ 2. Agent Performance
_id[0] = 0
p = [
    row("Work done (selected time range)", 0),
    stat("Agent tasks (A2A)", (0, 1, 4, 4), [prom(f'round(sum(increase(fastapi_requests_total{{{AG}, method="POST", path="/"}}[{R}])))', instant=True)], color=BLUE),
    stat("Tool calls (MCP)", (4, 1, 4, 4), [prom(f'round(sum(increase(fastapi_requests_total{{{MC}, method="POST", path="/mcp"}}[{R}])))', instant=True)], color=TEAL),
    stat("Avg agent task time", (8, 1, 4, 4),
         [prom(f'sum(increase(fastapi_requests_duration_seconds_sum{{{AG}, path="/"}}[{R}])) / clamp_min(sum(increase(fastapi_requests_duration_seconds_count{{{AG}, path="/"}}[{R}])), 1)',
               instant=True)], unit="s", decimals=1, color=PURPLE),
    stat("Avg tool call time", (12, 1, 4, 4),
         [prom(f'sum(increase(fastapi_requests_duration_seconds_sum{{{MC}, path="/mcp"}}[{R}])) / clamp_min(sum(increase(fastapi_requests_duration_seconds_count{{{MC}, path="/mcp"}}[{R}])), 1)',
               instant=True)], unit="s", decimals=2, color=PURPLE),
    stat("Scans finished", (16, 1, 4, 4), [prom(f"round(sum(increase(codeguardian_scans_total[{R}])))", instant=True)], color=BLUE),
    stat("p95 scan time", (20, 1, 4, 4), [prom(f"histogram_quantile(0.95, sum by (le) (increase(codeguardian_scan_duration_seconds_bucket[{R}])))", instant=True)],
         unit="s", color=ORANGE),
    row("Agents (A2A)", 5),
    series("Tasks per minute, by agent", (0, 6, 8, 8),
           [prom(f'sum by (app_name) (rate(fastapi_requests_total{{{AG}, method="POST", path="/"}}[$__rate_interval])) * 60', "{{app_name}}")]),
    series("Average task time, by agent", (8, 6, 8, 8),
           [prom(f'sum by (app_name) (rate(fastapi_requests_duration_seconds_sum{{{AG}, path="/"}}[$__rate_interval])) / '
                 f'sum by (app_name) (rate(fastapi_requests_duration_seconds_count{{{AG}, path="/"}}[$__rate_interval]))', "{{app_name}}")], unit="s"),
    series("p95 task time, by agent", (16, 6, 8, 8),
           [prom(f'histogram_quantile(0.95, sum by (le, app_name) (rate(fastapi_requests_duration_seconds_bucket{{{AG}, path="/"}}[$__rate_interval])))',
                 "{{app_name}}")], unit="s"),
    row("Tool servers (MCP)", 14),
    series("Tool calls per minute, by server", (0, 15, 12, 8),
           [prom(f'sum by (app_name) (rate(fastapi_requests_total{{{MC}, method="POST", path="/mcp"}}[$__rate_interval])) * 60', "{{app_name}}")]),
    series("Average tool call time, by server", (12, 15, 12, 8),
           [prom(f'sum by (app_name) (rate(fastapi_requests_duration_seconds_sum{{{MC}, path="/mcp"}}[$__rate_interval])) / '
                 f'sum by (app_name) (rate(fastapi_requests_duration_seconds_count{{{MC}, path="/mcp"}}[$__rate_interval]))', "{{app_name}}")], unit="s"),
    row("Traces (Jaeger spans stored in Elasticsearch)", 23),
    table("Slowest operations (average span time)", (0, 24, 12, 10),
          [esq("*", metrics=[{"id": "1", "type": "avg", "field": "duration"}, {"id": "4", "type": "count"}],
               buckets=[terms("operationName", "15", "1")], ds=ESTR, time_field="startTimeMillis")],
          overrides=[{"matcher": {"id": "byName", "options": "Average"}, "properties": [{"id": "unit", "value": "µs"}, {"id": "decimals", "value": 1},
                                                                                     {"id": "displayName", "value": "Average span time"}]},
                     {"matcher": {"id": "byName", "options": "operationName"}, "properties": [{"id": "displayName", "value": "Operation"}]},
                     {"matcher": {"id": "byName", "options": "Count"}, "properties": [{"id": "displayName", "value": "Spans"}]}],
          desc="From the jaeger-span-* index. Duration is the span's own time."),
    table("Latest scans (click a trace ID to open it in Jaeger)", (12, 24, 12, 10),
          [esq("operationName:scan OR operationName:\"scan resume\"", metrics=[{"id": "1", "type": "raw_data", "settings": {"size": "20", "order": "desc"}}],
               buckets=[], ds=ESTR, time_field="startTimeMillis")],
          transformations=[{"id": "filterFieldsByName", "options": {"include": {"names": ["startTimeMillis", "operationName", "duration", "traceID"]}}},
                           {"id": "organize", "options": {"indexByName": {"startTimeMillis": 0, "operationName": 1, "duration": 2, "traceID": 3},
                                                          "renameByName": {"startTimeMillis": "Started", "operationName": "Run", "duration": "Duration", "traceID": "Trace ID"}}}],
          overrides=[{"matcher": {"id": "byName", "options": "Duration"}, "properties": [{"id": "unit", "value": "µs"}]},
                     {"matcher": {"id": "byName", "options": "Trace ID"}, "properties": [{"id": "links", "value": [
                         {"title": "Open in Jaeger", "url": JAEGER_UI, "targetBlank": True}]}]}]),
    series("Spans per service", (0, 34, 24, 8),
           [esq("*", buckets=[terms("process.serviceName", "12"), date_hist("startTimeMillis")], ds=ESTR, time_field="startTimeMillis")],
           bars=True, stack=True, desc="How much work each container did, from the trace spans."),
]
dashboards["2-agent-performance.json"] = dashboard(
    "cg-agent-performance", "2. Agent Performance",
    "How fast the agents and tool servers work: A2A tasks, MCP tool calls, scan times and the slowest traced operations.", p)

# ================================================================ 3. LLM Usage and Cost
_id[0] = 0
TOK = "codeguardian_llm_tokens_by_type_total"
CALLS = "codeguardian_llm_calls_total"
p = [
    row("Usage (selected time range)", 0),
    stat("LLM in use", (0, 1, 4, 4), [prom('max by (mode, deployment) (codeguardian_llm_info{service="scanner-agent"})', "{{mode}} ({{deployment}})", instant=True)],
         text_mode="name", color=PURPLE, desc="azure-openai when AOAI_ENDPOINT is configured, otherwise the deterministic offline reasoner (no tokens, no cost)."),
    stat("Tokens", (4, 1, 4, 4), [prom(f"round(sum(increase({TOK}[{R}])))", instant=True)], color=BLUE),
    stat("Estimated cost", (8, 1, 4, 4), [prom(f"sum(increase({TOK}[{R}])) / 1000 * {COST_PER_1K}", instant=True)], unit="currencyUSD", decimals=2,
         color=GREEN, desc=f"Tokens x ${COST_PER_1K} per 1K tokens (blended estimate, as in the app's dashboard)."),
    stat("LLM calls", (12, 1, 4, 4), [prom(f'round(sum(increase({CALLS}{{outcome="ok"}}[{R}])))', instant=True)], color=TEAL),
    stat("Avg tokens per call", (16, 1, 4, 4),
         [prom(f'sum(increase({TOK}[{R}])) / clamp_min(sum(increase({CALLS}{{outcome="ok"}}[{R}])), 1)', instant=True)], color=BLUE),
    stat("Failed / over budget", (20, 1, 4, 4), [prom(f'round(sum(increase({CALLS}{{outcome!="ok"}}[{R}])))', instant=True)],
         thresholds=steps((None, GREEN), (1, RED))),
    stat("p95 LLM call time", (0, 5, 6, 4), [prom(f"histogram_quantile(0.95, sum by (le) (increase(codeguardian_llm_request_duration_seconds_bucket[{R}])))", instant=True)],
         unit="s", decimals=1, color=ORANGE),
    stat("Tokens per scan", (6, 5, 6, 4),
         [prom(f"sum(increase(codeguardian_llm_tokens_total[{R}])) / clamp_min(sum(increase(codeguardian_scans_total[{R}])), 1)", instant=True)], color=BLUE),
    stat("Cost per scan", (12, 5, 6, 4),
         [prom(f"sum(increase(codeguardian_llm_tokens_total[{R}])) / clamp_min(sum(increase(codeguardian_scans_total[{R}])), 1) / 1000 * {COST_PER_1K}",
               instant=True)], unit="currencyUSD", decimals=3, color=GREEN),
    stat("Prompt share of tokens", (18, 5, 6, 4),
         [prom(f'100 * sum(increase({TOK}{{type="prompt"}}[{R}])) / clamp_min(sum(increase({TOK}[{R}])), 1)', instant=True)], unit="percent", color=PURPLE),
    row("Over time", 9),
    series("Tokens per minute, by service", (0, 10, 12, 8), [prom(f"sum by (service) (rate({TOK}[$__rate_interval])) * 60", "{{service}}")], stack=True),
    series("Prompt vs completion tokens per minute", (12, 10, 12, 8), [prom(f"sum by (type) (rate({TOK}[$__rate_interval])) * 60", "{{type}}")],
           stack=True, overrides=[by_name("prompt", BLUE), by_name("completion", PURPLE)]),
    series("LLM calls per minute, by service and result", (0, 18, 12, 8),
           [prom(f"sum by (service, outcome) (rate({CALLS}[$__rate_interval])) * 60", "{{service}} · {{outcome}}")], stack=True),
    series("p95 LLM call time, by service", (12, 18, 12, 8),
           [prom("histogram_quantile(0.95, sum by (le, service) (rate(codeguardian_llm_request_duration_seconds_bucket[$__rate_interval])))", "{{service}}")],
           unit="s"),
    series("Estimated spend per hour", (0, 26, 24, 7), [prom(f"sum(increase({TOK}[1h])) / 1000 * {COST_PER_1K}", "USD per hour")], unit="currencyUSD",
           decimals=3),
]
dashboards["3-llm-usage-and-cost.json"] = dashboard(
    "cg-llm-usage", "3. LLM Usage and Cost",
    "Azure OpenAI usage by the agents: calls, prompt/completion tokens, latency, failures and estimated cost.", p)

# ================================================================ 4. PR Gate and Quality
_id[0] = 0
DECS = "codeguardian_pr_decisions_total"
p = [
    row("Gate outcomes (selected time range)", 0),
    stat("PRs decided", (0, 1, 4, 4), [prom(f"round(sum(increase({DECS}[{R}])))", instant=True)], color=BLUE),
    stat("Blocked", (4, 1, 4, 4), [prom(f'round(sum(increase({DECS}{{decision="BLOCK"}}[{R}])))', instant=True)], color=RED),
    stat("Approved", (8, 1, 4, 4), [prom(f'round(sum(increase({DECS}{{decision=~"APPROVE.*"}}[{R}])))', instant=True)], color=GREEN,
         desc="APPROVE and APPROVE_WITH_WARNINGS."),
    stat("Block rate", (12, 1, 4, 4), [prom(f'100 * sum(increase({DECS}{{decision="BLOCK"}}[{R}])) / clamp_min(sum(increase({DECS}[{R}])), 1)', instant=True)],
         unit="percent", color=ORANGE),
    stat("Findings reported", (16, 1, 4, 4), [prom(f"round(sum(increase(codeguardian_findings_total[{R}])))", instant=True)], color=ORANGE),
    stat("Critical findings", (20, 1, 4, 4), [prom(f'round(sum(increase(codeguardian_findings_total{{severity="critical"}}[{R}])))', instant=True)],
         thresholds=steps((None, GREEN), (1, RED))),
    pie("PR gate decisions", (0, 5, 8, 9), [prom(f"round(sum by (decision) (increase({DECS}[{R}])))", "{{decision}}", instant=True)], overrides=DEC),
    pie("Findings by severity", (8, 5, 8, 9), [prom(f"round(sum by (severity) (increase(codeguardian_findings_total[{R}])))", "{{severity}}", instant=True)],
        overrides=SEV),
    pie("Human reviews of blocked PRs", (16, 5, 8, 9),
        [prom(f"round(sum by (outcome) (increase(codeguardian_human_reviews_total[{R}])))", "{{outcome}}", instant=True)],
        overrides=[by_name("approved", ORANGE), by_name("kept_blocked", RED)],
        desc="Reviewer decisions from the Human override form: approved (override) or kept blocked."),
    row("Over time", 14),
    series("PR decisions per 15 min", (0, 15, 12, 8), [prom(f"round(sum by (decision) (increase({DECS}[15m])))", "{{decision}}")],
           bars=True, stack=True, overrides=DEC),
    series("Findings per 15 min, by severity", (12, 15, 12, 8),
           [prom("round(sum by (severity) (increase(codeguardian_findings_total[15m])))", "{{severity}}")], bars=True, stack=True, overrides=SEV),
    series("Scans per 15 min, by mode and result", (0, 23, 12, 8),
           [prom("round(sum by (mode, status) (increase(codeguardian_scans_total[15m])))", "{{mode}} · {{status}}")], bars=True, stack=True),
    series("Scan time (p50 and p95, 30 min window)", (12, 23, 12, 8),
           [prom("histogram_quantile(0.5, sum by (le) (rate(codeguardian_scan_duration_seconds_bucket[30m])))", "p50", ref="A"),
            prom("histogram_quantile(0.95, sum by (le) (rate(codeguardian_scan_duration_seconds_bucket[30m])))", "p95", ref="B")], unit="s"),
]
dashboards["4-pr-gate-and-quality.json"] = dashboard(
    "cg-pr-gate", "4. PR Gate and Quality",
    "What the PR gate decided and why: BLOCK/APPROVE decisions, findings by severity, human overrides and scan times.", p)

# ================================================================ 5. Errors and Logs
_id[0] = 0
log_service_var = {"name": "service", "label": "Service", "type": "query", "datasource": ES,
                   "query": "{\"find\": \"terms\", \"field\": \"service\", \"size\": 50}", "definition": "{\"find\": \"terms\", \"field\": \"service\"}",
                   "multi": True, "includeAll": True, "allValue": "*", "current": {"selected": True, "text": ["All"], "value": ["$__all"]},
                   "refresh": 2, "sort": 1, "options": []}
# cAdvisor logs hundreds of harmless Docker Desktop "failed to collect" messages; leave them out here
S = "service:$service AND NOT service:cadvisor"
p = [
    row("Problems (selected time range)", 0),
    stat("Errors", (0, 1, 5, 4), [esq(f"{S} AND level:(ERROR OR CRITICAL)")], calc="sum", thresholds=steps((None, GREEN), (1, RED))),
    stat("Warnings", (5, 1, 5, 4), [esq(f"{S} AND level:WARNING")], calc="sum", thresholds=steps((None, GREEN), (1, ORANGE))),
    stat("HTTP 5xx responses", (10, 1, 5, 4), [esq(f"{S} AND http_status:>=500")], calc="sum", thresholds=steps((None, GREEN), (1, RED))),
    stat("Unhandled exceptions", (15, 1, 5, 4), [prom(f"round(sum(increase(fastapi_exceptions_total[{R}])))", instant=True)],
         thresholds=steps((None, GREEN), (1, RED)), desc="From Prometheus: exceptions that escaped a request handler."),
    stat("Failed scans", (20, 1, 4, 4), [prom(f'round(sum(increase(codeguardian_scans_total{{status="failed"}}[{R}])))', instant=True)],
         thresholds=steps((None, GREEN), (1, RED))),
    row("Where the problems are", 5),
    series("Errors and warnings, by service", (0, 6, 12, 8), [esq(f"{S} AND level:(ERROR OR WARNING OR CRITICAL)", buckets=[terms("service"), date_hist()])],
           bars=True, stack=True),
    series("HTTP responses by status (access logs)", (12, 6, 12, 8),
           [esq(f"{S} AND logger:codeguardian.access", buckets=[terms("http_status"), date_hist()])], bars=True, stack=True, overrides=STATUS),
    table("Errors and warnings by service", (0, 14, 8, 9),
          [esq(f"{S} AND level:(ERROR OR WARNING OR CRITICAL)", buckets=[terms("service", "15", "_count", "3")])],
          overrides=[{"matcher": {"id": "byName", "options": "Count"}, "properties": [{"id": "displayName", "value": "Errors + warnings"}]},
                     {"matcher": {"id": "byName", "options": "service"}, "properties": [{"id": "displayName", "value": "Service"}]}]),
    series("Log lines, by service", (8, 14, 16, 9), [esq(S, buckets=[terms("service", "15"), date_hist()])], bars=True, stack=True),
    logs("Errors and warnings (open a line, then trace_id → Jaeger)", (0, 23, 24, 10), f"{S} AND level:(ERROR OR WARNING OR CRITICAL)"),
    logs("All log lines", (0, 33, 24, 12), S),
]
dashboards["5-errors-and-logs.json"] = dashboard(
    "cg-errors-logs", "5. Errors and Logs",
    "ELK view of problems: errors, warnings, 5xx responses and failed scans by service, with the raw logs and links to traces. cAdvisor's harmless Docker Desktop messages are left out (see them in Kibana).",
    p, variables=[log_service_var], time_from="now-24h")

# ================================================================ 6. Scans and Alerts
_id[0] = 0
scan_var = {"name": "scan_id", "label": "Scan ID", "type": "textbox", "query": "*", "current": {"text": "*", "value": "*"},
            "options": [{"selected": True, "text": "*", "value": "*"}], "description": "A scan id, or * for all scans"}
SEL = "scan_id:${scan_id:raw}"  # raw: the default lucene format would escape the * wildcard
SCAN_LINK = "/d/cg-scans-alerts?var-scan_id=${__value.raw}&${__url_time_range}"
FIRING = 'ALERTS{alertstate="firing"}'
SEVC = [{"type": "value", "options": {"critical": {"color": RED, "index": 0}, "warning": {"color": ORANGE, "index": 1},
                                      "info": {"color": BLUE, "index": 2}}}]
p = [
    row("Alerts (Prometheus rules: monitoring/prometheus/alerts.yml)", 0),
    stat("Firing alerts", (0, 1, 4, 4), [prom(f"count({FIRING}) or vector(0)", instant=True)], thresholds=steps((None, GREEN), (1, RED))),
    stat("Critical", (4, 1, 4, 4), [prom('count(ALERTS{alertstate="firing", severity="critical"}) or vector(0)', instant=True)],
         thresholds=steps((None, GREEN), (1, RED))),
    stat("Warnings", (8, 1, 4, 4), [prom('count(ALERTS{alertstate="firing", severity="warning"}) or vector(0)', instant=True)],
         thresholds=steps((None, GREEN), (1, ORANGE))),
    stat("Pending", (12, 1, 4, 4), [prom('count(ALERTS{alertstate="pending"}) or vector(0)', instant=True)], color=BLUE,
         desc="Condition is true but has not lasted for the rule's 'for' duration yet."),
    stat("Alert rules", (16, 1, 4, 4), [prom("sum(prometheus_rule_group_rules)", instant=True)],
         color=PURPLE),
    text("Where else", (20, 1, 4, 4), "**[Prometheus alerts ↗](http://localhost:9090/alerts)**\n\n"
         "**[Kibana: metrics ↗](http://localhost:5601/app/dashboards#/view/cg-k-metrics)**"),
    {"id": nid(), "type": "table", "title": "Active alerts", "gridPos": gp(0, 5, 12, 9), "datasource": PROM,
     "targets": [{**prom("ALERTS", instant=True), "format": "table"}],
     "transformations": [{"id": "organize", "options": {
         "excludeByName": {"Time": True, "Value": True, "__name__": True, "job": True, "tier": True},
         "indexByName": {"alertname": 0, "severity": 1, "alertstate": 2, "category": 3},
         "renameByName": {"alertname": "Alert", "severity": "Severity", "alertstate": "State", "category": "Category",
                          "app_name": "Service", "instance": "Target", "name": "Container"}}}],
     "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}, "noValue": "No alerts"},
                     "overrides": [{"matcher": {"id": "byName", "options": "Severity"},
                                    "properties": [{"id": "mappings", "value": SEVC}, {"id": "custom.cellOptions", "value": {"type": "color-text"}}]}]},
     "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}},
    {"id": nid(), "type": "state-timeline", "title": "Alert history (firing)", "gridPos": gp(12, 5, 12, 9), "datasource": PROM,
     "targets": [prom(f"max by (alertname) ({FIRING})", "{{alertname}}")],
     "fieldConfig": {"defaults": {"color": {"mode": "fixed", "fixedColor": RED}, "custom": {"fillOpacity": 80, "lineWidth": 0},
                                  "mappings": [{"type": "value", "options": {"1": {"text": "firing", "color": RED}}}]}, "overrides": []},
     "options": {"showValue": "never", "mergeValues": True, "rowHeight": 0.8, "legend": {"showLegend": False}, "alignValue": "left"}},
    row("Scans (METRIC events in Elasticsearch): type a scan id above, or click one", 14),
    stat("Scans finished", (0, 15, 6, 4), [esq(f"metric:scan_finished AND {SEL}")], calc="sum", color=BLUE),
    stat("Blocked PRs", (6, 15, 6, 4), [esq(f"metric:pr_decision AND decision:BLOCK AND {SEL}")], calc="sum", color=RED),
    stat("Findings reported", (12, 15, 6, 4),
         [esq(f"metric:scan_finished AND {SEL}", metrics=[{"id": "1", "type": "sum", "field": "findings"}])], calc="sum", color=ORANGE),
    stat("Avg scan time", (18, 15, 6, 4),
         [esq(f"metric:scan_finished AND {SEL}", metrics=[{"id": "1", "type": "avg", "field": "duration_seconds"}])],
         unit="s", decimals=1, color=TEAL, calc="mean"),
    table("Scans (click a scan id to filter, a trace id to open Jaeger)", (0, 19, 24, 10),
          [esq(f"metric:scan_finished AND {SEL}", metrics=[{"id": "1", "type": "raw_data", "settings": {"size": "100", "order": "desc"}}], buckets=[])],
          transformations=[{"id": "filterFieldsByName", "options": {"include": {"names": [
              "@timestamp", "scan_id", "repo", "mode", "status", "decision", "findings", "critical", "major", "duration_seconds", "tokens",
              "cost_usd", "llm_engine", "trace_id", "report_url"]}}},
              {"id": "organize", "options": {"indexByName": {"@timestamp": 0, "scan_id": 1, "repo": 2, "mode": 3, "status": 4, "decision": 5,
                                                             "findings": 6, "critical": 7, "major": 8, "duration_seconds": 9, "tokens": 10,
                                                             "cost_usd": 11, "llm_engine": 12, "trace_id": 13, "report_url": 14},
                                             "renameByName": {"@timestamp": "Finished", "duration_seconds": "Seconds", "cost_usd": "Cost $",
                                                              "llm_engine": "LLM", "report_url": "Report"}}}],
          overrides=[{"matcher": {"id": "byName", "options": "trace_id"}, "properties": [{"id": "links", "value": [
                         {"title": "Open trace in Jaeger", "url": "http://localhost:16686/trace/${__value.raw}", "targetBlank": True}]}]},
                     {"matcher": {"id": "byName", "options": "scan_id"}, "properties": [{"id": "links", "value": [
                         {"title": "Show only this scan", "url": SCAN_LINK}]}]},
                     {"matcher": {"id": "byName", "options": "Report"}, "properties": [{"id": "links", "value": [
                         {"title": "Open the HTML report", "url": "${__value.raw}", "targetBlank": True}]}]},
                     {"matcher": {"id": "byName", "options": "decision"}, "properties": [
                         {"id": "mappings", "value": [{"type": "value", "options": {"BLOCK": {"color": RED}, "APPROVE": {"color": GREEN},
                                                                                   "APPROVE_WITH_WARNINGS": {"color": ORANGE}}}]},
                         {"id": "custom.cellOptions", "value": {"type": "color-text"}}]}]),
    table("Scan steps (one METRIC event per step)", (0, 29, 24, 10),
          [esq(f"metric:* AND {SEL}", metrics=[{"id": "1", "type": "raw_data", "settings": {"size": "200", "order": "desc"}}], buckets=[])],
          transformations=[{"id": "filterFieldsByName", "options": {"include": {"names": [
              "@timestamp", "scan_id", "component", "metric", "files", "candidates", "validated", "rejected", "findings", "decision",
              "status", "seconds", "tokens", "llm_calls", "trace_id"]}}},
              {"id": "organize", "options": {"indexByName": {"@timestamp": 0, "scan_id": 1, "component": 2, "metric": 3}}}],
          overrides=[{"matcher": {"id": "byName", "options": "trace_id"}, "properties": [{"id": "links", "value": [
                         {"title": "Open trace in Jaeger", "url": "http://localhost:16686/trace/${__value.raw}", "targetBlank": True}]}]},
                     {"matcher": {"id": "byName", "options": "scan_id"}, "properties": [{"id": "links", "value": [
                         {"title": "Show only this scan", "url": SCAN_LINK}]}]}]),
    logs("Logs of the selected scan(s)", (0, 39, 24, 10), SEL),
]
dashboards["6-scans-and-alerts.json"] = dashboard(
    "cg-scans-alerts", "6. Scans and Alerts",
    "Firing Prometheus alerts, and every scan from Elasticsearch: details, step-by-step METRIC events, logs and trace links.",
    p, variables=[scan_var], time_from="now-24h")

for name, d in dashboards.items():
    (OUT / name).write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print("wrote", name, sum(1 for x in d["panels"] if x["type"] != "row"), "panels")
