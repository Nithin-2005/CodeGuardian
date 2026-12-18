#!/bin/sh
# One-shot (kibana-setup service): import the CodeGuardian data views, saved search and dashboard.
set -e
KIBANA=${KIBANA_URL:-http://kibana:5601}
for i in $(seq 1 60); do
  curl -fs "$KIBANA/api/status" | grep -q '"level":"available"' && break
  echo "waiting for Kibana ($i)"; sleep 5
done
curl -fsS -X POST "$KIBANA/api/saved_objects/_import?overwrite=true" -H "kbn-xsrf: true" \
  -F "file=@/setup/codeguardian.ndjson" -o /tmp/import.json
cat /tmp/import.json; echo
grep -q '"success":true' /tmp/import.json
curl -fsS -X POST "$KIBANA/api/data_views/default" -H "kbn-xsrf: true" -H "Content-Type: application/json" \
  -d '{"data_view_id":"codeguardian-logs","force":true}' >/dev/null
echo "Kibana ready: http://localhost:5601/app/dashboards#/view/cg-observability"
