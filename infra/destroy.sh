#!/usr/bin/env bash
# Remove the CodeGuardian AI resource group (Phase 14 cost clean-up).
#   ./infra/destroy.sh            -> asks for confirmation
#   ./infra/destroy.sh --stop     -> keep resources, scale every Container App to zero replicas
set -euo pipefail
RG=${RG:-rg-codeguardian-dev}
if [ "${1:-}" = "--stop" ]; then
  for app in $(az containerapp list -g "$RG" --query "[].name" -o tsv); do
    az containerapp update -g "$RG" -n "$app" --min-replicas 0 --max-replicas 1 -o none && echo "scaled $app to zero"
  done
  exit 0
fi
read -r -p "Delete resource group $RG and everything in it? [y/N] " ok
[ "$ok" = "y" ] && az group delete -n "$RG" --yes --no-wait && echo "deletion started"
