#!/usr/bin/env bash
# CodeGuardian AI - repeatable Azure deployment (Phases 1 and 12).
#
# Creates (idempotently) every Azure resource, grants the managed identity least-privilege
# roles, stores secrets in Key Vault, builds all images with ACR Tasks (tagged with the git
# commit), ingests the RAG knowledge base and deploys 9 Container Apps:
#   orchestrator (external ingress) + 5 agents + 3 MCP servers (internal ingress only).
#
# Usage (bash: Azure Cloud Shell, WSL, macOS/Linux or Git Bash):
#   az login && az account set -s <subscription>
#   ./infra/deploy.sh                        # defaults below
#   RG=rg-codeguardian-test LOC=eastus2 ./infra/deploy.sh   # a fresh copy in a new resource group
#
# Optional env: CHAT_MODEL, CHAT_MODEL_VERSION, EMBED_MODEL, EMBED_MODEL_VERSION, GITHUB_TOKEN,
#               GITHUB_APP_ID, GITHUB_PRIVATE_KEY_FILE, FOUNDRY_PROJECT_ENDPOINT, BUDGET_EMAIL, SKIP_BUILD=1
set -euo pipefail
cd "$(dirname "$0")/.."

RG=${RG:-rg-codeguardian-dev}
LOC=${LOC:-centralindia}
AOAI_LOC=${AOAI_LOC:-$LOC}
PREFIX=${PREFIX:-codeguard}
# Stable suffix per resource group so re-runs update the same resources.
SUF=${SUF:-$(echo -n "$(az account show --query id -o tsv)$RG" | sha256sum | cut -c1-6)}
TAG=${TAG:-$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)}
CHAT_MODEL=${CHAT_MODEL:-gpt-4o-mini}
CHAT_MODEL_VERSION=${CHAT_MODEL_VERSION:-2024-07-18}
EMBED_MODEL=${EMBED_MODEL:-text-embedding-3-small}
EMBED_MODEL_VERSION=${EMBED_MODEL_VERSION:-1}

ACR=acr${PREFIX}${SUF}
LAW=law-${PREFIX}
APPI=appi-${PREFIX}
CAE=cae-${PREFIX}
AOAI=aoai-${PREFIX}${SUF}
SRCH=srch-${PREFIX}${SUF}
COSMOS=cosmos-${PREFIX}${SUF}
ST=st${PREFIX}${SUF}
KV=kv-${PREFIX}${SUF}
ID=id-${PREFIX}
GEN=infra/.generated
mkdir -p "$GEN"

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }

log "Resource group $RG ($LOC), suffix $SUF, image tag $TAG"
az group create -n "$RG" -l "$LOC" -o none
az extension add -n containerapp --upgrade -y -o none 2>/dev/null || true
az provider register -n Microsoft.App --wait -o none
az provider register -n Microsoft.OperationalInsights --wait -o none

# ------------------------------------------------------------------ Phase 1: foundation
log "Managed identity, registry, monitoring"
az identity create -g "$RG" -n "$ID" -o none
ID_ID=$(az identity show -g "$RG" -n "$ID" --query id -o tsv)
ID_PRINCIPAL=$(az identity show -g "$RG" -n "$ID" --query principalId -o tsv)
ID_CLIENT=$(az identity show -g "$RG" -n "$ID" --query clientId -o tsv)
exists az acr show -n "$ACR" || az acr create -g "$RG" -n "$ACR" --sku Basic -o none
exists az monitor log-analytics workspace show -g "$RG" -n "$LAW" || az monitor log-analytics workspace create -g "$RG" -n "$LAW" -o none
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)
az extension add -n application-insights -y -o none 2>/dev/null || true
exists az monitor app-insights component show -g "$RG" -a "$APPI" || \
  az monitor app-insights component create -g "$RG" -a "$APPI" -l "$LOC" --workspace "$LAW" -o none
APPI_CS=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query connectionString -o tsv)

log "Azure OpenAI + deployments ($CHAT_MODEL, $EMBED_MODEL)"
exists az cognitiveservices account show -g "$RG" -n "$AOAI" || \
  az cognitiveservices account create -g "$RG" -n "$AOAI" --kind OpenAI --sku S0 -l "$AOAI_LOC" --custom-domain "$AOAI" -o none
exists az cognitiveservices account deployment show -g "$RG" -n "$AOAI" --deployment-name chat || \
  az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name chat --model-name "$CHAT_MODEL" \
    --model-version "$CHAT_MODEL_VERSION" --model-format OpenAI --sku-name GlobalStandard --sku-capacity 30 -o none
exists az cognitiveservices account deployment show -g "$RG" -n "$AOAI" --deployment-name embed || \
  az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name embed --model-name "$EMBED_MODEL" \
    --model-version "$EMBED_MODEL_VERSION" --model-format OpenAI --sku-name Standard --sku-capacity 30 -o none
AOAI_ENDPOINT=$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query properties.endpoint -o tsv)

log "AI Search, Cosmos DB (serverless), Storage, Key Vault"
exists az search service show -g "$RG" -n "$SRCH" || \
  az search service create -g "$RG" -n "$SRCH" --sku basic -l "$LOC" --auth-options aadOrApiKey --aad-auth-failure-mode http401WithBearerChallenge -o none
exists az cosmosdb show -g "$RG" -n "$COSMOS" || \
  az cosmosdb create -g "$RG" -n "$COSMOS" --capabilities EnableServerless --default-consistency-level Session -o none
az cosmosdb sql database create -g "$RG" -a "$COSMOS" -n codeguardian -o none 2>/dev/null || true
for c in runs findings feedback overrides deliveries; do
  az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n "$c" -p /pk -o none 2>/dev/null || true
done
exists az storage account show -g "$RG" -n "$ST" || \
  az storage account create -g "$RG" -n "$ST" --sku Standard_LRS --kind StorageV2 --min-tls-version TLS1_2 --allow-blob-public-access false -o none
ST_KEY=$(az storage account keys list -g "$RG" -n "$ST" --query [0].value -o tsv)
az storage container create --account-name "$ST" --account-key "$ST_KEY" -n reports -o none
for share in data work; do az storage share-rm create -g "$RG" --storage-account "$ST" -n "$share" --quota 50 -o none 2>/dev/null || true; done
exists az keyvault show -g "$RG" -n "$KV" || az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization true -o none
KV_URI=$(az keyvault show -g "$RG" -n "$KV" --query properties.vaultUri -o tsv)

log "Role assignments (least privilege) for the managed identity"
SUB=$(az account show --query id -o tsv)
assign() { az role assignment create --assignee-object-id "$ID_PRINCIPAL" --assignee-principal-type ServicePrincipal \
             --role "$1" --scope "$2" -o none 2>/dev/null || true; }
assign "Cognitive Services OpenAI User" "$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query id -o tsv)"
assign "Search Index Data Contributor" "$(az search service show -g "$RG" -n "$SRCH" --query id -o tsv)"
assign "Search Service Contributor" "$(az search service show -g "$RG" -n "$SRCH" --query id -o tsv)"
assign "Storage Blob Data Contributor" "$(az storage account show -g "$RG" -n "$ST" --query id -o tsv)"
assign "Key Vault Secrets User" "$(az keyvault show -g "$RG" -n "$KV" --query id -o tsv)"
assign "AcrPull" "$(az acr show -n "$ACR" --query id -o tsv)"
COSMOS_ID=$(az cosmosdb show -g "$RG" -n "$COSMOS" --query id -o tsv)
az cosmosdb sql role assignment create -g "$RG" -a "$COSMOS" --principal-id "$ID_PRINCIPAL" --scope "$COSMOS_ID" \
  --role-definition-id 00000000-0000-0000-0000-000000000002 -o none 2>/dev/null || true   # Cosmos DB Built-in Data Contributor

# The deploying user also needs data access to seed the knowledge base and write secrets.
ME=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)
if [ -n "$ME" ]; then
  for r in "Key Vault Secrets Officer:$(az keyvault show -g "$RG" -n "$KV" --query id -o tsv)" \
           "Search Index Data Contributor:$(az search service show -g "$RG" -n "$SRCH" --query id -o tsv)" \
           "Search Service Contributor:$(az search service show -g "$RG" -n "$SRCH" --query id -o tsv)" \
           "Cognitive Services OpenAI User:$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query id -o tsv)"; do
    az role assignment create --assignee "$ME" --role "${r%%:*}" --scope "${r#*:}" -o none 2>/dev/null || true
  done
fi

log "Secrets in Key Vault (generated once, never printed)"
setsecret() { exists az keyvault secret show --vault-name "$KV" -n "$1" || az keyvault secret set --vault-name "$KV" -n "$1" --value "$2" -o none; }
for attempt in 1 2 3 4 5 6; do exists az keyvault secret list --vault-name "$KV" && break; sleep 20; done  # RBAC propagation
setsecret webhook-secret "$(openssl rand -hex 32)"
setsecret a2a-internal-token "$(openssl rand -hex 32)"
setsecret api-key "$(openssl rand -hex 24)"
[ -n "${GITHUB_TOKEN:-}" ] && az keyvault secret set --vault-name "$KV" -n github-token --value "$GITHUB_TOKEN" -o none
[ -n "${GITHUB_PRIVATE_KEY_FILE:-}" ] && az keyvault secret set --vault-name "$KV" -n github-private-key --file "$GITHUB_PRIVATE_KEY_FILE" -o none
exists az keyvault secret show --vault-name "$KV" -n github-token || setsecret github-token "not-configured"

# ------------------------------------------------------------------ Phase 12: images
if [ -z "${SKIP_BUILD:-}" ]; then
  log "Building images with ACR Tasks (tag $TAG)"
  declare -A DOCKERFILES=(
    [orchestrator]=services/orchestrator/Dockerfile [scanner-agent]=services/scanner_agent/Dockerfile
    [validator-agent]=services/validator_agent/Dockerfile [report-agent]=services/report_agent/Dockerfile
    [report-validator-agent]=services/report_validator_agent/Dockerfile [pr-gate-agent]=services/pr_gate_agent/Dockerfile
    [repo-mcp]=mcp_servers/repo_mcp/Dockerfile [analysis-mcp]=mcp_servers/analysis_mcp/Dockerfile
    [github-mcp]=mcp_servers/github_mcp/Dockerfile)
  for img in "${!DOCKERFILES[@]}"; do
    az acr build -r "$ACR" -t "$img:$TAG" -t "$img:latest" -f "${DOCKERFILES[$img]}" . --no-logs -o none &
  done
  wait
fi

# ------------------------------------------------------------------ Container Apps environment
log "Container Apps environment with Azure Files storage"
exists az containerapp env show -g "$RG" -n "$CAE" || \
  az containerapp env create -g "$RG" -n "$CAE" -l "$LOC" --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" -o none
CAE_ID=$(az containerapp env show -g "$RG" -n "$CAE" --query id -o tsv)
for share in data work; do
  az containerapp env storage set -g "$RG" -n "$CAE" --storage-name "cg$share" --azure-file-account-name "$ST" \
    --azure-file-account-key "$ST_KEY" --azure-file-share-name "$share" --access-mode ReadWrite -o none
done
DOMAIN=$(az containerapp env show -g "$RG" -n "$CAE" --query properties.defaultDomain -o tsv)
ORCH_URL="https://orchestrator.${DOMAIN}"

COMMON_ENV="
      - {name: AZURE_CLIENT_ID, value: '$ID_CLIENT'}
      - {name: AOAI_ENDPOINT, value: '$AOAI_ENDPOINT'}
      - {name: CHAT_DEPLOYMENT, value: chat}
      - {name: EMBED_DEPLOYMENT, value: embed}
      - {name: SEARCH_ENDPOINT, value: 'https://$SRCH.search.windows.net'}
      - {name: SEARCH_INDEX, value: codeguardian-kb}
      - {name: COSMOS_ENDPOINT, value: 'https://$COSMOS.documents.azure.com:443/'}
      - {name: COSMOS_DB, value: codeguardian}
      - {name: BLOB_ACCOUNT_URL, value: 'https://$ST.blob.core.windows.net'}
      - {name: REPORT_CONTAINER, value: reports}
      - {name: KEYVAULT_URL, value: '$KV_URI'}
      - {name: APPLICATIONINSIGHTS_CONNECTION_STRING, value: '$APPI_CS'}
      - {name: REPO_MCP_URL, value: 'http://repo-mcp'}
      - {name: ANALYSIS_MCP_URL, value: 'http://analysis-mcp'}
      - {name: GITHUB_MCP_URL, value: 'http://github-mcp'}
      - {name: SCANNER_A2A_URL, value: 'http://scanner-agent'}
      - {name: VALIDATOR_A2A_URL, value: 'http://validator-agent'}
      - {name: REPORT_A2A_URL, value: 'http://report-agent'}
      - {name: REPORT_VALIDATOR_A2A_URL, value: 'http://report-validator-agent'}
      - {name: PRGATE_A2A_URL, value: 'http://pr-gate-agent'}
      - {name: PUBLIC_BASE_URL, value: '$ORCH_URL'}
      - {name: FOUNDRY_PROJECT_ENDPOINT, value: '${FOUNDRY_PROJECT_ENDPOINT:-}'}
      - {name: DATA_DIR, value: /data}
      - {name: WORK_DIR, value: /work}
      - {name: A2A_INTERNAL_TOKEN, secretRef: a2a-internal-token}
      - {name: WEBHOOK_SECRET, secretRef: webhook-secret}
      - {name: GITHUB_TOKEN, secretRef: github-token}
      - {name: CODEGUARDIAN_API_KEY, secretRef: api-key}"

deploy_app() {  # name image ingress(external|internal) min max cpu mem volumes(data|data,work)
  local name=$1 image=$2 ingress=$3 min=$4 max=$5 cpu=$6 mem=$7 vols=$8 mounts="" volumes=""
  for v in ${vols//,/ }; do
    mounts="$mounts
      - {volumeName: $v, mountPath: /$v}"
    volumes="$volumes
    - {name: $v, storageType: AzureFile, storageName: cg$v}"
  done
  cat > "$GEN/$name.yaml" <<YAML
location: $LOC
identity:
  type: UserAssigned
  userAssignedIdentities: {'$ID_ID': {}}
properties:
  managedEnvironmentId: $CAE_ID
  configuration:
    activeRevisionsMode: Single
    ingress: {external: $([ "$ingress" = external ] && echo true || echo false), targetPort: 8000, transport: auto, allowInsecure: $([ "$ingress" = internal ] && echo true || echo false)}
    registries: [{server: '$ACR.azurecr.io', identity: '$ID_ID'}]
    secrets:
      - {name: webhook-secret, keyVaultUrl: '${KV_URI}secrets/webhook-secret', identity: '$ID_ID'}
      - {name: a2a-internal-token, keyVaultUrl: '${KV_URI}secrets/a2a-internal-token', identity: '$ID_ID'}
      - {name: github-token, keyVaultUrl: '${KV_URI}secrets/github-token', identity: '$ID_ID'}
      - {name: api-key, keyVaultUrl: '${KV_URI}secrets/api-key', identity: '$ID_ID'}
  template:
    containers:
    - name: $name
      image: '$ACR.azurecr.io/$image:$TAG'
      resources: {cpu: $cpu, memory: $mem}
      env:$COMMON_ENV
      probes:
      - {type: Liveness, httpGet: {path: /health, port: 8000}, initialDelaySeconds: 10, periodSeconds: 30}
      - {type: Readiness, httpGet: {path: /health, port: 8000}, initialDelaySeconds: 5, periodSeconds: 10}
      volumeMounts:$mounts
    scale:
      minReplicas: $min
      maxReplicas: $max
      rules: [{name: http-concurrency, http: {metadata: {concurrentRequests: '10'}}}]
    volumes:$volumes
YAML
  if exists az containerapp show -g "$RG" -n "$name"; then
    az containerapp update -g "$RG" -n "$name" --yaml "$GEN/$name.yaml" -o none
  else
    az containerapp create -g "$RG" -n "$name" --yaml "$GEN/$name.yaml" -o none
  fi
  echo "  deployed $name ($ingress)"
}

log "Deploying Container Apps (internal ingress for agents and MCP servers)"
deploy_app repo-mcp repo-mcp internal 1 3 0.5 1Gi data,work
deploy_app analysis-mcp analysis-mcp internal 1 3 1.0 2Gi data,work
deploy_app github-mcp github-mcp internal 1 2 0.25 0.5Gi data
deploy_app scanner-agent scanner-agent internal 1 5 0.5 1Gi data
deploy_app validator-agent validator-agent internal 1 5 0.5 1Gi data
deploy_app report-agent report-agent internal 1 3 0.5 1Gi data
deploy_app report-validator-agent report-validator-agent internal 1 3 0.5 1Gi data
deploy_app pr-gate-agent pr-gate-agent internal 1 3 0.25 0.5Gi data
# The orchestrator holds in-process run state and the LangGraph SQLite checkpointer: one replica.
deploy_app orchestrator orchestrator external 1 1 1.0 2Gi data

log "Seeding the RAG knowledge base into Azure AI Search"
SEARCH_ENDPOINT="https://$SRCH.search.windows.net" AOAI_ENDPOINT="$AOAI_ENDPOINT" DATA_DIR="$GEN/data" \
  python -m rag.ingest --azure || echo "  (ingest from this machine failed - run 'python -m rag.ingest --azure' later with data-plane access)"

if [ -n "${BUDGET_EMAIL:-}" ]; then
  log "Monthly budget alert on the resource group"
  az consumption budget create --budget-name codeguardian-monthly --amount "${BUDGET_AMOUNT:-100}" --time-grain Monthly \
    --start-date "$(date +%Y-%m-01)" --end-date "$(date -d '+1 year' +%Y-%m-01 2>/dev/null || date -v+1y +%Y-%m-01)" \
    --resource-group "$RG" --category cost -o none || true
fi

cat <<EOF

CodeGuardian AI deployed.
  UI / API:        $ORCH_URL
  GitHub webhook:  $ORCH_URL/webhooks/github   (secret: az keyvault secret show --vault-name $KV -n webhook-secret --query value -o tsv)
  API key:         az keyvault secret show --vault-name $KV -n api-key --query value -o tsv
  Logs:            Log Analytics workspace $LAW (ContainerAppConsoleLogs_CL), Application Insights $APPI
  Foundry agent:   python -m services.report_validator_agent.foundry --model chat   (then set FOUNDRY_PROJECT_ENDPOINT and re-run)
Stop costs after the demo:  ./infra/destroy.sh   (or scale apps to zero)
EOF
