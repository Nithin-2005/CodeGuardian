<#
.SYNOPSIS
  Connect your GitHub repository to the locally running CodeGuardian AI PR gate.

.DESCRIPTION
  1. Restarts the containers so they pick up GITHUB_TOKEN from .env.
  2. Starts the webhook relay (forwards only POST /webhooks/github) and a Cloudflare quick tunnel
     to it, so GitHub can reach the webhook while the UI and API stay on localhost.
  3. Creates or updates the repository webhook (pull_request events, signed with WEBHOOK_SECRET)
     and checks that GitHub's test delivery arrives.

  Needs: Docker running, cloudflared installed (winget install Cloudflare.cloudflared), and in .env:
    GITHUB_TOKEN=<fine-grained token for this repository with: Commit statuses RW, Pull requests RW,
                  Contents R, Webhooks RW>
    WEBHOOK_SECRET=<random secret>

.EXAMPLE
  .\scripts\connect-github.ps1          # connect (run again any time; the tunnel address changes)
  .\scripts\connect-github.ps1 -Stop    # stop the relay and tunnel and pause the webhook
#>
param([switch]$Stop)

$ErrorActionPreference = "Stop"
Set-Location (git rev-parse --show-toplevel)
$stateFile = ".data\github-connect.json"

function Read-DotEnv {
    $vals = @{}
    foreach ($line in Get-Content .env -Encoding UTF8) {
        if ($line -match '^\s*([A-Z0-9_]+)=(.*)$') { $vals[$Matches[1]] = $Matches[2].Trim() }
    }
    return $vals
}

function Get-RepoCoordinates {
    $url = (git remote get-url origin).Trim()
    if ($url -notmatch 'github\.com[:/]([^/]+)/([^/]+?)(\.git)?$') { throw "origin is not a GitHub repository: $url" }
    return @($Matches[1], $Matches[2])
}

$envVals = Read-DotEnv
$token = $envVals["GITHUB_TOKEN"]
if (-not $token) { throw "Add GITHUB_TOKEN=<your token> to .env first (see the help at the top of this script)." }
$owner, $repo = Get-RepoCoordinates
$gh = @{ Authorization = "Bearer $token"; Accept = "application/vnd.github+json"; "X-GitHub-Api-Version" = "2022-11-28" }
$api = "https://api.github.com/repos/$owner/$repo"

function Find-Hook {
    try {
        $hooks = Invoke-RestMethod -Uri "$api/hooks" -Headers $gh
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 403 -or $code -eq 404) {
            throw ("Your GITHUB_TOKEN cannot manage webhooks (HTTP $code). On GitHub: Settings > Developer settings > " +
                   "Personal access tokens > Fine-grained tokens > your token > Edit, set Repository permissions > " +
                   "Webhooks to 'Read and write', click Update, then run this script again (the token value stays the same).")
        }
        throw
    }
    return $hooks | Where-Object { $_.config.url -like "*/webhooks/github" } | Select-Object -First 1
}

if ($Stop) {
    if (Test-Path $stateFile) {
        $state = Get-Content $stateFile -Raw | ConvertFrom-Json
        foreach ($id in @($state.relay_pid, $state.tunnel_pid)) {
            try { Stop-Process -Id $id -Force -ErrorAction Stop; Write-Host "Stopped process $id" } catch {}
        }
        Remove-Item $stateFile -Force
    }
    $hook = Find-Hook
    if ($hook) {
        $body = @{ active = $false } | ConvertTo-Json
        Invoke-RestMethod -Method Patch -Uri "$api/hooks/$($hook.id)" -Headers $gh -Body $body -ContentType "application/json" | Out-Null
        Write-Host "Webhook paused (it stays configured; run this script again to resume)."
    }
    exit 0
}

if (-not $envVals["WEBHOOK_SECRET"]) { throw "Add WEBHOOK_SECRET=<random secret> to .env first." }
$cloudflared = (Get-Command cloudflared -ErrorAction SilentlyContinue).Source
if (-not $cloudflared) {
    $guess = Get-ChildItem "$env:LOCALAPPDATA\Programs\cloudflared\cloudflared.exe", "$env:ProgramFiles*\cloudflared\cloudflared.exe", "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Cloudflare.cloudflared*\cloudflared.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($guess) { $cloudflared = $guess.FullName } else { throw "cloudflared is not installed. Run: winget install Cloudflare.cloudflared  (then open a new terminal)" }
}

Write-Host "1/4 Restarting containers so they load GITHUB_TOKEN..."
# only the app services read .env; the monitoring/ELK containers are left running
$appServices = "orchestrator", "scanner-agent", "validator-agent", "report-agent", "report-validator-agent",
    "pr-gate-agent", "repo-mcp", "analysis-mcp", "github-mcp"
$prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"  # docker prints progress on stderr
docker compose up -d --force-recreate --no-deps @appServices 2>$null | Out-Null
$ErrorActionPreference = $prevEap
if ($LASTEXITCODE -ne 0) { throw "docker compose failed. Is Docker Desktop running?" }
for ($i = 0; $i -lt 60; $i++) {
    try { Invoke-RestMethod http://localhost:8000/health -TimeoutSec 2 | Out-Null; break } catch { Start-Sleep 2 }
}
$mode = (Invoke-RestMethod http://localhost:8000/api/config).modes.github
Write-Host "    GitHub mode: $mode"

Write-Host "2/4 Starting the webhook relay and the tunnel..."
if (Test-Path $stateFile) {  # a previous run: stop its processes first
    $old = Get-Content $stateFile -Raw | ConvertFrom-Json
    foreach ($id in @($old.relay_pid, $old.tunnel_pid)) { try { Stop-Process -Id $id -Force -ErrorAction Stop } catch {} }
}
New-Item -ItemType Directory -Force .data | Out-Null
$relay = Start-Process python -ArgumentList "scripts\webhook_relay.py" -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput ".data\relay.log" -RedirectStandardError ".data\relay.err.log"
$tunnelLog = ".data\tunnel.log"
if (Test-Path $tunnelLog) { Remove-Item $tunnelLog -Force }
$tunnel = Start-Process $cloudflared -ArgumentList "tunnel --no-autoupdate --url http://127.0.0.1:8787" -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput ".data\tunnel.out.log" -RedirectStandardError $tunnelLog
@{ relay_pid = $relay.Id; tunnel_pid = $tunnel.Id } | ConvertTo-Json | Set-Content $stateFile -Encoding UTF8

$public = $null
for ($i = 0; $i -lt 60 -and -not $public; $i++) {
    Start-Sleep 1
    if (Test-Path $tunnelLog) {
        $m = Select-String -Path $tunnelLog -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' | Select-Object -First 1
        if ($m) { $public = $m.Matches[0].Value }
    }
}
if (-not $public) { throw "The tunnel did not start; see $tunnelLog" }
Write-Host "    Public webhook address: $public/webhooks/github"

Write-Host "3/4 Creating or updating the GitHub webhook..."
$config = @{ url = "$public/webhooks/github"; content_type = "json"; secret = $envVals["WEBHOOK_SECRET"]; insecure_ssl = "0" }
$hook = Find-Hook
if ($hook) {
    $body = @{ active = $true; events = @("pull_request"); config = $config } | ConvertTo-Json -Depth 4
    $hook = Invoke-RestMethod -Method Patch -Uri "$api/hooks/$($hook.id)" -Headers $gh -Body $body -ContentType "application/json"
} else {
    $body = @{ name = "web"; active = $true; events = @("pull_request"); config = $config } | ConvertTo-Json -Depth 4
    $hook = Invoke-RestMethod -Method Post -Uri "$api/hooks" -Headers $gh -Body $body -ContentType "application/json"
}

Write-Host "4/4 Asking GitHub to send a test delivery..."
# A new tunnel address can take ~30-60 s to become reachable from GitHub: retry the ping until it lands.
$code = $null
for ($attempt = 1; $attempt -le 8 -and $code -ne 202; $attempt++) {
    Start-Sleep 10
    Invoke-RestMethod -Method Post -Uri "$api/hooks/$($hook.id)/pings" -Headers $gh | Out-Null
    Start-Sleep 4
    $last = Invoke-RestMethod -Uri "$api/hooks/$($hook.id)/deliveries?per_page=1" -Headers $gh | Select-Object -First 1
    if ($last -and $last.event -eq "ping") { $code = $last.status_code }
    if ($code -ne 202) { Write-Host "    attempt $($attempt): GitHub got '$code', retrying..." }
}
if ($code -eq 202) {
    Write-Host "`nConnected. GitHub reached CodeGuardian AI (test delivery: HTTP $code)." -ForegroundColor Green
    Write-Host "Open or update a pull request on https://github.com/$owner/$repo and watch it in http://localhost:8000"
} else {
    Write-Host "`nWebhook created, but the test delivery returned '$code'. Check .data\tunnel.log and .data\relay.log." -ForegroundColor Yellow
}
Write-Host "Keep this computer awake while presenting. To disconnect: .\scripts\connect-github.ps1 -Stop"
