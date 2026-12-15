<#
.SYNOPSIS
  Put your current work on a new branch, push it, and print the link to open a pull request.
  Safe to run any number of times: it never reuses a branch name and always starts from the latest main.

.EXAMPLE
  .\scripts\pr.ps1 -Message "Fix the override form"
      Commits your changes on a new branch (pr-<date>-<time>), pushes it and prints the PR link.

.EXAMPLE
  .\scripts\pr.ps1 -Message "Fix the override form" -Branch fix-override
      Same, with your own branch name. If it already exists, -2, -3 ... is added.

.EXAMPLE
  .\scripts\pr.ps1 -Finish
      After the pull request is merged (or closed): switch back to an up-to-date main and
      delete local branches that were merged and removed on GitHub.
#>
param(
    [string]$Message = "",
    [string]$Branch = "",
    [switch]$Finish
)

$ErrorActionPreference = "Stop"

function Invoke-Git {
    git @args
    if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed (exit code $LASTEXITCODE)" }
}

function Test-BranchExists([string]$Name) {
    git show-ref --verify --quiet "refs/heads/$Name"
    if ($LASTEXITCODE -eq 0) { return $true }
    git show-ref --verify --quiet "refs/remotes/origin/$Name"
    return ($LASTEXITCODE -eq 0)
}

function Get-RepoWebUrl {
    $url = (git remote get-url origin).Trim()
    $url = $url -replace '^git@github\.com:', 'https://github.com/'
    return ($url -replace '\.git$', '')
}

Set-Location (git rev-parse --show-toplevel)
Write-Host "Fetching the latest state from GitHub..."
Invoke-Git fetch --prune origin

# ---------------------------------------------------------------- finish: back to main
if ($Finish) {
    if (git status --porcelain) {
        throw "You have uncommitted changes. Run .\scripts\pr.ps1 -Message '...' to put them in a pull request first."
    }
    Invoke-Git switch main
    Invoke-Git merge --ff-only origin/main
    # Local branches whose GitHub branch is gone (the PR was merged or closed).
    $gone = git branch -vv | Where-Object { $_ -match ': gone\]' } |
        ForEach-Object { ($_ -replace '^\*?\s+', '').Split(' ')[0] }
    foreach ($b in $gone) {
        # PowerShell 5.1 turns redirected git errors into exceptions under "Stop", so relax it here.
        $ErrorActionPreference = "Continue"
        git branch -d $b *> $null
        $deleted = ($LASTEXITCODE -eq 0)
        $ErrorActionPreference = "Stop"
        if ($deleted) {
            Write-Host "Deleted local branch '$b' (merged)."
        } else {
            Write-Host "Kept local branch '$b': its pull request was closed without merging, so it may hold work." -ForegroundColor Yellow
            Write-Host "  To put that work in a new pull request: git switch $b; .\scripts\pr.ps1" -ForegroundColor Yellow
            Write-Host "  To throw it away:                      git branch -D $b" -ForegroundColor Yellow
        }
    }
    Write-Host "You are on main, up to date with GitHub." -ForegroundColor Green
    exit 0
}

$dirty = [bool](git status --porcelain)
$web = Get-RepoWebUrl

# ---------------------------------------------------------------- already on an open PR branch: update it
$current = (git branch --show-current).Trim()
$upstreamAlive = $false
if ($current -and $current -ne "main") {
    git show-ref --verify --quiet "refs/remotes/origin/$current"
    $upstreamAlive = ($LASTEXITCODE -eq 0)
}
if ($upstreamAlive) {
    if ($dirty) {
        if (-not $Message) { $Message = "Update " + (Get-Date -Format "yyyy-MM-dd HH:mm") }
        Invoke-Git add -A
        if (git diff --cached --name-only | Where-Object { $_ -match '(^|/)\.env$' }) {
            Invoke-Git reset -q
            throw ".env (which holds your keys) was about to be committed. Check .gitignore; nothing was committed."
        }
        Invoke-Git commit -q -m $Message
    }
    if ([int](git rev-list --count "origin/$current..HEAD") -gt 0) {
        Invoke-Git push -u origin $current
        Write-Host "`nAdded your changes to branch '$current'; its pull request updates automatically." -ForegroundColor Green
    } else {
        Write-Host "`nBranch '$current' is already pushed; nothing new to add." -ForegroundColor Green
    }
    Write-Host "Pull request (or create one):  $web/compare/main...$current`?expand=1" -ForegroundColor Cyan
    Write-Host "For a separate pull request, first run:  .\scripts\pr.ps1 -Finish"
    exit 0
}

# ---------------------------------------------------------------- create a new pull request branch
# (on main, or on a branch whose pull request was merged or closed)
$ahead = [int](git rev-list --count origin/main..HEAD)
if (-not $dirty -and $ahead -eq 0) {
    Write-Host "Nothing to put in a pull request: no changes and no commits that are not already on main."
    exit 0
}

# Pick a branch name that has never been used, locally or on GitHub.
$base = if ($Branch) { $Branch } else { "pr-" + (Get-Date -Format "yyyyMMdd-HHmmss") }
$name = $base; $n = 2
while (Test-BranchExists $name) { $name = "$base-$n"; $n++ }

# The new branch starts from the current commit and carries any uncommitted changes with it.
Invoke-Git switch -c $name

if ($dirty) {
    if (-not $Message) { $Message = "Update " + (Get-Date -Format "yyyy-MM-dd HH:mm") }
    Invoke-Git add -A
    $staged = git diff --cached --name-only
    if ($staged | Where-Object { $_ -match '(^|/)\.env$' }) {
        Invoke-Git reset -q
        throw ".env (which holds your keys) was about to be committed. Check .gitignore; nothing was committed."
    }
    Invoke-Git commit -q -m $Message
}

# If local main had commits that are now on this branch, reset main to GitHub's main so it stays clean.
$localMainAhead = [int](git rev-list --count origin/main..main)
if ($localMainAhead -gt 0) {
    git merge-base --is-ancestor main HEAD
    if ($LASTEXITCODE -eq 0) { Invoke-Git branch -f main origin/main }
}

Invoke-Git push -u origin $name

Write-Host ""
Write-Host "Pushed branch '$name'." -ForegroundColor Green
Write-Host "Open this link and click 'Create pull request':"
Write-Host "  $web/compare/main...$name`?expand=1" -ForegroundColor Cyan
Write-Host ""
Write-Host "After it is merged, run:  .\scripts\pr.ps1 -Finish"
