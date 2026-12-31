param(
    [switch]$Help
)

if ($Help) {
    Write-Host "Project Context Bootstrap"
    Write-Host "Usage: .\scripts\bootstrap.ps1"
    Write-Host "Initializes a fresh agent session, validates the repository layout, and prints the current project context."
    exit
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $contextPath = Join-Path $repoRoot "MASTER_PROJECT_CONTEXT\README.md"
    $agentsPath = Join-Path $repoRoot "MASTER_PROJECT_CONTEXT\AGENTS.md"
    $overviewPath = Join-Path $repoRoot "MASTER_PROJECT_CONTEXT\PROJECT_OVERVIEW.md"

    foreach ($req in @($contextPath, $agentsPath, $overviewPath)) {
        if (!(Test-Path $req)) {
            Write-Host "[ERROR] Authoritative context file not found: $req" -ForegroundColor Red
            exit 1
        }
    }

    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "     ZERO-KNOWLEDGE SBOM VERIFICATION - BOOTSTRAP           " -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host ""

    Write-Host ">> AUTHORITATIVE CONTEXT INDEX (MASTER_PROJECT_CONTEXT/README.md)" -ForegroundColor Yellow
    Get-Content $contextPath | Select-Object -First 14 | ForEach-Object { Write-Host $_ }
    Write-Host "...(see MASTER_PROJECT_CONTEXT\README.md for full reading guide)" -ForegroundColor DarkGray
    Write-Host ""

    Write-Host ">> CURRENT PROJECT OVERVIEW & STATUS" -ForegroundColor Yellow
    Get-Content $overviewPath | ForEach-Object { Write-Host $_ }
    Write-Host ""

    Write-Host ">> CRITICAL SAFETY RULES (MASTER_PROJECT_CONTEXT/AGENTS.md)" -ForegroundColor Red
    Write-Host "- NEVER reset/clean/rewrite git history or push to origin (newrepo only)." -ForegroundColor Red
    Write-Host "- NEVER expose .env, .env.local_dev, frontend/.env.local, tokens, or passwords." -ForegroundColor Red
    Write-Host "- NEVER modify V1/V2 circuits, ACIR, VKs, CRS, manifests, or canonical DBs without approval." -ForegroundColor Red
    Write-Host "- Compose files live under docker/ (docker/docker-compose.local.yml, docker/docker-compose.yml)." -ForegroundColor Red
    Write-Host "- ALWAYS read MASTER_PROJECT_CONTEXT/AGENTS.md before non-trivial changes." -ForegroundColor Red
    Write-Host ""

    Write-Host ">> REPOSITORY SNAPSHOT (scripts/project_context.py)" -ForegroundColor Yellow
    $snapshotScript = Join-Path $repoRoot "scripts\project_context.py"
    if (Test-Path $snapshotScript) {
        $snapshot = & python $snapshotScript --markdown
        $snapshot -split "`n" | Select-Object -First 15 | ForEach-Object { Write-Host $_ }
        Write-Host "...(output truncated for brevity. Run python scripts/project_context.py --markdown for full inventory)" -ForegroundColor DarkGray
    } else {
        Write-Host "[WARNING] scripts/project_context.py not found." -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "Bootstrap complete." -ForegroundColor Green
} finally {
    Pop-Location
}
