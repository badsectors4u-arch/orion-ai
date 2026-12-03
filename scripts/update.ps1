<#
 Applies an update zip from Claude to this repo safely:
   new branch -> copy files (never touches .env) -> rebuild + run tests in Docker -> commit -> push.
 Usage:  .\scripts\update.ps1 C:\Users\you\Downloads\Orion-ai-step5.zip
         .\scripts\update.ps1 .\file.zip -NoPush     (stop before pushing)
#>
param(
    [Parameter(Mandatory = $true)][string]$Zip,
    [string]$Branch = ("update-" + (Get-Date -Format "yyyyMMdd-HHmm")),
    [switch]$NoPush
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }

if (-not (Test-Path $Zip)) { throw "Zip not found: $Zip" }
if (git status --porcelain) { throw "You have uncommitted changes. Commit or stash them first." }

Step "Creating branch $Branch"
git checkout -b $Branch; Check "git checkout"

Step "Copying files from the zip (your .env is never touched)"
$tmp = Join-Path $env:TEMP ("orion-update-" + [guid]::NewGuid())
Expand-Archive -Path $Zip -DestinationPath $tmp
$src = Join-Path $tmp "Orion-ai"
if (-not (Test-Path $src)) { $src = $tmp }
robocopy $src . /E /XF .env /XD __pycache__ .pytest_cache .git | Out-Null
if ($LASTEXITCODE -ge 8) { throw "File copy failed (robocopy exit code $LASTEXITCODE)" }
Remove-Item $tmp -Recurse -Force
git add -A
git status --short

Step "Rebuilding images and running tests in Docker"
docker compose build api; Check "docker compose build"
docker compose run --rm --no-deps -v "${PWD}\tests:/srv/tests:ro" api python -m pytest -p no:cacheprovider /srv/tests -q
if ($LASTEXITCODE -ne 0) {
    Write-Host "`nTests FAILED. Nothing was committed or pushed. Copy the output above and send it to Claude." -ForegroundColor Red
    Write-Host "You are on branch $Branch. To discard: git checkout main; git branch -D $Branch" -ForegroundColor Yellow
    exit 1
}

Step "Committing"
git commit -m "Update from $(Split-Path $Zip -Leaf)"; Check "git commit"

if ($NoPush) { Write-Host "`nDone (not pushed). Push later with: git push -u origin $Branch" -ForegroundColor Green; exit 0 }

Step "Pushing"
git push -u origin $Branch; Check "git push"
Write-Host "`nPushed. GitHub Actions is now running the full checks. Open a pull request:" -ForegroundColor Green
Write-Host "https://github.com/badsectors4u-arch/orion.ai/pull/new/$Branch"
