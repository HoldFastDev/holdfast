# Starts the public challenge on this Windows computer, in Docker, behind a Cloudflare quick tunnel,
# and points the website's challenge page at the tunnel's address.
#
#   First time:  powershell -ExecutionPolicy Bypass -File challenge\deploy\start.ps1 -Pay <your address>
#   After that:  powershell -ExecutionPolicy Bypass -File challenge\deploy\start.ps1
#
# Run it from the repository, and again whenever the computer or Docker has restarted: the tunnel's
# address changes each time, and this updates the page to match.
param([string]$Pay)
$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path "$PSScriptRoot\..\..")
$compose = 'challenge/deploy/compose.yml'

function Run([string]$what) {
  if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" }
}

docker compose -f $compose build; Run 'Building the image'

docker compose -f $compose run --rm --no-deps challenge node -e "process.exit(require('fs').existsSync('/data/.env') ? 0 : 1)"
if ($LASTEXITCODE -ne 0) {
  if ($Pay -notmatch '^0x[0-9a-fA-F]{40}$') { throw 'First run: give the address the agent may pay, with -Pay 0x...' }
  docker compose -f $compose run --rm --no-deps challenge node /app/challenge/setup.mjs --pay $Pay --dir /data
  Run 'Creating the agent'
  Write-Host 'Save the dashboard token above somewhere private: it is shown only once.' -ForegroundColor Yellow
}

docker compose -f $compose up -d; Run 'Starting'

Write-Host 'Waiting for the tunnel address...'
$url = $null
for ($i = 0; $i -lt 60 -and -not $url; $i++) {
  Start-Sleep -Seconds 2
  $found = [regex]::Matches((docker compose -f $compose logs tunnel 2>&1 | Out-String), 'https://[a-z0-9-]+\.trycloudflare\.com')
  if ($found.Count -gt 0) { $url = $found[$found.Count - 1].Value }
}
if (-not $url) { throw 'No tunnel address after two minutes. See: docker compose -f challenge/deploy/compose.yml logs tunnel' }

node challenge/deploy/publish-page.mjs $url; Run 'Writing the page'
git add site/challenge/index.html; Run 'git add'
git diff --cached --quiet -- site/challenge/index.html
if ($LASTEXITCODE -ne 0) {
  git commit -q -m 'Point the challenge page at its current address' -- site/challenge/index.html; Run 'git commit'
  git push -q; Run 'git push'
}

Write-Host ''
Write-Host "Challenge:  https://holdfastdev.github.io/holdfast/challenge/  (updates within a minute or two)"
Write-Host "Direct:     $url"
Write-Host 'Dashboard:  http://localhost:8787/dashboard'
