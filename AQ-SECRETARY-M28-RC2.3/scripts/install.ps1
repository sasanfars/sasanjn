# AQ-Secretary M28 RC2 - Windows 10/11 install / self-test. Run from an ordinary (non-admin) PowerShell:
#   powershell -NoProfile -File scripts\install.ps1 [-SelfTest] [-WithBrowser] [-DownloadChromium]
# -WithBrowser      npm ci of the pinned Playwright MCP into tools\browser (Node.js >= 18 required).
#                   The template uses the preinstalled Microsoft Edge channel ("msedge") with a DEDICATED
#                   profile under state\browser\profiles - your personal browser profile is never used.
# -DownloadChromium optionally download Playwright's Chromium instead of using Edge.
# Does NOT change execution policy, ACLs, services, scheduled tasks, firewall rules or the registry.
param([switch]$SelfTest, [switch]$WithBrowser, [switch]$DownloadChromium)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$py = if ($env:AQ_PYTHON) { $env:AQ_PYTHON } else { 'python' }
& $py -c "import sys; assert sys.version_info >= (3, 10), 'Python >= 3.10 required'"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10+ not found (set AQ_PYTHON to the full path of python.exe)' }
if (-not (Test-Path 'secretary.json')) {
  Copy-Item 'config\secretary.example.json' 'secretary.json'
  Write-Host 'Created secretary.json from template - RC2 features are OFF until you enable them.'
}
New-Item -ItemType Directory -Force -Path 'state' | Out-Null
if ($WithBrowser -or $DownloadChromium) {
  $node = Get-Command node -ErrorAction SilentlyContinue
  if (-not $node) { throw 'Node.js >= 18 is required for the browser controller (https://nodejs.org)' }
  & node -e "process.exit(parseInt(process.versions.node) >= 18 ? 0 : 1)"
  if ($LASTEXITCODE -ne 0) { throw 'Node.js >= 18 required' }
  & npm.cmd ci --prefix tools\browser --ignore-scripts --no-audit --no-fund
  if ($LASTEXITCODE -ne 0) { throw "npm ci failed ($LASTEXITCODE)" }
  if ($DownloadChromium) { & node tools\browser\node_modules\playwright\cli.js install chromium }
}
& $py -B -m aqsec --config secretary.json init
if ($LASTEXITCODE -ne 0) { throw "init failed ($LASTEXITCODE)" }
if ($SelfTest) {
  Push-Location tests
  & $py -B -m unittest discover -s . -p "test_*.py"
  $code = $LASTEXITCODE
  Pop-Location
  if ($code -ne 0) { throw "self-test failed ($code)" }
}
Write-Host 'Installed. Start with: scripts\start.bat  (or scripts\start.ps1)'
