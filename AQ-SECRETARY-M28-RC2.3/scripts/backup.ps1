$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$py = if ($env:AQ_PYTHON) { $env:AQ_PYTHON } else { 'python' }
& $py -B -m aqsec --config secretary.json backup
