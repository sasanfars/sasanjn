param([string]$BindHost = '127.0.0.1', [int]$Port = 8728)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$py = if ($env:AQ_PYTHON) { $env:AQ_PYTHON } else { 'python' }
& $py -B -m aqsec --config secretary.json serve --host $BindHost --port $Port
