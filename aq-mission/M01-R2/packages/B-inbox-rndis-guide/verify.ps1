# پذیرش مسیر B — آداپتور + IP + ترافیک دوطرفه. فقط خواندن.
$ErrorActionPreference = 'Continue'
$id = 'USB\VID_12A7&PID_3160'
$ok = $true

Write-Host '== 1) device binding' -ForegroundColor Cyan
$dev = Get-PnpDevice -InstanceId "$id\*" -ErrorAction SilentlyContinue
$svc = try { ($dev | Get-PnpDeviceProperty -KeyName DEVPKEY_Device_Service).Data } catch { $null }
$prob = try { ($dev | Get-PnpDeviceProperty -KeyName DEVPKEY_Device_ProblemCode).Data } catch { $null }
$inf = try { ($dev | Get-PnpDeviceProperty -KeyName DEVPKEY_Device_DriverInfPath).Data } catch { $null }
Write-Host "  service=$svc  inf=$inf  problem=$prob"
if ($prob -ne 0) { Write-Host '  ✗ ProblemCode != 0' -ForegroundColor Red; $ok = $false }
if ($svc -eq 'usbser') { Write-Host '  ✗ still bound to usbser - the RNDIS bind did not happen' -ForegroundColor Red; $ok = $false }

Write-Host '== 2) network adapter' -ForegroundColor Cyan
$nic = Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceDescription -match 'RNDIS' -or $_.Name -match 'RNDIS' }
if (-not $nic) { Write-Host '  ✗ no RNDIS adapter present' -ForegroundColor Red; $ok = $false }
$nic | Format-Table Name, InterfaceDescription, Status, LinkSpeed -AutoSize | Out-String | Write-Host

Write-Host '== 3) addressing' -ForegroundColor Cyan
$ip = Get-NetIPAddress -ErrorAction SilentlyContinue |
       Where-Object { $nic.ifIndex -contains $_.InterfaceIndex -and $_.AddressFamily -eq 'IPv4' }
$ip | Format-Table InterfaceAlias, IPAddress, PrefixLength -AutoSize | Out-String | Write-Host
if (-not $ip) { Write-Host '  ! no IPv4 yet (169.254.x.x counts as success for the driver bind)' -ForegroundColor Yellow }

Write-Host '== 4) bidirectional traffic' -ForegroundColor Cyan
$target = Read-Host 'gateway/modem IP to ping (Enter = skip)'
if ($target) {
    $r = Test-Connection -ComputerName $target -Count 4 -ErrorAction SilentlyContinue
    if ($r) { Write-Host "  ✓ ping $target OK" -ForegroundColor Green }
    else    { Write-Host "  ✗ ping $target FAILED" -ForegroundColor Red; $ok = $false }
} else { Write-Host '  (skipped)' -ForegroundColor Yellow }

Write-Host ''
if ($ok) { Write-Host 'RESULT: PASS (driver-level). Record the output as physical acceptance evidence.' -ForegroundColor Green }
else     { Write-Host 'RESULT: FAIL -> RNDIS unproven. Go to package C. Do NOT retry with bypass tools.' -ForegroundColor Red }
