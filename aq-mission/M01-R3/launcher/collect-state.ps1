# AQ-INFRA-USB-DRIVER-M01-R3 — read-only Windows fact collection
#
# Guarantees:
#   * no registry writes, no driver install, no service changes
#   * no elevation required for anything here
#   * output is plain text to stdout; the launcher tees it into evidence\
#
# Every item below is something the R3 analysis needs and cannot obtain from
# the repository alone.

$ErrorActionPreference = 'Continue'
function Section($n) { Write-Output ""; Write-Output ("=== " + $n + " ===") }

Section "host"
Write-Output ("Computer      : " + $env:COMPUTERNAME)
Write-Output ("Windows       : " + (Get-CimInstance Win32_OperatingSystem).Caption)
Write-Output ("Build         : " + (Get-CimInstance Win32_OperatingSystem).BuildNumber)
Write-Output ("Architecture  : " + $env:PROCESSOR_ARCHITECTURE)
Write-Output ("PowerShell    : " + $PSVersionTable.PSVersion)
Write-Output ("Date          : " + (Get-Date -Format o))

Section "secure-boot-and-signing-policy"
# Read-only. Tells us whether an isolated-VM signing session would even be
# permitted, and whether the live machine is in a weakened state (it must not be).
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  Write-Output ("SecureBoot    : " + $sb)
} catch {
  Write-Output "SecureBoot    : not applicable or unsupported (legacy BIOS?)"
}
$bcd = & bcdedit /enum "{current}" 2>$null
if ($bcd) {
  $bcd | Select-String -Pattern 'testsigning|nointegritychecks|loadoptions' |
    ForEach-Object { Write-Output ("BCD           : " + $_.Line.Trim()) }
  if (-not ($bcd | Select-String -Pattern 'testsigning\s+Yes')) {
    Write-Output "BCD           : testsigning is NOT enabled (good - machine is not in a weakened state)"
  }
}

Section "usb-device-12A7-3160"
$dev = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
       Where-Object { $_.InstanceId -like '*VID_12A7*PID_3160*' }
if ($dev) {
  foreach ($d in $dev) {
    Write-Output ("FriendlyName  : " + $d.FriendlyName)
    Write-Output ("Status        : " + $d.Status)
    Write-Output ("Class         : " + $d.Class)
    Write-Output ("InstanceId    : " + $d.InstanceId)
    $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -ErrorAction SilentlyContinue
    foreach ($k in 'DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverProvider',
                   'DEVPKEY_Device_Service','DEVPKEY_Device_ProblemCode',
                   'DEVPKEY_Device_HardwareIds','DEVPKEY_Device_CompatibleIds') {
      $v = $p | Where-Object { $_.KeyName -eq $k }
      if ($v) { Write-Output ("  " + $k + " = " + ($v.Data -join '; ')) }
    }
    Write-Output ""
  }
} else {
  Write-Output "NOT PRESENT — the modem is not enumerated right now."
}

Section "com-ports"
Get-CimInstance Win32_SerialPort -ErrorAction SilentlyContinue |
  Select-Object DeviceID, Name, PNPDeviceID |
  Format-List | Out-String | Write-Output

Section "interfaces"
Get-NetAdapter -ErrorAction SilentlyContinue |
  Select-Object Name, InterfaceDescription, Status, LinkSpeed |
  Format-Table -AutoSize | Out-String | Write-Output

Section "in-box-rndis-binaries"
foreach ($f in 'netrndis.inf','Netrndis.inf','rndiscmp.inf','usb80236.sys','rndismp6.sys') {
  if ($f -like '*.inf') {
    $hit = Get-ChildItem (Join-Path $env:SystemRoot 'INF') -Filter $f -ErrorAction SilentlyContinue |
           Select-Object -First 1
    if (-not $hit) {
      $hit = Get-ChildItem (Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository') -Filter $f -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    }
  } else {
    $hit = Get-Item (Join-Path $env:SystemRoot ('System32\drivers\' + $f)) -ErrorAction SilentlyContinue
  }
  if ($hit) {
    $h = (Get-FileHash $hit.FullName -Algorithm SHA256).Hash
    $ver = (Get-Item $hit.FullName).VersionInfo.FileVersion
    Write-Output ("{0,-14} {1}" -f $f, $hit.FullName)
    Write-Output ("               version {0}" -f $ver)
    Write-Output ("               sha256  {0}" -f $h)
  } else {
    Write-Output ("{0,-14} NOT FOUND" -f $f)
  }
}

Section "rndis-driver-service"
$svc = Get-Service -Name usbrndis6 -ErrorAction SilentlyContinue
if ($svc) { Write-Output ("usbrndis6     : " + $svc.Status) }
else { Write-Output "usbrndis6     : not installed as a service yet (normal before first RNDIS use)" }

Section "optional-transports"
if (Test-Path (Join-Path $env:SystemRoot 'System32\UsbDkHelper.dll')) {
  Write-Output "UsbDk         : PRESENT"
  Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\UsbDk' -ErrorAction SilentlyContinue |
    Select-Object ImagePath, Start | Format-List | Out-String | Write-Output
} else {
  Write-Output "UsbDk         : absent (control channel unreachable — not a modem finding)"
}
if (Test-Path (Join-Path $env:SystemRoot 'System32\drivers\tap0901.sys')) {
  Write-Output "TAP-Windows   : PRESENT"
} else {
  Write-Output "TAP-Windows   : absent (only needed for the bridge, not for diagnosis)"
}
$np = Get-ChildItem (Join-Path $env:SystemRoot 'System32\Npcap') -ErrorAction SilentlyContinue
if ($np) { Write-Output "Npcap/USBPcap : PRESENT" } else { Write-Output "Npcap/USBPcap : absent (optional, passive capture only)" }

Section "done"
Write-Output "Read-only collection finished. No changes were made to this machine."
