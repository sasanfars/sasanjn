# AQ-INFRA-USB-DRIVER-M01-R5 -- read-only Windows fact collection
#
# This script is the only PowerShell that runs by default. Guarantees:
#   * read-only verbs only: Get-*, Test-Path, bcdedit /enum, Confirm-SecureBootUEFI
#   * no registry write, no service change, no driver install, no reboot
#   * no serial port is opened
#   * output goes to stdout; the launcher redirects it into evidence\
#
# Run from the launcher, which pins -ExecutionPolicy Restricted.

$ErrorActionPreference = 'Continue'
function Section($n) { Write-Output ""; Write-Output ("=== " + $n + " ===") }

Section "host"
Write-Output ("Computer      : " + $env:COMPUTERNAME)
Write-Output ("Windows       : " + (Get-CimInstance Win32_OperatingSystem).Caption)
Write-Output ("Build         : " + (Get-CimInstance Win32_OperatingSystem).BuildNumber)
Write-Output ("Architecture  : " + $env:PROCESSOR_ARCHITECTURE)
Write-Output ("PowerShell    : " + $PSVersionTable.PSVersion)
Write-Output ("Python        : " + (& python --version 2>&1))
Write-Output ("Date          : " + (Get-Date -Format o))

Section "secure-boot-and-signing-policy"
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  Write-Output ("SecureBoot    : " + $sb)
} catch {
  Write-Output "SecureBoot    : not readable (legacy BIOS, or access denied)"
}
$bcd = & bcdedit /enum "{current}" 2>$null
if ($bcd) {
  $bcd | Select-String -Pattern 'testsigning|nointegritychecks' |
    ForEach-Object { Write-Output ("BCD           : " + $_.Line.Trim()) }
  if (-not ($bcd | Select-String -Pattern 'testsigning\s+Yes')) {
    Write-Output "BCD           : testsigning is NOT enabled (machine not weakened)"
  }
}

Section "usb-device-12A7-3160"
Get-CimInstance Win32_PnPEntity |
  Where-Object { $_.DeviceID -like '*VID_12A7*PID_3160*' } |
  Select-Object Name, DeviceID, Status, ConfigManagerErrorCode, Service |
  Format-List

Section "usb-descriptors-and-ports"
Get-CimInstance Win32_SerialPort |
  Where-Object { $_.PNPDeviceID -like '*VID_12A7*PID_3160*' } |
  Select-Object DeviceID, Name, Description, PNPDeviceID |
  Format-List

Section "usbdk-presence"
$svc = Get-CimInstance Win32_SystemDriver |
  Where-Object { $_.Name -like 'UsbDk*' } |
  Select-Object Name, State, StartMode, PathName
if ($svc) { $svc | Format-List } else { Write-Output "UsbDk         : NOT INSTALLED" }
$dll = Test-Path "$env:SystemRoot\System32\UsbDkHelper.dll"
Write-Output ("UsbDkHelper   : " + $(if ($dll) { "present" } else { "absent" }))
if ($dll) {
  Get-FileHash "$env:SystemRoot\System32\UsbDkHelper.dll" -Algorithm SHA256 |
    Select-Object Hash, Path | Format-List
}

Section "network-adapters"
Get-CimInstance Win32_NetworkAdapter |
  Select-Object Name, NetConnectionID, PNPDeviceID, NetEnabled |
  Format-Table -AutoSize

Section "dedicated-tap-candidates"
# A dedicated TAP adapter must be chosen explicitly; the OpenVPN-owned one is
# listed here only so the operator can see what must NOT be selected (R4-04).
Get-CimInstance Win32_NetworkAdapter |
  Where-Object { $_.Name -like '*TAP*' } |
  Select-Object Name, NetConnectionID, GUID, PNPDeviceID |
  Format-List

Section "files-of-interest"
Write-Output ("usb80236.sys : " + (Test-Path "$env:SystemRoot\System32\drivers\usb80236.sys"))
Write-Output ("rndismp6.sys : " + (Test-Path "$env:SystemRoot\System32\drivers\rndismp6.sys"))

Section "done"
Write-Output "Read-only collection finished. Nothing was changed."
