# بازگشت به وضعیت اولیه (usbser / USB Serial Device)
# هیچ چیزی حذف نمی‌شود مگر بستهٔ OEMای که خودِ این مسیر ساخته باشد (معمولاً هیچ).
$ErrorActionPreference = 'Continue'
$id = 'USB\VID_12A7&PID_3160'

Write-Host '== current binding' -ForegroundColor Cyan
$dev = Get-PnpDevice -InstanceId "$id\*" -ErrorAction SilentlyContinue
$dev | Get-PnpDeviceProperty -KeyName DEVPKEY_Device_DriverInfPath,DEVPKEY_Device_Service |
    Format-Table KeyName, Data -AutoSize | Out-String | Write-Host

Write-Host '== OEM driver packages mentioning rndis (review only)' -ForegroundColor Cyan
pnputil /enum-drivers | Select-String -Context 0,6 -Pattern 'rndis' | Out-String | Write-Host
Write-Host '   (in-box netrndis.inf is NOT an OEM package and must never be deleted)' -ForegroundColor Yellow

$answer = Read-Host 'Uninstall the device so Windows re-detects it with usbser? (y/N)'
if ($answer -eq 'y') {
    pnputil /remove-device "$id\*"     # removes the device instance only, not the driver files
    Write-Host 'Replug the USB cable. Windows should reinstall usbser.inf automatically.' -ForegroundColor Green
    Write-Host 'If it does not, run:  pnputil /scan-devices' -ForegroundColor Green
} else {
    Write-Host 'Nothing changed. Use Device Manager -> Driver -> Roll Back Driver if needed.' -ForegroundColor Yellow
}
