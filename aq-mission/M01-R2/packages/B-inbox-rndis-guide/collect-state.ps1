# جمع‌آوری وضعیت فعلی دستگاه — فقط خواندن، هیچ تغییری اعمال نمی‌شود.
# خروجی: device-state.json در همان پوشه
$ErrorActionPreference = 'Continue'
$id = 'USB\VID_12A7&PID_3160'
$out = [ordered]@{
    collected_at = (Get-Date).ToString('o')
    os           = [System.Environment]::OSVersion.VersionString
    is64         = [System.Environment]::Is64BitOperatingSystem
    secure_boot  = try { Confirm-SecureBootUEFI } catch { 'n/a (legacy BIOS or not admin)' }
    testsigning  = (bcdedit /enum '{current}' | Select-String -Pattern 'testsigning' | Out-String).Trim()
}

$dev = Get-PnpDevice -InstanceId "$id\*" -ErrorAction SilentlyContinue
$props = @()
foreach ($key in 'DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_Service',
                 'DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverProvider',
                 'DEVPKEY_Device_ProblemCode','DEVPKEY_Device_HardwareIds',
                 'DEVPKEY_Device_CompatibleIds') {
    $v = try { ($dev | Get-PnpDeviceProperty -KeyName $key -ErrorAction Stop).Data } catch { $null }
    $props += [ordered]@{ key = $key; data = $v }
}
$out.device = [ordered]@{
    instance_id = $dev.InstanceId
    status      = "$($dev.Status)"
    class       = "$($dev.Class)"
    friendly    = "$($dev.FriendlyName)"
    properties  = $props
}
$out.adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue |
    Select-Object Name, InterfaceDescription, Status, LinkSpeed)
$out.__path = Join-Path $PSScriptRoot 'device-state.json'
$out.Remove('__path')
$out | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $PSScriptRoot 'device-state.json')
Write-Host "saved: device-state.json"
