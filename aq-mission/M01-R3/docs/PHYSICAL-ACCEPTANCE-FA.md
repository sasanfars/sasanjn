# رویهٔ پذیرش فیزیکی — TD-8817 روی Win10 19045 x64
هدف: رسیدن به «رابط شبکهٔ واقعی + IP + ترافیک دوطرفه + انتقال فایل با SHA-256 منطبق + بازیابی پس از قطع/وصل» بدون آسیب به اترنت موجود.

## پیش‌نیاز
- مودم با کابل USB وصل، فعلاً به‌صورت `USB Serial Device (COMx)`.
- Python 3.8+ از python.org (بدون pip، بدون بستهٔ اضافی).
- دسترسی Administrator فقط برای گام ۳ (نصب TAP) لازم است؛ گام‌های ۰ تا ۲ بدون Elevation اجرا می‌شوند.

## گام ۰ — شناسایی پورت و تأیید RNDIS (بی‌ریسک)
```powershell
Get-WmiObject Win32_SerialPort | Select DeviceID,PNPDeviceID,Description
cd aq-mission\M01-R3\src
python -m rndis --probe --port COM7 --out probe-COM7.json
```
معیار قبولی: `probe-COM7.json` شامل `"verdict": "RNDIS_CONFIRMED"`، `mac` شش‌بایتی، `max_frame_size` = 1514.
اگر `NOT_RNDIS` بود: **توقف**. گزارش را با همین فایل بفرستید.

## گام ۱ — پل بدون درایور (بی‌ریسک)
```powershell
python -m rndis --probe --port COM7 --duration 30 --out bridge-dry.json
```
معیار: هیچ استثنایی، شمارنده‌ها صفر یا مثبت، خطاها خالی.

## گام ۲ — نصب TAP (نیازمند تأیید جداگانهٔ مالک)
TAP-Windows از بستهٔ OpenVPN یا بستهٔ مستقل tap-windows. این کار یک آداپتور شبکهٔ جدید اضافه می‌کند که تا گام ۳ هیچ ترافیکی ندارد و با حذف دستگاه کاملاً برمی‌گردد.
```powershell
# پس از نصب
python -m rndis --port COM7 --tap tap0901 --out bridge-live.json
```

## گام ۳ — آدرس‌دهی و پذیرش
```powershell
# آدرس لینک‌لوکال یا همان ساب‌نت سمت LAN مودم
netsh interface ip set address name="tap0901" static 192.168.1.50 255.255.255.0
ping 192.168.1.1 -n 4
```
سپس انتقال فایل:
```powershell
$src = Join-Path $env:TEMP "aq-acceptance.bin"
fsutil file createnew $src 1048576
certutil -hashfile $src SHA256
# کپی به مسیری در سمت دیگر
# و دوباره certutil -hashfile روی مقصد — دو هش باید یکسان باشند
```

## گام ۴ — بازیابی پس از قطع/وصل
کابل USB را بکشید، ۵ ثانیه صبر، وصل کنید. پل باید بدون کرش دوباره دست‌دادن کند (`bridge-live.json` شمارندهٔ reconnect را نشان می‌دهد).

## گام ۵ — جمع‌آوری شاهد
`probe-COM7.json`، `bridge-live.json`، دو خروجی `certutil`، و خروجی `ipconfig /all` را در `evidence/acceptance/` بگذارید.

## بازگردانی (Rollback)
1. `Ctrl-C` روی پل — فرآیند عادی، بدون تغییر سیستم.
2. حذف TAP: `Device Manager → Network adapters → tap0901 → Uninstall device`.
3. `netsh interface ip reset` لازم نیست؛ آدرس استاتیک فقط روی همان آداپتور بود.
4. اتصال `usbser.sys` به مودم **هرگز** توسط این بسته تغییر نکرده است.

## اگر مسیر B (INF) را هم می‌خواهید آزمایش کنید
فقط در **VM ایزوله** با تأیید جداگانه، و تنها با روش «Disable driver signature enforcement» برای **یک بوت**. روی workstation فعال انجام ندهید. جزئیات: `SIGNING.md`.
