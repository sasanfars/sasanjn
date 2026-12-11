# وابستگی‌ها و محدودیت‌ها — AQ-INFRA-USB-DRIVER-M01-R5

این سند جای سند R3 را گرفته و **فقط وضعیت واقعی R5** را توصیف می‌کند.
هر جا عدد یا نسخه آمده، از شاهد R2/R4 گرفته شده است.

---

## ۱. آنچه برای اجرا لازم است

| مورد | نسخه/مقدار دقیق | اجباری؟ | چرا |
|---|---|---|---|
| Windows x64 | 10.0.19041.4291 (19045 Pro x64 روی میزبان هدف) | **بله** برای مسیر فعال | UsbDk فقط Windows است؛ بایندینگ ctypes به DLL |
| Python | 3.8+ (روی میزبان 3.12) | **بله** | کل پیاده‌سازی و آزمون‌ها |
| `UsbDk` | **v1.00-22**، MSI با SHA-256 `91f6f695e1e13c656024e6d3b55620bf08d8835ef05ee0496935ba6bb62466a5` (6 348 800 بایت، امضای Red Hat) | **بله** برای کانال کنترل (INITIALIZE/QUERY) | تنها مسیری که EP0 را به user-mode می‌دهد |
| TAP-Windows | `tap0901` (یا هر آداپتور TAP مستقل) | **بله** برای پل شبکه | رابط L2 برای ترافیک اترنت |
| `usb80236.sys` / `rndismp6.sys` | 10.0.19041.4291 (درون‌ساخت) | فقط اگر مسیر B (INF) انتخاب شود | در R5 استفاده نمی‌شود |

**هیچ بستهٔ پایتونی لازم نیست.** نه `pyusb`، نه `pyserial`، نه `requests`.
همه‌چیز با `ctypes` استاندارد.

### چیزهایی که R5 **نصب نمی‌کند**
- UsbDk (نه دانلود، نه اجرا، نه نصب خاموش)
- TAP (نه نصب، نه تغییر آداپتور موجود)
- هیچ درایور دیگری
- هیچ گواهی یا catalog

---

## ۲. دو مسیر اجرا

### مسیر پیش‌فرض: `launcher\aq-diag.cmd` — فقط خواندن
- `Get-CimInstance`, `Get-PnpDevice`, `Get-FileHash`, `bcdedit /enum`, `Confirm-SecureBootUEFI`
- `-ExecutionPolicy Restricted` (هرگز `Bypass`)
- هیچ COM portی باز نمی‌شود، هیچ دستگاه Redirect نمی‌شود، هیچ پیام RNDIS فرستاده نمی‌شود
- خروجی در `evidence\` نوشته می‌شود

اگر می‌خواهید پیش از اجرا مطمئن شوید، محتوای `launcher\aq-diag.cmd` و
`launcher\collect-state.ps1` را باز کنید؛ هیچ خطی از این دو فایل «نوشتن» ندارد.

### مسیر فعال: `launcher\aq-active.cmd` — با اجازهٔ صریح
فقط وقتی اجرا می‌شود که متغیر محیطی زیر **دقیقاً** ست شده باشد:

```
set AQ_R5_AUTHORIZATION=I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION
```

این مسیر:
- فقط دستگاه `VID_12A7&PID_3160` را Redirect می‌کند
- `INITIALIZE_MSG` را روی **EP0** می‌فرستد (هرگز روی COM)
- هر پاسخ را با `RequestId` تراکنش خودش تطبیق می‌دهد
- آداپتور TAP را با `--tap-guid` می‌خواهد (آداپتور OpenVPN رد می‌شود)
- در `finally` عمل `Halt`، `StopRedirect` و بستن هندل TAP را انجام می‌دهد

---

## ۳. محدودیت‌های شناخته‌شده (صادقانه)

1. **هیچ عملیات فیزیکی در R5 اجرا نشده است.** همهٔ ۸۵ آزمون روی Linux اجرا شدند؛
   ABI با هدرهای رسمی v1.00-22 تطبیق داده شد ولی **DLL روی Windows بارگذاری نشده**.
   این یعنی: بارگذاری DLL، اجرای سرویس، رفتار callback ها و پایداری I/O
   همچنان **UNVERIFIED** است.
2. **`STALL` روی EP0 توسط UsbDk بلعیده می‌شود.** در `RedirectorStrategy.cpp`
   حالت `USBD_STATUS_STALL_PID` به `STATUS_SUCCESS` تبدیل می‌شود. پس شکست باید
   از `GenResult.UsbdStatus` استنتاج شود، نه از کد خطای IOCTL. این در کد هست
   (`usbdk_abi.TransferFailure`) ولی روی سخت‌افزار آزموده نشده.
3. **`UsbDk_InstallDriver` می‌تواند `InstallSuccessNeedReboot` بدهد** و در آن حالت
   هم مدخل MSI با کد ۰ خارج می‌شود. R5 هیچ نصبی انجام نمی‌دهد، پس این مورد
   فقط به‌عنوان هشدار در سند پذیرش آمده است.
4. **TAP-Windows حذف/تغییر نمی‌شود.** آداپتور
   «TAP-Windows Adapter V9 for OpenVPN Connect» (`tap_ovpnconnect.sys`) ممنوع است.
   `tapwin.select_adapter()` بدون GUID صریح، هیچ آداپتوری را انتخاب نمی‌کند و
   اگر تنها آداپتور موجود همان OpenVPN باشد، خطا می‌دهد.
5. **درایور اختصاصی (مسیر B) همچنان BLOCKED است.** catalog خودامضا فقط روی
   ریشه‌ای که trust شده کار می‌کند؛ تولید به WHQL/attestation نیاز دارد که
   هزینه‌دار است و خارج از اجازهٔ مأموریت.
6. **`--probe` روی COM هیچ حکمی دربارهٔ فریم‌ور نمی‌دهد.** این در R5 به‌صورت
   سازه‌ای ممنوع شده: `compat/transport.open_serial()` استثنا می‌اندازد.

---

## ۴. جدول تطبیق ABI (خلاصه)

منبع: `sources/usbdk-v1.00-22/` (۱۱ فایل از tag `v1.00-22`) و
`evidence/abi-verification.json`.

| ساختار | اندازه روی x64 | تطبیق با هدر |
|---|---|---|
| `USB_DK_DEVICE_ID` | 800 | ✅ `WCHAR[200]` × 2 |
| `USB_DK_DEVICE_INFO` | 848 | ✅ (ID@0, FilterID@800, Port@808, Speed@816, Desc@824) |
| `USB_DK_TRANSFER_REQUEST` | 72 | ✅ (Endpoint@0, Buffer@8, Len@16, Type@24, IsoSize@32, Iso@40, Result@48) |
| `USB_DK_TRANSFER_RESULT` | 24 | ✅ |
| `WDF_USB_CONTROL_SETUP_PACKET` | 8 | ✅ پیشوند بافر کنترل |
| `OVERLAPPED` | 32 | ✅ `Offset/OffsetHigh` یک `Union` است، `hEvent`@24 |

توابع الزامی: `UsbDk_GetDevicesList`, `UsbDk_ReleaseDevicesList`,
`UsbDk_StartRedirect`, `UsbDk_StopRedirect`, `UsbDk_ReadPipe`, `UsbDk_WritePipe`.

هفت نماد ساختگی R3 (`UsbDk_Initialize`, `UsbDk_OpenDevice`, `UsbDk_CloseDevice`,
`UsbDk_ControlTransfer`, `UsbDk_InterruptTransfer`, `UsbDk_BulkTransfer`,
`UsbDk_FreeDevicesList`) در هیچ‌جای R5 وجود ندارند و آزمون B این را اثبات می‌کند.

---

## ۵. بازگشت (rollback)

| تغییر | بازگشت |
|---|---|
| UsbDk نصب شده | Settings → Apps → UsbDk → Uninstall، سپس ری‌استارت |
| Redirect باقی‌مانده | بستن پروسه کافی است؛ UsbDk دستگاه را به درایور خودش برمی‌گرداند |
| آداپتور TAP اختصاصی | Device Manager → حذف آداپتور (فقط همان آداپتور اختصاصی) |
| هیچ تغییری در OpenVPN | انجام نمی‌شود |
