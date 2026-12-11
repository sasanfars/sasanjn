# ماتریس تأیید API/ABI — UsbDk v1.00-22

منابع پین‌شده در `sources/usbdk-v1.00-22/` و خروجی ماشینی در
`evidence/abi-verification.json`. بازتولید:

```
python3 tools/abi_verify.py
```

## ۱. توابع صادرشده (از `pe-exports.json` شاهد R4، ۲۵ نام)

الزامی برای R5:

| تابع | امضا (هدر) | کاربرد در R5 |
|---|---|---|
| `UsbDk_GetDevicesList` | `BOOL(PUSB_DK_DEVICE_INFO*, PULONG)` | شمارش دستگاه‌ها |
| `UsbDk_ReleaseDevicesList` | `VOID(PUSB_DK_DEVICE_INFO)` | آزادسازی لیست |
| `UsbDk_StartRedirect` | `HANDLE(PUSB_DK_DEVICE_ID)` | گرفتن دستگاه |
| `UsbDk_StopRedirect` | `BOOL(HANDLE)` | آزادکردن دستگاه |
| `UsbDk_ReadPipe` | `USB_DK_TRANSFER_TYPE(HANDLE, PUSB_DK_TRANSFER_REQUEST, LPOVERLAPPED)` | IN (شامل کنترل IN) |
| `UsbDk_WritePipe` | همان | OUT (شامل کنترل OUT) |

`UsbDk_ReadPipe` و `UsbDk_WritePipe` هر دو `case ControlTransferType` را به
`DoControlTransfer` می‌فرستند؛ جهت از بیت ۷ `bmRequestType` خوانده می‌شود.

## ۲. نمادهای ساختگی R3 — باید غایب باشند

```
UsbDk_Initialize        UsbDk_OpenDevice       UsbDk_CloseDevice
UsbDk_ControlTransfer   UsbDk_InterruptTransfer UsbDk_BulkTransfer
UsbDk_FreeDevicesList
```

هیچ‌کدام در ۲۵ نام صادرشدهٔ واقعی نیست. آزمون `[B] R4-01` اثبات می‌کند
که در R5 هم وجود ندارند و اگر DLLی آن‌ها را داشته باشد، به‌عنوان مدرک مشکوک
علامت‌گذاری می‌شود (`find_phantom_symbols`).

## ۳. قاب‌بندی بافر کنترل (منبع: `RedirectorStrategy.cpp`)

```
ProbeForRead(Buffer, sizeof(WDF_USB_CONTROL_SETUP_PACKET), 1);
Context->SetupPacket = *(PWDF_USB_CONTROL_SETUP_PACKET)Buffer;
bufferLength = TransferRequest.BufferLength - sizeof(WDF_USB_CONTROL_SETUP_PACKET);
```

پس بافر = **۸ بایت setup + payload**، و `BufferLength` کل بافر است.
پیاده‌سازی: `rndis/usbdk.py::control_out/control_in`.

## ۴. رفتار خطا

- `StartRedirect` در شکست `INVALID_HANDLE_VALUE` برمی‌گرداند.
- `STALL` روی EP0 بلعیده می‌شود (`USBD_STATUS_STALL_PID` → `STATUS_SUCCESS`)،
  پس شکست باید از `GenResult.UsbdStatus` استنتاج شود.
- `TransferSuccessAsync` یعنی باید روی `OVERLAPPED` صبر کرد و بعد
  `GetOverlappedResult` گرفت؛ R5 همیشه deadline کران‌دار و `CancelIoEx` دارد.

## ۵. آنچه تأیید نشده

| مورد | وضعیت |
|---|---|
| بارگذاری `UsbDkHelper.dll` روی Windows | UNVERIFIED |
| اجرای سرویس و پاسخ callback ها | UNVERIFIED |
| رفتار واقعی `STALL`/timeout روی سخت‌افزار | UNVERIFIED |
| سازگاری فریم‌ور TD-8817 با RNDIS | UNKNOWN (نه incompatible) |
