# بستهٔ B — بایند کردن مدل RNDIS مایکروسافت (بدون هیچ فایل ساختگی)

⚠️ **این بسته هیچ INF یا SYS ساختگی ندارد.** فقط از درایور درون‌ساختِ ویندوز ۱۰ استفاده می‌کند.
⚠️ آزمایشگاه/ماشین آزمایشی، Restore Point، و پذیرش ریسک لازم است.
⚠️ هیچ جا Secure Boot، driver signature enforcement یا Test Signing تغییر نمی‌کند.

## چرا این کار می‌تواند کار کند؟

- کاتالوگ WHQL خودِ TP-Link (که در `../A-original-forensic` است) دستگاه را با
  `usb\vid_12a7&pid_3160` و **OSAttr 2:6.1** به‌عنوان RNDIS به مایکروسافت معرفی کرده است.
  یعنی «قصد سازنده» مستند است، هرچند بایت‌های INF مفقودند.
- ویندوز ۱۰ پشتهٔ RNDIS را دارد: `rndismp6.sys` + `usb8023.sys` + `netrndis.inf` (همه امضای مایکروسافت).
- دستگاه با `usbser` به‌عنوان `USB Serial Device (COM7)` شناسایی شده و `ProblemCode=0` دارد؛
  یعنی برق/اتصال/USB سالم است.

## ریسک‌ها (بخوانید)

1. **آزمون‌نشده:** هرگز ثابت نشده فریمور واقعاً RNDIS صحبت می‌کند. اگر نکند → آداپتور با کد ۱۰
   یا بدون ترافیک.
2. بایند کردن دستی مدل RNDIS به یک دستگاه ناشناس، روشِ پشتیبانی‌شدهٔ مایکروسافت نیست
   (در بسته‌های Catalog مجاز است، اینجا نه).
3. اگر آداپتور بالا بیاید اما مودم در حالت PPPoE/Router باشد، ممکن است IP نگیرد؛ این شکست درایور نیست.
4. ممکن است ویندوز در به‌روزرسانی‌ها binding را بازنویسی کند.

## مراحل (PowerShell Administrator)

```powershell
# 1) وضعیت فعلی را ثبت کنید (خروجی را نگه دارید)
.\collect-state.ps1

# 2) Restore Point
Checkpoint-Computer -Description "BeforeRndisBind" -RestorePointType MODIFY_SETTINGS
```

3. Device Manager → روی **USB Serial Device (COM7)** راست‌کلیک → **Update driver**
4. **Browse my computer for drivers** → **Let me pick from a list of available drivers on my computer**
5. اگر لیست دسته‌ها را پرسید: **Network adapters**
6. تیک **Show compatible hardware** را بردارید
7. Manufacturer = **Microsoft** → Model = **Remote NDIS Compatible Device**
   (اگر نشد، دوباره از ابتدا و این بار **Remote NDIS based Internet Sharing Device**)
8. هشدار «can't verify compatibility» → **Yes** → ری‌استارت

## پذیرش (باید همه برقرار باشند)

```powershell
.\verify.ps1
```

- آداپتور جدید در `Get-NetAdapter` دیده شود (Description شامل `Remote NDIS`)
- `ProblemCode = 0`
- IP گرفته باشد (`ipconfig /all`؛ `169.254.x.x` هم قابل قبول است)
- **ترافیک دوطرفه:** `ping <IP مودم>` و یک دانلود کوچک

> اگر `ProblemCode` صفر نبود یا ping جواب نداد: **RNDIS رد شد** → سراغ بستهٔ C بروید.
> هیچ تلاش دومی با ابزارهای bypass نکنید.

## بازگشت

```powershell
.\rollback.ps1
```
یا دستی: Device Manager → Properties → Driver → **Roll Back Driver**.
اگر غیرفعال بود: **Uninstall device** → کابل را بکشید و دوباره بزنید؛ ویندوز خودش `usbser.inf` را برمی‌گرداند.

## چه چیزی را هرگز انجام ندهید

- `bcdedit /set testsigning on`, `nointegritychecks`, DSEO یا هر ابزار bypass امضا
- حذف `usbser.inf` یا باینری‌های inbox
- `pnputil /delete-driver ... /force`
- نصب DPV/driver-pack از سایت‌های ثالث
