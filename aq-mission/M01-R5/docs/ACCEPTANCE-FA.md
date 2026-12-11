# توالی پذیرش فیزیکی — ۸ گام کران‌دار

هر گام یا **اجراشده با شاهد** است، یا **اجرا نشده**. عبارت «قبول شد» بدون
شاهد در `evidence/` ممنوع است. گام‌های ۱، ۲ و نیمهٔ rollback گام ۸ کار
**مالک** هستند و کد نمی‌تواند آن‌ها را به‌جای او انجام دهد یا تأیید کند.

| گام | مسئول | ابزار | معیار قبولی | شاهد |
|---|---|---|---|---|
| ۱ | مالک | `launcher\aq-diag.cmd` | `evidence\env.json` ساخته شود، `UsbDk: NOT INSTALLED` گزارش شود | `evidence\diag-log.txt`, `env.json` |
| ۲ | مالک | نصب دستی UsbDk v1.00-22 | SHA-256 بسته **پیش از** نصب برابر `91f6f695…66a5`؛ پس از نصب سرویس `UsbDk` در حالت Running | خروجی `certutil -hashfile`, `Get-Service UsbDk` |
| ۳ | کد | `launcher\aq-active.cmd` | فقط `VID_12A7&PID_3160` گرفته شود؛ `phantom_symbols == []` | `evidence\active-session.json` → `steps.3` |
| ۴ | کد | همان | `INITIALIZE_CMPLT` با `RequestId` منطبق و `status == SUCCESS`؛ `protocol_recognised && request_matched && type_matched && length_valid && status_success` | `steps.4.probe` |
| ۵ | کد | همان | MAC شش‌بایتی، `max_frame_size == 1514` (پس MTU = 1500)، `packet_alignment == 2` | `steps.5.facts` |
| ۶ | کد | همان + `--tap-guid` | آداپتور انتخاب‌شده `openvpn_owned == false`؛ آداپتور OpenVPN دست‌نخورده | `steps.6.adapter` |
| ۷ | کد | همان + `--duration` | `to_modem_frames > 0` و `from_modem_frames > 0`؛ هش SHA-256 هر فریم ثبت شود | `steps.7.stats` |
| ۸ | کد + مالک | خودکار + بررسی چشمی | `Halt` ارسال، `StopRedirect` موفق، هندل TAP بسته، دستگاه به `usbser` برگردد | `report.release` |

## ترتیب دقیق فرمان‌ها

### گام ۱ — خط پایه فقط‌خواندنی
```
launcher\aq-diag.cmd
```
اگر `evidence\env.json` ساخته نشد، ادامه ندهید. این گام هیچ ریسکی ندارد.

### گام ۲ — نصب بستهٔ دقیقاً تأییدشده (فقط با اجازهٔ مالک)
```
certutil -hashfile UsbDk_1.00-22_x64.msi SHA256
:: باید 91f6f695e1e13c656024e6d3b55620bf08d8835ef05ee0496935ba6bb62466a5 باشد
:: اگر نبود: نصب نکنید.
```
پس از نصب، اگر نصب‌کننده «restart required» گفت، **خودتان** تصمیم بگیرید.
هیچ بخشی از این بسته ری‌استارت نمی‌کند.

### گام ۳ تا ۷ — مسیر فعال با اجازهٔ صریح
```
set AQ_R5_AUTHORIZATION=I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION
launcher\aq-active.cmd --tap-guid {GUID-آداپتور-اختصاصی} --duration 30
```

GUID آداپتور اختصاصی را از `evidence\diag-log.txt` بخش
`dedicated-tap-candidates` بردارید. اگر تنها آداپتور موجود همان
«TAP-Windows Adapter V9 for OpenVPN Connect» است، **متوقف شوید** و یک آداپتور
TAP مستقل تهیه کنید؛ R5 عمداً آداپتور OpenVPN را رد می‌کند.

### گام ۸ — آزادسازی و rollback
کد به‌طور خودکار `Halt` → `StopRedirect` → بستن TAP را انجام می‌دهد.
بررسی چشمی مالک:
```
Get-PnpDevice -InstanceId 'USB\VID_12A7&PID_3160*' | Select Status,Class
:: باید دوباره USB Serial Device با ProblemCode 0 باشد
```
اگر Redirect گیر کرد: پروسهٔ پایتون را ببندید. UsbDk با مرگ پروسه دستگاه را
آزاد می‌کند. اگر آزاد نشد: `Uninstall UsbDk` و ری‌استارت (تصمیم مالک).

## معیارهای توقف (NO-GO)

- گام ۴ پاسخ نداد → طبقهٔ `TIMEOUT`؛ **دلیل بر نبود RNDIS نیست**.
- گام ۴ پاسخ داد ولی `RequestId` متفاوت بود → `INCONCLUSIVE`؛ پاسخ کهنه رد شده
  و تراکنش تکرار می‌شود. اگر تکرار هم نشد، متوقف شوید.
- گام ۴ `status != SUCCESS` بود → پروتکل شناسایی شد ولی راه‌اندازی نشد؛
  این **نه** قبول است و **نه** رد فریم‌ور.
- گام ۷ فقط یک‌طرفه ترافیک داشت → `inconclusive`؛ خروج با کد ۵، ادامه ندهید.
- در هیچ مرحله‌ای Test Mode، `testsigning`, `nointegritychecks` یا تغییر
  ExecutionPolicy مجاز نیست.

## آنچه این سند **ادعا نمی‌کند**

- هیچ‌کدام از گام‌های ۲ تا ۸ روی سخت‌افزار واقعی اجرا نشده‌اند.
- ABI با هدرهای رسمی تطبیق داده شده، ولی DLL روی Windows بارگذاری نشده است.
- رفتار `STALL`، timeout و release در runtime واقعی **UNVERIFIED** است.
