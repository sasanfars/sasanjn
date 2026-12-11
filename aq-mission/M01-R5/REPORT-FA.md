# گزارش مهندسی — AQ-INFRA-USB-DRIVER-M01-R5

**مأموریت:** AQ-INFRA-USB-DRIVER-M01-R5 — پیاده‌سازی اصلاحی، «توسعه را از صفر شروع نکن»
**تاریخ:** ۲۰۲۶-۱۲-۱۱  ·  **شاخه:** `arena/21ca4e98-sasanjn`  ·  **پایه:** `b15e613` (R3) حفظ‌شده
**وضعیت نهایی:** **پیاده‌سازی اصلاح‌شده و آمادهٔ آزمون فیزیکی — پذیرش عملیاتی هنوز NO-GO، چون هیچ گام فیزیکی اجرا نشده است.**

---

## ۱. خلاصهٔ مدیریتی

R4 هفت ایراد جدی را تأیید کرد. R5 هر هفت را در کد اصلاح کرد و برای هر یک
**آزمون رگرسیون اختصاصی** نوشت. ۴۸ آزمون R3.1 حفظ شد و ۹۱ آزمون در مجموع اجرا شد:
**۸۵ قبول، ۰ رد، ۱ رد‌شده (SKIP)**. ABI با هدرهای رسمی UsbDk v1.00-22 تطبیق داده شد:
**۰ اختلاف**.

اما یک نکته باید بی‌پرده گفته شود: **هیچ‌یک از این‌ها روی سخت‌افزار اجرا نشده است.**
میزبان من Linux است، UsbDk روی آن وجود ندارد و مودم وصل نیست. پس:

| پرسش | پاسخ |
|---|---|
| آیا کد با API واقعی UsbDk می‌سازد؟ | **بله** — با هدرهای رسمی تطبیق داده شد |
| آیا API ساختگی حذف شد؟ | **بله** — ۷ نماد وهمی هیچ‌جا وجود ندارند |
| آیا فریم‌ور TD-8817 با RNDIS سازگار است؟ | **UNKNOWN** — نه تأیید، نه رد |
| آیا مسیر فعال روی میزبان مالک کار می‌کند؟ | **UNVERIFIED** — اجرا نشده |

اگر R4 می‌گفت «R3.1 پذیرش عملیاتی ندارد»، R5 می‌گوید: **ابزار درست ساخته شد،
ولی هنوز کسی آن را در دست نگرفته است.**

---

## ۲. اصلاح هر ایراد R4

### R4-01 — بک‌اند UsbDk نامعتبر بود

**یافتهٔ R4:** R3 هفت تابع را صدا می‌زد که در UsbDk v1.00-22 **وجود ندارند**
(`UsbDk_Initialize`, `UsbDk_OpenDevice`, `UsbDk_CloseDevice`,
`UsbDk_ControlTransfer`, `UsbDk_InterruptTransfer`, `UsbDk_BulkTransfer`,
`UsbDk_FreeDevicesList`). DLL واقعی فقط ۲۵ نام دارد که هیچ‌کدام این‌ها نیست.

**اصلاح:** فایل `src/rndis/usbdk.py` کاملاً بازنویسی شد روی API واقعی:

| تابع واقعی | امضا | استفاده |
|---|---|---|
| `UsbDk_GetDevicesList` | `BOOL(PUSB_DK_DEVICE_INFO*, PULONG)` | لیست دستگاه‌ها؛ **موفقیت = غیر صفر** |
| `UsbDk_ReleaseDevicesList` | `VOID(PUSB_DK_DEVICE_INFO)` | در `finally` |
| `UsbDk_StartRedirect` | `HANDLE(PUSB_DK_DEVICE_ID)` | گرفتن دستگاه |
| `UsbDk_StopRedirect` | `BOOL(HANDLE)` | آزادسازی |
| `UsbDk_ReadPipe` / `WritePipe` | `TRANSFER_TYPE(HANDLE, PUSB_DK_TRANSFER_REQUEST, LPOVERLAPPED)` | همهٔ ترنسفرها |

سه تلهٔ واقعی که R3 در آن‌ها افتاده بود و در R5 درست شد:

1. **`WCHAR` روی Linux چهار بایت است.** R3 از `c_wchar` استفاده می‌کرد و
   `USB_DK_DEVICE_ID` را ۱۶۰۰ بایت می‌گرفت؛ اندازهٔ درست **۸۰۰** است (`c_uint16` × ۲۰۰).
2. **`OVERLAPPED.Offset/OffsetHigh` یک `Union` است، نه سه فیلد خواهر و برادر.**
   مدل اشتباه ۴۸ بایت می‌داد و `hEvent` را جابه‌جا می‌کرد؛ درست **۳۲ بایت** با
   `hEvent@24` است.
3. **`ULONG` ویندوز ۳۲ بیتی است حتی روی x64.** `ctypes.c_ulong` روی Linux ۶۴ بیت
   است؛ R3 تعداد دستگاه را ۸ بایتی می‌خواند. اکنون `c_uint32`.

**شاهد ماشینی:** `python3 tools/abi_verify.py` →
`{"structures_checked": 7, "functions_checked": 15, "problems": 0,
"verdict": "ABI-CONSISTENT-WITH-HEADERS"}` در `evidence/abi-verification.json`.

### R4-02 — لاگ‌گیر «فقط‌خواندنی» در واقع فعال بود

**یافتهٔ R4:** `aq-diag.cmd` روی COM7 می‌نوشت، دستگاه را Redirect می‌کرد،
`INITIALIZE` می‌فرستاد و PowerShell را با `-ExecutionPolicy Bypass` اجرا می‌کرد.

**اصلاح ساختاری (نه فقط حذف خط):**

- `launcher/aq-diag.cmd` بازنویسی شد: `-ExecutionPolicy Restricted`، بدون COM،
  بدون Redirect، بدون پیام RNDIS. تنها کاری که می‌کند خواندن است.
- `launcher/aq-active.cmd` تنها درگاه فعال است و تا وقتی متغیر
  `AQ_R5_AUTHORIZATION` **دقیقاً** برابر جملهٔ
  `I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION` نباشد، کد اجرا نمی‌شود
  (`src/rndis/authorize.py`).
- `src/rndis/diag.py` یک دروازهٔ ثابت دارد: هر اسکریپت PowerShell پیش از اجرا
  با `audit_readonly_script()` بازرسی می‌شود و هر فعل نویسنده رد می‌شود.
- `compat/transport.open_serial()` دیگر وجود ندارد؛ هر تلاشی برای باز کردن
  COM برای RNDIS استثنا می‌اندازد.

**آزمون‌ها:** ۷ آزمون در بخش `[C]`، از جمله «توکن ضعیف هم رد می‌شود» و
«مرحلهٔ ۲ (نصب) هرگز به‌عنوان تأییدشده ثبت نمی‌شود».

### R4-03 — پاسخ کهنه به‌عنوان موفقیت پذیرفته می‌شد

**یافتهٔ R4:** دو نقص ثابت‌شده با ورودی ساختگی:
1. یک `INITIALIZE_CMPLT` با `RequestId = 0xDEADBEEF` برای درخواستی با
   `0x51510001` به‌عنوان `CONFIRMED_RNDIS` پذیرفته شد.
2. یک `INITIALIZE_CMPLT` با `status = FAILURE` هم `CONFIRMED_RNDIS` شد.

**اصلاح:** در `src/rndis/protocol.py` تابع `validate_reply()` پنج واقعیت
**مستقل** را برمی‌گرداند:

```
protocol_recognised   پیام یک پیام RNDIS شناخته‌شده است
type_matched          تکمیل همان درخواستی است که فرستادیم
length_valid          MessageLength با طول تعریف‌شده و بایت‌های رسیده می‌خواند
request_matched       RequestId برابر تراکنش در جریان است
status_success        وضعیت SUCCESS است
```

فقط **اجتماع هر پنج** `accepted` است. تشخیص پروتکل از راه‌اندازی موفق و از
پذیرش شبکه جدا شد (`network_accepted` یک پرسش بعدی است).

در `src/rndis/session.py` هر پیام نامرتبط با تراکنش **نگه داشته می‌شود**
(`_held`) و در تراکنش بعدی که `RequestId`ش می‌خواند مصرف می‌شود؛ نه دور ریخته
می‌شود و نه پذیرفته.

**آزمون‌ها:** ۸ آزمون در بخش `[D]`، از جمله بازسازی دقیق هر دو سناریوی R4 و
یک آزمون «پاسخ کهنه اول می‌رسد، پاسخ واقعی بعد» که اثبات می‌کند تراکنش درست
تمام می‌شود.

### R4-04 — مسیر داده ناقص بود

**یافتهٔ R4:** حتی بعد از پروب کنترل، `main` هنوز COM7 را باز می‌کرد و
`INITIALIZE` را آنجا می‌فرستاد؛ بک‌اند کنترل به مسیر داده وصل نبود؛
`ctypes.wintypes.OVERLAPPED` روی Python 3.12 وجود ندارد.

**اصلاح:**

- `src/rndis/control.py` — `ControlChannel` با `SEND_ENCAPSULATED_COMMAND`
  (`0x21/0x00`) و `GET_ENCAPSULATED_RESPONSE` (`0xA1/0x01`) روی EP0، و
  انتظار برای `RESPONSE_AVAILABLE` روی interrupt IN `0x83`.
- `src/rndis/session.py` — `ControlSession` (فقط EP0) و `DataPath` (فقط bulk)
  دو شیء جدا هستند. **`DataPath` هیچ تابع کنترل ندارد** و آزمون این را اثبات می‌کند.
- `src/rndis/bridge.py` — `open_session()` که enumerate → redirect → handshake →
  facts → `DataPath` را به هم وصل می‌کند. COM هیچ‌جا ظاهر نمی‌شود.
- `src/rndis/usbdk.py` — `_overlapped()` با `CreateEventW` اختصاصی،
  `WaitForSingleObject` با deadline، `GetOverlappedResult`، و در timeout
  `CancelIoEx` + drain. `close()` همیشه event، I/O معلق و redirect را آزاد می‌کند.
- `src/rndis/tapwin.py` — `OVERLAPPED` محلی (نه `ctypes.wintypes`)، و
  `select_adapter()` که **هرگز** «اولین آداپتور پیدا‌شده» را برنمی‌دارد:
  بدون `--tap-guid` اگر بیش از یک آداپتور باشد خطا می‌دهد، و آداپتور OpenVPN را
  رد می‌کند.

**قاب‌بندی ترنسفر کنترل** (مهم‌ترین جزئیات که یک اشتباه آن را بی‌صدا خراب می‌کند):

```
بافر = [۸ بایت WDF_USB_CONTROL_SETUP_PACKET][payload]
BufferLength = 8 + len(payload)
TransferType = ControlTransferType
جهت از بیت ۷ bmRequestType خوانده می‌شود، نه از اینکه ReadPipe صدا زدیم یا WritePipe
```

**آزمون‌ها:** ۱۱ آزمون در بخش `[E]`.

### R4-05 — مستندات و بسته‌بندی متناقض بود

**اصلاح:**
- `docs/CHANNEL-ANALYSIS-FA.md` بازنویسی شد؛ دیگر هیچ دستور `--probe --port COM7`
  ندارد. `docs/PHYSICAL-ACCEPTANCE-FA.md` قدیمی (با گام‌های COM7 و `NOT_RNDIS`)
  در R5 بازتولید **نمی‌شود**؛ جای آن `docs/ACCEPTANCE-FA.md` با ۸ گام است.
- `EVIDENCE.json` بازنویسی شد و هر مدخل به فایل موجود اشاره می‌کند؛ آزمون `[F]`
  وجود هر فایل نام‌برده را بررسی می‌کند.
- `MANIFEST.json` درون بسته کامل است (SHA-256 و اندازه برای هر فایل) و آزمون `[F]`
  آن را می‌سنجد.
- `docs/DEPENDENCIES-FA.md` نسخه‌ها، هش‌ها و محدودیت‌های واقعی را می‌نویسد.

---

## ۳. نتایج آزمون

```
cd src && python -m tests.run_selftest
85/91 executed checks passed, 0 failed, 1 skipped
```

| بخش | تعداد | موضوع |
|---|---|---|
| A | ۴۸ | آزمون‌های حفظ‌شدهٔ R3.1 (قالب پیام، دست‌دادن، OID، داده، پل، توصیفگر، TAP، تاکسونومی) |
| B | ۹ | R4-01: سطح API واقعی، نبود نماد وهمی، ABI |
| C | ۷ | R4-02: جدایی فقط‌خواندنی از فعال |
| D | ۸ | R4-03: رد پاسخ کهنه/نامرتبط/ناموفق |
| E | ۱۱ | R4-04: OVERLAPPED، نبود COM7، آداپتور اختصاصی، cleanup |
| F | ۵ | R4-05: مستندات، مانیفست، شاهدها |
| SKIP | ۱ | بازپخش کپچر واقعی — تا مالک `evidence/capture.json` نسازد اجرا نمی‌شود |

**چرا SKIP و نه PASS:** یک آزمون که هرگز اجرا نشده «قبول» نیست. این تفکیک
عیناً از R3.1 حفظ شده است.

---

## ۴. توالی پذیرش فیزیکی (۸ گام کران‌دار)

تفصیل در `docs/ACCEPTANCE-FA.md`. خلاصه:

1. **خط پایه فقط‌خواندنی** — `launcher\aq-diag.cmd` (مالک)
2. **نصب بستهٔ دقیقاً تأییدشدهٔ UsbDk** — SHA-256 `91f6f695…66a5` (مالک، با اجازهٔ جداگانه)
3. **گرفتن فقط دستگاه هدف** — VID_12A7&PID_3160 (کد)
4. **دست‌دادن واقعی روی EP0** (کد)
5. **خواندن MAC و MTU** (کد)
6. **اتصال به رابط اختصاصی** — نه آداپتور OpenVPN (کد + گام مالک برای تهیه)
7. **ترافیک دوطرفه با هش هر فریم** (کد)
8. **آزادسازی و rollback تأییدشده** (کد + بازرسی چشمی مالک)

> **هیچ‌یک از این هشت گام اجرا نشده است.** گام‌های ۱، ۲ و نیمهٔ rollback گام ۸
> کار مالک است و کد ادعای انجامشان را ندارد؛ در `active_session.py` هم صریحاً
> `operator_steps` علامت‌گذاری شده‌اند.

---

## ۵. آنچه تأیید نشده است (UNVERIFIED / UNKNOWN)

این بخش عمداً برجسته است. Rule 10 می‌گوید شاهد عملیاتی واقعی لازم است؛ من
شاهد عملیاتی ندارم و آن را جعل نمی‌کنم.

| مورد | وضعیت | چرا |
|---|---|---|
| بارگذاری `UsbDkHelper.dll` روی Windows | **UNVERIFIED** | میزبان من Linux است |
| اجرای سرویس UsbDk و پاسخ‌دهی IOCTL | **UNVERIFIED** | همان |
| رفتار واقعی `STALL` روی EP0 | **UNVERIFIED** | در کد بلعیده می‌شود؛ فقط استنتاج از `UsbdStatus` |
| آزادسازی دستگاه پس از مرگ پروسه | **UNVERIFIED** | رفتار مستند UsbDk، آزموده‌نشده |
| سازگاری فریم‌ور TD-8817 با RNDIS | **UNKNOWN** | هیچ‌وقت روی کانال کنترل آزموده نشده |
| عملکرد `tapwin.TapDevice` روی آداپتور واقعی | **UNVERIFIED** | Windows لازم است |
| Secure Boot / BCD روی میزبان مالک | **UNKNOWN** | در R2 با Access Denied مواجه شد |

**نتیجهٔ فریم‌ور:** «ناشناخته»، نه «سازگار نیست». این تفکیک همان چیزی است که
در R2/R3 هم حفظ شد.

---

## ۶. ریسک‌ها و محدودیت‌ها

1. **UsbDk یک درایور فیلتر کرنل است.** نصبش ریسک واقعی دارد: به استک USB
   می‌پیوندد و ممکن است ری‌استارت بخواهد. این تصمیم مالک است، نه کد.
2. **آداپتور TAP اختصاصی باید تهیه شود.** اگر مالک فقط آداپتور OpenVPN را دارد،
   گام ۶ متوقف می‌شود — و همین درست است.
3. **مسیر B (INF اختصاصی) همچنان BLOCKED است.** امضای production هزینه‌دار است
   و خارج از اجازهٔ مأموریت (ممنوعیت هزینه). R5 آن را دوباره باز نمی‌کند.
4. **مأموریت‌های موازی:** AQ-CORE-LOCK-001 ACTIVE، F-01 LIVE؛ PILOT و
   Integrated Core همچنان NO-GO. R5 هیچ‌کدام را تغییر نمی‌دهد.

---

## ۷. فایل‌های تحویلی

```
AQ-INFRA-USB-DRIVER-M01-R5/
  REPORT-FA.md                 این گزارش
  README.txt                   نقطهٔ شروع
  MANIFEST.json                SHA-256 و اندازهٔ هر فایل
  SHA256SUMS.txt               همان، قالب certutil
  EVIDENCE.json                نگاشت ادعا → شاهد
  MATRIX.json                  ماتریس مسیرها و احکام
  launcher/aq-diag.cmd         پیش‌فرض، فقط‌خواندنی
  launcher/collect-state.ps1   جمع‌آوری فقط‌خواندنی
  launcher/aq-active.cmd       درگاه فعال، با دروازهٔ اجازه
  src/rndis/                   پیاده‌سازی (usbdk, control, session, bridge, protocol, ...)
  src/compat/                  لایهٔ سازگاری برای آزمون‌های حفظ‌شده
  src/tests/run_selftest.py    ۹۱ آزمون
  tools/abi_verify.py          تطبیق ABI با هدرها
  tools/active_session.py      اجرای گام‌های ۳ تا ۷
  tools/fetch_usbdk_src.py     پین‌کردن منابع رسمی
  tools/make_package.py        ساخت ZIP و مانیفست
  sources/usbdk-v1.00-22/      ۱۱ فایل رسمی با هش
  docs/                        ACCEPTANCE-FA، API-ABI-MATRIX، CHANNEL-ANALYSIS-FA، DEPENDENCIES-FA
  evidence/                    abi-verification.json، selftest-results.json
```

بستهٔ ZIP در `dist/` ساخته می‌شود و SHA-256 آن جداگانه منتشر می‌شود.

---

## ۸. توصیه

**توصیهٔ فنی:** گام‌های ۱ و ۲ را انجام دهید (خط پایه + نصب UsbDk با تأیید هش).
تا زمانی که گام ۴ اجرا نشود، پرسش فریم‌ور بی‌پاسخ است و هر گزارهٔ دیگری
حدس است.

**توصیهٔ راهبردی:** اگر مالک نمی‌خواهد UsbDk نصب کند، مسیر جایگزین عملاً
وجود ندارد: بدون دسترسی به EP0، هیچ آزمون user-mode ای نمی‌تواند
`INITIALIZE_MSG` بفرستد. در آن حالت صادقانه‌ترین وضعیت **BLOCKED** است،
نه NO-GO فنی.

**آنچه نباید انجام شود:** تکرار پروب روی COM7 با امید نتیجهٔ متفاوت. آن مسیر
از نظر معماری بسته است و R5 آن را با استثنا مسدود کرده است.
