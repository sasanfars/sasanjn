# گزارش پذیرش مستقل delta — اصلاح ACL ویندوز

**تصمیم: HOLD — SPECIFIC MISSING EVIDENCE**

این تصمیم فقط به candidate با SHA-256 `92b06bb2ae65f923787c55e2e1db1599b523527b36ea2c2d05296b0db54886e4` و Change-Set با SHA-256 `a1b05a9ce126bdab839ffadc6fae370a2b3fd3448b913a4db30c229882264b0a` مقید است. هیچ نقص مشخصی در منطق دو فایل اصلاح‌شده پیدا نشد، اما شاهد Windows واقعی برای همان سناریوی مسدودکنندهٔ قبلی — ریشهٔ volume با ACE پیش‌فرض `Authenticated Users:(AD)` — وجود ندارد. این گزارش clearance مهندسی، approval مالک، امضای Arena یا مجوز نصب نیست.

## دامنه و یکپارچگی

- candidate و Change-Set با hashهای مأموریت یکسان‌اند.
- `verify_package.py` گزارش `zip_crc=PASS`، `manifest_sidecar=PASS`، ۲۶۷ عضو manifest و `member_whitelist=PASS` داد. ۴۹ payload مستقل hash شدند؛ mismatch صفر. MANIFEST با ۲۶۷ فایل و sidecar آن مطابق است.
- درخت ۲۷۰ فایل دارد. نسبت به candidate قبلی `7caaa7db...`، ۱۰ فایل شواهد جدید افزوده شده، هیچ فایلی حذف نشده و فقط ۷ فایل بایت‌تغییر کرده‌اند: `CHANGE-SET.json`، sidecar آن، `MANIFEST.json`، sidecar آن، `SHA256SUMS.txt`، `reviewer-authorization.ps1` و `authorization-journal.ps1`. بنابراین تغییر source دقیقاً همان دو فایل اعلام‌شده است.
- `SOURCE-DIFF.patch` تحویلی با SHA-256 `b96d905733e044d9368c7f2adbf539b981926047857ab1b8ca8567f1aa002e6b` از baseline/candidate مستقل بازتولید شد و بایت‌به‌بایت یکسان است. `usm/` و lifecycle core بدون تغییر بایتی‌اند.
- آرشیو continuation با SHA-256 `129e11099f5891a3fc4ebd529e80d5686c4eb8738a4531f8d0983a70b20fa2ef` مطابق hash اعلام‌شده است؛ MANIFEST داخلی آن ۱۱ فایل را با hashهای درست تأیید می‌کند.

## بررسی اصلاح دو فایل

### ۱. نگاشت ACEهای generic

تابع جدید `Get-USMFileAccessMask` بیت‌های `GENERIC_ALL`/`GENERIC_WRITE`/`GENERIC_READ`/`GENERIC_EXECUTE` را به mask مشخص Windows نگاشت می‌کند و سپس `0x0FFFFFFF` را اعمال می‌کند. بررسی source:

- `GENERIC_ALL` به `0x1F01FF` (FILE_ALL_ACCESS) نگاشت می‌شود؛ شامل `DELETE`, `DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER`, `WRITE_DATA` و `APPEND_DATA`.
- `GENERIC_WRITE` به `0x120116` (FILE_GENERIC_WRITE) نگاشت می‌شود؛ شامل نوشتن داده، append، EA و attributes.
- `GENERIC_READ` به `0x120089` و `GENERIC_EXECUTE` به `0x1200A0` نگاشت می‌شوند؛ هیچ بیت نوشتن ندارند.
- `Assert-USMProtectedPath` و `Assert-USMJournalPath` هر دو از این تابع استفاده می‌کنند؛ بنابراین `GenericWrite`/`GenericAll` دیگر با mask صفر از gate عبور نمی‌کنند.

این بخش با تست‌های ۳، ۴، ۲۵ و ۲۶ روی fixtureهای واقعی Windows PASS شده است. نگاشت با ثابت‌های winnt.h هم‌خوان است و نقص مشخصی در آن دیده نشد.

### ۲. استثنای AppendData روی ریشهٔ volume

`Assert-USMProtectedPath` برای شیئی که `DirectoryInfo` است، `Parent` آن `$null` است و خودش target نیست، فقط بیت `0x4` (AppendData/CreateDirectories) را از mask حذف می‌کند. سایر بیت‌ها — از جمله `WRITE_DATA` (`0x2`)، `DELETE` (`0x10000`)، `DELETE_CHILD` (`0x40`)، `WRITE_DAC` (`0x40000`) و `WRITE_OWNER` (`0x80000`) — روی ریشه و همهٔ ancestorهای میانی همچنان بررسی می‌شوند. روی خود target حتی اگر ریشه باشد، استثنا اعمال نمی‌شود.

بررسی ایستا نشان می‌دهد این منطق برای DACL پیش‌فرض Windows سازگار است: `C:\` معمولاً `Authenticated Users:(AD)` با مقدار `0x4` دارد؛ این ACE روی ریشه با mask تعدیل‌شده `0xD0152` صفر می‌شود، در حالی که `Users:(RX)` و `Authenticated Users:(LC)` هیچ بیت نوشتن ندارند. ACEهای inherit-only مانند `(A;OICIIO;SDGXGWGR;;;AU)` روی خود ریشه skip می‌شوند و در فرزندان مؤثر دوباره بررسی می‌شوند. استثنا فقط اجازهٔ ساخت sibling در ریشه را می‌دهد و به‌تنهایی اجازهٔ حذف یا جایگزینی descendant موجود را نمی‌دهد.

## شواهد Windows موجود

- ۲۶/۲۶ بررسی `WINDOWS-ACL-CONTINUATION-RESULTS.json` PASS: مسیر امن، explicit write، GenericWrite، GenericAll، DELETE، DELETE_CHILD، WRITE_DAC، WRITE_OWNER، inherited child، inherit-only parent/child، parent DELETE_CHILD، منع CreateDirectories در ancestor غیرریشه، reparse، trust/policy path، خواندن استاندارد، رد write-data، journal read/append و generic journal.
- ۸/۸ بررسی `WINDOWS-EFFECTIVE-ACCESS.json` PASS: `CreateFileW` از توکن استاندارد برای DELETE روی trust/journal/پوشه، DELETE_CHILD، ایجاد فایل، ایجاد پوشه، WRITE_DAC و WRITE_OWNER با `win32_error=5` رد شد. هیچ حذف یا rename مخربی انجام نشد.
- fixtureها زیر `C:\Program Files\Common Files\AQ-USM-ACL-Fixture-...` با owner Administrators و از توکن استاندارد اجرا شده‌اند؛ UAC با `Start-Process -Verb RunAs` و exit code صفر پذیرفته شده است. trust/policy محتوای placeholder دارند و فقط سازگاری مسیر سنجیده شده است.
- evidence تأیید می‌کند که SDDL ریشه، Program Files و Common Files با checkpoint قبلی یکسان مانده و production trust تغییر نکرده است.
- ۸۹/۸۹ security، ۲۴/۲۴ Scheduler و ۱۰/۱۰ migration در evidence نویسنده PASS گزارش شده‌اند. این‌ها اجرای مستقل این نشست نیستند؛ continuation صریحاً می‌گوید کمپین‌های ۸۹/۲۴/۱۰ تکرار نشده‌اند و نتایج به checkpoint قبلی تعلق دارند. هیچ PowerShell/Windows در این محیط موجود نبود؛ بررسی این نشست شامل hash/CRC/manifest/diff، بررسی source و مدل predicate است.

## شکاف شواهد مشخص — همان سناریوی مسدودکننده

### ACL-ROOT-EVIDENCE-01 — ACE پیش‌فرض `(AD)` روی ریشهٔ volume در هیچ تست واقعی اعمال نشده است

SDDL واقعی ریشه در evidence چنین است:

`D:PAI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`

این DACL **هیچ ACE با `(AD)` برای `AU` یا `Users` ندارد**؛ `(A;;LC;;;AU)` فقط READ_CONTROL است. بنابراین تست «actual Program Files path through actual volume root» بدون فعال‌شدن شاخهٔ جدید استثنای ریشه PASS شده است. این تست فقط ثابت می‌کند مسیر Program Files با ریشهٔ **hardened** این ماشین کار می‌کند، نه اینکه ریشهٔ استاندارد Windows با `Authenticated Users:(AD)` کار می‌کند.

تست ۱۳ (`root-like-create`) یک ACE با `0x4` روی یک پوشهٔ **غیرریشه** می‌سازد و انتظار **رد** دارد. این تست درست است و ثابت می‌کند استثنا به پوشه‌های میانی تعمیم داده نشده، اما **تست مثبت ریشه نیست**. چون امکان ساخت volume root مصنوعی در fixture معمولی وجود ندارد، شاخهٔ `$null -eq $item.Parent` با ACE واقعی `(AD)` هرگز روی Windows اجرا نشده است.

نتیجه: منطق source با تحلیل ایستا سازگار به نظر می‌رسد، اما «closure» تجربی همان blocker اثبات نشده است. برای GO، یک شاهد واقعی لازم است:

- یک volume/VHD موقت با ریشهٔ دارای `Authenticated Users:(AD)` (و در صورت امکان `Users:(CI)(AD)`) بدون تغییر `C:\` تولید؛ سپس `Assert-USMProtectedPath` روی مسیر descendant شبیه `Program Files\Common Files\...` و یک preflight نصب واقعی از توکن استاندارد اجرا و SDDL/نتیجه ثبت شود؛ یا
- یک test seam فقط‌آزمونی که همان DACL ریشه را به تابع بدهد، بدون تغییر رفتار production.

### ACL-DENY-EVIDENCE-02 — تست deny-and-allow در readback متوقف می‌شود

تست ۱۴ (`deny-and-allow`) با خطای `Attempted to perform an unauthorized operation` PASS شده است، نه با خطای `Trust path writable by non-administrative identity`. fixture آن `GENERIC_WRITE` را deny می‌کند و `GENERIC_WRITE` شامل READ_CONTROL است؛ بنابراین `Get-Acl` پیش از بررسی Allow شکست می‌خورد. این رفتار fail-closed امن است، اما ادعای «Allow ناامن حتی با Deny رد می‌شود» را اثبات نمی‌کند. یک تست با deny فقط روی `FILE_WRITE_DATA` (بدون deny خواندن) لازم است تا descriptor خوانده شود و ثابت شود Allow ناامن همچنان رد می‌شود. این شکاف فرعی است، نه مبنای اصلی تصمیم.

### ACL-VARIANT-EVIDENCE-03 — نسخه‌های مختلف Windows

SDDL ریشهٔ تست‌شده hardened است. ACE پیش‌فرض ممکن است بین Windows 10/11 Pro، Enterprise و Server متفاوت باشد (`Users:(CI)(AD)`، `Authenticated Users:(AD)`، ACEهای inherited). تست واقعی باید حداقل یک variant استاندارد desktop و یک variant Server را پوشش دهد، یا صریحاً دامنهٔ پشتیبانی را محدود کند. این مورد در evidence فعلی پوشش ندارد.

## حفظ یافته‌های قبلی

- تعارض منابع و recovery مبتنی بر `resources` امضاشده، checkpoint نسخهٔ `aq-usm-reconciliation/2` و پوشش کامل منابع prior بدون تغییر باقی مانده‌اند.
- completion فقط با attestation امضاشدهٔ مالک `aq-usm-completion/1`؛ جعل completion، تغییر binding و readback مهاجرت مطابق یافته‌های accepted حفظ شده‌اند. دو فایل اصلاح‌شده فقط ACL helper و journal mask را تغییر داده‌اند؛ recovery/completion/migration و `usm/` تغییر نکرده‌اند.
- محدودیت‌های قبلی همچنان معتبرند: production trust/ACL UNPROVISIONED، Scheduler شبیه‌سازی‌شده، owner attestation امضای Arena نیست، rollback administrator خارج از مرز ACL است، و کلید rotation نیازمند repair اداری است.

## تفکیک مهندسی از provisioning تولید

شواهد ۲۶+۸ روی fixtureهای ایزوله و با owner Administrators تولید شده‌اند؛ این **acceptance مسیر و ACL** است، نه provisioning تولید. trust/policy placeholder هستند، journal تولیدی ساخته نشده و ACL مؤثر production روی مسیر واقعی `C:\Program Files\Common Files\Aquorimera\USM` تأیید نشده است. مالک/متولی باید بعد از رفع شکاف شواهد، trust/policy/journal را جداگانه provision و effective access را از توکن استاندارد ثبت کند.

## اقدامات لازم مالک و اپراتور

1. شاهد مثبت ریشهٔ استاندارد را تولید کنید: VHD/volume موقت با ACE `Authenticated Users:(AD)` (و variant `Users:(CI)(AD)`)، اجرای `Assert-USMProtectedPath` روی descendant و preflight نصب از توکن استاندارد؛ SDDL، نتیجه و نبود تغییر `C:\` ثبت شود. اگر volume موقت ممکن نیست، یک test seam فقط‌آزمونی برای تزریق DACL ریشه اضافه شود، بدون تغییر رفتار production.
2. تست deny-and-allow قابل‌خواندن اضافه کنید: deny فقط `FILE_WRITE_DATA` + allow همان حق؛ انتظار رد Allow ناامن. تست generic inherited (GenericAll) نیز در صورت امکان.
3. شواهد جدید را به همان candidate hash `92b06bb2...` ضمیمه کنید؛ اگر فقط فایل شواهد اضافه می‌شود، candidate/Change-Set تغییر نکند. اگر source تغییر کرد، hash جدید و delta review جدید لازم است.
4. ۲۶+۸ بررسی جدید و در صورت تغییر source، ۸۹/۲۴/۱۰ را روی hash جدید اجرا و خروجی خام را ثبت کنید. نتایج قدیمی به‌عنوان نتیجهٔ hash جدید بازاستفاده نشوند.
5. پس از این شواهد، Arena delta-only جدید و سپس approval جداگانهٔ مالک انجام شود. Arena امضا یا approval تولید نمی‌کند.
6. پس از GO، provisioning اداری trust/policy/journal با ACL مستند، سپس install غیرفعال؛ activation، reboot و هر تغییر بعدی approval جدا دارد.

## جمع‌بندی

**HOLD — SPECIFIC MISSING EVIDENCE.** اصلاح دو فایل از نظر منطقی با DACL استاندارد Windows سازگار است و هیچ نقص مشخصی در نگاشت generic یا استثنای ریشه پیدا نشد؛ ۲۶/۲۶ و ۸/۸ شواهد ایزوله نیز معتبرند. اما DACL ریشهٔ تست‌شده `(AD)` ندارد و تست ۱۳ فقط رد non-root را می‌آزماید؛ بنابراین همان سناریوی ACL-ANCESTOR-01 روی Windows واقعی اثبات نشده است. تا ارائهٔ شاهد مثبت ریشهٔ استاندارد و تست deny خوانا، GO برای استقرار کنترل‌شده صادر نمی‌شود. AQ-CORE-LOCK-001 ACTIVE است و هیچ نصب، Task activation، reboot، provisioning تولیدی یا تغییر Core انجام نشد.
