# گزارش پذیرش مستقل نهایی — شواهد ACL ویندوز

**تصمیم: GO FOR CONTROLLED DEPLOYMENT**

این تصمیم فقط به candidate با SHA-256 `92b06bb2ae65f923787c55e2e1db1599b523527b36ea2c2d05296b0db54886e4` و Change-Set با SHA-256 `a1b05a9ce126bdab839ffadc6fae370a2b3fd3448b913a4db30c229882264b0a` مقید است. GO یک clearance مهندسی برای استقرار کنترل‌شده است، نه approval مالک، امضای Arena، پذیرش trust تولیدی یا مجوز activation. دامنهٔ پشتیبانی اثبات‌شده محدود به الگوهای ACL و میزبان Windows گزارش‌شده است؛ ادعای Windows Server یا همهٔ نسخه‌های Windows وجود ندارد.

## خلاصهٔ تصمیم

سه شکاف باقی‌مانده بسته شدند:

- **ACL-ROOT-EVIDENCE-01:** دو volume ایزوله NTFS با ACE دقیق ریشهٔ `AU/0x4` و `BU/CI/0x4` ساخته شد؛ descendant محافظت‌شده با verifier واقعی و `bootstrap.ps1 -Mode Check` از توکن استاندارد PASS شد؛ خود ریشه به‌عنوان target رد شد.
- **ACL-DENY-EVIDENCE-02:** چهار ترکیب فایل/پوشه روی دو volume بررسی شد؛ Deny در همهٔ آن‌ها فقط `0x2` است و Allow شامل `0x2` است (پوشه‌ها دقیقاً `0x2`، فایل `0x1200AB` که `0x2` دارد). `Get-Acl` موفق شد و verifier دقیقاً `Trust path writable by non-administrative identity` داد. نوشتن واقعی فایل نیز از توکن استاندارد رد شد و READ_CONTROL مسدود نبود.
- **ACL-VARIANT-EVIDENCE-03:** AU root CreateDirectories، BU container-inheritable CreateDirectories، رد inherited AD روی فرزند غیرمحافظت‌شده، رد inherited GenericAll روی فرزند و پذیرش inherit-only GenericAll روی والد ثبت شد. مجموع ۱۷/۱۷ بررسی اصلی و دو بررسی افزودهٔ رد نوشتن PASS است.

هیچ نقص مسدودکنندهٔ جدیدی پیدا نشد. محدودیت‌های پذیرش‌نشده صریحاً در پایان گزارش آمده‌اند.

## یکپارچگی و عدم تغییر candidate

- candidate ZIP مستقل hash شد: `92b06bb2...`؛ Change-Set داخل آن `a1b05a9...`؛ هر دو با hashهای مأموریت یکسان‌اند.
- `verify_package.py` قبلاً ۲۶۷ عضو manifest، sidecar، whitelist و ۴۹ payload را PASS داده بود؛ در بررسی مجدد نیز source diff با SHA-256 `b96d905733e044d9368c7f2adbf539b981926047857ab1b8ca8567f1aa002e6b` دقیقاً دو فایل `reviewer-authorization.ps1` و `authorization-journal.ps1` را نشان می‌دهد. `usm/` و lifecycle core بایت‌به‌بایت یکسان‌اند.
- candidate بازسازی یا اصلاح نشده است. شواهد جدید بیرون از candidate هستند و فقط به همان ZIP/Change-Set ارجاع می‌دهند.
- آرشیو شواهد جدید SHA-256 `8e557700eae6ed025853d53ec883fd5d30c006c8d339a09623e618827fd4db58` دارد؛ MANIFEST داخلی ۲۲ فایل را تأیید می‌کند و ۲۱ sidecar هم‌خوان‌اند.
- SDDL ریشهٔ `C:\`، `C:\Program Files` و `C:\Program Files\Common Files` پیش از provisioning، پس از آن و در پایان یکسان است. `production_mutations=0` و `system_unchanged=true` ثبت شده است.

## بستن شکاف اول — ریشهٔ volume با ACE پیش‌فرض

دو VHD ایزولهٔ NTFS (حجم ۱۲۸ مگابایت، expandable) ساخته و به R: و S: متصل شدند. `DESCRIPTORS-NUMERIC.json` مقدار واقعی ACEها را ثبت می‌کند:

- `R:\` (AU-root-AD): `S-1-5-11` با `mask_hex=0x00000004`، flags `None`. این همان الگوی `Authenticated Users:(AD)` روی ریشه است.
- `S:\` (BU-CI-AD): `S-1-5-32-545` با `mask_hex=0x00000004`، flags `ContainerInherit`. این variant جدیدتر `BU:(CI)(AD)` را پوشش می‌دهد.
- در هر دو volume، `Program Files`، `Common Files`، `AQ-Isolated` و `stage` دارای DACL محافظت‌شده با owner Administrators و فقط read/execute برای SID اجرا هستند.
- `R:\Program Files\Common Files\AQ-Isolated` و همان مسیر روی S: با verifier واقعی PASS شدند. verifier hash `c54eaebc...` با `reviewer-authorization.ps1` داخل candidate یکسان است.
- `R:\` و `S:\` به‌عنوان **target** رد شدند؛ یعنی استثنای AppendData فقط روی ancestor ریشه اعمال می‌شود، نه روی خود هدف.
- `bootstrap.ps1 -Mode Check` روی `stage` هر دو volume خروجی `Payload/runtime verification PASS; no process started.` داد. hash bootstrap `315ad187...` و Change-Set `a1b05a9...` مطابق candidate است. این preflight همان مرحلهٔ read-only در `install.ps1` است؛ کل install و authorization امضاشده اجرا نشد.

نکتهٔ مهم روش‌شناسی: در HOLD قبلی، alias متنی `LC` در SDDL به‌اشتباه معادل READ_CONTROL فرض شد. `DESCRIPTORS-NUMERIC.json` نشان می‌دهد در این محیط `LC` مقدار عددی `0x4` و `DC` مقدار `0x2` دارد؛ مرجع تصمیم باید mask عددی باشد، نه alias متنی. این ابهام رفع شده و شاخهٔ اصلاح‌شده اکنون واقعاً روی ACE با mask ۴ اجرا شده است.

**ACL-VARIANT-EVIDENCE-03:** روی S: یک فرزند ریشهٔ غیرمحافظت‌شده (`S:\inherited-root-child`) ساخته شد که ACE `BU/0x4` را از ریشه به ارث می‌برد؛ verifier آن را رد کرد. روی هر دو volume، فرزند `inherited-ga\child` با ACE ارثی GenericAll رد شد، در حالی که والد `inherited-ga` با GenericAll inherit-only پذیرفته شد. این رفتار با مدل «ACE مؤثر روی فرزند بررسی می‌شود، ACE inherit-only روی خود شیء نه» هم‌خوان است.

## بستن شکاف دوم — Deny و Allow

- `deny-allow-dir` روی هر دو volume: Deny `0x2` و Allow `0x2` برای SID اجرا. `Get-Acl` موفق شد و verifier با خطای دقیق `Trust path writable by non-administrative identity` رد کرد.
- `deny-allow-file.txt`: Deny `0x2` و Allow `0x1200AB` که شامل `0x2` است؛ این Allow علاوه بر WriteData، بیت‌های خواندن/اجرا و Synchronize را نیز دارد، اما READ_CONTROL (`0x20000`) نیست. descriptor خوانده شد و verifier همان خطا را داد.
- آزمون افزوده: بازکردن `deny-allow-file.txt` برای نوشتن با `[IO.File]::Open(...,'Write',...)` از توکن استاندارد در هر دو volume با `Access is denied` شکست خورد (`FINAL-AUDIT.json`، `deny_file_write_rejected=true`).
- READ_CONTROL مسدود نبود؛ بنابراین این‌بار برخلاف تست قبلی، شکست در خواندن descriptor رخ نداده و رفتار «Allow ناامن حتی با Deny رد می‌شود» واقعاً سنجیده شده است.

## اجرای واقعی و توکن

- `STANDARD-RAW.log` با کاربر `DESKTOP-4459KEO\sasan`، PowerShell 7.7.0، بدون elevation و از توکن استاندارد اجرا شده است. `TOKEN-RAW.txt` نشان می‌دهد `BUILTIN\Administrators` فقط `Group used for deny only` است و integrity level برابر Medium است.
- `RESULTS.json` شامل ۱۷ نتیجهٔ PASS با `elevated=false`، `production_installation=NOT RUN` و `sid` مالک است.
- `FINAL-AUDIT.json` تأیید می‌کند UAC صریح مالک پذیرفته شده، exit code مدیریتی صفر، exit code تست استاندارد صفر، و دو VHD فعلاً متصل و حفظ‌شده‌اند.
- ۸۹/۸۹ security، ۲۴/۲۴ Scheduler و ۱۰/۱۰ migration در evidence قبلی candidate حفظ شده‌اند و در این کمپین تکرار نشده‌اند؛ آن‌ها به checkpoint خود تعلق دارند. این گزارش آن‌ها را نتیجهٔ اجرای جدید نمی‌شمارد.

## دامنهٔ پذیرش

GO فقط برای الگوهای اثبات‌شده روی **Microsoft Windows 10 Pro، build 19045** معتبر است:

- ریشه با `AU/0x4` غیر-inherited؛
- ریشه با `BU:(CI)/0x4`؛
- descendantهای با owner اداری و DACL محافظت‌شده؛
- Deny دقیقاً `0x2` و Allow شامل `0x2` (پوشه‌ها `0x2`، فایل `0x1200AB`)؛
- رفتار GenericWrite/GenericAll، inherited و inherit-only مطابق ۱۷ تست.

Windows Server، Windows 11 و سایر buildها جداگانه آزمایش نشده‌اند و پذیرش آن‌ها ادعا نمی‌شود. ACEهای inherited CreateDirectories در ancestor غیرریشه و GenericAll مؤثر برای هویت غیرمدیریتی عمداً پشتیبانی نمی‌شوند و رد می‌شوند. هر deployment روی نسخه یا ACL متفاوت باید evidence جدید بگیرد.

## یافته‌های قبلی حفظ‌شده

- recovery مبتنی بر `resources` امضاشده، checkpoint نسخهٔ `aq-usm-reconciliation/2` و پوشش کامل منابع prior؛
- completion فقط با attestation امضاشدهٔ مالک `aq-usm-completion/1` و رد جعل completion؛
- readback مهاجرت مقید به plan و artifactهای ثابت؛
- `usm/` و lifecycle core بدون تغییر؛
- محدودیت‌های قبلی: trust/ACL تولیدی UNPROVISIONED، Scheduler شبیه‌سازی‌شده، owner attestation امضای Arena نیست، rollback administrator خارج از مرز ACL، و rotation کلید نیازمند repair اداری.

## اقدامات باقی‌مانده برای استقرار کنترل‌شده

هیچ‌کدام از این مراحل در این مأموریت اجرا نشده‌اند.

1. **تصمیم و approval مالک:** مالک این گزارش و شواهد را از کانال مستقل تأیید کند؛ سپس approval نصب با schema `aq-usm-owner-approval/3` و `resources` دقیق برای `Install` امضا کند. attestation پژوهش مستقل باید از کانال واقعی و مطابق policy باشد. Arena هیچ امضا یا approval تولید نمی‌کند.
2. **provisioning اداری trust/policy/journal:** متولی مجاز، `trust-v1.json` و `reviewer-policy.json` امضاشده و `authorization-journal.jsonl` با header دقیق `{"schema":"aq-usm-journal/1"}\n` را در `C:\Program Files\Common Files\Aquorimera\USM` ایجاد کند. owner باید Administrators/SYSTEM/TrustedInstaller باشد؛ execution SID فقط ReadData/AppendData/ReadAttributes/ReadPermissions/Synchronize داشته باشد؛ WriteData، Delete، DeleteChild، WriteAttributes، WriteACL و TakeOwnership برای غیرادمین ممنوع و reparse ممنوع باشد. fingerprint کلید مالک جداگانه تأیید شود.
3. **اثبات ACL مؤثر تولید:** از توکن استاندارد، خواندن trust/policy و append journal موفق و write/delete/truncate/replace/change-ACL ناموفق باشد؛ نتیجه و SDDL ثبت شود. این مرحله جدا از VHD test است.
4. **نصب غیرفعال:** `install.ps1` را از candidate با `-ApprovalReceipt` امضاشده، `-CandidatePackage` با hash `92b06bb2...` و در صورت نیاز `-ReviewReport` اجرا کنید. نصب باید deployment و state را ایجاد کند، Task را **disabled** ثبت کند، latchها را بگذارد و هیچ برنامه‌ای را شروع نکند. activation، reboot و Start-ScheduledTask مجاز نیست.
5. **ثبت completion نصب:** readback محصول را مشاهده کنید؛ attestation مستقل `aq-usm-completion/1` بسازید و `complete-authorization.ps1` را با approval، `-Action Install` و `-CompletionAttestation` اجرا کنید تا completion durable شود. سپس وجود event کامل و `completed` را در journal تأیید کنید.
6. **پس از نصب:** وضعیت disabled Task، latchها، hashهای payload و journal را دوباره بررسی کنید. startup عادی فقط read-only است و approval جدید مصرف نمی‌کند.
7. **activation جداگانه:** فعال‌سازی `EnableForNextLogon` approval و تصمیم جداگانهٔ مالک می‌خواهد و در این مجوز نیست.

## محدودیت‌ها و آنچه تأیید نشد

- production trust، policy و journal هنوز provision نشده‌اند؛ ACL مؤثر production و positive administrative ACL روی مسیر واقعی C: تأیید نشده است.
- نصب، Registration/activation واقعی Task، reboot و اجرای Scheduler واقعی انجام نشده است.
- VHDها فعلاً روی R: و S: متصل و حفظ‌شده‌اند؛ حذف/detach انجام نشده و بخشی از evidence است.
- `SECURITY-RESULTS`/`SCHEDULER-RESULTS`/`MIGRATION-RESULTS` نتایج checkpoint قبلی‌اند و در این کمپین بازاجرا نشده‌اند.
- owner attestation گواهی مشاهدهٔ مستقل مالک است، نه امضای رمزنگاری‌شدهٔ Arena.
- Windows Server و سایر buildها آزمایش نشده‌اند.

**جمع‌بندی:** سه شکاف قبلی با شواهد واقعی Windows، VHD ACL، توکن استاندارد، verifier واقعی و bootstrap preflight بسته شده‌اند. GO برای استقرار کنترل‌شده در دامنهٔ اثبات‌شده صادر می‌شود، مشروط به provisioning و approvalهای باقی‌مانده. AQ-CORE-LOCK-001 ACTIVE است؛ هیچ نصب، activation، reboot، production trust یا تغییر Core انجام نشد.
