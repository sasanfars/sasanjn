# گزارش Arena — بستن نهایی USM V1 (R2)

**تصمیم: GO محدود برای تکمیل با اصلاح حداقلی. R1 به‌شکل کامل پذیرفته نمی‌شود.**

این GO فقط برای تکمیل همان مصرف فعال‌سازی `d29a520f-a03a-4122-b47f-ae4bacf7074f` روی candidate `92b06bb2…86e4` و Change-Set `a1b05a9c…64b0a` است. هیچ نصب مجدد، فعال‌سازی مجدد، تغییر Task، بازنشانی ژورنال یا تغییر M58/M59 مجاز نیست.

## بررسی R1

- ZIP بررسی‌شده SHA-256 `1c45d205f41eab41d11159b0db9111ea017b6f9b1775ba1d6dbcd8bf4a04419d` دارد و با مقدار مأموریت یکسان است. هر ۹ عضو داخلی با `MANIFEST.sha256` خود R1 تطبیق دارند.
- `RESULTS.json` دارای ۴۴ بررسی و ۴۴ PASS است؛ شمارش مستقل همین تعداد را تأیید می‌کند. این آزمون‌ها offline و روی fixture هستند، نه اجرای تولید.
- علت اصلی درست تشخیص داده شده است: پس از فعال‌سازی، Windows عنصر پیش‌فرض `<Enabled>true</Enabled>` را در XML صادر نمی‌کند. `completion-readback.ps1` اصلی فقط عناصر **موجود** را به false تغییر می‌دهد؛ بنابراین `Assert-RegisteredDefinition` مقدار پیش‌فرض true را می‌بیند و `Task must be disabled at creation` می‌دهد. شاهد: `before.xml` دارای false صریح و `after.xml` بدون عنصر است؛ پارسر واقعی برای omission مقدار True برمی‌گرداند.
- هش شواهد در خط ۲۴ **پیش از** هر تغییر مقایسه‌ای گرفته می‌شود؛ بنابراین اصلاح مقایسه، هش شواهد اصلی را تغییر نمی‌دهد. این نکتهٔ کلیدی است.
- استثنای مانیفست فاز B مستند و غیرمسدودکننده است: `REPORT-FA.md` واقعی `d86270e0…a376` و مقدار فهرست‌شده `76e3e669…6f07` است. فقط گزارش تغییر کرده؛ بایت‌های XML، receipt، readback و operation یکسان‌اند. هر دو نسخه باید حفظ شوند و «تطبیق کامل مانیفست B» ادعا نشود.
- اصلاح R1 از نظر عملکردی درست است، اما **بیش از حد سخت‌گیرانه** است: هش ثابت `0f2d…8269` از OuterXml فاز B و آزمون‌های drift اضافی، یک لایهٔ XML جدید و شکننده می‌سازند. طبق دستور مالک، این‌ها لازم نیستند و رد می‌شوند. همچنین اصلاح R1 فقط برای `EnableForNextLogon` است و باگ مشابه را برای `Install`/`Disable` باقی می‌گذارد.

## اصلاح حداقلی پذیرفته‌شده

فقط این تغییر در `completion-readback.ps1` پذیرفته می‌شود: اگر `Settings/Enabled` وجود نداشت، یک عنصر false **فقط در نسخهٔ مقایسه‌ای در حافظه** اضافه شود؛ `$xml` شواهد قبل از آن گرفته شده است. این تغییر برای همهٔ actionهای غیر از Uninstall اعمال می‌شود.

```powershell
foreach($doc in @($expected,$actual)){
    $settings=@($doc.GetElementsByTagName('Settings'))
    $enabled=@($doc.GetElementsByTagName('Enabled')|Where-Object{$_.ParentNode.LocalName -ceq 'Settings'})
    if($settings.Count -eq 1 -and $enabled.Count -eq 0){
        $leaf=$doc.CreateElement('Enabled',$settings[0].NamespaceURI)
        $leaf.InnerText='false'
        $null=$settings[0].AppendChild($leaf)
    }
    foreach($n in $enabled){$n.InnerText='false'}
}
```

diff کامل: `AQ-USM-V1-FINAL-CLOSURE-R2-MINIMAL.diff` با SHA-256 `f6c568453699c8b3442c98268588ad2bc49cd8852c3fb56458609820a47eeeb7`.

این patch **نباید** روی فایل نصب‌شده اعمال شود؛ چون هش payload و binding بسته را می‌شکند. برای همین مصرف، از یک helper یک‌بارمصرف خارج از بسته استفاده شود که فایل‌های نصب‌شده را دست‌نخورده نگه می‌دارد.

## کوتاه‌ترین مسیر معتبر

**یک مسیر، هم قبل و هم بعد از انقضای approval.** مهلت approval اصلی `2026-12-14T15:06:35.0961326Z` است؛ اکنون هنوز معتبر است، اما مسیر زیر به expiry وابسته نیست، چون completion منابع عملیاتی را تغییر نمی‌دهد و فقط یک append مجاز به ژورنال است؛ مصرف تاریخی را در زمان `consumed_at` اعتبارسنجی می‌کند.

1. **Dry-run helper:** با توکن استاندارد مالک، helper فایل‌های نصب‌شده را بررسی می‌کند: ۴۹ payload، task path/name، `Enabled=true`، `State=Ready`، `Instances=0`، هر دو latch غایب، و `task.xml` اصلی. سپس با XML واقعی Task و **بدون** تغییر آن، `evidence_sha256` را محاسبه و چاپ می‌کند. این مرحله هیچ نوشتنی در ژورنال ندارد.
2. **یک امضای مالک:** مالک خارج از فرایند، envelope `aq-usm-completion/1` را با `evidence_sha256` مرحلهٔ ۱ امضا می‌کند. فیلدها دقیقاً:
   - `authorization_id=d29a520f-a03a-4122-b47f-ae4bacf7074f`
   - `receipt_sha256=799028fb17af10f2e725e12ffff12006d40d81382e1be8e5e1b5f94f42c32506`
   - `consumed_sha256=5b61a2849466353e277e2bafa39b8a3fb16da51371c6976975f29ca3afd60e83`
   - `resources_sha256=7920dc8e2cb1d61a3069e564732faf70bd0d677b5c4931c8cd0e836f98a3053d`
   - `action=EnableForNextLogon`, `package_sha256=92b06bb2…86e4`, `change_set_sha256=a1b05a9c…64b0a`, `plan_sha256=""`
   - `execution_sid=S-1-5-21-4081384663-799713442-2120913903-1001`
   - `evidence_sha256=<E>`, `verified_readback=true`, `verified_by=<owner_sid>`, `not_before` و `expires_at` تازه.
   هیچ فیلد اضافه‌ای به قالب تزریق نشود.
3. **ثبت completion:** helper با همان اصلاح حداقلی، evidence را دوباره محاسبه می‌کند، برابری آن با گواهی را می‌سنجد، مصرف اصلی را با امضای مالک و رکورد ژورنال در `consumed_at` کنترل می‌کند و فقط تابع رسمی `Complete-USMAuthorization` را با `Flush(true)` اجرا می‌کند. این کار **یک** رویداد `completed` اضافه می‌کند؛ `Use-USMAuthorization` فراخوانی نمی‌شود و مصرف دوباره رخ نمی‌دهد.
4. **Readback نهایی:** باید ۲ مصرف، ۲ تکمیل، ۰ باز، دقیقاً یک رویداد جدید، بایت‌های قبلی بدون تغییر، Task همچنان `Enabled=true`/`Ready`/`0 instances` و منابع بدون تغییر باشند.
5. **راه‌اندازی واقعی:** مالک جداگانه و صریح اجازهٔ **یک reboot** را بدهد. پس از reboot، فقط یک بار ورود/Logon و بررسی شروع USM انجام شود. اگر USM شروع شد، شواهد startup و وضعیت Task ثبت و مأموریت بسته شود. در غیر این صورت توقف و گزارش، بدون فعال‌سازی مجدد.

**هیچ approval جدیدی لازم نیست.** approval اصلیِ مصرف‌شده برای عملیات تاریخی معتبر بوده و completion فقط نیمهٔ دوم همان مصرف است. فقط یک گواهی تکمیل و یک اجازهٔ reboot لازم است؛ این حداقل مداخلهٔ مالک است.

## آنچه انجام نشد

- هیچ اجرای Windows، تغییر Task، نوشتن ژورنال، completion، reboot یا startup واقعی در این بررسی انجام نشد.
- ۴۴/۴۴ فقط بازشماری و بازبینی offline است؛ اجرای مجدد suite یا آزمون regression انجام نشد.
- production trust/ACL، scheduler واقعی و startup پس از reboot همچنان میزبان‌محور و خارج از این بررسی‌اند.
- F-01 LIVE، PILOT و Integrated Core LIVE تا تأیید startup واقعی همچنان NO-GO می‌مانند؛ AQ-CORE-LOCK-001 ACTIVE است.

**جمع‌بندی:** R1 علت را درست پیدا کرده و ۴۴/۴۴ آن منسجم است، اما اصلاح کامل آن بیش از نیاز است. مسیر کوتاه‌تر و کم‌ریسک‌تر، همان normalizer حداقلی در یک helper یک‌بارمصرف، یک گواهی completion مالک و سپس یک reboot مجاز است.
