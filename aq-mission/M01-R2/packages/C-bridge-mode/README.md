# بستهٔ C — راه‌حل بدون درایور: حالت Bridge + PPPoE ویندوز

**این تنها مسیری است که در این ماموریت توصیه می‌شود.** بدون درایور، بدون تغییر امنیت،
بدون هزینه، و پایدارترین رفتار روی ویندوز ۱۰.

## منطق

TD-8817 یک مودم ADSL2+ با یک پورت LAN است. اگر در حالت **Bridge (RFC 1483 Bridged)** باشد،
اینترنت را روی کابل شبکه به کارت شبکهٔ عادی ویندوز پاس می‌دهد و **اتصال PPPoE را خود ویندوز
می‌سازد**. در این حالت پورت USB اصلاً استفاده نمی‌شود، پس هیچ‌کدام از مشکلات INF/CAT/امضا
موضوعیت ندارند.

## مراحل

1. کابل شبکه از پورت **LAN** مودم به کارت شبکهٔ ویندوز.
2. مرورگر → `http://192.168.1.1` (یا آدرس مودم) → ورود با admin/admin یا admin/tplink
   (روی برچسب زیر مودم نوشته شده).
3. `Advanced Setup → WAN` (یا `Interface Setup → Internet`):
   - Encapsulation: **PPPoE** (نه PPPoA)
   - حالت اتصال: **Bridge** (اگر گزینهٔ PPPoE+bridged وجود دارد، همان)
   - VPI/VCI: مقدار ISP شما (در ایران رایج: `0/35`؛ در بعضی موارد `8/35`). از ISP بپرسید.
4. Save/Reboot.
5. در ویندوز ۱۰: `Settings → Network & Internet → Dial-up → Set up a new connection
   → Connect to the Internet → Broadband (PPPoE)`
   - نام کاربری و رمز ADSL را وارد کنید (از ISP).
6. `ncpa.cpl` → آداپتور PPPoE → Connect.

## بررسی

```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status, LinkSpeed -AutoSize
Get-NetConnectionProfile
ipconfig /all
Test-NetConnection 1.1.1.1 -Port 443
```

## چرا بهتر از مسیر USB است

| معیار | USB/RNDIS | Bridge + PPPoE |
|---|---|---|
| نیاز به درایور امضاشده | دارد (ندارد ⇒ بسته است) | ندارد |
| تغییر سیاست امنیتی | لازم می‌شود (ممنوع) | صفر |
| پایداری روی ویندوز ۱۰ | نامعلوم، آزمون‌نشده | استاندارد و رایج |
| سرعت | ۱۲ Mbps (USB 1.1 کافی) | ۱۰۰ Mbps LAN |
| ریسک BSOD از درایور Vista | دارد | صفر |

## نکته

اگر ISP شما PVC خاصی دارد یا خط `Annex A` نیست، قبل از تغییر تنظیمات، مقادیر فعلی
`Interface Setup` را عکس بگیرید تا بتوانید برگردید.
