# sasanjn
## win10-driver-rebuild

ابزاری برای بازسازی بسته‌های درایور قدیمی ویندوز (XP/Vista/7) به‌صورت قابل نصب روی
ویندوز ۱۰/۱۱ — بازنویسی INF (دکوریشن‌های `NTamd64.10.0`، حذف CoInstaller و کاتالوگ
منقضی، به‌روزرسانی `DriverVer`)، تولید پوشه‌های `x64`/`x86`، اسکریپت نصب و اسکریپت
self-sign.

```bash
python3 tools/win10_driver_rebuild.py TD-8817_V7_USB_Driver.zip -o build
python3 tests/test_win10_rebuild.py     # 17 tests
```

- راهنمای کامل (فارسی): [`docs/td-8817-win10.md`](docs/td-8817-win10.md)
- تست‌شده با یک INF نمونهٔ هم‌ساختار TD-8817 در `tests/fixtures/`.
