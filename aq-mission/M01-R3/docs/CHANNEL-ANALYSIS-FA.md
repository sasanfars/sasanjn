# تحلیل کانال — آیا COM7 می‌تواند پروتکل RNDIS را حمل کند؟

این سند پاسخ مستقیم به نگرانی فنی مالک است و **یک خطای واقعی در نسخه‌ی قبلی R3** را تصحیح می‌کند.

## ۱. نگرانی مالک درست بود

مستند رسمی مایکروسافت (Control Channel Characteristics) صریح است:

| نقش | پیام | کانال USB |
|---|---|---|
| کنترل (host→device) | `SEND_ENCAPSULATED_COMMAND` | **EP0**، `bmRequestType=0x21`, `bRequest=0x00` |
| اعلان (device→host) | `RESPONSE_AVAILABLE` | **interrupt IN** روی interface ارتباطی |
| کنترل (device→host) | `GET_ENCAPSULATED_RESPONSE` | **EP0**، `bmRequestType=0xA1`, `bRequest=0x01` |
| داده | `REMOTE_NDIS_PACKET_MSG` | **bulk OUT 0x02 / bulk IN 0x81** |

یعنی **دست‌دادن (INITIALIZE) روی کانال کنترل است، نه روی bulk.**

نسخه‌ی قبلی R3 یک `--probe` داشت که `INITIALIZE_MSG` را روی COM port می‌فرستاد و اگر جواب نمی‌آمد، `NOT_RNDIS` می‌نوشت. **این یک خطای مقوله‌ای بود:** usbser.sys هیچ‌وقت EP0 یا endpoint interrupt را به user-mode نمی‌دهد. پس نتیجه‌ی آن آزمون درباره‌ی فریم‌ور هیچ چیزی نمی‌گفت.

**این خطا تصحیح شد.** حالا کد در `src/rndis/channels.py` صریحاً نگه می‌دارد که هر پیام روی کدام کانال حرکت می‌کند و `--probe` با COM port **هرگز** نمی‌تواند برچسب `PROTOCOL_INCOMPATIBLE` بدهد — یک آزمون خودکار این را تضمین می‌کند.

## ۲. ماتریس قابلیت حمل‌ونقل

| Transport | CONTROL (EP0) | DATA (bulk) | EVENT (irq) | می‌تواند حکم فریم‌ور بدهد؟ | نصب لازم | تغییر binding |
|---|---|---|---|---|---|---|
| **COM port (usbser.sys)** | ✗ | ✓ | ✗ | **خیر** | هیچ | نه |
| **UsbDk** | ✓ | ✓ | ✓ | **بله** | MSI + reboot | موقت |
| **WinUSB** | ✓ | ✓ | ✓ | بله | INF + کاتالوگ | بله |
| **libusbK** | ✓ | ✓ | ✓ | بله | INF + کاتالوگ | بله |
| **USBPcap/Npcap** | ✓ (فقط شنود) | ✓ | ✓ | فقط شاهد غیرفعال | درایور ضبط | نه |

نتیجه‌ی ریاضی: **فقط UsbDk** می‌تواند EP0 را به یک برنامه‌ی user-mode بدهد بدون نیاز به INF مخصوص دستگاه. WinUSB و libusbK هم می‌توانند، اما به همان دیوار امضای بسته B می‌خورند.

## ۳. طبقه‌بندی چهارگانه‌ای که مالک خواست

کد در `src/rndis/diag.py`. هر خروجی **دقیقاً یکی** از این پنج برچسب را می‌گیرد:

| برچسب | معنا | آیا ثابت می‌کند فریم‌ور RNDIS ندارد؟ |
|---|---|---|
| `TRANSPORT_UNSUPPORTED` | transport به کانال لازم دسترسی ندارد | **هرگز** |
| `TIMEOUT` | کانال در دسترس بود، پاسخی نیامد | خیر |
| `INCONCLUSIVE` | چیزی آمد اما قابل تفسیر نبود | خیر |
| `CONFIRMED_RNDIS` | `INITIALIZE_CMPLT` معتبر روی کانال کنترل | — (اثبات وجود) |
| `PROTOCOL_INCOMPATIBLE` | کانال کنترل کار کرد و پاسخ **قطعاً** RNDIS نبود | **بله — تنها حالت مجاز** |

قاعده‌ی سخت‌گیرانه‌ای که در کد اجرا می‌شود:

```python
@property
def proves_firmware_lacks_rndis(self) -> bool:
    """Only one outcome licenses this conclusion."""
    return self.status == "incompatible"
```

و آزمونی که تضمین می‌کند هیچ خروجی COM-port هرگز این پرچم را true نکند:

```
PASS  no COM-port outcome can ever prove the firmware lacks RNDIS
```

## ۴. گام‌های عملی (به‌ترتیب، هر کدام مستقل)

### گام ۱ — `--env` (بی‌ریسک، بدون نصب)
```powershell
python -m rndis --env --out evidence\env.json
```
می‌گوید کدام transport روی این ماشین موجود است. اگر UsbDk نبود، صریح می‌گوید و ادامه نمی‌دهد.

### گام ۲ — `--probe` روی COM (بی‌ریسک، اما **حکم نمی‌دهد**)
```powershell
python -m rndis --probe --port COM7 --out evidence\probe-COM7.json
```
نتیجه هرچه باشد، `proves_firmware_lacks_rndis` برابر `false` است. اگر `TRANSPORT_UNSUPPORTED` دیدید، **این طبیعی است** و درباره‌ی مودم چیزی نمی‌گوید.

### گام ۳ — `--probe --control` (تنها آزمون واقعی)
```powershell
python -m rndis --probe --control --out evidence\probe-control.json
```
- اگر UsbDk نصب نباشد: `TRANSPORT_UNSUPPORTED` با متن «UsbDkHelper.dll یافت نشد».
- اگر نصب باشد: `INITIALIZE_MSG` روی EP0 فرستاده می‌شود، اعلان interrupt خوانده می‌شود، و پاسخ با `GET_ENCAPSULATED_RESPONSE` گرفته می‌شود.
- برچسب `PROTOCOL_INCOMPATIBLE` **فقط** وقتی صادر می‌شود که کانال کنترل کار کرده و پاسخ، RNDIS نبوده باشد.

## ۵. آنچه هنوز اثبات نشده

> **تا گام ۳ اجرا نشود، پاسخ به «آیا فریم‌ور RNDIS را پیاده کرده؟» نامعلوم است.**

این جمله را عمداً در همه‌ی خروجی‌ها تکرار می‌کنیم. هیچ آزمونی در این بسته نمی‌تواند جای آن را بگیرد — نه simulator، نه lint، نه ۴۸ آزمون خودکار. آن‌ها **کیفیت پیاده‌سازی** را اثبات می‌کنند، نه **رفتار سخت‌افزار** را.

## ۶. منابع

- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/control-channel-characteristics
- https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/automatic-installation-of-winusb
- https://github.com/daynix/UsbDk (UsbDk README + Software Development Manual 1.3)
