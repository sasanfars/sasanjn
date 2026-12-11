# تحلیل کانال — کدام پیام روی کدام pipe سفر می‌کند

این سند جای نسخهٔ R3 را می‌گیرد و **هیچ دستوری برای اجرای RNDIS روی COM ندارد**.
نسخهٔ R3 در چند نقطه دستور `--probe --port COM7` داشت و ادعا می‌کرد نتیجهٔ آن
حکم فریم‌ور می‌دهد. آن ادعا باطل شد.

## نگاشت پیام به کانال

| پیام RNDIS | کانال | pipe واقعی |
|---|---|---|
| `INITIALIZE_MSG/CMPLT` | CONTROL | EP0، class request `0x21/0x00` و `0xA1/0x01` |
| `QUERY_MSG/CMPLT`, `SET_MSG/CMPLT`, `RESET_MSG/CMPLT` | CONTROL | EP0 |
| `KEEPALIVE_MSG/CMPLT` | CONTROL | EP0 |
| `INDICATE_STATUS_MSG` | CONTROL | EP0 + اعلان روی interrupt IN `0x83` |
| `PACKET_MSG` | DATA | bulk OUT `0x02` / bulk IN `0x81` |

## نتیجهٔ عملی

`usbser.sys` فقط کانال DATA را در اختیار user-mode می‌گذارد. پس:
- یک COM port می‌تواند `PACKET_MSG` را جابه‌جا کند، **اگر کس دیگری قبلاً لینک را
  راه‌اندازی کرده باشد**؛
- یک COM port **نمی‌تواند** `INITIALIZE_MSG` بفرستد؛
- پس سکوت COM یک گزاره دربارهٔ **حامل** است، نه دربارهٔ **فریم‌ور**.

طبقه‌بندی در کد: `rndis.channels.verdict_class` با پنج مقدار
`TRANSPORT_UNSUPPORTED` / `TIMEOUT` / `INCONCLUSIVE` / `CONFIRMED_RNDIS` /
`PROTOCOL_INCOMPATIBLE`. فقط مورد آخر اجازهٔ نتیجه‌گیری منفی دربارهٔ فریم‌ور را
می‌دهد و آن هم تنها وقتی کانال کنترل واقعاً کار کرده باشد.

## مسیر درست

UsbDk v1.00-22 تنها مسیر یافت‌شده‌ای است که EP0 را بدون INF اختصاصی به
user-mode می‌دهد. جزئیات ABI و قاب‌بندی بافر کنترل در
`docs/API-ABI-MATRIX.md` آمده است. دستور قدیمی `--probe --port COM7`
در R5 وجود ندارد و `compat/transport.open_serial()` استثنا می‌اندازد.
