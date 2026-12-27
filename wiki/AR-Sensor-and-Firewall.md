<div dir="rtl">

# المستشعر وجدار الحماية

**اللغات / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · **العربية** · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## مستشعر AF_PACKET

يستخدم المستشعر السلبي على Linux الخيارين `SOCK_RAW` و`ETH_P_ALL`. ويمكنه تحليل إطارات Ethernet II وVLAN وL3 IPv4/IPv6 الخام.

فعّله عبر:

</div>

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

<div dir="rtl">

يتطلب صلاحيات root أو `CAP_NET_RAW`.

## الإشارات المكتشفة

- فحوصات TCP XMAS وNULL وSYN-FIN وعمليات المسح لعدد كبير من المنافذ
- فحوصات DPI النشطة
- فحوصات GREASE QUIC على UDP/443
- ماسحات SIP
- ماسحات HTTP عبر UDP
- توقيعات استغلال HTTP النصي
- البيانات الوصفية لإشارة TLS ClientHello وبصماتها

تُوسم الحزم المتكررة من عنوان IP محظور مسبقاً بـ `dropped_by_nft` ولا تمدد مدة TTL الحالية.

## nftables

يستخدم جدار الحماية مجموعات مسماة لعناوين IPv4/IPv6 المحظورة والمدرجة في القائمة البيضاء. تُجمّع التحديثات كل 50 ms وتُجمع العدادات كل خمس ثوانٍ.

ترتيب القواعد هو:

1. الاتصالات القائمة/المرتبطة (Established/related)
2. القائمة البيضاء
3. مجموعات IP/CIDR المحظورة مع `counter drop`

يتطلب صلاحيات root أو `CAP_NET_ADMIN`.

## التعامل مع تداخل CIDR

لا تستخدم المجموعات المحظورة `auto-merge` لتجنب أخطاء تداخل الفترات. قبل إضافة نطاق CIDR واسع، أزل أي إدخالات IP مفردة متداخلة معه.

## الرجوع إلى iptables

إذا كان nftables غير متاح، يمكن للمحلل إدارة سلاسل `ATTACK_ANALYZER` لـ IPv4 وIPv6. لهذا البديل قيود توافق في إصدارات iptables الأقدم.

## تتبّع ارتفاعات PPS (Smokescreen CMS)

يراقب هيكل Count-Min Sketch الثابت بحجم 128 KB ومتتبّع Space-Saving Top-K المكون من 16 خانة حركة المرور مقابل `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (الافتراضي `5000`). عند تجاوز العتبة، يسجّل الوكيل القيم `peak_at` و`total_wave_packets` و`heavy_hitters_seen` و`top_proto_ports` (مثل `443/udp` و`443/syn`) و`top_sources` و`smokescreen_events` و`wave_bans`.

ارتفاع PPS وحده لا يحظر العناوين — يُحظر فقط المرور المطابق للتوقيعات أو لقواعد الاستدلال في الطبقة L4. اضبط `ATTACK_ANALYZER_AUTO_AGG_24` (مثلاً `5`) لحظر نطاق IPv4 `/24` تلقائياً بعد ظهور ذلك العدد من المهاجمين الفريدين خلال 60 ثانية (تُرفض النطاقات المتداخلة مع القائمة البيضاء).

`AF_PACKET` و`nftables` متاحان على Linux فقط.

## مستشعرات UDP والخدمات الفخية

يمكن لمستمع UDP الاختياري توفير محاكاة QUIC أو DNS أو SIP. لا يُسمح بأن يتجاوز حجم الرد حجم الفحص أبداً، ويُقيَّد كل عنوان IP برد محاكاة واحد على الأكثر كل ثانيتين.

يمكن أيضاً ضبط منافذ TCP/UDP الفخية النشطة عبر `ATTACK_ANALYZER_DECOY_TCP` و`ATTACK_ANALYZER_DECOY_UDP`.

</div>
