<div dir="rtl">

# التثبيت

**اللغات / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · **العربية** · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## المتطلبات

- Linux أو نظام تشغيل شبيه بـ Unix مدعوم
- ما لا يقل عن 128 MiB من الذاكرة (RAM) لعملية تستخدم حزمة التوقيعات
- `nftables` أو `iptables` للتكامل مع جدار الحماية
- صلاحيات Root أو `CAP_NET_ADMIN` لتعديلات جدار الحماية
- صلاحيات Root أو `CAP_NET_RAW` لاستخدام `AF_PACKET`
- رمز وكيل عنقود منفصل لعمليات النشر متعددة العقد

## التوزيع دون اتصال

يجب أن يحتوي أرشيف الإصدار في المستودع على الملف التنفيذي `attack-analyzer` وحزمة التوقيعات ووحدات systemd وتعليمات التثبيت. انسخه إلى المضيف الهدف وتحقق من `SHA256SUMS` قبل التثبيت.

</div>

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

<div dir="rtl">

## الوضع المستقل (Standalone)

</div>

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

<div dir="rtl">

الخيار `--no-auth` مخصص للتطوير المحلي فقط.

## الخادم المركزي

</div>

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

<div dir="rtl">

لا تفعّل `nftables` على الخادم المركزي إلا إذا كان يعمل عمداً كجدار حماية طرفي. تستخدم خوادم الإنتاج عادةً `--firewall=false`.

## الوكيل الطرفي

</div>

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

<div dir="rtl">

اضبط `ATTACK_ANALYZER_IFACE` على واجهة الشبكة الخارجية حتى لا تضخّم حركة VPN الداخلية أو loopback قراءات PPS.

## مرآة HTTPS

ضع إعداد مرآة Nginx أو Angie بحيث تُنسخ طلبات `:443` إلى `POST /api/v1/inspect`. أبقِها بنمط fail-open بحيث تعيد دائماً `204 No Content` حتى عند توقف المحلل. راجع [توثيق البروتوكولات](../docs/protocols.md).

## systemd

توجد وحدات المثال في [`deploy/systemd`](../deploy/systemd/). يجب أن تشغّل خدمة التحديث والمؤقت تحديث المصادر ونشر الحزم وفق الجدول الزمني المحدد بتوقيت UTC.

</div>
