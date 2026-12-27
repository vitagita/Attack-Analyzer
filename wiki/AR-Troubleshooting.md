<div dir="rtl">

# استكشاف الأخطاء وإصلاحها

**اللغات / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · **العربية** · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## فحص الجاهزية

</div>

```bash
curl http://127.0.0.1:9095/api/v1/health
```

<div dir="rtl">

استخدم `/api/v1/status` مع رمز Bearer الإداري للاطلاع على تفاصيل وقت التشغيل.

## إخفاقات المصادقة

- تحقق من `ATTACK_ANALYZER_TOKEN` لنقاط النهاية الإدارية
- تحقق من `ATTACK_ANALYZER_AGENT_TOKEN` لنقاط نهاية العنقود
- للوكلاء المُلغاة صلاحيتهم، افحص `/api/v1/cluster/agents`
- قد تستخدم طلبات EventSource في المتصفح `?token=`

## جدار الحماية لا يُسقط الحزم

تحقق من:

- أن العملية تمتلك صلاحيات root أو `CAP_NET_ADMIN`
- أن `ATTACK_ANALYZER_FIREWALL=true`
- توفر nftables أو iptables
- أن الهدف غير مدرج في القائمة البيضاء
- أن مدة TTL للحظر الحالي ليست دائمة أو أطول من الحظر المطلوب
- عدم وجود تداخل في الفترات لنطاق CIDR واسع

## مستشعر الحزم لا يرى حركة المرور

تحقق من:

- أن العملية تمتلك صلاحيات root أو `CAP_NET_RAW`
- أن `ATTACK_ANALYZER_SNIFF=true`
- صحة إعداد واجهة الشبكة
- وصول حركة المرور المعكوسة إلى العقدة
- أن المضيف ليس داخل حاوية بدون صلاحية المقابس الخام

## الوكيل غير متصل (Offline)

تحقق من:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- عدم تطابق رمز العنقود
- إمكانية الوصول إلى الخادم
- سجلات نبضات قلب الوكيل

## فشل التحقق من الحزمة

تحقق من:

- تطابق المفتاح العام مع المفتاح الخاص للتوقيع
- سلامة قيم SHA-256 وEd25519 الخاصة بالحزمة
- قابلية قراءة مجلد الحزمة
- وجود الحزمة السابقة لإمكانية التراجع

## شارة `DDoS` خاطئة على حركة مرور طبيعية

- اضبط `ATTACK_ANALYZER_IFACE` على واجهة الشبكة الخارجية (مثل `eth0` أو `ens160`) حتى لا تُحتسب حزم VPN الداخلية أو loopback.
- ارفع `ATTACK_ANALYZER_UNDER_ATTACK_PPS` فوق ذروة حركة المرور الطبيعية للعقدة.
- راجع تفصيل الموجة على بطاقة الوكيل: إذا أظهر `0` تهديدات و`0` عمليات حظر، فقد كان الارتفاع حركة مرور سليمة.

## إشعارات Telegram لا تُسلَّم

تحقق من:

- رمز البوت ومعرّف المحادثة
- `ATTACK_ANALYZER_TG_API_BASE`
- سياسة الفئة والفاصل الزمني للملخص
- إمكانية الوصول إلى مرحّل العنقود (بالنسبة لمخططات PNG، تأكد من أن وكلاء الترحيل يشغّلون بناءً يدعم `photo_b64`)

لا تلصق أبداً رمز بوت فعّال أو مفتاحاً خاصاً في تذكرة GitHub أو مقتطف سجل.

</div>
