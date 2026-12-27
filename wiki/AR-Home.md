<div dir="rtl">

# ويكي OBWG Attack Analyzer

**اللغات / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · **العربية** · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer خدمة مكتوبة بلغة Rust لاكتشاف ماسحات الشبكة واستغلالات الويب الشائعة ومحاولات القوة الغاشمة، ثم حظر العناوين المسيئة عبر `nftables` (مع الرجوع إلى `iptables` كبديل). تُبنى في ملف تنفيذي واحد دون اعتماد على Python، وتعمل بشكل مستقل أو كخادم مركزي أو كوكيل طرفي.

| الغلاف | البنية |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## خريطة التوثيق

- [التثبيت](AR-Installation) — إعداد الملف التنفيذي وأوضاع الخدمة
- [الإعدادات](AR-Configuration) — معاملات سطر الأوامر، متغيرات البيئة، الأسرار، و`state.json`
- [البنية المعمارية](AR-Architecture) — تدفق الحزم، الوحدات، والثوابت
- [العنقود](AR-Cluster) — مزامنة الخادم والوكلاء، قياسات الموجات، ومخططات PPS
- [واجهة REST وSSE API](AR-REST-and-SSE-API) — نقاط النهاية والمصادقة
- [قاعدة بيانات التوقيعات](AR-Signature-Database) — المصادر، الحزم الموقّعة، الاستثناءات، والاختبار
- [المستشعر وجدار الحماية](AR-Sensor-and-Firewall) — `AF_PACKET`، و`nftables`، وارتفاعات PPS، والخدمات الفخية
- [التعلم والسجلات](AR-Learning-and-Logs) — ملاحظات الإنذارات الكاذبة ومعايرة السجلات
- [Telegram](AR-Telegram) — Bot API، الترحيل، الملخصات، وتنبيهات مخطط PNG لـ PPS
- [FastNetMon](AR-FastNetMon) — تكامل webhook لسرعات 100–400 Gbps
- [استكشاف الأخطاء وإصلاحها](AR-Troubleshooting) — الفحوصات والحلول الشائعة
- [التطوير](AR-Development) — أوامر البناء والاختبار وقياس الأداء

## النطاق والقيود

- لا يوقف إشباع الرابط الحجمي (volumetric) بمفرده؛ اقرنه مع FastNetMon (BGP RTBH/FlowSpec) أو خدمة تنقية لدى مزود الخدمة.
- ارتفاع PPS وحده لا يحظر العناوين — يُحظر فقط المرور المطابق للتوقيعات أو لقواعد الاستدلال في الطبقة L4.
- `AF_PACKET` و`nftables` متاحان على Linux فقط.

## ملاحظات أمنية

لا تقم أبداً بإيداع `.env` أو `/etc/attack-analyzer*.env` أو `state.json` أو رموز Telegram أو المفاتيح الخاصة لتوقيع الحزم في Git. احتفظ برموز Bearer الإدارية ورموز الوكلاء منفصلة. نطاقات loopback وRFC1918 مدرجة في القائمة البيضاء دائماً؛ أضف الشبكات العامة للمشغّل صراحةً عبر `ATTACK_ANALYZER_WHITELIST`.

</div>
