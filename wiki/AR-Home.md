<div dir="rtl">

# ويكي OBWG Attack Analyzer

**اللغات / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · **العربية** · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer هو محلل هجمات شبكية مستقل وعالي الأداء مكتوب بلغة Pure Rust. لا يعتمد على بيئة تشغيل Python، ويمكنه العمل كعقدة مستقلة، أو خادم مركزي، أو وكيل طرفي.

| الغلاف | البنية |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## خريطة التوثيق

- [التثبيت](AR-Installation) - تثبيت الملف التنفيذي وإعداد الخدمة
- [الإعدادات](AR-Configuration) - معاملات سطر الأوامر، متغيرات البيئة، الأسرار، وملفات الحالة
- [البنية المعمارية](AR-Architecture) - تدفق المعالجة وثوابت النظام
- [العنقود](AR-Cluster) - تشغيل الخادم والوكلاء ومزامنة الحظر
- [واجهة REST وSSE API](AR-REST-and-SSE-API) - نقاط النهاية والمصادقة
- [قاعدة بيانات التوقيعات](AR-Signature-Database) - المصادر، الحزم، نشر canary، واختبار التوقيعات
- [المستشعر وجدار الحماية](AR-Sensor-and-Firewall) - AF_PACKET، nftables، العدادات، والخدمات الفخية
- [التعلم والسجلات](AR-Learning-and-Logs) - تقييم الإنذارات الكاذبة ومعايرة السجلات
- [Telegram](AR-Telegram) - الإشعارات المباشرة، الترحيل، السياسات، وتسليم الملخصات
- [FastNetMon](AR-FastNetMon) - التكامل مع webhook لمزودي الخدمة
- [استكشاف الأخطاء وإصلاحها](AR-Troubleshooting) - التشخيص والاستعادة
- [التطوير](AR-Development) - البناء، الاختبار، قياس الأداء، وسير عمل المساهمة

## التوثيق المصدري

- [البنية المعمارية](../docs/architecture.md)
- [حزمة التقنيات](../docs/tech-stack.md)
- [البروتوكولات وAPI](../docs/protocols.md)
- [ملاحظات HTTPS لـ Nginx/Angie/Apache](../docs/agent-https-protection-notes.md)
- [توافق أنظمة التشغيل القديمة](../docs/legacy-os-compatibility-plan.md)
- [دليل FastNetMon](../docs/fastnetmon-integration.md)

## ملاحظات أمنية

لا تقم أبداً بإيداع `.env` أو `/etc/attack-analyzer*.env` أو `state.json` أو بيانات اعتماد Telegram أو المفاتيح الخاصة لتوقيع الحزم في مستودع Git. احتفظ برموز Bearer الإدارية ورموز العنقود منفصلة عن بعضها. تتم إضافة نطاقات loopback وRFC1918 المدمجة إلى القائمة البيضاء دائماً؛ وأضف شبكات المشغّل والمراقبة صراحةً عبر `ATTACK_ANALYZER_WHITELIST`.

</div>
