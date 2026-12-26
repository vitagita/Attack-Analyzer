<div dir="rtl">

# التكامل مع FastNetMon

**اللغات / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · **العربية** · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

يقبل التكامل الخاص بمزودي الخدمة إشارات FastNetMon Community وAdvanced ويطبق عمليات حظر مملوكة للمشغّل أو معالجة من نوع الإشارة فقط.

راجع [دليل التكامل التفصيلي](../docs/fastnetmon-integration.md).

## الأوضاع

- `signal_only`: تسجيل الحادثة دون اتخاذ إجراء حظر محلي
- `sync_bans`: الحفاظ على حالة قائمة سوداء متزامنة
- `blackhole`: نشر إجراء blackhole لدى المزود الأعلى أو في FastNetMon Advanced
- `unban`: إزالة حظر مملوك لـ FastNetMon

## الإعدادات

اضبط:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- البادئات المحمية وسياسة كل وضع في إعدادات المحلل

## الملكية

يجب ألا يزيل هذا التكامل إلا الإدخالات الموسومة بملكية FastNetMon. يجب عدم الكتابة فوق عمليات الحظر المملوكة للمحلل بواسطة طلب إلغاء حظر من FastNetMon.

## تحديد المعدل والحماية من إعادة التشغيل

طبّق رمز webhook وحدود الطلبات وفحوصات البادئات المحمية. لا ترحّل إشارات مزود الخدمة إلى الوكلاء إلا عبر نقاط نهاية العنقود المصادَق عليها.

</div>
