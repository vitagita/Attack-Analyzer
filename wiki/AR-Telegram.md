<div dir="rtl">

# إشعارات Telegram

**اللغات / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · **العربية** · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

يدعم تسليم Telegram الاستدعاءات المباشرة لـ Bot API، والترحيل عبر العنقود، والسياسات المخصصة حسب المسار، والملخصات الساعية.

## الإعداد المباشر

اضبط:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

العنوان الأساسي الافتراضي لـ API هو `https://api.telegram.org`. يتم إخفاء الرمز في السجلات.

## سياسات التسليم

تُضبط السياسات لكل فئة:

- `immediate`: الإرسال فوراً
- `digest`: التجميع حتى عملية التفريغ (flush) التالية
- `off`: الكتم
- `inherit`: اتباع السلوك الافتراضي للفئة

يُعد التسليم على شكل ملخص مفيداً للماسحات المتكررة وأحداث `dropped_by_nft`.

## الترحيل عبر العنقود

يمكن للوكيل ترحيل طلب Telegram إلى الخادم المركزي أو إلى عقدة أخرى يمكن الوصول إليها عبر `POST /api/v1/cluster/telegram/relay`. يجنّب ذلك الحاجة إلى منح كل عقدة طرفية وصولاً مباشراً إلى Telegram أو إلى الشبكة الخارجية.

## العمليات اليدوية

- اختبار التسليم: `POST /api/v1/telegram/test`
- تفريغ الملخص: `POST /api/v1/telegram/digest/flush`

تعرض واجهة المستخدم السياسة الحالية وحاويات الملخص المعلقة.

</div>
