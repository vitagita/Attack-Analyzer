<div dir="rtl">

# إشعارات Telegram

**اللغات / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · **العربية** · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

يدعم تسليم Telegram الاستدعاءات المباشرة لـ Bot API، والترحيل عبر العنقود، والسياسات المخصصة حسب المسار، والملخصات الساعية.

## الإعداد المباشر

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

اضبط:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

العنوان الأساسي الافتراضي لـ API هو `https://api.telegram.org`. يُخفى الرمز في السجلات.

## سياسات التسليم

تُضبط السياسات لكل فئة:

- `immediate`: الإرسال فوراً
- `digest`: التجميع حتى عملية التفريغ (flush) التالية
- `off`: الكتم
- `inherit`: اتباع السلوك الافتراضي للفئة

يُعد التسليم على شكل ملخص مفيداً للماسحات المتكررة وأحداث `dropped_by_nft`.

## الترحيل عبر العنقود

يمكن للوكيل ترحيل طلب Telegram إلى الخادم المركزي أو إلى عقدة أخرى يمكن الوصول إليها عبر `POST /api/v1/cluster/telegram/relay`. يجنّب ذلك الحاجة إلى منح كل عقدة طرفية وصولاً مباشراً إلى Telegram أو إلى الشبكة الخارجية.

## تنبيهات مخطط PPS

عندما تتجاوز عقدة عتبة `ATTACK_ANALYZER_UNDER_ATTACK_PPS`، يرسم الخادم المركزي مخطط PNG مفهرساً بحجم 640×260 في الذاكرة (دون مكتبات خارجية) ويرسله عبر `sendPhoto` مع تعليق موجز (قيمة PPS الحالية والذروة، عدد الحزم، الأحداث، عمليات الحظر، أبرز `port/proto`، وأبرز عناوين IP). تمنع فترة تهدئة مدتها 300 ثانية لكل عقدة تكرار التنبيهات المزعج.

إذا فشل الوصول المباشر إلى Telegram على الخادم، يُرمَّز ملف PNG بصيغة base64 ويُرحَّل عبر `POST /api/v1/cluster/telegram/relay` (`photo_b64` و`caption`) من خلال وكيل خارجي متصل.

## العمليات اليدوية

- اختبار التسليم: `POST /api/v1/telegram/test`
- إرسال مخطط PPS الحالي لعقدة: `POST /api/v1/cluster/agents/{id}/send-chart`
- تفريغ الملخص: `POST /api/v1/telegram/digest/flush`

تعرض واجهة المستخدم السياسة الحالية وحاويات الملخص المعلقة وزراً لإرسال المخطط في كل بطاقة وكيل.

</div>
