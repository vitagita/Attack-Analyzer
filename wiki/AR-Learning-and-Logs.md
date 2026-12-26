<div dir="rtl">

# التعلم والسجلات

**اللغات / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · **العربية** · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

يقلل النظام الفرعي للتعلم من الإنذارات الكاذبة ويعاير سلوك الكاشف مقابل حركة المرور المعروفة.

## وضع التعلم

يمكن تفعيل وضع التعلم لمدة تتراوح بين 1 و720 ساعة:

</div>

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

<div dir="rtl">

الأحداث المسجلة أثناء وضع التعلم تكون للتدقيق فقط (audit-only) ولا تُحتسب كمخالفات أو تطلق حظراً تلقائياً.

## التقييم بنقرة واحدة

- **ليس هجوماً**: يفك الحظر عن الهدف، ويضيفه إلى مسارات السماح/المجموعة النظيفة عند الاقتضاء، ويعطّل القاعدة المعنية أو يضعها في وضع التدقيق.
- **تأكيد الهجوم**: يحظر الهدف، ويرسل فرقاً (delta) إلى العنقود، ويصعّد القاعدة المعنية.

## مسارات السماح (Allow paths)

يحتوي `allow_paths.json` على مسارات الطلبات التي تم التحقق منها. تظل الأشكال التحايلية خاضعة للفحص قبل تطبيق استثناء السماح، بما في ذلك اجتياز المسارات (traversal) والترميز والمحارف الوصفية للصدفة ومحارف التحكم.

## المجموعة النظيفة (Clean corpus)

يوفر `clean_corpus.json` طلبات معروفة بصحتها لبوابة السلامة ضد الإنذارات الكاذبة (FP Safety Gate). كما يُستخدم لتجنب إعادة إدخال إنذار كاذب أثناء إعادة بناء الحزمة.

## مراقبو السجلات

يمكن لمراقب الذيل (tail watcher) المبني بلغة Pure Rust متابعة:

- Nginx وAngie
- سجلات مصادقة SSH وSFTP
- سجلات FreePBX وFreeSWITCH وVoIP
- أنماط regex-automata الخطية المخصصة

يتابع استبدال الملفات بواسطة logrotate وتغيرات inode دون الحاجة إلى Python أو أغلفة tail في الصدفة.

## المعايرة

استخدم معايرة السجلات للقراءة فقط قبل تغيير سلوك الإنتاج:

</div>

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

<div dir="rtl">

تبلّغ المعايرة عن التطابقات دون إنشاء عمليات حظر أو تغيير الحالة.

</div>
