<div dir="rtl">

# قاعدة بيانات التوقيعات

**اللغات / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · **العربية** · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

تجمع قاعدة بيانات التوقيعات المجمّعة بين قواعد منتقاة، ومصادر تهديدات مستوردة، ومعلومات تهديدات إضافية. يستخدم المحرك مطابقة الأنماط المتعددة بتقنية SIMD كمرحلة أولى سريعة، والتحقق بالتعابير النمطية الخطية للمصادقة النهائية.

## مصادر التغذية (Feeds)

يدعم المشروع:

- CISA KEV
- قوالب ProjectDiscovery Nuclei
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- قواعد مدمجة منتقاة

يُبلَّغ عن العدد النشط وإصدار الحزمة عبر `/api/v1/sigdb/stats` و`/api/v1/sigdb/bundle`.

## دورة حياة الحزمة

1. جلب المصادر وإعادة بناء `bundle.json`.
2. تشغيل بوابة السلامة ضد الإنذارات الكاذبة (FP Safety Gate).
3. توقيع الحزمة باستخدام Ed25519.
4. ضغطها باستخدام zstd.
5. نشر بيان (manifest).
6. اختيارياً تنفيذ نشر canary لمعرفات وكلاء محددة.
7. ترقيتها عبر العنقود بأكمله أو التراجع إلى الحزمة السابقة.

لا تنشر أو توزّع المفتاح الخاص للتوقيع على الوكلاء أبداً. يحتاج الوكلاء إلى `ATTACK_ANALYZER_BUNDLE_PUBKEY` فقط.

## التجاوزات المحلية (Local overrides)

يمكن لملف `overrides.json` تغيير سلوك القاعدة دون تعديل الحزمة المصدرية. استخدم وضع التدقيق (audit) للتحقيق، أو وضع التعطيل (disable) لإنذار كاذب محدد تم التحقق منه.

## اختبار القواعد

استخدم `POST /api/v1/sigdb/test` مع طلب خام لمعرفة القاعدة التي تطابقت وزمن الاستجابة المقاس.

استخدم `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` للبحث في القواعد المجمّعة.

## بوابة السلامة

يتم حظر النشر إذا تجاوز الانخفاض في القواعد النشطة العتبة المضبوطة. استخدم `--force-bundle` فقط بعد التحقق من أن مجموعة القواعد المحذوفة مقصودة.

للتفاصيل التصميمية وبيانات قياس الأداء، اقرأ [بنية الأداء](../specs/002-exploit-signature-db/performance-architecture.md).

</div>
