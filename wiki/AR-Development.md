<div dir="rtl">

# التطوير

**اللغات / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · **العربية** · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## المتطلبات

- سلسلة أدوات Rust 2021
- اعتماديات Cargo المخزنة مؤقتاً للعمل دون اتصال على مضيف البناء
- Node.js فقط للتحقق من صحة JavaScript المدمجة
- صلاحيات Linux لاختبارات التكامل الخاصة بالحزم وجدار الحماية

## البناء والاختبار

</div>

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

<div dir="rtl">

استخدم خيار العمل دون اتصال (offline) لضمان عمليات بناء قابلة للتكرار في المستودع.

## التحقق من الواجهة المدمجة

</div>

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

<div dir="rtl">

## قياس الأداء

</div>

```bash
cargo run --release --example bench_sigdb
```

<div dir="rtl">

## مواقع الاختبارات

- `tests/` لتغطية اختبارات التكامل
- `examples/bench_sigdb.rs` لأداء التوقيعات
- اختبارات الوحدة على مستوى الوحدات للتحليل وسلوك الحالة

## قبل أي تغيير في الإنتاج

1. أضف اختباراً مركزاً للسلوك الذي تم تغييره.
2. شغّل جميع الأهداف.
3. ابنِ الملف التنفيذي للإصدار النهائي (release).
4. تحقق من صحة JavaScript المدمجة عند تغيير شيفرة الواجهة.
5. تحقق من ثوابت القائمة البيضاء والعنقود.
6. ابنِ حزمة التوقيعات وتحقق منها عند تغيير شيفرة المصادر.
7. استخدم بوابة FP Safety Gate ونشر canary لترقية الحزمة.

## حدود المساهمة

- Pure Rust فقط: لا بيئة تشغيل Python أو مستوردات أو نصوص بناء أو برامج تثبيت
- الحفاظ على ثوابت القائمة البيضاء ومكافحة التسميم
- إبقاء الأسرار خارج نظام التحكم بالإصدارات
- عدم تعديل أشجار العمل غير ذات الصلة أو البنية التحتية للمشغّل

</div>
