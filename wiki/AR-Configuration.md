<div dir="rtl">

# الإعدادات

**اللغات / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · **العربية** · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

تُقرأ الإعدادات من خيارات سطر الأوامر (CLI) ومتغيرات البيئة `ATTACK_ANALYZER_*`. يتم تحليل قيم CLI ومتغيرات البيئة باستخدام `clap`؛ بينما تُخزَّن الحالة الدائمة بشكل منفصل في `state.json`.

استخدم `.env.example` كقالب إعدادات خالٍ من الأسرار:

</div>

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

<div dir="rtl">

لا تقم بإيداع الملف بعد تعبئته بالقيم.

## الإعدادات الأساسية

| الإعداد | الغرض |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone` أو `server` أو `agent` |
| `ATTACK_ANALYZER_HTTP` | عنوان الاستماع لـ REST وSSE والواجهة والمنافذ الفخية |
| `ATTACK_ANALYZER_STATE` | مسار ملف الحالة الذري |
| `ATTACK_ANALYZER_TOKEN` | رمز Bearer الإداري |
| `ATTACK_ANALYZER_AGENT_TOKEN` | رمز Bearer لوكيل العنقود |
| `ATTACK_ANALYZER_SERVER_URL` | عنوان الخادم المركزي لوضع الوكيل |
| `ATTACK_ANALYZER_AGENT_ID` | هوية فريدة للعقدة الطرفية |
| `ATTACK_ANALYZER_REGION` | تسمية اختيارية لمنطقة العقدة |

## المستشعر وجدار الحماية

| الإعداد | الغرض |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | تفعيل الالتقاط السلبي عبر `AF_PACKET` |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | حظر اكتشافات الماسحات المؤكدة لمدة 24 ساعة |
| `ATTACK_ANALYZER_IFACE` | اسم واجهة الشبكة؛ القيمة الفارغة أو `all` تعني جميع الواجهات |
| `ATTACK_ANALYZER_FIREWALL` | مزامنة مجموعات الحظر مع nftables أو iptables |
| `ATTACK_ANALYZER_FW_TABLE` | اسم جدول nftables |
| `ATTACK_ANALYZER_FW_CHAIN` | اسم سلسلة iptables الاحتياطية |
| `ATTACK_ANALYZER_UDP` | عنوان مستشعر فحوصات UDP المستقل الاختياري |

## حماية الشبكة

يقبل `ATTACK_ANALYZER_WHITELIST` عناوين IP ونطاقات CIDR مفصولة بفواصل. تتم حماية نطاقات loopback والنطاقات الخاصة دائماً. يحدد `ATTACK_ANALYZER_TRUSTED_IPS` البنية التحتية التي يجب معاملتها كموثوقة عند استيعاب الأحداث وتطبيق قواعد العناوين المُعاد توجيهها.

لا تضف أبداً نطاق CIDR يتداخل مع نطاق محمي أو مع عنوان وكيل مسجل في العنقود. تُرفض قرارات حظر CIDR التي تتداخل مع القائمة البيضاء.

## حزم التوقيعات

| الإعداد | الغرض |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | ذاكرة التخزين المؤقت للمصادر المنزّلة وETag |
| `ATTACK_ANALYZER_BUNDLE_DIR` | مخزن الحزمة النشطة وحزم التراجع |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | المفتاح الخاص Ed25519 يُستخدم على الخادم فقط |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | المفتاح العام Ed25519 يُستخدم للتحقق من الحزم |
| `ATTACK_ANALYZER_CANARY_AGENTS` | معرفات الوكلاء المفصولة بفواصل للترقية المرحلية |

أنشئ المفاتيح مرة واحدة، واحتفظ بالمفتاح الخاص خارج Git، ووزّع المفتاح العام فقط على الوكلاء.

## Telegram

تضبط المتغيرات `ATTACK_ANALYZER_TG_TOKEN` و`ATTACK_ANALYZER_TG_CHAT` و`ATTACK_ANALYZER_TG_API_BASE` التسليم المباشر عبر Bot API. يمكن لوكيل العنقود ترحيل الإشعارات عبر الخادم المركزي أو عبر عقدة أخرى يمكن الوصول إليها.

## ملف الحالة

يُكتب الملف `state.json` بشكل ذري بصلاحيات `0600`. يحتوي على الإعدادات وسجلات الحظر وعناوين IP الموثوقة وإعدادات Telegram وحالة التوقيعات والتعلم. يجب عدم تقديمه عبر الويب أو نسخه إلى مستودع الشفرة المصدرية أبداً.

</div>
