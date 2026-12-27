<div dir="rtl">

# واجهة REST وSSE API

**اللغات / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · **العربية** · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

تستخدم الواجهة صيغة JSON وتُقدَّم بواسطة نفس عملية Axum التي تخدم واجهة الويب.

## المصادقة

- تتطلب نقاط النهاية الإدارية `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- تتطلب نقاط نهاية العنقود `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- النقطة `/api/v1/health` عامة
- المساران `/` و`/index.html` يقدّمان الواجهة المدمجة بشكل عام
- تقبل النقطة `GET /api/v1/stream` أيضاً `?token=<token>` لعميل EventSource

## نقاط النهاية الأساسية

| نقطة النهاية | الغرض |
|---|---|
| `GET /api/v1/health` | فحص الجاهزية (Liveness) |
| `GET /api/v1/status` | ملخص وقت التشغيل |
| `GET /api/v1/honeypot` | لقطة الحالة |
| `PUT /api/v1/honeypot/config` | إعدادات وقت التشغيل |
| `POST /api/v1/honeypot/block` | حظر عنوان IP أو نطاق CIDR واحد |
| `POST /api/v1/honeypot/block-batch` | حظر عدة أهداف |
| `DELETE /api/v1/honeypot/unblock/{target}` | إزالة حظر |
| `POST /api/v1/inspect` | فحص مرآة Nginx/Angie |
| `GET /api/v1/stream` | تدفق أحداث SSE |

## واجهة التوقيعات

- `GET /api/v1/sigdb/stats`
- `GET /api/v1/sigdb/rules`
- `POST /api/v1/sigdb/test`
- `GET /api/v1/sigdb/bundle`
- `GET/PUT /api/v1/sigdb/feeds`
- `GET/PUT /api/v1/sigdb/overrides`
- `POST /api/v1/sigdb/reload`
- `POST /api/v1/sigdb/rollback`
- `POST /api/v1/sigdb/promote`
- `POST /api/v1/sigdb/update`

## واجهة التعلم

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## واجهة العنقود

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (تقبل اختيارياً `photo_b64` و`caption`)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## واجهة المستشعر وFastNetMon

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## سلوك مرآة Nginx

يقبل فحص المرآة ما لا يزيد عن 64 KiB، وتجيب نقطة النهاية دائماً بـ `204 No Content` بعد المعالجة بنمط fail-open. يجب ألا يضيف فحص الطلب تأخيراً أو يحجب استجابة الخادم الأصلي.

للاطلاع على العقد الدقيق وأمثلة الطلبات وصيغة JSON للعنقود وصيغ ملفات البيانات، راجع [docs/protocols.md](../docs/protocols.md).

</div>
