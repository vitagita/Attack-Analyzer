<div dir="rtl">

# تشغيل العنقود

**اللغات / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · **العربية** · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

يتكون العنقود من خادم مركزي واحد ووكيل طرفي واحد أو أكثر يعمل بنمط local-first.

</div>

```mermaid
flowchart LR
  Agent1[edge-01] -->|heartbeat and reports| Server[central server]
  Agent2[edge-02] -->|heartbeat and reports| Server
  Agent3[edge-03] -->|heartbeat and reports| Server
  Server -->|ban deltas| Agent1
  Server -->|ban deltas| Agent2
  Server -->|ban deltas| Agent3
  Server -->|signed bundle manifest| Agent1
```

<div dir="rtl">

## الخادم

يسجّل الخادم الوكلاء، ويفحص عمليات الحظر المبلَّغ عنها وفق قواعد مكافحة التسميم (anti-poisoning)، ويحافظ على `ban_seq`، وينشر كل حظر تلقائي من الخادم في سجل الفروقات.

## الوكيل

يطبّق الوكيل الاكتشافات وعمليات الحظر المحلية فوراً، حتى لو كان الخادم المركزي غير متاح. ويرسل الأحداث وعمليات الحظر المحلية دورياً، ويسحب فروقات الحظر التزايدية.

## المصادقة

استخدم `ATTACK_ANALYZER_AGENT_TOKEN` في جميع استدعاءات العنقود:

- `Authorization: Bearer <agent-token>`
- تستخدم الواجهة الإدارية `ATTACK_ANALYZER_TOKEN`
- يتلقى الوكلاء المُلغاة صلاحيتهم الاستجابة `403 Forbidden`

لا تعد استخدام رمز المدير كرمز للعنقود أبداً.

## المزامنة

تقبل نقطة نهاية فروقات الحظر المعامل `since_seq=N`:

- `add`: إضافة حظر أو استبداله
- `remove`: إزالة حظر
- `full_sync=true`: استبدال عرض الوكيل بعد تجاوز نافذة الفروقات

يوفر الخادم أيضاً بيان حزمة موقّع ونقاط نهاية لتنزيل الحزمة. يتحقق الوكلاء من تواقيع Ed25519 قبل التحميل الساخن للحزمة.

## مكافحة التسميم (Anti-poisoning)

قبل قبول حظر مُبلَّغ عنه، يقوم الخادم بما يلي:

- التحقق من صحة IP أو CIDR
- رفض الأهداف التي تتداخل مع القائمة البيضاء
- رفض عناوين IP الخاصة بالوكلاء المسجلين
- حماية عمليات الحظر الدائم القائمة من خفض مدة TTL

## صحة الوكلاء وقياسات PPS

يصنّف الخادم الوكلاء إلى `online` أو `offline` استناداً إلى حداثة نبضة القلب، ويخزّن سجلاً دواراً `pps_history` من 60 عينة لكل عقدة. تحمل نبضات القلب أيضاً أحدث ملخص `wave` (`peak_at`، و`total_wave_packets`، و`heavy_hitters_seen`، و`smokescreen_events`، و`wave_bans`، و`top_proto_ports`، و`top_sources`).

تعرض الواجهة رسوماً بيانية مصغّرة داخل بطاقات الوكلاء، ومخطط PPS حياً مجمعاً، وزراً يدوياً لإرسال مخطط PNG الخاص بالعقدة إلى Telegram (`POST /api/v1/cluster/agents/{id}/send-chart`).

</div>
