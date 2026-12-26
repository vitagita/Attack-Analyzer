<div dir="rtl">

# البنية المعمارية

**اللغات / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · **العربية** · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

يعمل المحلل كملف تنفيذي واحد بلغة Pure Rust بثلاثة أوضاع:

- **Standalone**: اكتشاف محلي، جدار حماية، تخزين دائم، واجهة مستخدم، وAPI في عملية واحدة
- **Server**: مستوى تحكم العنقود، سجل الوكلاء، سجل فروقات الحظر، التحكم في التوقيعات، وواجهة المستخدم
- **Agent**: اكتشاف محلي أولاً (local-first) وتحكم في جدار الحماية مع مزامنة دورية مع الخادم

</div>

```mermaid
flowchart TD
  Traffic[Network traffic] --> Packet[AF_PACKET or HTTPS mirror]
  Packet --> Detector[L4, UDP, HTTP, and signature detectors]
  Detector --> Engine[Engine and whitelist checks]
  Engine -->|New ban| Firewall[nftables or iptables batch]
  Engine --> Events[Event lanes and SSE]
  Engine --> Cluster[Cluster report or ban delta]
  Cluster --> Agents[Other agents]
  Events --> Telegram[Telegram policy and digest]
```

<div dir="rtl">

## تدفق الاكتشاف

1. تحليل إطارات Ethernet/VLAN أو IP الخام.
2. اكتشاف شذوذات TCP أو فحوصات UDP أو HTTP النصي أو البيانات الوصفية لـ TLS أو طلبات HTTPS المعكوسة.
3. تطبيع المدخلات وتقييمها عبر قاعدة بيانات التوقيعات.
4. فرض قواعد القائمة البيضاء والتعلم والتدقيق والحظر الدائم.
5. تسجيل الحدث وتطبيق حظر محلي في جدار الحماية عند الاقتضاء.
6. إرسال الأحداث إلى SSE وTelegram ومزامنة العنقود.

## الوحدات الأساسية

| المجال | المسؤولية |
|---|---|
| `src/analyzer/engine.rs` | التقييم، المخالفات (strikes)، مدة TTL، القائمة البيضاء، مسارات الأحداث |
| `src/analyzer/ipset.rs` | مطابقة IP/CIDR وفحوصات التداخل |
| `src/analyzer/firewall.rs` | تحديثات nftables/iptables المجمّعة والعدادات |
| `src/analyzer/sniffer.rs` | التقاط الحزم السلبي على Linux |
| `src/analyzer/udp.rs` | تصنيف فحوصات UDP والمحاكاة |
| `src/sigdb/` | ترجمة القواعد، المصادر، الحزم، التعلم |
| `src/cluster/` | نبضات القلب، التقارير، الفروقات، وتوزيع الحزم |
| `src/server/` | REST وSSE والواجهة وTelegram وAPI العنقود |
| `src/store/` | التخزين الدائم الذري للحالة |

## الثوابت الأمنية

- نطاقات loopback وRFC1918 لا تكون أهدافاً للحظر أبداً.
- تغطي فحوصات القائمة البيضاء نطاقات CIDR المضبوطة وعناوين IP الموثوقة وعناوين الوكلاء المسجلين.
- لا يتم أبداً خفض الحظر الدائم أو الحظر ذي مدة TTL الأطول.
- أحداث التدقيق والتعلم لا تُحتسب كمخالفات ولا تؤدي إلى حظر تلقائي للأهداف.
- يجب نشر عمليات الحظر التلقائي للخادم عبر سجل فروقات حظر العنقود.
- تُحتسب الحزم المرفوضة من عناوين IP المحظورة مسبقاً كـ `dropped_by_nft` ولا يُعاد حظرها.
- تُقارن رموز Bearer بزمن ثابت (constant time).

## المخازن المؤقتة التشغيلية

- `strikes`: محدودة السعة وقصيرة العمر
- `events`: مخزن حلقي محدود السعة
- `critical_incidents`: مسار محمي ذو أولوية عالية
- `deltas`: سجل عنقود محدود السعة مع الرجوع إلى المزامنة الكاملة
- فحص HTTPS: بحد أقصى 64 KiB
- حمولة HTTP السلبية: بحد أقصى 2 KiB

</div>
