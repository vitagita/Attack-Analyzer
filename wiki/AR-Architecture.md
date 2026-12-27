<div dir="rtl">

# البنية المعمارية

**اللغات / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · **العربية** · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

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
| `src/analyzer/sniffer.rs` | الالتقاط السلبي عبر `AF_PACKET` على Linux وربط `--iface` |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB)، Space-Saving Top-K (16 خانة)، `top_proto_ports`، وتجميع `/24` |
| `src/analyzer/tls_fp.rs` | تحليل TLS `ClientHello` (`SNI`، `ALPN`، `JA3`، `JA4`) |
| `src/analyzer/l7_proto.rs` | فحوصات L7 (SSH، Redis، Docker API، SMB، RDP، NTP، SNMP، SSDP، Memcached، DNS `ANY`) |
| `src/analyzer/netflow.rs` | جامِع NetFlow v5/v9 وIPFIX |
| `src/analyzer/decoy.rs` | مستمعات TCP/UDP الفخية النشطة |
| `src/analyzer/udp.rs` | تصنيف فحوصات UDP والمحاكاة |
| `src/analyzer/log_watch.rs` | مراقب `tail -F` مع دعم logrotate |
| `src/sigdb/` | ترجمة القواعد، المصادر، الحزم، التعلم |
| `src/cluster/` | نبضات القلب، `wave`، `pps_history`، الفروقات، وتوزيع الحزم |
| `src/server/` | REST وSSE والواجهة وTelegram (`sendPhoto`) ومولّد مخطط PNG وFastNetMon ونشر SSH |
| `src/store/` | التخزين الدائم الذري لملف `state.json` |

## الثوابت الأمنية

- نطاقات loopback وRFC1918 لا تكون أهدافاً للحظر أبداً.
- تغطي فحوصات القائمة البيضاء نطاقات CIDR المضبوطة وعناوين IP الموثوقة وعناوين الوكلاء المسجلين.
- لا يُخفض الحظر الدائم أو الحظر ذو مدة TTL الأطول أبداً.
- أحداث التدقيق والتعلم لا تُحتسب كمخالفات ولا تحظر الأهداف تلقائياً.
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
