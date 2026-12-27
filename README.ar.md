<div dir="rtl">

# OBWG Attack Analyzer

**اللغات / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · **العربية** · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

خدمة بلغة Rust تكتشف ماسحات الشبكة وثغرات الويب الشائعة ومحاولات القوة الغاشمة، ثم تحظر العناوين المسيئة عبر `nftables` (مع الرجوع إلى `iptables` عند عدم توفره). تُجمَّع في ملف تنفيذي واحد بحجم يقارب ~7–8 MB دون Python أو اعتماديات وقت تشغيل خارجية.

| نظرة عامة | تخطيط العنقود |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Cluster overview](docs/images/architecture-overview.jpg) |

## كيف يعمل

يعمل الملف التنفيذي نفسه بأحد الأوضاع الثلاثة (`--mode`):

- `standalone` — الكشف وجدار الحماية وواجهة API وواجهة الويب في عملية واحدة.
- `server` — العقدة المركزية التي تحتفظ بقائمة الحظر المشتركة، وتستقبل تقارير الوكلاء، وتوزّع حزم التوقيعات، وترسل تنبيهات Telegram، وتقدّم واجهة الويب.
- `agent` — وكيل طرفي يفحص حركة المرور المحلية ويحدّث `nftables` محلياً، حتى لو كان الخادم المركزي غير متاح مؤقتاً.

## ما يتضمنه

- **قاعدة بيانات التوقيعات (`sigdb`)**: 70 قاعدة مدمجة بالإضافة إلى خلاصات خارجية (CISA KEV، Nuclei، ET Open، Abuse.ch Feodo Tracker، Spamhaus DROP، OWASP CRS 913–944، Neo23x0/signature-base). تعتمد المطابقة على `aho-corasick` و`regex-automata` بزمن خطي (دون ReDoS). الحزم موقّعة بـ `Ed25519` ومضغوطة بـ `zstd`، مع دعم `overrides.json` المحلي وطرح canary والتراجع.
- **مستشعر الحزم (`AF_PACKET`، Linux)**: التقاط سلبي عبر جميع الواجهات أو عبر `--iface` محددة. يكتشف مسوحات TCP (SYN، XMAS، NULL، SYN+FIN)، وفحوصات UDP (DPI/QUIC/SIP/HTTP)، وفحوصات التضخيم (NTP، SNMP، SSDP، Memcached، DNS `ANY`). يحلّل أيضاً TLS `ClientHello` (`SNI`، `JA3`، `JA4`) وفحوصات L7 (SSH، Redis، Docker API، SMB، RDP). يتضمن منافذ فخية اختيارية ومجمّع NetFlow v5/v9/IPFIX مدمجاً.
- **جدار الحماية (`nftables`)**: تحديثات مجمّعة لمجموعتي `blocked_v4`/`blocked_v6` مع مهل زمنية وعدادات `counter drop`، مع الرجوع إلى `iptables`/`ip6tables` إذا كان `nft` غير موجود. لا تمدّد الحزم المتكررة من عناوين IP المحظورة مدة TTL وتُحتسب ضمن `dropped_by_nft`.
- **تتبّع ارتفاعات PPS**: يراقب Count-Min Sketch ثابت بحجم 128 KB ومتتبّع Space-Saving Top-K بـ 16 خانة قيمة `--under-attack-pps`. عند التفعيل، يسجّل ملخص الموجة أبرز أزواج `port/proto`، وأكثر المصادر نشاطاً، والأحداث المكتشفة، وقرارات الحظر المطبّقة. تعرض الواجهة مخططات PPS مباشرة لكل عقدة، ويستلم Telegram رسم PNG تلقائياً. يتيح تجميع `/24` الاختياري (`--auto-agg-24-threshold`) حظر الشبكات الفرعية بعد تكرار عدة مهاجمين مختلفين.
- **فحص HTTPS والسجلات**: نسخ احتياطي fail-open لطلبات `:443` من Nginx/Angie (`POST /api/v1/inspect`، يعيد دائماً `204`)، ومراقبو `tail -F` مدمجون لسجلات الخدمات (Nginx/Angie، SSH/SFTP، FreePBX/Asterisk، FreeSWITCH، البريد، قواعد البيانات، وتعبيرات نمطية مخصصة)، ووضع `Learning Mode` دون حظر لأغراض المعايرة.
- **القائمة البيضاء**: تبقى عناوين loopback ونطاقات RFC1918 (`127.0.0.0/8`، `::1`، `10.0.0.0/8`، `172.16.0.0/12`، `192.168.0.0/16`) وعناوين IP الموثوقة وعناوين IP الخاصة بالوكلاء المسجّلين محمية دائماً. أما الشبكات الفرعية العامة للمشغّلين (بما في ذلك أمثلة التوثيق مثل `203.0.113.0/24`) فلا تُحمى إلا عند إضافتها عبر `ATTACK_ANALYZER_WHITELIST` أو `whitelist_cidrs`.
- **تنبيهات Telegram**: عبر Bot API مباشرة، أو `telegram_api_base` مخصص، أو الترحيل عبر وكيل خارجي في العنقود. يمكن ضبط التوجيه حسب الخطورة/الفئة (`immediate`، `digest`، `off`)، وتُجمَّع ضربات `dropped_by_nft` المتكررة في ملخصات دورية.
- **FastNetMon (100–400 Gbps)**: تكامل عبر webhook لكل من FastNetMon Community وAdvanced بوضع `signal_only` (الافتراضي) أو `sync_bans`، مع تحديد معدل الطلبات، والبادئات المحمية، والترحيل الاختياري عبر الوكلاء.

![مثال على رسم PPS البياني في Telegram](docs/images/telegram-pps-chart.png)

## القيود

- **لا يمتص هجمات DDoS الحجمية بمفرده**. يلزم وجود تخفيف من المزوّد الأعلى (FastNetMon مع BGP RTBH/FlowSpec أو خدمات التصفية لدى المزوّد) لحماية سعة الرابط.
- ارتفاع PPS وحده لا يؤدي إلى الحظر؛ فقط العناوين التي تطابق التوقيعات أو قواعد الاستدلال على L4 تُحظر.
- `AF_PACKET` و`nftables` متاحان على Linux فقط. تدعم بناءات Windows واجهة HTTP/API ومطابقة التوقيعات ومعايرة السجلات ووضع `agent` دون التقاط الحزم الخام.

## البدء السريع

انسخ [`.env.example`](.env.example) إلى `.env` (أو `/etc/attack-analyzer.env` بصلاحية `0600`)، ثم اضبط الرموز و`ATTACK_ANALYZER_WHITELIST`.

</div>

```bash
# Test and build
cargo test --offline --all-targets
cargo build --release --offline

# Local run for evaluation
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Central server
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux edge agent (root or CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

<div dir="rtl">

## التوثيق

- [Wiki](wiki/Home.md) — أدلة الإعداد والتهيئة وواجهة API واستكشاف الأخطاء وإصلاحها.
- [docs/architecture.md](docs/architecture.md) — تصميم العملية وتدفق الحزم والثوابت وخريطة الوحدات *(بالروسية)*.
- [docs/tech-stack.md](docs/tech-stack.md) — الاعتماديات والترجمة المتقاطعة `musl` ودعم أنظمة التشغيل *(بالروسية)*.
- [docs/protocols.md](docs/protocols.md) — واجهة REST/SSE API وبروتوكول العنقود ومرآة Nginx و`nftables` وصيغ الملفات ومتغيرات البيئة *(بالروسية)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — إعداد FastNetMon Community وAdvanced *(بالروسية)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — ملاحظات حول نسخ HTTPS *(بالروسية)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — ملاحظات حول CentOS 6 وFreeBSD 8+ *(بالروسية)*.
- [AGENTS.md](AGENTS.md) — اصطلاحات المستودع وحالة المواصفات *(بالروسية)*.

## المواصفات (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — المحرك الأساسي ومصائد HTTP/UDP وجدار الحماية
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — قاعدة بيانات التوقيعات والحزم ([قاعدة المعرفة](specs/002-exploit-signature-db/knowledge-base.md)، [الأداء](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — عنقود الخادم والوكيل والنشر عبر SSH
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET` وبصمة TLS `JA3`/`JA4` ومحللات L7 وCount-Min Sketch وNetFlow/IPFIX والمنافذ الفخية
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json` ومعايرة السجلات و`Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — التكامل مع FastNetMon

</div>
