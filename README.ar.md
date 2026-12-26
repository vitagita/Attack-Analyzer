<div dir="rtl">

# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**اللغات / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · **العربية** · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

محلل مستقل وعالي الأداء لهجمات الشبكة ضمن عنقود خوادم، مبني بالكامل بلغة **Pure Rust** (بدون Python): `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + مجموعات `nftables` المجمعة + واجهة **Liquid Stealth SOC v2** المدمجة.

## نظرة عامة ولقطات

| الغلاف | بنية العنقود |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**مثال على رسم PPS البياني (PNG بلغة Pure Rust) يُرسل تلقائياً إلى Telegram عند تجاوز `under_attack_pps`:**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## المزايا الرئيسية (v2.0.0)

- **ملف تنفيذي واحد بـ 3 أوضاع:** `--mode standalone | server | agent` (استقلالية Local-First للوكلاء، حماية Anti-Poisoning، ومزامنة الفروقات `ban_seq`).
- **قاعدة بيانات التوقيعات `sigdb` (`9,535` قاعدة، موقّعة بـ `Ed25519` + `zstd 346 KB`):** `70` قاعدة مدمجة + **8 مصادر خارجية** (**CISA KEV**، **Nuclei**، **ET Open**، **Abuse.ch Feodo Tracker**، **Spamhaus DROP**، **OWASP CRS 913–944**، **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + `regex-automata` خطي (`100k CVE`: `p50 = 0.33 µs`)، بوابة FP Safety Gate، `overrides.json`، التراجع (rollback)، نشر canary، ومؤقت `systemd` يومي عند `04:15 UTC`.
- **مستشعر Linux `AF_PACKET` السلبي (`--sniff`, `--sniff-autoban`):** يلتقط جميع واجهات الشبكة (`SOCK_RAW`، `ETH_P_ALL`)، ويحلل Ethernet II/VLAN/Raw-L3/HTTP، ويكتشف فحوصات TCP XMAS/NULL/SYN-FIN/SYN وماسحات UDP عالية الموثوقية (`dpi_active_probe`، وRFC 9000 GREASE `quic_scanner_probe` على `:443`، و`sip_scanner`، و`http_udp_scanner`).
- **جدار حماية `nftables` مجمّع (`--firewall`):** جدول `inet attack_analyzer` (`priority -10`)، مجموعات O(1) باسم `whitelist_v4/v6` و`blocked_v4/v6` (`flags interval, timeout`)، و**`counter drop`** يُستطلع كل `5s` مع قياسات لكل وكيل، وحماية من تداخل CIDR، وإعادة المحاولة لكل سطر، والرجوع إلى `iptables`/`ip6tables`. تُوسم الحزم المتكررة من العناوين المحظورة بـ `dropped_by_nft` دون الكتابة فوق TTL.
- **إشعارات Telegram الذكية:** اتصال مباشر بـ Bot API + ترحيل تلقائي عبر عقد العنقود الخارجية (`POST /api/v1/cluster/telegram/relay`)، وإمكانية ضبط `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE`) للعناقيد الموجودة داخل روسيا فقط، وإخفاء الرموز في السجلات، وسياسة توجيه حسب المستوى/الفئة (`immediate` / `digest` / `off` / `inherit`)، وملخص ساعي لـ `dropped_by_nft` (إضافة إلى `POST /api/v1/telegram/digest/flush` اليدوي).
- **التعلم الذاتي وتحليل سجلات الخدمات (`005`):** تقييم بنقرة واحدة (**"✓ ليس هجوماً"** / **"⚠ تأكيد الهجوم"**)، وملف `allow_paths.json` مخصص (مع حماية ضد التحايل)، و`clean_corpus.json` في FP Safety Gate، ومراقب سجلات Pure Rust `tail -F` مدمج (`nginx`/`angie`، و`sshd_sftp` مع نافذة ثقة 15m، و`custom` عبر `regex-automata` خطي)، ومعايرة تجريبية `--learn-log`، ووضع `Learning Mode` (24–72 ساعة).
- **مرآة HTTPS (`:443`) بنمط fail-open لـ Nginx/Angie:** `POST /api/v1/inspect` (`204 No Content`، مهل `50ms/100ms`، حجم جسم حتى `64 KB`).
- **حماية ضد هجمات DDoS المموّهة (Smokescreen):** ذاكرة مؤقتة محمية مخصصة `critical_incidents` وقناة Telegram ذات أولوية (`biased;`).
- **قائمة بيضاء غير قابلة للكسر:** تتم حماية `127.0.0.0/8` و`::1` و`10.0.0.0/8` و`172.16.0.0/12` و`192.168.0.0/16` افتراضياً، إضافة إلى `whitelist_cidrs` و`trusted_ips` وعناوين IP لجميع الوكلاء. الشبكات الفرعية التوثيقية `203.0.113.0/24` و`198.51.100.0/24` هي أمثلة لعناوين الاختبار/المشغّل ولا تُحمى إلا بعد إضافتها إلى `ATTACK_ANALYZER_WHITELIST` أو `whitelist_cidrs`.
- **واجهة Liquid Stealth SOC v2 (`web/index.html`):** طوبولوجيا حية لـ 5 عقد، وخريطة عالم متساوية المستطيلات، وLive Terminal بشارات `NFT DROP` / `BANNED` / `AUDIT`، وعدادات `NFT drops` على مؤشرات الأداء وبطاقات الوكلاء، وإدارة المصادر/الحزم، وبطاقة سياسة إشعارات Telegram، وحظر دفعي لـ IP/CIDR، وSIMD Playground، وSSE في الوقت الفعلي.

## التوثيق

- **[Wiki](wiki/Home.md)** — خريطة أدلة التثبيت والإعداد والعنقود وAPI والتشغيل *(بالإنجليزية)*
- **[docs/architecture.md](docs/architecture.md)** — البنية المعمارية، مخططات Mermaid، طوبولوجيا الإنتاج ذات 5 عقد، الثوابت، الوحدات والأداء *(بالروسية)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — حزمة التقنيات، اعتماديات `Cargo.toml`، الترجمة المتقاطعة `musl` ومصفوفة توافق أنظمة التشغيل *(بالروسية)*
- **[docs/protocols.md](docs/protocols.md)** — عقد REST/SSE API الكامل (22 نقطة نهاية)، بروتوكول العنقود، مرآة Nginx، `AF_PACKET`، `nftables`، صيغ الملفات و`ENV` *(بالروسية)*
- **[AGENTS.md](AGENTS.md)** — دليل وكلاء الذكاء الاصطناعي والمطورين، حالة المواصفات والقواعد التشغيلية *(بالروسية)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — ملاحظات حول حماية HTTPS (Nginx / Angie / Apache) *(بالروسية)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — خطة دعم CentOS 6 وFreeBSD 8+ *(بالروسية)*

## المواصفات (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — منفّذ
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — منفّذ ([قاعدة المعرفة](specs/002-exploit-signature-db/knowledge-base.md)، [بنية الأداء](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — منفّذ
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — منفّذ (`AF_PACKET`، `nftables counter drop`، بصمة TLS `JA3`/`JA4`، محللات L7، Smokescreen CMS، NetFlow v5/v9/IPFIX، منافذ فخية)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — منفّذ (`allow_paths.json`، `clean_corpus.json`، `log_watches.json`، `--learn-log`، `Learning Mode`، وضع العنقود `all`)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — منفّذ (التكامل مع FastNetMon Community/Advanced لسرعات 100–400 Gbps)

## البدء السريع

</div>

```bash
# Check, test, and release build
cargo test --offline --all-targets
cargo build --release --offline

# Local run (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Production: central server
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Production: edge agent (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

<div dir="rtl">

المرجع الكامل لواجهة API ومتغيرات البيئة: **[docs/protocols.md](docs/protocols.md)**.

### المواصفات والتوثيق
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`، بصمة TLS `JA3`/`JA4`، محللات L7، Smokescreen CMS، NetFlow v5/v9/IPFIX، منافذ فخية
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — التعلم الذاتي، `allow_paths.json`، `log_watches.json`، وضع العنقود `all`
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — التكامل مع FastNetMon لمزودي الخدمة (100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — دليل إعداد FastNetMon Community & Advanced
- [`.env.example`](.env.example) — قالب متغيرات البيئة (لا تُخزَّن الأسرار أو عناوين IP الحقيقية في Git أبداً)

</div>
