# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**भाषाएँ / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · **हिन्दी** · [日本語](README.ja.md) · [한국어](README.ko.md)

**Pure Rust** (शून्य Python) में निर्मित एक स्वायत्त, उच्च-प्रदर्शन क्लस्टर्ड नेटवर्क अटैक एनालाइज़र: `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + बैच्ड `nftables` sets + अंतर्निर्मित **Liquid Stealth SOC v2** UI।

## अवलोकन और स्क्रीनशॉट

| कवर | क्लस्टर आर्किटेक्चर |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**`under_attack_pps` पार होने पर Telegram पर स्वतः भेजा जाने वाला PPS चार्ट उदाहरण (Pure Rust PNG):**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## मुख्य विशेषताएँ (v2.0.0)

- **3 मोड में सिंगल बाइनरी:** `--mode standalone | server | agent` (एजेंटों की Local-First स्वायत्तता, Anti-Poisoning, `ban_seq` डेल्टा सिंक)।
- **`sigdb` सिग्नेचर डेटाबेस (`9,535` नियम, `Ed25519` से हस्ताक्षरित + `zstd 346 KB`):** `70` अंतर्निर्मित + **8 बाहरी फ़ीड** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + लीनियर `regex-automata` (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, रोलबैक, कैनरी रोलआउट और रोज़ाना `04:15 UTC` पर `systemd` टाइमर।
- **पैसिव Linux `AF_PACKET` सेंसर (`--sniff`, `--sniff-autoban`):** सभी नेटवर्क इंटरफ़ेस (`SOCK_RAW`, `ETH_P_ALL`) को कैप्चर करता है, Ethernet II/VLAN/Raw-L3/HTTP पार्स करता है, और TCP XMAS/NULL/SYN-FIN/SYN स्कैन तथा उच्च-विश्वसनीयता वाले UDP स्कैनर (`dpi_active_probe`, `:443` पर RFC 9000 GREASE `quic_scanner_probe`, `sip_scanner`, `http_udp_scanner`) का पता लगाता है।
- **बैच्ड `nftables` फ़ायरवॉल (`--firewall`):** टेबल `inet attack_analyzer` (`priority -10`), O(1) सेट्स `whitelist_v4/v6` और `blocked_v4/v6` (`flags interval, timeout`), हर `5s` में प्रति-एजेंट टेलीमेट्री के साथ **`counter drop`** पोलिंग, CIDR ओवरलैप सुरक्षा, प्रति-पंक्ति रिट्राय और `iptables`/`ip6tables` पर फ़ॉलबैक। बैन किए गए IP से आने वाले दोहराए गए पैकेट TTL ओवरराइट किए बिना `dropped_by_nft` के रूप में टैग किए जाते हैं।
- **स्मार्ट Telegram नोटिफ़िकेशन:** डायरेक्ट Bot API + विदेशी क्लस्टर नोड्स के ज़रिए स्वचालित रिले (`POST /api/v1/cluster/telegram/relay`), केवल रूस आधारित क्लस्टरों के लिए कॉन्फ़िगर करने योग्य `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE`), लॉग में टोकन मास्किंग, स्तर/श्रेणी के अनुसार रूटिंग नीति (`immediate` / `digest` / `off` / `inherit`) और हर घंटे `dropped_by_nft` सारांश (साथ ही मैन्युअल `POST /api/v1/telegram/digest/flush`)।
- **सेल्फ़-लर्निंग और सर्विस लॉग विश्लेषण (`005`):** 1-क्लिक फ़ीडबैक (**"✓ यह हमला नहीं है"** / **"⚠ हमले की पुष्टि करें"**), कस्टम `allow_paths.json` (anti-evasion सुरक्षा के साथ), FP Safety Gate में `clean_corpus.json`, अंतर्निर्मित Pure Rust `tail -F` लॉग वॉचर (`nginx`/`angie`, 15m ट्रस्ट विंडो के साथ `sshd_sftp`, लीनियर `regex-automata` पर आधारित `custom`), `--learn-log` ड्राई-रन कैलिब्रेशन और `Learning Mode` (24–72 घंटे)।
- **Nginx/Angie के लिए fail-open HTTPS (`:443`) मिरर:** `POST /api/v1/inspect` (`204 No Content`, टाइमआउट `50ms/100ms`, बॉडी अधिकतम `64 KB`)।
- **Smokescreen DDoS सुरक्षा:** समर्पित सुरक्षित `critical_incidents` बफ़र और प्राथमिकता वाला Telegram चैनल (`biased;`)।
- **अटूट Whitelist:** डिफ़ॉल्ट रूप से `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12` और `192.168.0.0/16` के साथ-साथ उपयोगकर्ता द्वारा कॉन्फ़िगर किए गए `whitelist_cidrs`, `trusted_ips` और सभी एजेंट IPs सुरक्षित हैं। डॉक्यूमेंटेशन सबनेट `203.0.113.0/24` और `198.51.100.0/24` केवल टेस्ट/ऑपरेटर पतों के उदाहरण हैं और केवल `ATTACK_ANALYZER_WHITELIST` या `whitelist_cidrs` में जोड़े जाने के बाद ही सुरक्षित होते हैं।
- **Liquid Stealth SOC v2 UI (`web/index.html`):** लाइव 5-नोड टोपोलॉजी, equirectangular विश्व मानचित्र, `NFT DROP` / `BANNED` / `AUDIT` बैज के साथ Live Terminal, KPI और एजेंट कार्ड पर `NFT drops` काउंटर, फ़ीड/बंडल प्रबंधन, Telegram नोटिफ़िकेशन नीति कार्ड, बैच IP/CIDR बैन, SIMD Playground और रियल-टाइम SSE।

## दस्तावेज़

- **[Wiki](wiki/Home.md)** — इंस्टॉलेशन, कॉन्फ़िगरेशन, क्लस्टर, API और संचालन गाइड की सूची *(अंग्रेज़ी में)*
- **[docs/architecture.md](docs/architecture.md)** — आर्किटेक्चर, Mermaid आरेख, 5-नोड प्रोडक्शन टोपोलॉजी, इनवेरिएंट्स, मॉड्यूल और प्रदर्शन *(रूसी में)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — टेक स्टैक, `Cargo.toml` निर्भरताएँ, `musl` क्रॉस-कम्पाइलेशन और OS संगतता मैट्रिक्स *(रूसी में)*
- **[docs/protocols.md](docs/protocols.md)** — पूर्ण REST/SSE API अनुबंध (22 एंडपॉइंट), क्लस्टर प्रोटोकॉल, Nginx मिरर, `AF_PACKET`, `nftables`, फ़ाइल फ़ॉर्मैट और `ENV` *(रूसी में)*
- **[AGENTS.md](AGENTS.md)** — AI एजेंटों और डेवलपर्स के लिए गाइड, स्पेसिफ़िकेशन स्थिति और संचालन नियम *(रूसी में)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — HTTPS सुरक्षा नोट्स (Nginx / Angie / Apache) *(रूसी में)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — CentOS 6 और FreeBSD 8+ समर्थन योजना *(रूसी में)*

## स्पेसिफ़िकेशन (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — कार्यान्वित
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — कार्यान्वित ([नॉलेज बेस](specs/002-exploit-signature-db/knowledge-base.md), [प्रदर्शन](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — कार्यान्वित
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — कार्यान्वित (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, L7 डिकोडर्स, Smokescreen CMS, NetFlow v5/v9/IPFIX, डिकॉय पोर्ट)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — कार्यान्वित (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, क्लस्टर `all` मोड)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — कार्यान्वित (100–400 Gbps के लिए FastNetMon Community/Advanced एकीकरण)

## त्वरित प्रारंभ

```bash
# जाँच, परीक्षण और रिलीज़ बिल्ड
cargo test --offline --all-targets
cargo build --release --offline

# लोकल रन (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# प्रोडक्शन: सेंट्रल सर्वर
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# प्रोडक्शन: एज एजेंट (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

संपूर्ण API और एनवायरनमेंट वेरिएबल संदर्भ: **[docs/protocols.md](docs/protocols.md)**।

### स्पेसिफ़िकेशन और दस्तावेज़
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7 डिकोडर्स, Smokescreen CMS, NetFlow v5/v9/IPFIX, डिकॉय पोर्ट
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — सेल्फ़-लर्निंग, `allow_paths.json`, `log_watches.json`, क्लस्टर `all` मोड
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — कैरियर-ग्रेड FastNetMon एकीकरण (100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — FastNetMon Community & Advanced सेटअप गाइड
- [`.env.example`](.env.example) — एनवायरनमेंट वेरिएबल टेम्पलेट (सीक्रेट्स और वास्तविक IP कभी भी Git में सहेजे नहीं जाते)
