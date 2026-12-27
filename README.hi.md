# OBWG Attack Analyzer

**भाषाएँ / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · **हिन्दी** · [日本語](README.ja.md) · [한국어](README.ko.md)

एक Rust सेवा जो नेटवर्क स्कैनर, सामान्य वेब एक्सप्लॉइट और ब्रूट-फ़ोर्स प्रयासों का पता लगाती है, फिर हमलावर पतों को `nftables` के ज़रिए ब्लॉक करती है (`iptables` फ़ॉलबैक के साथ)। यह बिना Python या किसी बाहरी रनटाइम निर्भरता के एक अकेली ~7–8 MB बाइनरी में कम्पाइल होती है।

| अवलोकन | क्लस्टर संरचना |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Cluster overview](docs/images/architecture-overview.jpg) |

## यह कैसे काम करता है

यही एक बाइनरी तीन मोड में से किसी एक (`--mode`) में चलती है:

- `standalone` — डिटेक्शन, फ़ायरवॉल, API और वेब UI एक ही प्रोसेस में।
- `server` — सेंट्रल नोड जो साझा बैन सूची रखता है, एजेंट रिपोर्ट प्राप्त करता है, सिग्नेचर बंडल वितरित करता है, Telegram अलर्ट भेजता है और वेब UI सर्व करता है।
- `agent` — एज एजेंट जो लोकल ट्रैफ़िक का निरीक्षण करता है और `nftables` को स्थानीय रूप से अपडेट करता है, भले ही सेंट्रल सर्वर अस्थायी रूप से अनुपलब्ध हो।

## इसमें क्या शामिल है

- **सिग्नेचर डेटाबेस (`sigdb`)**: 70 अंतर्निर्मित नियम और बाहरी फ़ीड (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base)। मैचिंग `aho-corasick` और लीनियर-टाइम `regex-automata` (कोई ReDoS नहीं) का उपयोग करती है। बंडल `Ed25519` से साइन और `zstd` से कंप्रेस होते हैं, साथ में लोकल `overrides.json`, कैनरी रोलआउट और रोलबैक की सुविधा है।
- **पैकेट सेंसर (`AF_PACKET`, Linux)**: सभी इंटरफ़ेस या किसी निर्दिष्ट `--iface` पर पैसिव कैप्चर। TCP स्कैन (SYN, XMAS, NULL, SYN+FIN), UDP प्रोब (DPI/QUIC/SIP/HTTP) और एम्प्लिफ़िकेशन प्रोब (NTP, SNMP, SSDP, Memcached, DNS `ANY`) का पता लगाता है। TLS `ClientHello` (`SNI`, `JA3`, `JA4`) और L7 प्रोब (SSH, Redis, Docker API, SMB, RDP) भी पार्स करता है। वैकल्पिक डिकॉय पोर्ट और NetFlow v5/v9/IPFIX कलेक्टर अंतर्निर्मित हैं।
- **फ़ायरवॉल (`nftables`)**: टाइमआउट और `counter drop` काउंटर के साथ `blocked_v4`/`blocked_v6` सेट्स में बैच्ड अपडेट; `nft` न होने पर `iptables`/`ip6tables` पर फ़ॉलबैक करता है। पहले से बैन किए गए IP से बार-बार आने वाले पैकेट TTL नहीं बढ़ाते और `dropped_by_nft` के रूप में गिने जाते हैं।
- **PPS स्पाइक ट्रैकिंग**: एक स्थिर 128 KB Count-Min Sketch और 16-स्लॉट Space-Saving Top-K ट्रैकर `--under-attack-pps` की निगरानी करते हैं। ट्रिगर होने पर वेव सारांश में शीर्ष `port/proto` जोड़े, शीर्ष स्रोत, पहचाने गए इवेंट और लगाए गए बैन दर्ज होते हैं। UI लाइव प्रति-नोड PPS चार्ट दिखाता है और Telegram को स्वतः एक PNG चार्ट भेजा जाता है। वैकल्पिक `/24` एग्रीगेशन (`--auto-agg-24-threshold`) कई अलग-अलग हमलावरों के बाद सबनेट को ब्लॉक कर सकता है।
- **HTTPS और लॉग निरीक्षण**: Nginx/Angie से `:443` अनुरोधों की fail-open मिररिंग (`POST /api/v1/inspect`, हमेशा `204` लौटाता है), सर्विस लॉग के लिए अंतर्निर्मित `tail -F` वॉचर (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, मेल, डेटाबेस, कस्टम regex), और कैलिब्रेशन के लिए बिना बैन वाला `Learning Mode`।
- **Whitelist**: loopback और RFC1918 रेंज (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), विश्वसनीय IP और पंजीकृत एजेंट IP हमेशा सुरक्षित रहते हैं। सार्वजनिक ऑपरेटर सबनेट (`203.0.113.0/24` जैसे डॉक्यूमेंटेशन उदाहरण सहित) केवल `ATTACK_ANALYZER_WHITELIST` या `whitelist_cidrs` में जोड़े जाने पर ही सुरक्षित होते हैं।
- **Telegram अलर्ट**: डायरेक्ट Bot API, कस्टम `telegram_api_base`, या किसी विदेशी क्लस्टर एजेंट के ज़रिए रिले। गंभीरता/श्रेणी के अनुसार रूटिंग (`immediate`, `digest`, `off`) सेट की जा सकती है, और दोहराए गए `dropped_by_nft` हिट समय-समय पर सारांश (digest) में समूहीकृत किए जाते हैं।
- **FastNetMon (100–400 Gbps)**: `signal_only` (डिफ़ॉल्ट) या `sync_bans` मोड में FastNetMon Community और Advanced के लिए वेबहुक एकीकरण, जिसमें रेट लिमिटिंग, सुरक्षित प्रीफ़िक्स और एजेंटों के ज़रिए वैकल्पिक रिले शामिल हैं।

![Telegram PPS चार्ट का उदाहरण](docs/images/telegram-pps-chart.png)

## सीमाएँ

- यह **अकेले वॉल्यूमेट्रिक DDoS को नहीं रोक सकता**। लिंक क्षमता की रक्षा के लिए अपस्ट्रीम मिटिगेशन (BGP RTBH/FlowSpec के साथ FastNetMon या प्रदाता की स्क्रबिंग) आवश्यक है।
- केवल उच्च PPS से बैन नहीं लगता; केवल सिग्नेचर या L4 ह्यूरिस्टिक्स से मेल खाने वाले पते ही ब्लॉक किए जाते हैं।
- `AF_PACKET` और `nftables` केवल Linux पर उपलब्ध हैं। Windows बिल्ड बिना रॉ पैकेट कैप्चर के HTTP/API, सिग्नेचर मैचिंग, लॉग कैलिब्रेशन और `agent` मोड का समर्थन करते हैं।

## त्वरित प्रारंभ

[`.env.example`](.env.example) को `.env` (या `0600` अनुमति के साथ `/etc/attack-analyzer.env`) में कॉपी करें, फिर टोकन और `ATTACK_ANALYZER_WHITELIST` सेट करें।

```bash
# परीक्षण और बिल्ड
cargo test --offline --all-targets
cargo build --release --offline

# मूल्यांकन के लिए लोकल रन
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# सेंट्रल सर्वर
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux एज एजेंट (root या CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## दस्तावेज़

- [Wiki](wiki/Home.md) — सेटअप, कॉन्फ़िगरेशन, API और समस्या-निवारण गाइड।
- [docs/architecture.md](docs/architecture.md) — प्रोसेस डिज़ाइन, पैकेट फ़्लो, इनवेरिएंट्स और मॉड्यूल मैप *(रूसी में)*।
- [docs/tech-stack.md](docs/tech-stack.md) — निर्भरताएँ, `musl` क्रॉस-कम्पाइलेशन और OS समर्थन *(रूसी में)*।
- [docs/protocols.md](docs/protocols.md) — REST/SSE API, क्लस्टर प्रोटोकॉल, Nginx मिरर, `nftables`, फ़ाइल फ़ॉर्मैट और एनवायरनमेंट वेरिएबल *(रूसी में)*।
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — FastNetMon Community और Advanced सेटअप *(रूसी में)*।
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — HTTPS मिररिंग नोट्स *(रूसी में)*।
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — CentOS 6 और FreeBSD 8+ नोट्स *(रूसी में)*।
- [AGENTS.md](AGENTS.md) — रिपॉज़िटरी नियम और स्पेसिफ़िकेशन स्थिति *(रूसी में)*।

## स्पेसिफ़िकेशन (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — कोर इंजन, HTTP/UDP ट्रैप, फ़ायरवॉल
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — सिग्नेचर डेटाबेस और बंडल ([नॉलेज बेस](specs/002-exploit-signature-db/knowledge-base.md), [प्रदर्शन](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — सर्वर/एजेंट क्लस्टर और SSH डिप्लॉय
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7 डिकोडर्स, Count-Min Sketch, NetFlow/IPFIX, डिकॉय पोर्ट
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, लॉग कैलिब्रेशन, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — FastNetMon एकीकरण
