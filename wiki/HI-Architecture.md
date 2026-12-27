# आर्किटेक्चर

**भाषाएँ / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · **हिन्दी** · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

एनालाइज़र तीन मोड के साथ एकल Pure Rust बाइनरी के रूप में चलता है:

- **Standalone**: एक ही प्रोसेस में लोकल डिटेक्शन, फ़ायरवॉल, परसिस्टेंस, UI और API
- **Server**: क्लस्टर कंट्रोल प्लेन, एजेंट रजिस्ट्री, बैन डेल्टा जर्नल, सिग्नेचर कंट्रोल और UI
- **Agent**: आवधिक सर्वर सिंक्रोनाइज़ेशन के साथ local-first डिटेक्शन और फ़ायरवॉल नियंत्रण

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

## डिटेक्शन फ़्लो

1. Ethernet/VLAN या रॉ IP फ़्रेम को पार्स करें।
2. TCP विसंगतियों, UDP प्रोब, प्लेनटेक्स्ट HTTP, TLS मेटाडेटा या मिरर किए गए HTTPS अनुरोधों का पता लगाएँ।
3. इनपुट को नॉर्मलाइज़ करें और सिग्नेचर डेटाबेस के माध्यम से उसका मूल्यांकन करें।
4. वाइटलिस्ट, लर्निंग, ऑडिट और स्थायी-बैन नियम लागू करें।
5. इवेंट रिकॉर्ड करें और उपयुक्त होने पर लोकल फ़ायरवॉल बैन लागू करें।
6. इवेंट्स को SSE, Telegram और क्लस्टर सिंक्रोनाइज़ेशन पर भेजें।

## मुख्य मॉड्यूल

| क्षेत्र | ज़िम्मेदारी |
|---|---|
| `src/analyzer/engine.rs` | स्कोरिंग, स्ट्राइक्स, TTL, वाइटलिस्ट, इवेंट लेन्स |
| `src/analyzer/ipset.rs` | IP/CIDR मिलान और ओवरलैप जाँच |
| `src/analyzer/firewall.rs` | बैच nftables/iptables अपडेट और काउंटर |
| `src/analyzer/sniffer.rs` | पैसिव Linux `AF_PACKET` कैप्चर और `--iface` बाइंडिंग |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 स्लॉट), `top_proto_ports`, `/24` एग्रीगेशन |
| `src/analyzer/tls_fp.rs` | TLS `ClientHello` पार्सिंग (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | L7 प्रोब्स (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | NetFlow v5/v9 और IPFIX कलेक्टर |
| `src/analyzer/decoy.rs` | सक्रिय TCP/UDP डिकॉय लिसनर्स |
| `src/analyzer/udp.rs` | UDP प्रोब वर्गीकरण और मिमिक्री |
| `src/analyzer/log_watch.rs` | logrotate समर्थन के साथ `tail -F` वॉचर |
| `src/sigdb/` | नियम संकलन, फ़ीड, बंडल, लर्निंग |
| `src/cluster/` | हार्टबीट, `wave`, `pps_history`, डेल्टा और बंडल वितरण |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), PNG चार्ट रेंडरर, FastNetMon, SSH डिप्लॉय |
| `src/store/` | एटॉमिक `state.json` परसिस्टेंस |

## सुरक्षा इनवेरिएंट्स

- Loopback और RFC1918 रेंज कभी भी बैन टारगेट नहीं होतीं।
- वाइटलिस्ट जाँच में कॉन्फ़िगर किए गए CIDR, विश्वसनीय IP और पंजीकृत एजेंट पते शामिल हैं।
- स्थायी बैन और लंबे TTL वाले बैन को कभी भी डाउनग्रेड नहीं किया जाता।
- ऑडिट और लर्निंग इवेंट्स स्ट्राइक्स नहीं गिनते और न ही टारगेट को ऑटो-बैन करते हैं।
- सर्वर ऑटो-बैन को क्लस्टर बैन डेल्टा जर्नल के माध्यम से प्रकाशित किया जाना चाहिए।
- पहले से बैन किए गए IP से ड्रॉप किए गए पैकेट को फिर से बैन नहीं किया जाता, बल्कि `dropped_by_nft` के रूप में गिना जाता है।
- Bearer टोकन की तुलना constant time में की जाती है।

## परिचालन बफ़र्स

- `strikes`: सीमित आकार और अल्पकालिक
- `events`: सीमित रिंग बफ़र
- `critical_incidents`: सुरक्षित उच्च-प्राथमिकता लेन
- `deltas`: full-sync फ़ॉलबैक के साथ सीमित क्लस्टर जर्नल
- HTTPS निरीक्षण: अधिकतम 64 KiB
- पैसिव HTTP पेलोड: अधिकतम 2 KiB
