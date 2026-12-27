# OBWG Attack Analyzer Wiki

**भाषाएँ / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · **हिन्दी** · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer नेटवर्क स्कैनर, सामान्य वेब एक्सप्लॉइट और ब्रूट-फ़ोर्स प्रयासों का पता लगाने तथा दोषी पतों को `nftables` (या फ़ॉलबैक के रूप में `iptables`) के ज़रिए ब्लॉक करने की एक Rust सेवा है। यह बिना Python निर्भरता के एकल बाइनरी के रूप में बनती है और स्टैंडअलोन, सेंट्रल सर्वर या एज एजेंट के रूप में चलती है।

| कवर | आर्किटेक्चर |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## दस्तावेज़ मानचित्र

- [इंस्टॉलेशन](HI-Installation) — बाइनरी सेटअप और सर्विस मोड
- [कॉन्फ़िगरेशन](HI-Configuration) — CLI फ़्लैग, एनवायरनमेंट वेरिएबल, सीक्रेट्स और `state.json`
- [आर्किटेक्चर](HI-Architecture) — पैकेट फ़्लो, मॉड्यूल और इनवेरिएंट्स
- [क्लस्टर](HI-Cluster) — सर्वर/एजेंट सिंक, वेव टेलीमेट्री और PPS चार्ट
- [REST और SSE API](HI-REST-and-SSE-API) — एंडपॉइंट्स और प्रमाणीकरण
- [सिग्नेचर डेटाबेस](HI-Signature-Database) — फ़ीड, हस्ताक्षरित बंडल, ओवरराइड और परीक्षण
- [सेंसर और फ़ायरवॉल](HI-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, PPS स्पाइक और डिकॉय
- [लर्निंग और लॉग्स](HI-Learning-and-Logs) — फ़ॉल्स-पॉज़िटिव फ़ीडबैक और लॉग कैलिब्रेशन
- [Telegram](HI-Telegram) — Bot API, रिले, डाइजेस्ट और PNG PPS चार्ट अलर्ट
- [FastNetMon](HI-FastNetMon) — 100–400 Gbps वेबहुक एकीकरण
- [समस्या निवारण](HI-Troubleshooting) — सामान्य जाँच और समाधान
- [विकास](HI-Development) — बिल्ड, परीक्षण और बेंचमार्क कमांड

## दायरा और सीमाएँ

- यह अकेले वॉल्यूमेट्रिक लिंक सैचुरेशन को नहीं रोकता; इसे FastNetMon (BGP RTBH/FlowSpec) या प्रदाता स्क्रबिंग के साथ जोड़ें।
- केवल उच्च PPS से पते बैन नहीं होते — केवल सिग्नेचर या L4 ह्यूरिस्टिक्स से मेल खाने वाला ट्रैफ़िक ही ब्लॉक किया जाता है।
- `AF_PACKET` और `nftables` केवल Linux पर उपलब्ध हैं।

## सुरक्षा नोट्स

कभी भी `.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram टोकन या प्राइवेट बंडल-साइनिंग कुंजियाँ कमिट न करें। एडमिन और एजेंट बियरर टोकन अलग रखें। loopback और RFC1918 रेंज हमेशा वाइटलिस्टेड रहती हैं; सार्वजनिक ऑपरेटर नेटवर्क को `ATTACK_ANALYZER_WHITELIST` के ज़रिए स्पष्ट रूप से जोड़ें।
