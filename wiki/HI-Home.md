# OBWG Attack Analyzer Wiki

**भाषाएँ / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · **हिन्दी** · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer एक स्वायत्त, उच्च-प्रदर्शन नेटवर्क अटैक एनालाइज़र है जो Pure Rust में लिखा गया है। इसमें Python रनटाइम की कोई निर्भरता नहीं है और यह स्टैंडअलोन नोड, सेंट्रल सर्वर या एज एजेंट के रूप में कार्य कर सकता है।

| कवर | आर्किटेक्चर |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## दस्तावेज़ मानचित्र

- [इंस्टॉलेशन](HI-Installation) - बाइनरी इंस्टॉलेशन और सर्विस सेटअप
- [कॉन्फ़िगरेशन](HI-Configuration) - CLI फ़्लैग, एनवायरनमेंट वेरिएबल, सीक्रेट्स और स्टेट फ़ाइलें
- [आर्किटेक्चर](HI-Architecture) - प्रोसेसिंग फ़्लो और सिस्टम इनवेरिएंट्स
- [क्लस्टर](HI-Cluster) - सर्वर/एजेंट संचालन और बैन सिंक्रोनाइज़ेशन
- [REST और SSE API](HI-REST-and-SSE-API) - एंडपॉइंट्स और प्रमाणीकरण
- [सिग्नेचर डेटाबेस](HI-Signature-Database) - फ़ीड, बंडल, कैनरी रोलआउट और सिग्नेचर परीक्षण
- [सेंसर और फ़ायरवॉल](HI-Sensor-and-Firewall) - AF_PACKET, nftables, काउंटर और डिकॉय सेवाएँ
- [लर्निंग और लॉग्स](HI-Learning-and-Logs) - फ़ॉल्स-पॉज़िटिव फ़ीडबैक और लॉग कैलिब्रेशन
- [Telegram](HI-Telegram) - प्रत्यक्ष सूचनाएँ, रिले, नीतियाँ और डाइजेस्ट डिलीवरी
- [FastNetMon](HI-FastNetMon) - कैरियर-ग्रेड वेबहुक एकीकरण
- [समस्या निवारण](HI-Troubleshooting) - डायग्नोस्टिक्स और रिकवरी
- [विकास](HI-Development) - बिल्ड, परीक्षण, बेंचमार्क और योगदान वर्कफ़्लो

## स्रोत दस्तावेज़

- [आर्किटेक्चर](../docs/architecture.md)
- [टेक स्टैक](../docs/tech-stack.md)
- [प्रोटोकॉल और API](../docs/protocols.md)
- [Nginx/Angie/Apache HTTPS नोट्स](../docs/agent-https-protection-notes.md)
- [लिगेसी OS संगतता](../docs/legacy-os-compatibility-plan.md)
- [FastNetMon गाइड](../docs/fastnetmon-integration.md)

## सुरक्षा नोट्स

कभी भी `.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram क्रेडेंशियल या प्राइवेट बंडल-साइनिंग कुंजियाँ कमिट न करें। एडमिन और क्लस्टर बियरर टोकन को अलग-अलग रखें। अंतर्निर्मित loopback और RFC1918 रेंज हमेशा वाइटलिस्टेड रहती हैं; ऑपरेटर और मॉनिटरिंग नेटवर्क को `ATTACK_ANALYZER_WHITELIST` के माध्यम से स्पष्ट रूप से जोड़ें।
