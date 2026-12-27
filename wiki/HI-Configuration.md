# कॉन्फ़िगरेशन

**भाषाएँ / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · **हिन्दी** · [日本語](JA-Configuration) · [한국어](KO-Configuration)

कॉन्फ़िगरेशन CLI विकल्पों और `ATTACK_ANALYZER_*` एनवायरनमेंट वेरिएबल्स से आता है। CLI मान और एनवायरनमेंट वेरिएबल `clap` द्वारा पार्स किए जाते हैं; स्थायी स्टेट अलग से `state.json` में सहेजा जाता है।

सीक्रेट-मुक्त कॉन्फ़िगरेशन टेम्पलेट के रूप में `.env.example` का उपयोग करें:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

भरी हुई फ़ाइल को कमिट न करें।

## मुख्य सेटिंग्स

| सेटिंग | उद्देश्य |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server`, या `agent` |
| `ATTACK_ANALYZER_HTTP` | REST, SSE, UI और ट्रैप लिसन एड्रेस |
| `ATTACK_ANALYZER_STATE` | एटॉमिक स्टेट फ़ाइल पथ |
| `ATTACK_ANALYZER_TOKEN` | एडमिनिस्ट्रेटिव Bearer टोकन |
| `ATTACK_ANALYZER_AGENT_TOKEN` | क्लस्टर एजेंट Bearer टोकन |
| `ATTACK_ANALYZER_SERVER_URL` | एजेंट मोड के लिए सेंट्रल सर्वर URL |
| `ATTACK_ANALYZER_AGENT_ID` | यूनिक एज-नोड पहचान |
| `ATTACK_ANALYZER_REGION` | वैकल्पिक नोड रीजन लेबल |

## सेंसर और फ़ायरवॉल

| सेटिंग | उद्देश्य |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | पैसिव `AF_PACKET` कैप्चर सक्षम करें |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | पुष्ट स्कैनर डिटेक्शन को 24 घंटे के लिए बैन करें |
| `ATTACK_ANALYZER_IFACE` | इंटरफ़ेस नाम; खाली या `all` का अर्थ सभी इंटरफ़ेस पर सुनना है |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | वह PPS सीमा जो `UNDER_ATTACK` और PNG चार्ट अलर्ट ट्रिगर करती है (डिफ़ॉल्ट `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | पूरे `/24` को बैन करने से पहले 60 सेकंड में यूनिक IPv4 हमलावरों की संख्या (`0` से बंद) |
| `ATTACK_ANALYZER_DECOY_TCP` | कॉमा से अलग किए गए सक्रिय TCP डिकॉय पोर्ट्स |
| `ATTACK_ANALYZER_DECOY_UDP` | कॉमा से अलग किए गए सक्रिय UDP डिकॉय पोर्ट्स |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | NetFlow v5/v9 UDP लिसन एड्रेस (जैसे `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | IPFIX UDP लिसन एड्रेस (जैसे `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | ब्लॉक सेट्स को `nftables` या `iptables` के साथ सिंक करें |
| `ATTACK_ANALYZER_FW_TABLE` | nftables टेबल का नाम |
| `ATTACK_ANALYZER_FW_CHAIN` | iptables फ़ॉलबैक चेन का नाम |
| `ATTACK_ANALYZER_UDP` | वैकल्पिक स्टैंडअलोन UDP प्रोब सेंसर पता |

## नेटवर्क सुरक्षा

`ATTACK_ANALYZER_WHITELIST` कॉमा से अलग किए गए IP और CIDR स्वीकार करता है। Loopback और प्राइवेट रेंज हमेशा सुरक्षित रहती हैं। `ATTACK_ANALYZER_TRUSTED_IPS` उस इन्फ़्रास्ट्रक्चर को चिह्नित करता है जिसे इवेंट इनजेशन और फ़ॉरवर्डेड-IP नियमों के लिए विश्वसनीय माना जाना चाहिए।

कभी भी ऐसा CIDR न जोड़ें जो किसी सुरक्षित रेंज या किसी पंजीकृत क्लस्टर एजेंट पते के साथ ओवरलैप करता हो। वाइटलिस्ट के साथ ओवरलैप करने वाले CIDR बैन अस्वीकार कर दिए जाते हैं।

## सिग्नेचर बंडल

| सेटिंग | उद्देश्य |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | डाउनलोड की गई फ़ीड और ETag कैश |
| `ATTACK_ANALYZER_BUNDLE_DIR` | सक्रिय बंडल और रोलबैक स्टोरेज |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Ed25519 प्राइवेट कुंजी, केवल सर्वर पर प्रयुक्त |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | बंडल सत्यापित करने के लिए प्रयुक्त Ed25519 पब्लिक कुंजी |
| `ATTACK_ANALYZER_CANARY_AGENTS` | चरणबद्ध प्रमोशन के लिए कॉमा से अलग किए गए एजेंट ID |

कुंजियाँ एक बार जनरेट करें, प्राइवेट कुंजी को Git से बाहर रखें, और एजेंटों को केवल पब्लिक कुंजी वितरित करें।

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT`, और `ATTACK_ANALYZER_TG_API_BASE` प्रत्यक्ष Bot API डिलीवरी को कॉन्फ़िगर करते हैं। क्लस्टर एजेंट सेंट्रल सर्वर या किसी अन्य पहुँच योग्य नोड के माध्यम से सूचनाएँ रिले कर सकता है।

## स्टेट फ़ाइल

`state.json` को मोड `0600` के साथ एटॉमिक रूप से लिखा जाता है। इसमें कॉन्फ़िगरेशन, ब्लॉक रिकॉर्ड, विश्वसनीय IP, Telegram सेटिंग्स और सिग्नेचर/लर्निंग स्टेट शामिल होते हैं। इसे कभी भी सर्व नहीं किया जाना चाहिए या सोर्स कंट्रोल में कॉपी नहीं किया जाना चाहिए।
