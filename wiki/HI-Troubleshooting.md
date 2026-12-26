# समस्या निवारण

**भाषाएँ / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · **हिन्दी** · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## स्वास्थ्य जाँच

```bash
curl http://127.0.0.1:9095/api/v1/health
```

रनटाइम विवरण के लिए एडमिन Bearer टोकन के साथ `/api/v1/status` का उपयोग करें।

## प्रमाणीकरण विफलताएँ

- एडमिन एंडपॉइंट्स के लिए `ATTACK_ANALYZER_TOKEN` की पुष्टि करें
- क्लस्टर एंडपॉइंट्स के लिए `ATTACK_ANALYZER_AGENT_TOKEN` की पुष्टि करें
- निरस्त (revoked) एजेंटों के लिए `/api/v1/cluster/agents` की जाँच करें
- ब्राउज़र EventSource अनुरोध `?token=` का उपयोग कर सकते हैं

## फ़ायरवॉल पैकेट ड्रॉप नहीं कर रहा है

जाँचें:

- प्रोसेस के पास root या `CAP_NET_ADMIN` है
- `ATTACK_ANALYZER_FIREWALL=true` है
- nftables या iptables मौजूद है
- टारगेट वाइटलिस्टेड नहीं है
- मौजूदा बैन TTL स्थायी या अनुरोधित बैन से लंबा नहीं है
- किसी विस्तृत CIDR के लिए कोई इंटरवल ओवरलैप नहीं है

## पैकेट सेंसर ट्रैफ़िक नहीं देख रहा है

जाँचें:

- प्रोसेस के पास root या `CAP_NET_RAW` है
- `ATTACK_ANALYZER_SNIFF=true` है
- इंटरफ़ेस सेटिंग सही है
- मिरर किया गया ट्रैफ़िक नोड तक पहुँच रहा है
- होस्ट किसी ऐसे कंटेनर के अंदर नहीं है जिसमें रॉ सॉकेट एक्सेस नहीं है

## एजेंट ऑफ़लाइन है

जाँचें:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- क्लस्टर टोकन बेमेल (mismatch)
- सर्वर की पहुँच योग्यता
- एजेंट हार्टबीट लॉग्स

## बंडल सत्यापन विफल हो रहा है

जाँचें:

- पब्लिक कुंजी प्राइवेट साइनिंग कुंजी से मेल खाती है
- बंडल SHA-256 और Ed25519 मान सही हैं
- बंडल डायरेक्टरी पठनीय है
- रोलबैक के लिए पिछला बंडल मौजूद है

## Telegram डिलीवर नहीं हो रहा है

जाँचें:

- बॉट टोकन और चैट ID
- कस्टम API बेस
- श्रेणी नीति
- डाइजेस्ट अंतराल और लंबित डाइजेस्ट स्टेट
- क्लस्टर रिले की पहुँच योग्यता

कभी भी कोई लाइव बॉट टोकन या प्राइवेट कुंजी GitHub इश्यू या लॉग अंश में पेस्ट न करें।
