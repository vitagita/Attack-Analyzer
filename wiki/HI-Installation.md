# इंस्टॉलेशन

**भाषाएँ / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · **हिन्दी** · [日本語](JA-Installation) · [한국어](KO-Installation)

## आवश्यकताएँ

- Linux या कोई समर्थित Unix-जैसा ऑपरेटिंग सिस्टम
- बंडल-सक्षम प्रोसेस के लिए कम से कम 128 MiB RAM
- फ़ायरवॉल एकीकरण के लिए `nftables` या `iptables`
- फ़ायरवॉल परिवर्तनों के लिए Root या `CAP_NET_ADMIN`
- `AF_PACKET` के लिए Root या `CAP_NET_RAW`
- मल्टी-नोड डिप्लॉयमेंट के लिए एक अलग क्लस्टर एजेंट टोकन

## ऑफ़लाइन वितरण

रिपॉज़िटरी रिलीज़ टारबॉल में `attack-analyzer` बाइनरी, सिग्नेचर बंडल, systemd यूनिट्स और इंस्टॉल निर्देश होने चाहिए। इसे टारगेट होस्ट पर कॉपी करें और इंस्टॉलेशन से पहले `SHA256SUMS` सत्यापित करें।

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## स्टैंडअलोन

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` केवल लोकल डेवलपमेंट के लिए है।

## सेंट्रल सर्वर

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

सेंट्रल सर्वर पर `nftables` तब तक सक्षम न करें जब तक कि वह जानबूझकर एज फ़ायरवॉल के रूप में कार्य न कर रहा हो। प्रोडक्शन सर्वर सामान्यतः `--firewall=false` का उपयोग करते हैं।

## एज एजेंट

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

`ATTACK_ANALYZER_IFACE` को अपने बाहरी NIC पर सेट करें ताकि आंतरिक VPN या loopback ट्रैफ़िक PPS रीडिंग को न बढ़ाए।

## HTTPS मिरर

Nginx या Angie मिरर कॉन्फ़िगरेशन इस प्रकार रखें कि `:443` अनुरोध `POST /api/v1/inspect` पर कॉपी हों। इसे fail-open रखें ताकि एनालाइज़र बंद होने पर भी यह हमेशा `204 No Content` लौटाए। [प्रोटोकॉल दस्तावेज़](../docs/protocols.md) देखें।

## systemd

उदाहरण यूनिट्स [`deploy/systemd`](../deploy/systemd/) में उपलब्ध हैं। अपडेट सर्विस और टाइमर को निर्धारित UTC शेड्यूल पर फ़ीड रिफ़्रेश और बंडल प्रकाशन चलाना चाहिए।
