# सेंसर और फ़ायरवॉल

**भाषाएँ / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · **हिन्दी** · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## AF_PACKET सेंसर

Linux पर पैसिव सेंसर `SOCK_RAW` और `ETH_P_ALL` का उपयोग करता है। यह Ethernet II, VLAN और रॉ L3 IPv4/IPv6 फ़्रेम को पार्स कर सकता है।

इसे ऐसे सक्षम करें:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

इसके लिए root या `CAP_NET_RAW` आवश्यक है।

## पहचाने गए सिग्नल

- TCP XMAS, NULL, SYN-FIN और हाई-पोर्ट-काउंट स्कैन
- DPI सक्रिय प्रोब
- UDP/443 पर GREASE QUIC प्रोब
- SIP स्कैनर
- HTTP-over-UDP स्कैनर
- प्लेनटेक्स्ट HTTP एक्सप्लॉइट सिग्नेचर
- TLS ClientHello मेटाडेटा और फ़िंगरप्रिंट सिग्नल

पहले से ब्लॉक किए गए IP से आने वाले दोहराए गए पैकेट को `dropped_by_nft` चिह्नित किया जाता है और वे मौजूदा TTL को नहीं बढ़ाते हैं।

## nftables

फ़ायरवॉल ब्लॉक और वाइटलिस्ट किए गए IPv4/IPv6 पतों के लिए नामित सेट्स का उपयोग करता है। अपडेट हर 50 ms पर बैच किए जाते हैं और काउंटर हर पाँच सेकंड में एकत्र किए जाते हैं।

नियमों का क्रम है:

1. स्थापित/संबंधित कनेक्शन (Established/related)
2. वाइटलिस्ट
3. `counter drop` के साथ ब्लॉक किए गए IP/CIDR सेट्स

इसके लिए root या `CAP_NET_ADMIN` आवश्यक है।

## CIDR ओवरलैप प्रबंधन

इंटरवल ओवरलैप त्रुटियों से बचने के लिए ब्लॉक किए गए सेट्स `auto-merge` का उपयोग नहीं करते हैं। एक विस्तृत CIDR जोड़ने से पहले किसी भी ओवरलैप करने वाली एकल-IP प्रविष्टियों को हटा दें।

## iptables फ़ॉलबैक

यदि nftables अनुपलब्ध है, तो एनालाइज़र IPv4 और IPv6 के लिए `ATTACK_ANALYZER` चेन बनाए रख सकता है। पुराने iptables संस्करणों पर इस फ़ॉलबैक की संगतता सीमाएँ हैं।

## PPS स्पाइक ट्रैकिंग (Smokescreen CMS)

एक निश्चित 128 KB Count-Min Sketch और 16-स्लॉट Space-Saving Top-K ट्रैकर `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (डिफ़ॉल्ट `5000`) के विरुद्ध ट्रैफ़िक की निगरानी करते हैं। सीमा पार होने पर, एजेंट `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports` (जैसे `443/udp`, `443/syn`), `top_sources`, `smokescreen_events`, और `wave_bans` रिकॉर्ड करता है।

केवल उच्च PPS से पते बैन नहीं होते — केवल सिग्नेचर या L4 ह्यूरिस्टिक्स से मेल खाने वाला ट्रैफ़िक ही ब्लॉक किया जाता है। यदि आप चाहते हैं कि 60 सेकंड में उतने अलग हमलावर दिखने पर IPv4 `/24` स्वतः बैन हो जाए, तो `ATTACK_ANALYZER_AUTO_AGG_24` (जैसे `5`) सेट करें (वाइटलिस्ट ओवरलैप अस्वीकार किए जाते हैं)।

`AF_PACKET` और `nftables` केवल Linux पर उपलब्ध हैं।

## UDP सेंसर और डिकॉय

वैकल्पिक UDP लिसनर QUIC, DNS या SIP मिमिक्री प्रदान कर सकता है। उत्तर का आकार कभी भी प्रोब के आकार से अधिक नहीं हो सकता, और प्रत्येक IP को हर दो सेकंड में अधिकतम एक मिमिक प्रतिक्रिया तक सीमित किया जाता है।

सक्रिय TCP/UDP डिकॉय पोर्ट्स को `ATTACK_ANALYZER_DECOY_TCP` और `ATTACK_ANALYZER_DECOY_UDP` के माध्यम से भी कॉन्फ़िगर किया जा सकता है।
