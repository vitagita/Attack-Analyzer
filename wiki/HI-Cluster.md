# क्लस्टर संचालन

**भाषाएँ / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · **हिन्दी** · [日本語](JA-Cluster) · [한국어](KO-Cluster)

एक क्लस्टर में एक सेंट्रल सर्वर और एक या अधिक local-first एज एजेंट होते हैं।

```mermaid
flowchart LR
  Agent1[edge-01] -->|heartbeat and reports| Server[central server]
  Agent2[edge-02] -->|heartbeat and reports| Server
  Agent3[edge-03] -->|heartbeat and reports| Server
  Server -->|ban deltas| Agent1
  Server -->|ban deltas| Agent2
  Server -->|ban deltas| Agent3
  Server -->|signed bundle manifest| Agent1
```

## सर्वर

सर्वर एजेंटों को पंजीकृत करता है, रिपोर्ट किए गए बैन की anti-poisoning नियमों के विरुद्ध जाँच करता है, `ban_seq` बनाए रखता है, और हर सर्वर ऑटो-बैन को डेल्टा जर्नल में प्रकाशित करता है।

## एजेंट

यदि सेंट्रल सर्वर अनुपलब्ध हो तब भी एजेंट लोकल डिटेक्शन और ब्लॉक तुरंत लागू करता है। यह समय-समय पर इवेंट्स और लोकल बैन की रिपोर्ट करता है, और इंक्रीमेंटल बैन डेल्टा खींचता है।

## प्रमाणीकरण

सभी क्लस्टर कॉल पर `ATTACK_ANALYZER_AGENT_TOKEN` का उपयोग करें:

- `Authorization: Bearer <agent-token>`
- एडमिनिस्ट्रेटिव UI `ATTACK_ANALYZER_TOKEN` का उपयोग करता है
- निरस्त (revoked) एजेंटों को `403 Forbidden` मिलता है

एडमिन टोकन को कभी भी क्लस्टर टोकन के रूप में पुनः उपयोग न करें।

## सिंक्रोनाइज़ेशन

बैन डेल्टा एंडपॉइंट `since_seq=N` स्वीकार करता है:

- `add`: कोई बैन जोड़ें या बदलें
- `remove`: कोई बैन हटाएँ
- `full_sync=true`: डेल्टा विंडो पार हो जाने के बाद एजेंट के दृश्य को पूरी तरह बदलें

सर्वर एक हस्ताक्षरित बंडल मैनिफ़ेस्ट और बंडल डाउनलोड एंडपॉइंट्स भी प्रदान करता है। बंडल को हॉट-लोड करने से पहले एजेंट Ed25519 सिग्नेचर सत्यापित करते हैं।

## एंटी-पॉइज़निंग

किसी रिपोर्ट किए गए बैन को स्वीकार करने से पहले सर्वर:

- IP या CIDR को सत्यापित करता है
- वाइटलिस्ट से ओवरलैप करने वाले टारगेट को अस्वीकार करता है
- पंजीकृत एजेंट IP को अस्वीकार करता है
- मौजूदा स्थायी बैन को TTL डाउनग्रेड से सुरक्षित रखता है

## एजेंट स्वास्थ्य और PPS टेलीमेट्री

सर्वर हार्टबीट ताज़गी के आधार पर एजेंटों को `online` या `offline` के रूप में वर्गीकृत करता है और प्रत्येक नोड के लिए 60 सैंपल का रोलिंग `pps_history` सहेजता है। हार्टबीट में नवीनतम `wave` सारांश (`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`) भी होता है।

UI एजेंट कार्ड पर इनलाइन स्पार्कलाइन, एक संयुक्त लाइव PPS चार्ट और किसी नोड के PNG चार्ट को Telegram पर भेजने के लिए एक मैन्युअल बटन (`POST /api/v1/cluster/agents/{id}/send-chart`) दिखाता है।
