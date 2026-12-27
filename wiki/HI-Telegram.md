# Telegram सूचनाएँ

**भाषाएँ / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · **हिन्दी** · [日本語](JA-Telegram) · [한국어](KO-Telegram)

Telegram डिलीवरी डायरेक्ट Bot API कॉल, क्लस्टर रिले, रूट-विशिष्ट नीतियों और प्रति घंटे डाइजेस्ट का समर्थन करती है।

## प्रत्यक्ष कॉन्फ़िगरेशन

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

सेट करें:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

डिफ़ॉल्ट API बेस `https://api.telegram.org` है। लॉग में टोकन को छिपाया (redacted) जाता है।

## डिलीवरी नीतियाँ

नीतियाँ प्रति श्रेणी कॉन्फ़िगर की जाती हैं:

- `immediate`: तुरंत भेजें
- `digest`: अगले फ़्लश तक जमा करें
- `off`: दबा दें (suppress)
- `inherit`: डिफ़ॉल्ट श्रेणी व्यवहार का पालन करें

बार-बार आने वाले स्कैनर्स और `dropped_by_nft` इवेंट्स के लिए डाइजेस्ट डिलीवरी उपयोगी है।

## क्लस्टर रिले

एजेंट `POST /api/v1/cluster/telegram/relay` के साथ किसी Telegram अनुरोध को सेंट्रल सर्वर या किसी अन्य पहुँच योग्य नोड पर रिले कर सकता है। इससे प्रत्येक एज नोड पर सीधे Telegram या आउटबाउंड नेटवर्क एक्सेस होने की आवश्यकता नहीं रहती।

## PPS चार्ट अलर्ट

जब कोई नोड `ATTACK_ANALYZER_UNDER_ATTACK_PPS` को पार करता है, तो सेंट्रल सर्वर मेमोरी में 640×260 इंडेक्स्ड PNG चार्ट रेंडर करता है (बिना बाहरी क्रेट्स के) और उसे संक्षिप्त कैप्शन (वर्तमान/पीक PPS, पैकेट संख्या, इवेंट, बैन, शीर्ष `port/proto`, शीर्ष IP) के साथ `sendPhoto` के ज़रिए भेजता है। प्रति नोड 300 सेकंड का कूलडाउन अलर्ट स्पैम रोकता है।

यदि सर्वर से Telegram तक सीधी पहुँच विफल हो जाती है, तो PNG को base64 में एन्कोड करके किसी ऑनलाइन बाहरी एजेंट के माध्यम से `POST /api/v1/cluster/telegram/relay` (`photo_b64`, `caption`) द्वारा रिले किया जाता है।

## मैन्युअल संचालन

- डिलीवरी परीक्षण: `POST /api/v1/telegram/test`
- किसी नोड का वर्तमान PPS चार्ट भेजें: `POST /api/v1/cluster/agents/{id}/send-chart`
- डाइजेस्ट फ़्लश करें: `POST /api/v1/telegram/digest/flush`

UI वर्तमान नीति, लंबित डाइजेस्ट बकेट और प्रत्येक एजेंट कार्ड पर चार्ट भेजने का बटन दिखाता है।
