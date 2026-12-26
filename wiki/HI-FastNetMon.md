# FastNetMon एकीकरण

**भाषाएँ / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · **हिन्दी** · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

कैरियर एकीकरण FastNetMon Community और Advanced सिग्नल स्वीकार करता है और ऑपरेटर के स्वामित्व वाले बैन या केवल-सिग्नल प्रबंधन लागू करता है।

[विस्तृत एकीकरण गाइड](../docs/fastnetmon-integration.md) देखें।

## मोड

- `signal_only`: कोई लोकल ब्लॉकिंग कार्रवाई किए बिना घटना रिकॉर्ड करें
- `sync_bans`: सिंक्रोनाइज़्ड ब्लैकलिस्ट स्टेट बनाए रखें
- `blackhole`: अपस्ट्रीम या FastNetMon Advanced ब्लैकहोल कार्रवाई प्रकाशित करें
- `unban`: FastNetMon के स्वामित्व वाला बैन हटाएँ

## कॉन्फ़िगरेशन

सेट करें:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- एनालाइज़र कॉन्फ़िगरेशन में सुरक्षित प्रीफ़िक्स और प्रति-मोड नीति

## स्वामित्व

इसके एकीकरण द्वारा केवल FastNetMon स्वामित्व से चिह्नित प्रविष्टियों को ही हटाया जाना चाहिए। एनालाइज़र के स्वामित्व वाले बैन को किसी FastNetMon अनबैन अनुरोध द्वारा ओवरराइट नहीं किया जाना चाहिए।

## रेट लिमिटिंग और रीप्ले सुरक्षा

वेबहुक टोकन, अनुरोध सीमाएँ और सुरक्षित-प्रीफ़िक्स जाँच लागू करें। कैरियर सिग्नल को एजेंटों तक केवल प्रमाणित क्लस्टर एंडपॉइंट्स के माध्यम से रिले करें।
