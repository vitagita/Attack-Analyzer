# विकास

**भाषाएँ / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · **हिन्दी** · [日本語](JA-Development) · [한국어](KO-Development)

## आवश्यकताएँ

- Rust 2021 टूलचेन
- बिल्ड होस्ट पर कैश की गई ऑफ़लाइन Cargo निर्भरताएँ
- अंतर्निर्मित JavaScript को सत्यापित करने के लिए केवल Node.js
- पैकेट/फ़ायरवॉल एकीकरण परीक्षणों के लिए Linux विशेषाधिकार

## बिल्ड और परीक्षण

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

दोहराने योग्य रिपॉज़िटरी बिल्ड के लिए offline फ़्लैग का उपयोग करें।

## अंतर्निर्मित UI सत्यापन

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## बेंचमार्क

```bash
cargo run --release --example bench_sigdb
```

## परीक्षण स्थान

- एकीकरण कवरेज के लिए `tests/`
- सिग्नेचर प्रदर्शन के लिए `examples/bench_sigdb.rs`
- पार्सिंग और स्टेट व्यवहार के लिए मॉड्यूल-स्तरीय यूनिट परीक्षण

## प्रोडक्शन परिवर्तन से पहले

1. बदले गए व्यवहार के लिए एक केंद्रित परीक्षण जोड़ें।
2. सभी टारगेट्स चलाएँ।
3. रिलीज़ बाइनरी बिल्ड करें।
4. जब UI कोड बदले तो अंतर्निर्मित JavaScript को सत्यापित करें।
5. वाइटलिस्ट और क्लस्टर इनवेरिएंट्स सत्यापित करें।
6. जब फ़ीड कोड बदले तो सिग्नेचर बंडल बनाएँ और सत्यापित करें।
7. बंडल प्रमोशन के लिए FP Safety Gate और कैनरी रोलआउट का उपयोग करें।

## योगदान की सीमाएँ

- केवल Pure Rust: कोई Python रनटाइम, इम्पोर्टर, बिल्ड स्क्रिप्ट या इंस्टॉलर नहीं
- वाइटलिस्ट और anti-poisoning इनवेरिएंट्स बनाए रखें
- सीक्रेट्स को सोर्स कंट्रोल से बाहर रखें
- असंबंधित वर्कटीज़ या ऑपरेटर इन्फ़्रास्ट्रक्चर को संशोधित न करें
