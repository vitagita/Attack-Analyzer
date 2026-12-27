# REST और SSE API

**भाषाएँ / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · **हिन्दी** · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

यह API JSON का उपयोग करता है और उसी Axum प्रोसेस द्वारा सर्व किया जाता है जो Web UI को सर्व करता है।

## प्रमाणीकरण

- एडमिनिस्ट्रेटिव एंडपॉइंट्स के लिए `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>` आवश्यक है
- क्लस्टर एंडपॉइंट्स के लिए `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>` आवश्यक है
- `/api/v1/health` सार्वजनिक है
- `/` और `/index.html` अंतर्निर्मित UI को सार्वजनिक रूप से सर्व करते हैं
- `GET /api/v1/stream` EventSource के लिए `?token=<token>` भी स्वीकार करता है

## मुख्य एंडपॉइंट्स

| एंडपॉइंट | उद्देश्य |
|---|---|
| `GET /api/v1/health` | जीवंतता जाँच (Liveness) |
| `GET /api/v1/status` | रनटाइम सारांश |
| `GET /api/v1/honeypot` | स्टेट स्नैपशॉट |
| `PUT /api/v1/honeypot/config` | रनटाइम कॉन्फ़िगरेशन |
| `POST /api/v1/honeypot/block` | एक IP या CIDR को बैन करें |
| `POST /api/v1/honeypot/block-batch` | एकाधिक टारगेट्स को बैन करें |
| `DELETE /api/v1/honeypot/unblock/{target}` | कोई बैन हटाएँ |
| `POST /api/v1/inspect` | Nginx/Angie मिरर निरीक्षण |
| `GET /api/v1/stream` | SSE इवेंट स्ट्रीम |

## सिग्नेचर API

- `GET /api/v1/sigdb/stats`
- `GET /api/v1/sigdb/rules`
- `POST /api/v1/sigdb/test`
- `GET /api/v1/sigdb/bundle`
- `GET/PUT /api/v1/sigdb/feeds`
- `GET/PUT /api/v1/sigdb/overrides`
- `POST /api/v1/sigdb/reload`
- `POST /api/v1/sigdb/rollback`
- `POST /api/v1/sigdb/promote`
- `POST /api/v1/sigdb/update`

## लर्निंग API

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## क्लस्टर API

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (वैकल्पिक `photo_b64` और `caption` स्वीकार करता है)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## सेंसर और FastNetMon API

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Nginx मिरर व्यवहार

मिरर निरीक्षण अधिकतम 64 KiB स्वीकार करता है, और fail-open प्रोसेसिंग के बाद एंडपॉइंट हमेशा `204 No Content` का उत्तर देता है। अनुरोध का निरीक्षण करने से लेटेंसी नहीं बढ़नी चाहिए या ओरिजिन प्रतिक्रिया अवरुद्ध नहीं होनी चाहिए।

सटीक अनुबंध, अनुरोध उदाहरण, क्लस्टर JSON और डेटा-फ़ाइल फ़ॉर्मैट के लिए [docs/protocols.md](../docs/protocols.md) देखें।
