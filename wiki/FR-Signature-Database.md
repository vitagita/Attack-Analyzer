# Base de signatures

**Langues / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · **Français** · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

La base de signatures compilée combine des règles sélectionnées, des flux de menaces importés et du renseignement supplémentaire. Le moteur utilise la correspondance multi-motifs SIMD pour une première étape rapide et une vérification regex linéaire pour la validation finale.

## Sources des flux

Le projet prend en charge :

- CISA KEV
- ProjectDiscovery Nuclei templates
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- Règles intégrées sélectionnées

Le nombre actif et la version du paquet sont exposés via `/api/v1/sigdb/stats` et `/api/v1/sigdb/bundle`.

## Cycle de vie du paquet

1. Récupérer les flux et reconstruire `bundle.json`.
2. Exécuter la porte de sécurité contre les faux positifs.
3. Signer le paquet avec Ed25519.
4. Le compresser avec zstd.
5. Publier un manifeste.
6. Éventuellement déployer un canari sur les IDs d'agents sélectionnés.
7. Le promouvoir sur l'ensemble du cluster ou revenir au paquet précédent.

Ne publiez ni ne distribuez jamais une clé privée de signature aux agents. Les agents n'ont besoin que de `ATTACK_ANALYZER_BUNDLE_PUBKEY`.

## Surcharges locales

`overrides.json` permet de modifier le comportement d'une règle sans éditer le paquet source. Utilisez le mode audit pour l'investigation ou le mode désactivation pour un faux positif spécifiquement vérifié.

## Tester des règles

Utilisez `POST /api/v1/sigdb/test` avec une requête brute pour vérifier quelle règle a correspondu ainsi que la latence mesurée.

Utilisez `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` pour rechercher dans les règles compilées.

## Porte de sécurité

La publication est bloquée si la baisse du nombre de règles actives dépasse le seuil configuré. N'utilisez `--force-bundle` qu'après avoir vérifié que la suppression des règles est intentionnelle.

Pour les détails de conception et les données de benchmark, consultez l'[architecture de performance](../specs/002-exploit-signature-db/performance-architecture.md).
