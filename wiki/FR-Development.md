# Développement

**Langues / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · **Français** · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## Prérequis

- Chaîne d'outils Rust 2021
- Dépendances Cargo hors ligne en cache sur l'hôte de compilation
- Node.js uniquement pour valider le JavaScript intégré
- Privilèges Linux pour les tests d'intégration paquets/pare-feu

## Compilation et tests

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

Utilisez l'option hors ligne pour des compilations reproductibles du dépôt.

## Validation de l'UI intégrée

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## Benchmarks

```bash
cargo run --release --example bench_sigdb
```

## Emplacement des tests

- `tests/` pour la couverture d'intégration
- `examples/bench_sigdb.rs` pour les performances de signatures
- Tests unitaires au niveau des modules pour l'analyse et le comportement de l'état

## Avant une modification en production

1. Ajouter un test ciblé pour le comportement modifié.
2. Exécuter toutes les cibles.
3. Compiler le binaire release.
4. Valider le JavaScript intégré lorsque le code de l'UI change.
5. Vérifier les invariants de liste blanche et de cluster.
6. Construire et vérifier le paquet de signatures lorsque le code des flux change.
7. Utiliser la porte de sécurité FP et le déploiement canari pour la promotion du paquet.

## Limites de contribution

- Pure Rust uniquement : aucun runtime Python, importateur, script de compilation ni installateur
- Préserver les invariants de liste blanche et d'anti-empoisonnement
- Garder les secrets hors du contrôle de version
- Ne pas modifier les arbres de travail non liés ni l'infrastructure opérateur
