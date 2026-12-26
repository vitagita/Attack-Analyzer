# Apprentissage et journaux

**Langues / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · **Français** · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

Le sous-système d'apprentissage réduit les faux positifs et calibre le comportement du détecteur sur du trafic connu.

## Mode apprentissage

Le mode apprentissage peut être activé pour une durée de 1 à 720 heures :

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

Les événements marqués en mode apprentissage sont uniquement en audit : ils ne comptabilisent pas de strikes et ne déclenchent pas de bannissements automatiques.

## Retour en un clic

- **Pas une attaque (`Not an attack`)** : débloque la cible, l'ajoute au chemin autorisé/corpus si applicable, et désactive ou passe en audit la règle impliquée.
- **Confirmer l'attaque (`Confirm attack`)** : bannit la cible, envoie un delta de cluster et escalade la règle impliquée.

## Chemins autorisés

`allow_paths.json` contient les chemins de requête vérifiés. Les formes évasives sont toujours vérifiées avant l'application d'une exception, notamment la traversée de répertoires, l'encodage, les métacaractères shell et les caractères de contrôle.

## Corpus propre

`clean_corpus.json` fournit des requêtes connues comme légitimes à la porte de sécurité FP. Il sert aussi à éviter de réintroduire un faux positif lors de la reconstruction du paquet.

## Observateurs de journaux

L'observateur tail Pure Rust peut suivre :

- Nginx et Angie
- Les journaux d'authentification SSH et SFTP
- Les journaux FreePBX, FreeSWITCH et VoIP
- Des motifs linéaires personnalisés regex-automata

Il suit les remplacements logrotate et les changements d'inode sans Python ni enveloppes shell tail.

## Calibration

Utilisez la calibration des journaux en lecture seule avant de modifier le comportement en production :

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

La calibration signale les correspondances sans créer de bannissements ni modifier l'état.
