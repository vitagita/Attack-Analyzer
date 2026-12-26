# Banco de dados de assinaturas

**Idiomas / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · **Português** · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

O banco de dados de assinaturas compilado combina regras curadas, feeds de ameaças importados e inteligência de ameaças extra. O motor utiliza correspondência de múltiplos padrões com SIMD para um primeiro estágio rápido e verificação de expressões regulares lineares para validação final.

## Fontes de feeds

O projeto suporta:

- CISA KEV
- Templates Nuclei da ProjectDiscovery
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- Regras curadas integradas

A contagem ativa e a versão do pacote são informadas por `/api/v1/sigdb/stats` e `/api/v1/sigdb/bundle`.

## Ciclo de vida do pacote

1. Baixar os feeds e reconstruir `bundle.json`.
2. Executar o gate de segurança contra falsos positivos (FP Safety Gate).
3. Assinar o pacote com Ed25519.
4. Compactar com zstd.
5. Publicar um manifesto.
6. Opcionalmente preparar uma versão canário para IDs de agente selecionados.
7. Promover em todo o cluster ou reverter para o pacote anterior.

Nunca publique nem distribua uma chave privada de assinatura para os agentes. Os agentes precisam apenas de `ATTACK_ANALYZER_BUNDLE_PUBKEY`.

## Substituições locais

`overrides.json` pode alterar o comportamento de regras sem editar o pacote fonte. Use o modo auditoria para investigação ou o modo desabilitado para um falso positivo verificado especificamente.

## Testando regras

Use `POST /api/v1/sigdb/test` com uma requisição bruta para inspecionar qual regra correspondeu e a latência medida.

Use `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` para pesquisar regras compiladas.

## Gate de segurança

A publicação é bloqueada se a queda nas regras ativas exceder o limite configurado. Use `--force-bundle` apenas após verificar que o conjunto de regras removido é intencional.

Para detalhes de design e dados de benchmark, leia a [arquitetura de desempenho](../specs/002-exploit-signature-db/performance-architecture.md).
