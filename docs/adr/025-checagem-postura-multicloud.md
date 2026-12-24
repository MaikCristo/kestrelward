# ADR 025 — Checagem de postura multi-nuvem (opt-in, offline, read-only)

- Status: aceito
- Data: 2026-12-24
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

A matriz Purple Team marcava duas lacunas de **postura de nuvem**: TLS ativo (Categoria 4) e permissões abertas em
bucket/DB (Categoria 2). São vetores reais, mas **não são decisão de borda**: uma versão de TLS obsoleta, um bucket
público ou um banco com ingresso `0.0.0.0/0` se decidem na configuração da nuvem (IaC/CSPM), não no middleware.

O KestrelWard precisa cobrir isso sem fingir ser o que não é. Um CSPM completo (Prowler, ScoutSuite, Defender for
Cloud) está fora de escopo. O que cabe é uma checagem **focada** nos poucos itens que mais impactam a superfície que o
KestrelWard protege, e que respeite as regras do projeto: nunca sondar alvo de terceiros/prod, nunca ler credenciais.

## Decisão

Um analisador de conformidade **offline, read-only e opt-in** em `tools/KestrelWard.Posture` (Python, stdlib-only,
sem mudança no Core):

- **Entrada**: um *snapshot* JSON que o operador exporta da SUA infra autorizada. O analisador só lê esse arquivo —
  não chama API de nuvem, não lê credenciais, não resolve DNS, não toca a rede. É a antítese do `KestrelWard.Adversary`.
- **Modelo normalizado** (`posture_model`): `TlsEndpoint`, `StorageBucket`, `Database`, `AppEdge`, independentes de
  provedor, com `Finding` (regra, severidade, recurso, recomendação).
- **Regras** (`posture_checks`, funções puras): TLS (HTTPS forçado, versão mínima >= 1.2, HSTS); buckets (leitura/
  escrita pública, bloqueio de acesso público como defesa em profundidade); DB (ingresso `0.0.0.0/0` via `ipaddress`,
  TLS obrigatório); e o opt-in da própria borda KestrelWard (montado? opt-ins monitor-only recomendados ligados? — só
  aviso, nunca falha).
- **Adaptadores multi-nuvem** (`posture_providers`): AWS, GCP, Azure, Cloudflare e nginx mapeiam a configuração
  nativa-ish para o modelo; `load_many` une várias nuvens numa avaliação só (a regra multi-nuvem do projeto).
- **CLI** (`posture_scan`): relatório Markdown + JSON; sai != 0 a partir de `--fail-on` (padrão `high`), para servir de
  gate de conformidade opcional no pipeline do operador.

## Alternativas consideradas

- **Checagem ao vivo contra a nuvem** (chamar as APIs) — rejeitado: exigiria credenciais e tocaria recursos reais,
  violando as regras de escopo. O modelo de snapshot offline mantém o analisador seguro e determinístico/testável.
- **Bloquear na borda** (ex.: recusar tráfego se o DB estiver exposto) — rejeitado: postura de nuvem não é observável
  no tráfego da borda; seria teatro.
- **Integrar um CSPM existente** — fora de escopo e pesado; a checagem focada cobre o essencial sem a dependência.

## Consequências

- As duas lacunas de postura fecham com **✅ Etapa 17**, com o limite explícito: KestrelWard **aponta e recomenda**,
  não corrige nem bloqueia; não substitui um CSPM completo.
- Honra a regra multi-nuvem (AWS/GCP/Azure/Cloudflare/nginx) e a de segurança (offline, read-only, sem credenciais).
- Nenhuma mudança no Core — `verb` inalterado. +24 testes. O parser de nginx é best-effort para padrões comuns
  (documentado), não um parser completo de configuração.
- Pendente (follow-up): prova de retenção/exclusão de dados e cabeçalho opcional de transparência de IA (Categoria 4).
