# ADR 004 — Rótulo de Engajamento Assinado (Ground-Truth do Dataset)

- **Status:** Aceito (v0.3.0)
- **Data:** 2026-12-19
- **Ticket:** KestrelWard-123303
- **Autores:** KestrelWard Core Security Architecture

## Contexto

O objetivo de longo prazo do KestrelWard é um **defensor que aprende**. Aprendizado supervisionado
exige um **dataset rotulado**: saber, com confiança, quais eventos vieram de uma **simulação de ataque
autorizada** (o `KestrelWard.Adversary` dentro de um engajamento controlado) e quais são tráfego real.

Sem rótulo confiável, o pipeline de ML só tem heurísticas (entropia, reuso de canary) — suficiente para
detecção de anomalia, mas não para treinar/avaliar um classificador com ground-truth. A Etapa 2 estabelece
esse alicerce.

### Risco a evitar

Um rótulo transportado por cabeçalho HTTP é controlado pelo cliente. Se o rótulo influenciasse a defesa
(ex.: "tráfego de teste não é bloqueado"), um atacante real poderia forjar o cabeçalho e obter um **bypass**.
E, mesmo sem alterar a defesa, um cabeçalho forjado poderia **poluir o dataset**.

## Decisão

1. **Token de engajamento assinado.** Cabeçalho `X-KestrelWard-Engagement` no formato
   `v1.<id>.<expiryUnix>.<b64url(hmac_sha256(key, "v1.<id>.<expiryUnix>"))>`. O `<id>` é restrito a
   `[A-Za-z0-9_-]` (sem pontos) para separação inequívoca.
2. **Verificação HMAC-SHA256 com chave compartilhada** entre o orquestrador do engajamento e o defensor,
   com **expiração** (anti-replay) e **comparação de tempo constante**. Chave ausente ⇒ claim aceito como
   *presente porém não verificado*.
3. **O rótulo é exclusivamente telemetria.** Ele é gravado no bloco OCSF `engagement`
   (`present`, `verified`, `engagement_id`, `is_authorized_test`) e **nunca** altera decisões de
   bloqueio/deception. Assim, um cabeçalho forjado não é bypass; no máximo vira `verified: false` — que é,
   por si só, um sinal de que alguém tentou forjar o rótulo.
4. **`is_authorized_test = present && verified`** é o ground-truth. Tráfego sem claim ⇒ `engagement: null`.
5. **O rótulo não é feature de ML.** Entra como alvo supervisionado no `dataset_extractor.py`, nunca no
   vetor de features — evita vazamento de rótulo (label leakage) no treino.
6. **A chave do atacante vem só do ambiente** (`KESTRELWARD_ENGAGEMENT_KEY`), nunca por argumento de CLI,
   evitando vazamento em `argv`/`ps`/logs.

## Consequências

- **Positivas:** dataset rotulado confiável e verificável; a invariante "telemetria-only" elimina a classe
  de risco de bypass por cabeçalho; claims forjados viram sinal defensivo; API pública inalterada
  (`AddKestrelWard` + `UseKestrelWard`), rótulo habilitado por padrão por ser seguro.
- **Trade-offs:** requer distribuir uma chave HMAC compartilhada ao ambiente de engajamento. Uma evolução
  futura (Etapa 3) pode migrar para **assinatura assimétrica (Ed25519)** no escopo do agente, eliminando a
  chave simétrica compartilhada.
- **Operação:** em SEC, definir `KestrelWard:Engagement:SigningKey` (via secret/env) no defensor e
  `KESTRELWARD_ENGAGEMENT_KEY` no atacante. A integração ponta-a-ponta é coberta por testes de unidade do
  `HmacEngagementLabeler`; a validação em produção controlada ocorre no ambiente SEC.
