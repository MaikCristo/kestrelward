# ADR 019 — Inspeção de corpo na borda (monitor-only) e injeção de prompt

- Status: aceito
- Data: 2026-12-23
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

Até a Etapa 16 o motor inspecionava assinaturas apenas sobre a URL (path+query) e o User-Agent. Dois ataques de alto
valor chegam pelo **corpo** da requisição e passavam despercebidos na borda:

1. **Injeção de prompt** (OWASP LLM01) nos endpoints de IA do cliente — o payload vai no JSON do body.
2. **SQLi/XSS e afins enviados no corpo** (POST/PUT com JSON ou form), não na query.

O pente-fino Purple Team (matriz `docs/PURPLE-TEAM-COBERTURA.md`) marcou isso como lacuna. Precisávamos fechá-la sem
comprometer a honestidade do produto nem a latência do hot-path, e sem quebrar o `verb` (consumidor do `Core`).

## Decisão

1. **Novo alvo de assinatura `target: body`** (`SignatureTarget.Body`) e `IRequestSignatureInspector.InspectBody`, que
   roda as regras de **conteúdo** (as de alvo `url`, pois os mesmos payloads chegam por query OU por body) mais as de
   alvo `body`.
2. **Nova família `KW-SIG-LLM01`** (injeção de prompt, PT+EN): override de instruções, exfiltração de system prompt,
   jailbreaks conhecidos.
3. **Opt-in** via `BodyInspectionEnabled` (padrão `false`) e **monitor-only**: as detecções de corpo vão para o campo
   OCSF `body_signatures` e **nunca** entram sozinhas na decisão de bloqueio. A borda vê o HTTP, não a lógica de
   negócio do endpoint; o reforço fica a cargo do operador, depois de validar com tráfego real.
4. **Limites de hot-path:** o corpo é lido **uma vez** com `EnableBuffering` (o backend ainda o relê), com teto
   `MaxBodyInspectionBytes` (64 KiB) e apenas para tipos textuais (JSON/form/multipart/XML/`text/*`/GraphQL). O padrão
   de leitura segura reaproveita o já usado na Etapa 10 (`AuthAbuseDetector`).
5. **API puramente aditiva:** novo valor de enum, método de interface com implementação default, opções com default
   seguro e campo OCSF novo. Nenhum contrato existente muda → `verb` inalterado.

## Alternativas consideradas

- **Bloquear com base no corpo por padrão:** rejeitada. A borda não conhece a autorização/lógica do endpoint; um
  falso-positivo no corpo quebraria tráfego legítimo. Monitor-por-padrão é a postura honesta e conservadora do projeto.
- **Marcar cada família de conteúdo com `inspect_body: true`:** rejeitada por ora — exigiria editar ~19 YAMLs e ampliar
  a superfície de FP. Reusar as regras de alvo `url` sobre o corpo é mais simples e semanticamente correto.
- **Bloquear injeção de prompt por regex:** rejeitada como garantia. Marcadores literais têm recall baixo (paráfrase
  evade). É sinal de triagem; a defesa real do endpoint de IA é estrutural (ver `docs/RAG-ANALYST.md` e `prompt_guard`).

## Consequências

- Custo: ler o corpo e rodar as assinaturas de conteúdo também sobre ele — por isso é opt-in, limitado por tipo e teto.
- O `Core` muda → **bump de versão do pacote** e reteste do `verb` (feito ao fim da etapa).
- Validação sob o runtime **.NET 8 real** é obrigatória (lição da CI da Etapa 14): a família nova tem uma regex
  NonBacktracking. 316/316 sob .NET 8.0.34 e .NET 10.
