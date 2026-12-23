# ADR 017 — Assistente RAG com abstração de provedor e guarda de PII

- **Status:** aceito
- **Data:** 2026-12-23
- **Etapa:** 15 (`KestrelWard-123320`)
- **Relacionado:** Etapa 6 (MCP/ticket), Etapa 9/11 (motor executa, humano aprova), Etapa 13 (threat-intel), Etapa 14
  (MLOps), `ml-pipeline/dataset_extractor` (padrões de PII/LGPD).

## Contexto

Queremos uma "IA analista" que explique incidentes, correlacione e proponha regras. Três riscos a endereçar de frente:
custo/lock-in de um único provedor de LLM; vazamento de PII para APIs externas; e a LLM "agindo" (aplicando resposta)
em vez de propor.

## Decisão

1. **Abstração de provedor (`LlmProvider`).** Implementações: `stub` (determinístico/offline), `ollama` (local,
   grátis, padrão), e adaptadores finos externos `anthropic`/`deepseek`/`gemini`. Chaves **só do ambiente**. Permite
   100% grátis, 100% pago ou misto. Cada provedor declara `is_local`.

2. **Guarda de PII antes de qualquer envio externo (`pii_guard`).** Reusa os padrões do pipeline de dados e acrescenta
   chaves/segredos/bearer. Política padrão **block** (recusa PII rumo a externo); opção **redact** (envia anonimizado).
   Modelo local vê o texto cru (on-prem). Nunca registra o valor da PII.

3. **A LLM propõe, nunca executa.** Reforçado no system prompt e por uma guarda de saída que reescreve alegações de
   execução para a forma de proposta. Aplicação de resposta é do motor (Etapa 9/11) ou de um humano; ticket via MCP.

4. **RAG leve (BM25, stdlib).** Recupera sobre OCSF + threat-intel + catálogo sem dependências pesadas; determinístico
   e Apache-2.0 trivial. Gancho para backend vetorial (LangChain/LlamaIndex/embeddings) no futuro, sem reescrever o
   resto.

5. **LLMOps.** Evals determinísticos offline (stub) e trace estruturado (sem conteúdo cru para externo) desde já.

## Alternativas consideradas

- **Amarrar a um único provedor (ex.: só OpenAI).** Rejeitada: custo, lock-in e impossibilidade de rodar grátis/on-prem.
- **LangChain/LlamaIndex + embeddings agora.** Adiada: dependências pesadas, custo de embeddings e testes offline mais
  difíceis; BM25 basta para a escala atual e evita lock-in. Fica como backend opcional.
- **Deixar a LLM aplicar respostas.** Rejeitada: viola o princípio de execução pelo motor/humano.
- **Confiar no prompt para proteger PII.** Rejeitada como única proteção: a guarda é código, verificável e testada;
  prompt é frágil.

## Consequências

- **Positivas:** liberdade de provedor (grátis/pago/misto); PII protegida por código e testes; a IA nunca age sozinha;
  RAG grátis e determinístico; evals/trace desde o início.
- **Custos:** BM25 não faz casamento semântico/cross-idioma (identificadores casam bem; perguntas puramente semânticas,
  não) — mitigável com o backend de embeddings opcional; provedores externos sem chave não funcionam (só local/stub);
  a utilidade final depende do provedor escolhido.
