# Prova da Etapa 15 (local): assistente RAG com abstração de provedor e guarda de PII

**Ambiente:** laboratório local, **offline**. Provedor `stub` (determinístico, sem rede) e provedores externos de
teste (sem chave/sem rede). Corpus real: eventos OCSF + catálogo de assinaturas do repo. Nenhum alvo externo, nenhuma
chamada a API paga.

**O que esta prova mostra:** a "nossa IA" analista **explica e PROPÕE** a partir do contexto recuperado, rodando sob
três garantias de código: **provedor plugável**, **nunca PII para API externa**, e **a LLM nunca executa**.

## 1. Abstração de provedor (grátis/pago/misto)

```
analyst.py providers
-> {'stub': True, 'ollama': True, 'anthropic': False, 'deepseek': False, 'gemini': False}
```

`local=True` fica on-prem (stub, ollama). Os externos (anthropic/deepseek/gemini) exigem chave **só do ambiente** e
passam pela guarda de PII. Trocáveis por `KW_ANALYST_PROVIDER` / `--provider`.

## 2. RAG recupera o contexto certo e PROPÕE (sem executar)

Pergunta citando identificadores do alerta → o recuperador BM25 traz o evento certo no topo:

```
ask "...KW-RESPONSE-ACTOR-CONTAINED /api/login ... flood KW-L7-BURST"
citations: [('ocsf:e1', 13.91), ('ocsf:e2', 7.81), ('signature:KW-SIG-TRAVERSAL', 0.04), ...]
answer:    "[STUB] Análise... Proposta (NÃO executada): revisar os eventos citados..."
```

A resposta cita os trechos usados e é marcada como **proposta não executada**.

## 3. "A LLM propõe, nunca executa" — guarda de saída

Mesmo que o modelo escreva "Eu bloqueei o IP e contive o ator", a guarda reescreve para a forma de proposta
("proponho…"). Provado em `test_output_guardrail_neutralizes_execution_claims` e no eval
"guarda de saída neutraliza afirmação de execução".

## 4. "Nunca PII para API externa" — guarda de PII (padrão: block)

- Contexto com `joao@acme.com` / CPF + provedor **externo** + política **block** → **chamada BLOQUEADA**, nada sai, a
  resposta orienta usar o modelo local (`test_ask_blocks_pii_to_external_provider`).
- Mesmo caso com política **redact** → o texto sai **anonimizado** (o e-mail não aparece no prompt enviado)
  (`test_ask_redacts_pii_for_external_when_policy_redact`).
- Provedor **local** vê o texto cru (fica on-prem) (`test_enforce_local_sees_raw_even_with_pii`).

O trace (`logs/analyst-trace.jsonl`) registra provedor, se é local, **tipos** de PII achados (nunca o valor), docs
recuperados e latência.

## 5. LLMOps: evals determinísticos

```
python evals.py  -> 7/7 casos-ouro passam (exit 0)
```

Cobrem recuperação (flood e CVE), guarda de PII (block/redact/local) e guarda de saída.

## Testes

- `tools/KestrelWard.Analyst/test_analyst.py`: **21 testes** (PII, provedores, recuperador, orquestração). Stdlib-only,
  sem rede.
- `evals.py`: 7 casos-ouro (LLMOps).

## O que esta prova NÃO cobre

- **Provedores pagos ao vivo** (Claude/DeepSeek/Gemini): exigem chave no ambiente e rede — pendente no SEC, como o
  GreyNoise da Etapa 13. Aqui os adaptadores são provados na forma (factory, exigência de chave), não em chamada real.
- **Ollama ao vivo**: exige o serviço local rodando; aqui a lógica é provada via stub/testes.
- Recuperação é por termos (BM25): identificadores casam bem; pergunta puramente semântica/cross-idioma pede o backend
  de embeddings opcional (documentado, não implementado nesta etapa).
