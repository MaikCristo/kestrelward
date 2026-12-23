# KestrelWard.Analyst (Etapa 15)

Assistente RAG — a "nossa IA" analista: explica incidentes, correlaciona e **PROPÕE** regras sobre OCSF + threat-intel
+ catálogo de assinaturas. Provedor plugável (Ollama local grátis | Claude/DeepSeek/Gemini pago), **nunca manda PII
para API externa** e **nunca executa** (quem aplica é o motor/humano). Stdlib-only.

Ver `../../docs/RAG-ANALYST.md` e `../../docs/adr/017-rag-analyst-provider-abstraction.md`.

```bash
python analyst.py providers
python analyst.py ask "explique KW-RESPONSE-ACTOR-CONTAINED em /api/login"
python evals.py          # casos-ouro de LLMOps (offline)
python -m pytest -q
```

Chaves só por ambiente: `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`. Config: `KW_ANALYST_PROVIDER`,
`KW_ANALYST_MODEL`, `KW_ANALYST_PII_POLICY` (block|redact).
