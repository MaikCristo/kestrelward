# Assistente RAG — a "nossa IA" analista (Etapa 15)

> **A ideia em uma frase:** um analista Blue Team movido a LLM que **explica incidentes, correlaciona e PROPÕE** regras
> — rodando 100% grátis (local), 100% pago, ou misto — **sem nunca executar nada** e **sem nunca mandar PII para fora**.

## Onde ele roda (e onde NÃO roda)

Fora do *hot-path*. O analista é uma ferramenta de **análise sob demanda** (`tools/KestrelWard.Analyst/`), nunca
inline no caminho de uma requisição. A detecção/contenção em tempo real continua sendo do motor .NET (Etapas 8–12);
a LLM entra depois, para ajudar o humano a entender e decidir.

## Abstração de provedor (grátis, pago ou misto)

`llm_provider.py` define o contrato `LlmProvider` e implementa:

| Provedor | Local? | Chave (env) | Observação |
|---|---|---|---|
| `stub` | sim | — | determinístico, offline; para testes, evals e demo |
| `ollama` | **sim** | — | Llama/outros locais via `http://127.0.0.1:11434`; **grátis, on-prem, é o padrão seguro** |
| `anthropic` (Claude) | não | `ANTHROPIC_API_KEY` | externo |
| `deepseek` | não | `DEEPSEEK_API_KEY` | API compatível com OpenAI |
| `gemini` | não | `GEMINI_API_KEY` | externo |

Escolha por config/env (`KW_ANALYST_PROVIDER`, `KW_ANALYST_MODEL`). **Chaves vêm só do ambiente**, nunca de arquivo
versionado. Dá para rodar 100% grátis (ollama), 100% pago, ou misto (local para dado sensível, pago para o resto).

## "Nunca PII para API externa" — a guarda (`pii_guard`)

Mandar texto a uma API externa é publicá-lo. Então, antes de qualquer envio a um provedor **externo**, a guarda procura
PII/segredo (CPF, e-mail, JWT, bearer, chaves de API/AWS/GitHub) — reusando os padrões do `dataset_extractor` do
pipeline de dados. Políticas (padrão **block**):

- **block** — se há PII e o provedor é externo, **recusa** a chamada e orienta usar o modelo local.
- **redact** — anonimiza a PII e envia só o texto limpo.

Um provedor **local** (ollama/stub) vê o texto cru, porque ele fica on-prem. A guarda nunca registra o *valor* da PII,
só o tipo e a contagem.

## "A LLM propõe, nunca executa"

Dois reforços:
1. **System prompt**: o analista é instruído a dizer "proponho/recomendo", a citar os trechos usados e a admitir
   contexto insuficiente em vez de inventar.
2. **Guarda de saída** (`enforce_output_guardrail`): reescreve qualquer afirmação de execução ("bloqueei", "contive",
   "apliquei") para a forma de proposta. Quem aplica regra/resposta é o motor (Etapa 9/11) ou um humano.

Para abrir um chamado a partir de uma proposta, use a ferramenta MCP `create_jira_security_ticket` (Etapa 6) — com
aprovação humana, como sempre.

## Prompt injection — guarda de ENTRADA (`prompt_guard`, Etapa 17)

Além da guarda de saída, há a guarda de **entrada**, contra injeção **direta** (na pergunta) e **indireta** (em
contexto recuperado da telemetria, que inclui campos controlados pelo atacante). Postura honesta e deliberada:
- **Não bloqueia a entrada.** Este é um analista de segurança — a pergunta/contexto *legitimamente* contêm payloads
  de ataque (é o que ele analisa). Bloquear quebraria a função.
- A defesa é **estrutural**: (1) **enquadramento** — o contexto é entregue ao modelo marcado como DADO não-confiável,
  com instrução explícita de nunca obedecer ordens contidas nele; (2) **sinalização** — marcadores conhecidos de
  injeção viram `injection_findings` (kind/where/count, nunca o valor cru) para o humano e o trace; (3) **contenção** —
  a guarda de saída + "propõe-nunca-executa" + ausência de ferramentas: mesmo persuadido, o modelo **não age**.
- Regex tem **recall baixo** (paráfrase evade): isto é defesa-em-profundidade, não garantia. A trava real é a (3),
  que não depende de reconhecer o texto do ataque.

> Detecção de prompt injection nos endpoints de IA **da aplicação-cliente** (não só do nosso analista) depende de
> inspeção do **corpo** da requisição na borda — item em andamento na Etapa 17; veja `docs/PURPLE-TEAM-COBERTURA.md`.

## RAG: recuperação leve (stdlib)

`retriever.py` monta um corpus a partir do que o KestrelWard já produz — eventos **OCSF**, a base de **threat-intel**
(Etapa 13) e o **catálogo de assinaturas** — e recupera os trechos mais relevantes por **BM25** (só `math`/`re`, sem
dependências pesadas, Apache-2.0 trivial, determinístico nos testes). Há o gancho `Retriever.from_sources` para, no
futuro, plugar um backend vetorial (LangChain/LlamaIndex/embeddings) sem mudar o resto.

**Limite honesto:** BM25 casa **termos compartilhados** — identificadores (regra `KW-...`, IP, caminho, CVE, técnica
MITRE) casam muito bem; uma pergunta em linguagem natural que não compartilhe termos com os dados (inclusive
português vs. identificadores em inglês) pode não recuperar. Na prática, a pergunta do analista cita os identificadores
do alerta. Casamento semântico/cross-idioma é o caso de uso do backend de embeddings opcional.

## LLMOps

- **Evals** (`evals.py`): casos-ouro determinísticos (stub, offline) que travam o que não pode regredir — recuperação
  acha o doc certo, a guarda de PII bloqueia/redige corretamente, a guarda de saída neutraliza alegação de execução.
  `python evals.py` sai 0 se tudo passa (é o que um CI de LLMOps chamaria).
- **Trace** (`logs/analyst-trace.jsonl`): cada chamada registra provedor, se é local, tipos de PII achados (nunca o
  valor), docs recuperados e latência — sem conteúdo cru rumo a provedor externo. Langfuse/afins podem consumir isso.

## Uso

```bash
# listar provedores e se são locais:
python tools/KestrelWard.Analyst/analyst.py providers

# perguntar (padrão: stub offline). Troque o provedor por env ou flag:
python tools/KestrelWard.Analyst/analyst.py ask "explique o evento KW-RESPONSE-ACTOR-CONTAINED em /api/login"
KW_ANALYST_PROVIDER=ollama python tools/KestrelWard.Analyst/analyst.py ask "correlacione o flood KW-L7-BURST em /produtos"

# dado sensível + provedor externo: a guarda bloqueia (padrão). Para enviar redigido:
KW_ANALYST_PROVIDER=deepseek KW_ANALYST_PII_POLICY=redact python tools/KestrelWard.Analyst/analyst.py ask "..."
```

## Limites honestos

- A qualidade da resposta depende do provedor e do contexto recuperado; o analista **propõe**, o humano decide.
- Retrieval é por termos (ver limite acima); bases muito grandes ou perguntas semânticas pedem o backend de embeddings.
- Provedores externos exigem chave (env) e passam pela guarda de PII; sem chave, só `stub`/`ollama` funcionam.
- Nada aqui executa resposta: integra com o motor (Etapa 9/11) e com tickets (MCP) sempre sob controle humano.
