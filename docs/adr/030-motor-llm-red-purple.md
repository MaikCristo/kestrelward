# ADR 030 — Motor LLM para red e purple: DeepSeek no red, Llama no purple, self-host first-party, contrato `ILlmEngine` trocável

- **Status:** proposto — Etapa 21 (ticket 123328). Decisão de direção tomada com o usuário em 2026-12-25; a forma
  de integração ("como passar a ideia") ainda está em elaboração. Este ADR fixa a arquitetura e as travas; a
  implementação vem em increments.
- **Contexto que a gera:** o `KestrelWard.Adversary` (red) e o par `Analyst`/`Soc` (purple) são hoje baseados em
  catálogo de técnicas, regras e heurística. A ideia é dar a cada um um **motor LLM open-weight** — um para atacar
  (red), outro para analisar/validar (purple) — para gerar e correlacionar cenários mais ricos **dentro do escopo
  travado**.

## Contexto

Pesquisa de mercado (dez/2026) resumida honestamente:

- A escolha real **não** é "DeepSeek ou Llama" — é **hospedado vs. self-host**. Como o motor processa tráfego de
  ataque, payloads e telemetria OCSF (que *pode* conter, por engano, token/JWT/PII), a regra inviolável do projeto
  (nada de segredo/PII sai) **obriga self-host dos pesos**. A **API hospedada da DeepSeek roda na China** (risco de
  residência de dados) e está fora de questão; mesmo MaaS no GCP só entraria com região fixada e sem payload
  sensível. Self-host (vLLM/SGLang/Ollama), em loopback local / dentro da VPC no GCP, resolve — é o mesmo padrão
  first-party do oráculo CRS ([ADR 029](029-paridade-plena-sidecar-go.md)).
- **Licença:** DeepSeek (família V4 / V4.1 Flash) é **MIT** — comercial livre, **sem AUP**. Llama 4 (Scout/Maverick)
  é *source-available* sob a **Llama Community License** + **Acceptable Use Policy** (a AUP restringe gerar
  malware/ataque; o limite de 700M MAU é irrelevante para nós; há veto a multimodal para a UE).
- **Capacidade cyber:** o UK AI Security Institute (jul/2026) coloca os open-weight ~4–7 meses atrás do frontier em
  tarefas cyber. Honestamente: é bom o bastante para laboratório, não é promessa de 100%.
- **Hardware:** nenhum flagship cabe confortável "aqui" (DeepSeek Flash ~150 GB @4-bit; Llama 4 Scout ~64–67 GB
  @4-bit). Teste local real pede variante menor/destilada quantizada; os grandes rodam no GCP self-deploy.

## Decisão

1. **Dois motores, um por papel** (os requisitos dos papéis são opostos):
   - **Motor RED (Adversary) → DeepSeek self-hosted.** Motivo principal é **licença**: MIT sem AUP evita a zona
     cinzenta de usar um modelo cuja política proíbe gerar conteúdo de ataque — mesmo sendo laboratório autorizado
     com dado sintético. Menos atrito de recusa é efeito colateral útil, não o motivo.
   - **Motor PURPLE (Analyst/Soc/correlação) → Llama self-hosted.** Recusa não atrapalha a análise, o safety-tuning
     é bem-vindo, a família tem tamanhos menores (melhor "aqui") e a disponibilidade gerenciada nas três nuvens casa
     com a trava multi-nuvem.
2. **Abstração `ILlmEngine` trocável por ambiente** (`KW_RED_ENGINE` / `KW_PURPLE_ENGINE`), espelhando o padrão
   `CRS_ORACLE_ENGINE` da ADR 029 — nenhum vendor lock; dá para **testar os dois** em cada papel sem mudar código.
3. **Onde mora:** a integração fica nas **ferramentas Python** (`Adversary` para o red; `Analyst`/`Soc` para o
   purple) e/ou num **satélite** consultado por elas — **não** no hot-path do `KestrelWard.Core` .NET. O Core
   **continua leve e sem dependências pesadas**.
4. **Endpoint sempre first-party:** loopback local ou serviço interno na VPC do GCP. **Nunca** API pública; **jamais**
   a API-China da DeepSeek.

## Travas herdadas (iguais ao resto do projeto)

- Alvo só o SEC/cluster autorizado — **nunca** PROD, terceiros ou domínios públicos (ScopeGuard: allowlist + DNS,
  rate limit, KILL_SWITCH intactos).
- **Só dado sintético** (`kw_canary_*`); isca só RFC 5737; rótulo de engajamento.
- **Nada de segredo/credencial/JWT real/PII** no prompt, no dataset ou no canal do modelo.
- **O dado sintético é "load-bearing":** é a primeira rede de proteção; o self-host first-party é o cinto. As duas
  camadas juntas é que permitem "rodar sem medo".

## Alternativas consideradas (e por que não)

- **API LLM hospedada** (DeepSeek-China, ou mesmo MaaS) — rejeitada: dado pode sair; fere a regra inviolável.
- **Um motor só para os dois papéis** — rejeitada: red quer baixa recusa + licença sem AUP; purple quer
  confiabilidade + safety; requisitos opostos.
- **Modelo frontier fechado** — rejeitada: não é self-hostável, custo recorrente e o dado sairia da fronteira.

## Consequências

- Ganho: cenários red/purple mais ricos, trocáveis, sem lock-in, sem abrir mão da privacidade nem do multi-nuvem.
- Custo/limite honesto: hardware (flagship não roda "aqui"); open-weight atrás do frontier em cyber; **não promete
  100% de defesa**. O motor LLM é **opt-in** e **compõe** com o que já existe (catálogo/regras/heurística), não o
  substitui.
- Próximos increments (a definir quando a forma da ideia fechar): contrato `ILlmEngine` + seletor por env; adaptador
  DeepSeek (red) e Llama (purple) via endpoint self-host; guarda de canal (nunca segredo/PII); provas de laboratório.

## Fontes da pesquisa (dez/2026)

- Google Cloud docs — [Self-deployed Llama](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/open-models/use-llama)
  · [DeepSeek models](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/maas/deepseek)
- Licenças/hospedagem: [DeepSeek vs Llama](https://deepseek-usa.ai/comparison/llama/) ·
  [DeepSeek on-premise/provenance](https://vdf.ai/blog/deepseek-on-premises-enterprise-deployment/) ·
  [Llama on-premise](https://vdf.ai/blog/llama-on-premises-enterprise-deployment/) ·
  [DeepSeek V4.1 Flash / licença MIT](https://tecadmin.net/models/deepseek/) ·
  [Llama 4 — versões/VRAM/licença](https://tecadmin.net/models/llama/)
