# KestrelWard — Roadmap de Expansão de Cobertura + Estratégia de Conteúdo

> Documento de planejamento (ticket **KestrelWard-123312**). Define, em **etapas claras e gated**, como
> ampliar a cobertura do KestrelWard (defesa **e** simulação de ataque) para algo mais atrativo ao cliente,
> e como transformar isso em conteúdo honesto para LinkedIn/vídeo.

---

## 0. Reality check honesto (onde colamos com a CrowdStrike e onde não)

**Onde conseguimos ser genuinamente bons:** deception (canary traps de baixíssimo falso-positivo), defesa
ativa na borda HTTP/API, telemetria OCSF pronta para SOC, e um ciclo **purple** (o nosso atacante prova a
nossa defesa). Isso é **diferenciado, transparente (open-source) e barato** — um nicho onde a maioria das
PMEs e consultorias não tem nada hoje.

**Onde NÃO vamos competir de igual (e não devemos prometer):** a CrowdStrike é um **EDR/XDR** com agente no
endpoint/kernel, rede global de inteligência e caça gerenciada 24/7. Nós somos **camada de aplicação**.
Não seremos EDR, nem DDoS scrubbing de rede, nem um SIEM de armazenamento massivo.

**Posicionamento certo (e vendável sem mentir):** *"Plataforma de Cyber Deception + Defesa Ativa + Detecção
na borda de aplicação/API, orientada por inteligência de ameaças e com IA analista — pronta para SOC."*
Vendida como **camada forte dentro de defesa-em-profundidade**, complementando (não substituindo) WAF/CDN/EDR.

---

## 1. Princípios inegociáveis destas etapas

1. **Prove com o Adversary:** toda nova capacidade de defesa nasce junto com um cenário do agente de ataque
   que a exercita no SEC. "Definido de pronto" = defesa + prova + telemetria.
2. **Humano aprova regra vinda da web:** nada de auto-aplicar regra/assinatura gerada a partir de threat-intel
   ou LLM. Sempre fila de aprovação.
3. **LLM fora do hot-path:** a IA é **analista/consultora** (lê, resume, sugere, abre ticket). Nunca decide
   bloqueio inline (latência, custo e risco de prompt-injection vindo do próprio atacante).
4. **Detecção ≠ bloqueio:** assinaturas/ML/anomalia continuam detecção-only; o único bloqueio ativo segue
   sendo o reuso de canary (+ contenção de IP) — expandível com cuidado por categoria.
5. **Free + pago, plugável:** toda IA roda via abstração de provedor — Ollama/Llama local (grátis) ou
   DeepSeek/Claude/Gemini (pago), escolhível por configuração, sem reescrever lógica.
6. **Documentar + branch por etapa** (`KestrelWard-1233NN`), build 0/0 + testes 100%, ADR + CHANGELOG.

---

## 2. Roadmap em etapas (ordenado por impacto/esforço e dependências)

| Etapa | Branch | Tema | Esforço | Impacto no cliente |
|---|---|---|---|---|
| 8 ✅ | `123313` | Catálogo de assinaturas expandido (**3.196 regras**, OWASP Top 10) — **FEITA** | Médio | ⭐⭐⭐⭐ (demo "olha quanto ele pega") |
| 9 | `123314` | Abuso de autenticação/API na borda | Médio | ⭐⭐⭐⭐ |
| 10 | `123315` | Abuso/flood L7 + hooks de mitigação (NÃO "anti-DDoS") | Médio | ⭐⭐⭐ |
| 11 | `123316` | Threat-intel agendado + regras propostas (aprovação humana) | Médio-alto | ⭐⭐⭐⭐⭐ (história "acompanha o mundo") |
| 12 | `123317` | Loop de retreino de ML automatizado e medido (MLOps) | Médio | ⭐⭐⭐ |
| 13 | `123318` | Assistente RAG (provedor free+pago, LangChain/LlamaIndex, LLMOps) | Alto | ⭐⭐⭐⭐⭐ (a "nossa IA") |
| 14 | `123319` | Correlação + dashboard SOC + conectores SIEM | Alto | ⭐⭐⭐⭐ |
| — | `123320+` | Trilha paralela: supply-chain / SDLC seguro (SBOM/SCA) | Médio | ⭐⭐⭐ |
| — | a definir | Trilha paralela: **gate de validação pré-merge** (CI bloqueia merge sem prova) | Baixo-médio | ⭐⭐⭐⭐ (confiança/qualidade) |

> Sugestão de sequência para **começar**: 8 → 9 → 11 → 13 (é o arco que mais impressiona em demo e conta a
> história completa: "pega muito ataque" → "entende abuso de login/API" → "acompanha o mundo" → "tem IA que
> explica e recomenda"). 10, 12 e 14 entram conforme a tração.

### Etapa 8 — Catálogo de assinaturas expandido (100+ regras) — ✅ FEITA (ampliada para 3.196 regras)
> **Resultado (dez/2026):** escopo ampliado de 100+ para a meta de ~1000. Entregue: **3.196 regras** (2.645 em PL1) em 27 famílias e 23 CWEs,
> com catálogo YAML embutido, Aho-Corasick + regex NonBacktracking (anti-ReDoS por construção), paranoia 1..4, auto-teste de cada regra,
> corpus benigno com zero falso-positivo em PL1 e técnica `signature_probe` + `signature_proof.py` no Adversary. Prova local:
> 48/48 sondas detectadas. Falta a **execução no SEC/GCP**, que fica a cargo do operador. Ver `docs/SIGNATURE-CATALOG.md` e o ADR 010.

- **Defesa:** mover as assinaturas para um **catálogo YAML extensível** (hoje são 5 regex no código);
  adicionar **100+ padrões** cobrindo OWASP Top 10: SQLi (variações), XSS, SSTI, **SSRF**, **XXE**,
  LFI/RFI, path traversal, command injection, **desserialização**, **NoSQLi**, CRLF, open redirect,
  header injection. Cada regra: id `KW-SIG-*`, categoria, CWE, MITRE, severidade, **timeout anti-ReDoS**.
- **Ataque (prova):** cenários do Adversary que disparam cada categoria no SEC.
- **Demo:** painel/relatório mostrando dezenas de técnicas detectadas e mapeadas a MITRE/CWE.
- **Honestidade:** não é o OWASP CRS completo (milhares de regras + engine ModSecurity); é um catálogo
  curado, explicável e extensível. (Opcional futuro: importar um subconjunto do CRS.)
- **Risco:** ReDoS (mitigado por timeout + testes) e falso-positivo (mitigado por ser detecção-only).

### Etapa 9 — Abuso de autenticação/API (borda)
- **Defesa:** detecção de **credential stuffing / brute-force** (velocidade por IP e por conta — já temos
  features de RPM), **anomalias de JWT** (`alg=none`, assinatura inválida, expirado, adulterado), reuso de
  token/sessão, **enumeração de API / IDOR-BOLA** (IDs sequenciais), opção de contenção por taxa.
- **Ataque (prova):** cenários de força-bruta, replay de token e enumeração no SEC.
- **Honestidade:** cobrimos **sinais na borda da aplicação**, não o interior de um IdP/servidor OAuth.

### Etapa 10 — Abuso/flood L7 + hooks de mitigação
- **Defesa:** detecção de **flood de camada 7** (picos de velocidade, burst scoring), rate-limit adaptativo
  opcional e **recomendação de regras do Cloud Armor** via telemetria.
- **Ataque (prova):** simulação de flood L7 **limitada** e **só no SEC** (com teto rígido de RPS/duração).
- **Honestidade crítica:** isto **não é mitigação de DDoS**. DDoS real é resolvido na rede/CDN (Cloud Armor,
  Cloudflare). Nós **detectamos e integramos**. Vender como "anti-DDoS" seria enganoso.

### Etapa 11 — Threat-intel agendado + proposta de regras (aprovação humana)
- **Job agendado** (Cloud Scheduler, a cada 1–3 dias) que puxa feeds estruturados: **CISA KEV**, **NVD/CVE**,
  atualizações do **MITRE ATT&CK**, listas de abuso (**abuse.ch**, **GreyNoise**), advisories de fornecedor.
- **Pipeline:** normaliza → armazena → uma LLM/pipeline **resume e mapeia** para o nosso contexto e **propõe**
  novas canary traps/assinaturas/regras.
- **Fila de aprovação humana:** proposta vira PR/revisão; **nunca** auto-aplica.
- **História de venda:** *"sua defesa acompanha o cenário global de ameaças, com humano no controle."*

### Etapa 12 — Loop de retreino de ML automatizado e medido (MLOps)
- **Cloud Run Job + Scheduler:** retreina o IsolationForest numa janela deslizante do OCSF, **versiona
  modelos**, mede **deriva (drift)** e expõe a evolução no `ml-status`; deploy do novo `.onnx`
  **gated por aprovação**.

### Etapa 13 — Assistente RAG (a "nossa IA")
- **Abstração de provedor** (`ILlmProvider` / adapter Python): **Ollama/Llama local (grátis)** |
  **DeepSeek/Claude/Gemini (pago)**, escolhível por config; dá para rodar 100% grátis, 100% pago, ou misto.
- **RAG** sobre OCSF + threat-intel; orquestração com **LangChain/LlamaIndex**.
- **LLMOps:** avaliações (evals), tracing (ex.: Langfuse), guardrails, e **nunca PII para API externa**
  (use modelo local para dados sensíveis).
- **Entrega:** analista que explica incidentes, correlaciona, sugere regra e abre ticket (via MCP, Etapa 6).

### Etapa 14 — Correlação + dashboard SOC + conectores SIEM
- **Correlação** (kill-chain: recon → canary → reuso → contenção) com alertas.
- **Dashboard** sobre OCSF agregado (o "cliente vê o sistema dele sendo protegido em tempo real").
- **Conectores**: Chronicle/Splunk/Elastic/Loki. Passamos de "SIEM-ready" para "SIEM-integrado".

### Trilha paralela — Gate de validação pré-merge (CI)
- **Objetivo:** nenhum código chega à `main` sem prova automatizada. Hoje existe só o pré-commit local (CodeGuard SAST).
- **O que o gate roda no PR:** build com 0 avisos; todos os testes (.NET e Python); `SignatureCatalog.SelfTest` + corpus benigno
  (zero FP em PL1); corpus do Adversary (100% detectado); lint das Canary Traps; CodeGuard SAST; e, opcionalmente, a prova
  ponta-a-ponta contra um Gateway efêmero no próprio runner (como foi feito localmente na Etapa 8).
- **Regra:** branch protegida e merge só com o gate verde. Uma regressão de cobertura (regra que deixou de disparar) ou de
  falso-positivo **bloqueia** o merge.
- **Honestidade:** o gate prova o que está nos corpora, não "todos os ataques". Os corpora crescem a cada incidente ou FP real.

### Trilha paralela — Supply-chain / SDLC seguro
- Estender o **CodeGuard** com **SBOM** + **SCA** (OSV/Trivy em dependências), secrets scan e gate de CI.
  Domínio diferente do runtime; agendar depois que o arco principal estiver provado.

---

## 3. Como isso vira dinheiro/credibilidade (antes de vender)
1. **Validação independente:** rode o Adversary contra o SEC e, idealmente, um pentest de terceiros;
   documente resultados. Sem prova, não há venda séria.
2. **Declare o escopo** no material comercial (o que cobre / o que não cobre). Protege você juridicamente e
   gera confiança.
3. **Edições comerciais** possíveis: Community (open-source, self-host) vs. Pro (threat-intel + RAG + dashboard +
   suporte). O free atrai; o pago sustenta.

---

## 4. Estratégia de conteúdo (LinkedIn + vídeo)

### 4.1. Regras de ouro (inegociáveis)
- **Nunca** mostre dados reais de cliente/PII. Grave **sempre** no SEC (`verb-gerencia-sectest`) com dados
  sintéticos. O OCSF já é sanitizado, mas confira antes de gravar.
- **Não prometa invulnerabilidade.** Fale em "camada", "detecção", "contenção", "visibilidade". Honestidade
  é diferencial de marca em segurança.
- Mostre o **mecanismo**, não só o resultado: as pessoas compartilham o que entendem.

### 4.2. O roteiro de demo que vende (3–5 min)
Narrativa **ataque → detecção → contenção → IA explica**:
1. Cena 1 — O problema: "toda empresa vai ser testada; a questão é se você vê." (10s)
2. Cena 2 — O atacante (nosso Adversary) descobre uma rota isca e pega uma **Canary Credential**.
3. Cena 3 — Ele tenta reusar → **403 + IP contido** na hora (mostre o log OCSF nascendo).
4. Cena 4 — Abra o painel/CLI: técnica mapeada a **MITRE ATT&CK**, severidade, IP.
5. Cena 5 — A **IA analista (RAG)** resume o incidente em português e **sugere a regra**; humano aprova.
6. Fecho — "isto roda no SEC, com IA local grátis ou na nuvem; aberto e auditável." CTA.

### 4.3. Formatos e calendário (sugestão leve, 2–3 posts/semana)
- **Vídeo-demo curto** (o roteiro acima) — o carro-chefe.
- **Carrossel "O que previne"** (1 slide por ameaça da §1 do guia).
- **Bastidores técnico** ("como uma canary trap funciona", "por que detecção ≠ bloqueio").
- **Comentário de notícia** ("saiu no CISA KEV X; veja como a gente proporia uma regra pra isso") —
  conecta com a Etapa 11 e te posiciona como quem acompanha o cenário.
- **Mini-tutorial** ("ligue o KestrelWard em 5 linhas no seu ASP.NET Core").
- Reaproveite o **site portátil** (`docs/site/index.html`) como material de apoio / landing.

### 4.4. Ferramentas de gravação
- Tela: OBS Studio (grátis). Terminal legível (fonte grande, tema claro p/ vídeo).
- Edição: CapCut/DaVinci Resolve (grátis). Legendas sempre (muita gente vê sem som).
- Vertical (Reels/Shorts) para alcance; horizontal (YouTube) para a demo completa.

### 4.5. O que NÃO fazer
- Não compare diretamente "KestrelWard vs CrowdStrike" como equivalentes — você perde credibilidade.
  Posicione como **camada complementar e aberta**. Compare com "não ter deception nenhuma", que é a
  realidade da maioria das PMEs.

---

## 5. Próximo passo
Começar pela **Etapa 8** (`123313`, catálogo 100+ assinaturas + prova no Adversary) — é o maior impacto de
demo pelo menor esforço, e já rende o primeiro vídeo. Confirmar para iniciar.
