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
4. **Detectar E agir, na medida da certeza (revisado em dez/2026):** um agente de defesa que só observa é
   presa fácil para um atacante autônomo (ARTEX) que opera em velocidade de máquina. A partir da Etapa 9 a
   resposta é **graduada pela fidelidade do sinal**: observar → alerta silencioso → enganar (deception) →
   bloquear a requisição → conter o IP/ator → **isolar o workload**. Cada degrau exige mais evidência
   correlacionada, nasce em modo **simulação** (`WouldBlock`, que já existe) e tem kill-switch, TTL,
   allowlist e trilha de auditoria. Isolamento de workload começa **com aprovação humana** e só fica
   automático por política explícita do operador. O reuso de canary continua sendo o sinal de certeza máxima.
7. **A resposta não pode virar arma contra nós:** se basta forjar um cabeçalho para fazer o KestrelWard
   bloquear clientes legítimos ou derrubar o próprio contêiner, o atacante ganhou um DoS de graça. Toda ação
   tem teto de raio de impacto (blast radius), limite de taxa, circuit breaker e IP confiável só via proxy
   declarado. O agente de ataque prova esses abusos também, e não só a detecção.
5. **Free + pago, plugável:** toda IA roda via abstração de provedor — Ollama/Llama local (grátis) ou
   DeepSeek/Claude/Gemini (pago), escolhível por configuração, sem reescrever lógica.
6. **Documentar + branch por etapa** (`KestrelWard-1233NN`), build 0/0 + testes 100%, ADR + CHANGELOG.

---

## 2. Roadmap em etapas (ordenado por impacto/esforço e dependências)

| Etapa | Branch | Tema | Esforço | Impacto no cliente |
|---|---|---|---|---|
| 8 ✅ | `123313` | Catálogo de assinaturas expandido (**3.196 regras**, OWASP Top 10) — **FEITA** | Médio | ⭐⭐⭐⭐ (demo "olha quanto ele pega") |
| 9 ✅ | `123314` | **Motor de resposta graduada**: bloqueio por assinatura de alta fidelidade + alertas silenciosos — **FEITA** | Médio-alto | ⭐⭐⭐⭐⭐ (deixa de ser "só alarme") |
| 10 ✅ | `123315` | Abuso de autenticação/API na borda (força bruta, stuffing, JWT forjado, BOLA) — **FEITA** | Médio | ⭐⭐⭐⭐ |
| 11 ✅ | `123316` | **Contenção de workload**: isolar contêiner/revisão via Responder fora de banda — **FEITA** | Alto | ⭐⭐⭐⭐⭐ (resposta a incidente real) |
| 12 ✅ | `123317` | Abuso/flood L7 + hooks de mitigação (NÃO "anti-DDoS") — **FEITA** | Médio | ⭐⭐⭐ |
| 13 ✅ | `123318` | Threat-intel agendado + regras propostas (aprovação humana) — **FEITA** (job agnóstico de nuvem; 5 feeds; portão de aprovação no motor + Ed25519) | Médio-alto | ⭐⭐⭐⭐⭐ (história "acompanha o mundo") |
| 14 ✅ | `123319` | Loop de retreino de ML automatizado e medido (MLOps) — **FEITA** (retreino em janela deslizante; registro versionado; deriva PSI; promoção Ed25519 humana) | Médio | ⭐⭐⭐ |
| 15 ✅ | `123320` | Assistente RAG — **FEITA** (provedor plugável Ollama/Claude/DeepSeek/Gemini; RAG BM25 stdlib; guarda de PII; LLM propõe nunca executa; evals/trace) | Alto | ⭐⭐⭐⭐⭐ (a "nossa IA") |
| 16 ✅ | `123321` | Correlação + dashboard SOC + conectores SIEM — **FEITA** (kill-chain por ator + findings KW-CORR-KILLCHAIN; dashboard HTML estático/offline; conectores Splunk/Elastic/Loki/Chronicle, push opt-in) | Alto | ⭐⭐⭐⭐ |
| 17 | `123322` | **Rumo à paridade com o OWASP CRS**: corpo, cabeçalhos, anomaly scoring, suíte de regressão do CRS | Muito alto | ⭐⭐⭐⭐⭐ (substitui WAF básico) |
| 18 | `123323` | **Sensor de runtime plugável**: integração Falco/Tetragon + sensor próprio opcional (`KestrelWard.Sensor`) | Muito alto | ⭐⭐⭐⭐⭐ (enxerga dentro do workload) |
| — | a definir | Trilha paralela: supply-chain / SDLC seguro (SBOM/SCA) | Médio | ⭐⭐⭐ |
| — | a definir | Trilha paralela: **gate de validação pré-merge** (CI bloqueia merge sem prova) | Baixo-médio | ⭐⭐⭐⭐ (confiança/qualidade) |

> **Replanejamento (dez/2026, após a Etapa 8):** o roadmap original deixava toda assinatura como detecção-only.
> Decisão: o KestrelWard passa a **detectar e agir**. Entraram a Etapa 9 (resposta graduada), a Etapa 11
> (contenção de workload) e a Etapa 17 (paridade com o CRS, como etapa final). As antigas 9–14 viraram 10, 12, 13, 14, 15 e 16.

> Sequência: 8 → **9 → 10 → 11** → 13 → 15. O arco conta a história "pega muito ataque" → "age na hora certa,
> sem barulho" → "entende abuso de login/API" → "isola o que foi comprometido" → "acompanha o mundo" → "tem IA
> que explica". 12, 14 e 16 entram conforme a tração, e a 17 fecha o roadmap.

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
- **Risco:** ReDoS (mitigado por timeout + testes) e falso-positivo (mitigado por ser detecção-only; o bloqueio por assinatura entra na Etapa 9).

### Etapa 9 — Motor de resposta graduada (detectar E agir) — ✅ FEITA
> **Resultado (dez/2026):** Core 0.10.0. Pontuação por requisição e por ator; escada alerta → bloqueio → contenção (TTL);
> resposta silenciosa (404 genérico); alertas OCSF 2004 deduplicados + webhook HMAC; Monitor por padrão; anti-abuso
> (XFF ignorado, freio de emergência, tetos, allowlist). Prova local em Enforce: ator contido na 3ª sonda em 0,87 s, 0 vazamentos,
> 0 atribuições ao IP forjado. Corpus benigno em Enforce: 0 bloqueios. Pendentes: prova no SEC e estado compartilhado entre réplicas.
> Ver `docs/ACTIVE-RESPONSE.md` e o ADR 011.

- **Por quê:** hoje uma assinatura de SQLi em PL1 só gera evento. Um atacante autônomo (ARTEX) testa centenas de
  payloads por minuto; esperar um humano ler o alerta significa perder a corrida.
- **Defesa:**
  - **Pontuação de confiança por ator** (IP + fingerprint + sessão), em janela deslizante: soma severidade × fidelidade
    da regra, número de famílias distintas, recorrência, isca tocada e anomalia ML. Um único hit de PL1 ≠ certeza; muitos
    hits de famílias diferentes do mesmo ator = alta fidelidade. Inspirado no *anomaly scoring* do CRS, mas por ator e
    não só por requisição.
  - **Escada de ações por política** (YAML do operador, por família e por limiar): `observe` → `alert_silent` →
    `deceive` (resposta falsa plausível, mantém o atacante ocupado e gerando telemetria) → `block_request` (403/404
    genérico) → `contain_actor` (bloqueio de IP/sessão com TTL, compartilhado entre réplicas via Postgres, já existente).
  - **Alerta silencioso:** o atacante não pode saber que foi detectado. Em modo silencioso não sai o cabeçalho
    `X-KestrelWard-Action`, a resposta é indistinguível da normal (ou é a isca), e o alerta vai **fora de banda**
    (OCSF + webhook/Pub/Sub para o SOC), com deduplicação e agregação por ator.
  - **Modos:** `Monitor` (só `WouldBlock`, para medir o impacto antes) → `Enforce`, configurável por família. Allowlist
    (monitoramento, IPs de parceiros), kill-switch global e trilha de auditoria de cada ação (quem, por quê, quais regras).
- **Ataque (prova):** o Adversary roda (a) uma campanha ruidosa multi-família, que precisa ser contida em N requisições,
  (b) uma campanha lenta "abaixo do radar", que mede até onde a pontuação pega, e (c) **abuso da própria resposta**:
  XFF forjado para bloquear terceiros e enxurrada de alertas para tentar cegar o SOC. Os três casos têm de falhar.
- **Métricas publicadas:** tempo até a contenção (requisições e segundos), FP de bloqueio no corpus benigno (meta 0 em PL1)
  e precisão dos alertas de alta fidelidade.
- **Honestidade:** o bloqueio vem com taxa de erro medida e publicada, não com "bloqueia tudo". Uma regra que nunca
  provou zero FP não entra em `Enforce` por padrão.

### Etapa 10 — Abuso de autenticação/API (borda) — ✅ FEITA
> **Resultado (dez/2026):** Core 0.11.0. 17 sinais (`KW-AUTH-*`, `KW-API-*`) na pontuação por ator do motor da Etapa 9:
> força bruta e stuffing (conta como HMAC, nunca em claro), JWT forjado na estrutura (`alg=none`, `jwk`/`jku`, `kid`) e
> inferido pelo 401, replay, sessão de várias origens (só alerta), enumeração/BOLA. Prova local em Enforce, um
> engajamento por técnica: força bruta barrada no 11º palpite, forja de JWT no 6º token, enumeração no 26º ID, 0 vazamentos
> após o bloqueio e telemetria sem conta/senha/token. Ver `docs/AUTH-ABUSE.md`. Pendente: prova no SEC.
- **Defesa:** detecção de **credential stuffing / brute-force** (velocidade por IP e por conta — já temos
  features de RPM), **anomalias de JWT** (`alg=none`, assinatura inválida, expirado, adulterado), reuso de
  token/sessão, **enumeração de API / IDOR-BOLA** (IDs sequenciais). Esses sinais alimentam a pontuação por ator e as ações do motor da Etapa 9.
- **Ataque (prova):** cenários de força-bruta, replay de token e enumeração no SEC.
- **Honestidade:** cobrimos **sinais na borda da aplicação**, não o interior de um IdP/servidor OAuth.

### Etapa 11 — Contenção de workload (isolar contêiner/revisão) — ✅ FEITA
> **Resultado (dez/2026):** Core 0.12.0 + novo serviço `KestrelWard.Responder`. 4 evidências (`KW-WORKLOAD-*`: isca
> reusada de dentro, web shell, isca e metadados no egress) viram um pedido assinado em **ECDSA P-256** (o .NET 8 não
> tem Ed25519 nativo; ver ADR 013). O Responder tira o alvo da política, exige aprovação humana por padrão, tem teto,
> TTL que não sobrescreve humano e auditoria encadeada por hash. Adaptadores Cloud Run, Kubernetes e Docker. Prova local
> com Cloud Run simulado: isolamento ~90 ms após a aprovação, 21/21 tentativas de abuso recusadas, rollback por TTL. Ver
> `docs/WORKLOAD-CONTAINMENT.md`. Pendente: prova na API real do Cloud Run (SEC).
- **Por quê:** quando há evidência forte de que o atacante passou da borda (reuso de credencial isca de dentro da
  rede, chamada a metadados de nuvem vinda do próprio app, web shell acessada com sucesso), bloquear o IP não basta: o
  **workload** pode estar comprometido.
- **Arquitetura (decisão-chave):** quem isola **não pode ser o app protegido**. Se o app foi comprometido, o atacante
  desliga a defesa que mora nele, e um app com permissão para mexer na infraestrutura é um alvo enorme. Por isso:
  - o app/Gateway só **emite** o evento de alta fidelidade, assinado (Ed25519, mesma base da Etapa 3);
  - um **Responder** separado (serviço próprio, conta de serviço de privilégio mínimo, fora do contêiner) valida a
    assinatura, a política e o raio de impacto e executa a ação por **adaptador** de plataforma.
- **Adaptadores** (um por plataforma, plugáveis):
  - **Cloud Run** (o caso do verb): tirar a revisão suspeita do tráfego (ou desviá-la para uma revisão limpa),
    revogar as permissões IAM da conta de serviço, rotacionar segredos do Secret Manager e preservar logs para perícia.
  - **Kubernetes:** rótulo de quarentena + NetworkPolicy *deny-all*, remoção do Service e cordon do nó.
  - **Docker:** `network disconnect` e `pause` (preserva a memória para perícia, ao contrário de `kill`).
- **Salvaguardas:** padrão com **aprovação humana** (um clique no alerta). Modo automático só por política explícita, com
  teto (ex.: no máximo 1 isolamento por hora e nunca a última réplica saudável), rollback automático por TTL e trilha de auditoria.
- **Futuro, já previsto:** um **agente dentro do workload** (sidecar ou eBPF) para ver processos, arquivos e conexões.
  A abordagem honesta é **integrar** com Falco/Tetragon como fonte de sinal antes de escrever um agente próprio. Agente de
  kernel é território de EDR, e lá não competimos de igual.
- **Ataque (prova):** no SEC, o Adversary simula a pós-exploração (uso de credencial isca de dentro, acesso a metadados) e
  mede o tempo até o isolamento, além de tentar forçar um isolamento indevido.

### Etapa 12 — Abuso/flood L7 + hooks de mitigação — ✅ FEITA
> **Resultado (dez/2026):** Core 0.13.0. Sinais `KW-L7-*` (rajada, sustentado, rota cara → pontuam o ator; distribuído e
> surto global → só alerta) no motor da Etapa 9. Recomendação de regra de rate limit multi-nuvem (Cloud Armor, AWS WAF,
> Azure Front Door, Cloudflare, nginx) via MCP. Flood do Adversary LIMITADO (5ª trava: tetos de RPS/duração/total,
> alvo loopback/privado). Prova local: os 3 perfis detectados e o ator contido. **Não é anti-DDoS** (volumétrico é da
> borda de rede). Ver `docs/L7-FLOOD.md`. Pendente: prova no SEC.
- **Defesa:** detecção de **flood de camada 7** (picos de velocidade, burst scoring), rate-limit adaptativo
  opcional e **recomendação de regras do Cloud Armor** via telemetria.
- **Ataque (prova):** simulação de flood L7 **limitada** e **só no SEC** (com teto rígido de RPS/duração).
- **Honestidade crítica:** isto **não é mitigação de DDoS**. DDoS real é resolvido na rede/CDN (Cloud Armor,
  Cloudflare). Nós **detectamos e integramos**. Vender como "anti-DDoS" seria enganoso.

### Etapa 13 — Threat-intel agendado + proposta de regras (aprovação humana)
- **Job agendado** (Cloud Scheduler, a cada 1–3 dias) que puxa feeds estruturados: **CISA KEV**, **NVD/CVE**,
  atualizações do **MITRE ATT&CK**, listas de abuso (**abuse.ch**, **GreyNoise**), advisories de fornecedor.
- **Pipeline:** normaliza → armazena → uma LLM/pipeline **resume e mapeia** para o nosso contexto e **propõe**
  novas canary traps/assinaturas/regras.
- **Fila de aprovação humana:** proposta vira PR/revisão; **nunca** auto-aplica.
- **História de venda:** *"sua defesa acompanha o cenário global de ameaças, com humano no controle."*

### Etapa 14 — Loop de retreino de ML automatizado e medido (MLOps)
- **Cloud Run Job + Scheduler:** retreina o IsolationForest numa janela deslizante do OCSF, **versiona
  modelos**, mede **deriva (drift)** e expõe a evolução no `ml-status`; deploy do novo `.onnx`
  **gated por aprovação**.

### Etapa 15 — Assistente RAG (a "nossa IA")
- **Abstração de provedor** (`ILlmProvider` / adapter Python): **Ollama/Llama local (grátis)** |
  **DeepSeek/Claude/Gemini (pago)**, escolhível por config; dá para rodar 100% grátis, 100% pago, ou misto.
- **RAG** sobre OCSF + threat-intel; orquestração com **LangChain/LlamaIndex**.
- **LLMOps:** avaliações (evals), tracing (ex.: Langfuse), guardrails, e **nunca PII para API externa**
  (use modelo local para dados sensíveis).
- **Entrega:** analista que explica incidentes, correlaciona, sugere regra e abre ticket (via MCP, Etapa 6). Pode **propor** uma resposta, mas quem executa é o motor da Etapa 9/11, nunca a LLM.

### Etapa 16 — Correlação + dashboard SOC + conectores SIEM — ✅ FEITA
- **Correlação** (kill-chain: recon → canary → reuso → contenção) com alertas.
- **Dashboard** sobre OCSF agregado (o "cliente vê o sistema dele sendo protegido em tempo real").
- **Conectores**: Chronicle/Splunk/Elastic/Loki. Passamos de "SIEM-ready" para "SIEM-integrado".

### Etapa 17 — Rumo à paridade com o OWASP CRS
- **Objetivo:** fechar a distância entre o catálogo curado da Etapa 8 e um WAF completo, sem perder o que nos diferencia
  (explicabilidade, prova, deception).
- **Escopo:**
  - inspeção do **corpo** (JSON, XML, form, multipart) com limites rígidos de tamanho e profundidade e bufferização
    controlada; inspeção de **cabeçalhos e cookies**;
  - *anomaly scoring* por requisição compatível com o CRS, somado à pontuação por ator da Etapa 9;
  - **importador/tradutor** de um subconjunto do SecLang do CRS para o nosso YAML, ou um adaptador opcional para o
    Coraza para quem quiser o CRS nativo;
  - rodar a **suíte de regressão oficial do CRS** (go-ftw) e publicar a taxa de acerto, que é a métrica comparável do mercado.
- **Honestidade:** "aproximar" é a palavra certa. O CRS tem anos de ajuste de falso-positivo em produção do mundo todo.
  O compromisso é publicar o número de cobertura da suíte de regressão, e não declarar paridade sem ele.

### Etapa 18 — Sensor de runtime plugável (Falco/Tetragon + sensor próprio)
- **Por quê:** a Etapa 11 só enxerga o que a borda e o `HttpClient` veem. Um sensor de runtime vê o que acontece
  **dentro** do workload: processo filho inesperado (`sh` lançado pelo app), escrita em binário, leitura de
  `/var/run/secrets`, conexão para fora que não passa pelo `HttpClient`. É o sinal que falta para o Responder agir com
  mais certeza.
- **Decisão (pedido do usuário):** o cliente **escolhe**. A interface é uma só (`IRuntimeSignalSource` → evento
  assinado para o Responder, o mesmo contrato da Etapa 11), com três fontes plugáveis, todas opcionais:
  1. **Falco** (CNCF, Apache-2.0, gratuito): receber os alertas pelo `falcosidekick` (webhook) e traduzir regras Falco
     para sinais `KW-RUNTIME-*` com MITRE/CWE.
  2. **Tetragon** (Cilium/CNCF, Apache-2.0, gratuito): ler o export JSON/gRPC de eventos de processo, arquivo e rede, com
     `TracingPolicy` mínimas que o KestrelWard fornece prontas.
  3. **Sensor próprio (`KestrelWard.Sensor`)**, em fases:
     - **18a, espaço de usuário:** sidecar/DaemonSet que observa `/proc` (árvore de processos, conexões) e a integridade
       de arquivos do contêiner. Sem kernel, roda em qualquer Linux; perde eventos curtos (é amostragem, não captura).
     - **18b, eBPF:** programas CO-RE (`execve`, `openat`, `connect`) com carregador em Go (`cilium/ebpf`) ou Rust (Aya),
       ring buffer para o espaço de usuário e filtros no kernel para o custo ficar baixo.
     - **18c, resposta no kernel (opcional):** bloquear a ação no momento (LSM-BPF / `SIGKILL` do processo suspeito), só
       em Enforce explícito e com os mesmos freios da Etapa 11.
- **Onde NÃO roda (honestidade):** Cloud Run não permite eBPF nem contêiner privilegiado. No verb, o sensor próprio só
  funciona na fase 18a, como processo dentro do mesmo contêiner. Falco e Tetragon exigem Kubernetes ou VM com acesso ao kernel.
- **Licença:** o código eBPF que roda no kernel precisa declarar licença compatível com GPL para usar certos helpers.
  Ele fica num módulo separado com licença dupla (`Dual BSD/GPL`, como o próprio Tetragon); o resto segue Apache-2.0.
  Decisão a registrar em ADR antes de começar.
- **Ataque (prova):** o Adversary simula, no SEC, a pós-exploração dentro de um contêiner de laboratório (shell
  reverso inerte, leitura de token de conta de serviço, conexão para fora) e mede **cobertura e tempo** de cada fonte:
  Falco, Tetragon e sensor próprio lado a lado.
- **Honestidade:** um sensor próprio é **território de EDR**, com anos de trabalho de quem faz isso há uma década
  (compatibilidade de kernel, evasão, desempenho). A meta não é superar o Falco/Tetragon; é ter uma opção leve e
  integrada para quem não quer operá-los, e publicar a comparação medida.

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
Etapas 8 (`123313`) a 16 (`123321`) concluídas. Próxima: **Etapa 17** (`123322`, rumo à paridade com o OWASP CRS: inspeção de corpo/cabeçalhos + anomaly scoring + importador SecLang). Depois da 17, a **Etapa 18** (`123323`, sensor de runtime plugável). Lembrete de
posicionamento: o KestrelWard é agnóstico de nuvem (GCP, AWS, Azure e outros) e de linguagem (via Gateway); toda
integração com provedor sai com o equivalente de cada nuvem. Pendências: provas das Etapas 8 a 16 no SEC/GCP (na 11, o Responder contra a API real do Cloud
Run, com conta de serviço própria) e merge das branches do verb.
