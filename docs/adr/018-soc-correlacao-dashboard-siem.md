# ADR 018 — SOC: correlação de kill-chain, dashboard estático e conectores SIEM

- Status: aceito
- Data: 2026-12-23
- Etapa: 16 (branch `KestrelWard-123321`)

## Contexto

Emitimos telemetria OCSF rica (Etapas 2–14), mas a leitura ainda era evento-a-evento. Faltava (a) **correlacionar** a
sequência de um ator numa kill-chain, (b) dar ao cliente uma **visão** da defesa, e (c) **integrar** com os SIEMs onde
o SOC já vive — passando de "SIEM-ready" para "SIEM-integrado". Precisava ser cloud/stack-agnóstico e não comprometer
a latência nem a autonomia da defesa.

## Decisão

1. **Camada de análise em Python** (`tools/KestrelWard.Soc/`), fora do hot-path, stdlib-only. Não mexe no `Core` →
   sem pacote novo, `verb` intacto (padrão das etapas-ferramenta de IA/ML).
2. **Correlação por ator** (IP de origem) em estágios recon→attempt→canary→reuse→containment; casos significativos
   (reuso, contenção ou ≥3 estágios) viram findings `KW-CORR-KILLCHAIN`. É análise, **não** decide bloqueio.
3. **Dashboard HTML estático, offline, auto-contido** (sem servidor/JS/CDN), com todo dado dinâmico escapado. É um
   retrato; o tempo real é responsabilidade do SIEM.
4. **Conectores SIEM** (Splunk/Elastic/Loki/Chronicle) com contrato `SiemConnector`: `format` sempre; `push` **opt-in**
   com credenciais **só do ambiente**, recusando sem efeito colateral se faltarem — mesma postura dos provedores de
   LLM (Etapa 15).
5. **Exposição via MCP** `list_kill_chains` (escopo `read`) ao analista Blue Team.

## Alternativas consideradas

- **Correlação em tempo real no Core (.NET):** rejeitada por ora — correlação é cross-evento/janela, naturalmente de
  análise; fazê-la inline aumentaria latência e superfície. O motor já pontua ator em tempo real (Etapa 9); esta é a
  visão de análise/apresentação.
- **Dashboard servido (app web):** rejeitado — servidor é superfície e operação extras; estático é self-host trivial e
  seguro. Fica o gancho para um modo servido depois, se pedirem.
- **Só exportar OCSF cru (SIEM-ready):** insuficiente; cada SIEM quer seu formato de ingestão.
- **Push automático:** rejeitado — enviar telemetria a um terceiro é decisão do operador; default é só formatar.

## Consequências

- (+) História de ataque legível; cliente enxerga a defesa; integra com o SOC existente em 4 destinos.
- (+) Zero mudança no Core/latência; testável offline (16 testes); sem dependências.
- (−) Correlação por IP fragmenta sob NAT/proxy rotativo (documentado; chave evoluível).
- (−) Dashboard é retrato, não tempo real (por design; o SIEM cobre o tempo real).

## Guardrails herdados

Sem segredos versionados (credenciais só do ambiente, só os nomes no código); nenhuma PII real em logs/datasets;
não substitui EDR/anti-DDoS/SIEM — é a camada de aplicação/API, complementar e honesta.
