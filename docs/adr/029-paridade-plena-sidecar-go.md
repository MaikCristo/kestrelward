# ADR 029 — Paridade plena com o CRS via serviço satélite em Go (Coraza), sem reimplementar o ModSecurity em C#

- **Status:** aceito — Etapa 20 (ticket 123325). Incr. 1: fundação .NET (contrato `ICrsOracle`, cliente HTTP fail-open,
  DI) + sidecar Go libinjection, compilados, testados e conteinerizados. Incr. 2: wiring monitor-only no pipeline (bloco
  OCSF `detection.crs_oracle`, fail-open, política de canal "Equilibrada"). Incr. 3: **sidecar Coraza (CRS completo)
  entregue** — motor selecionável por `CRS_ORACLE_ENGINE`, provado ponta a ponta (`.NET → container Coraza`); fecha os
  dois gaps da ADR 028. Incr. 4: **modo de bloqueio opt-in entregue** — `CrsOracle.BlockOnVerdict` deixa o veredito
  entrar na decisão de bloqueio pelo motor de resposta (Enforce/allowlist/fail-open respeitados), via sinal
  `KW-CRS-ORACLE-BLOCK`. Etapa 20 completa; monitor-only segue sendo o padrão.
- **Contexto que a gera:** [ADR 028](028-paridade-owasp-crs.md) e `docs/CRS-PARITY.md`.

## Contexto

A Etapa 19 mediu a paridade com o OWASP CRS de forma honesta (v4.9.0, PL1: 31,7% de detecção, 79,6% dos negativos sem
falso-positivo). Os **dois gaps que faltam** foram identificados e **assumidos como fora de escopo** daquela etapa:

1. **Detecção**: o CRS detecta SQLi/XSS sobretudo por **libinjection** (`@detectSQLi`/`@detectXSS`), que não é regex — o
   nosso importador pula. É o maior buraco de cobertura.
2. **Falso-positivo**: o CRS avalia cada regra sobre o **valor de uma variável** (ex.: cada `ARGS`) já **transformado**
   (`t:normalizePath`, `t:cmdLine`, `t:urlDecode`…) e soma um **anomaly score** com limiar. Sem esse contexto, regras
   legítimas superdisparam.

Reimplementar libinjection e o pipeline de transformações do ModSecurity **em C# no Core** foi descartado: briga com
"Core leve, sem dependências pesadas" e com a diretriz da ADR 028 de **não reimplementar o ModSecurity**. Tentar casar
por valor de argumento dentro do inspetor atual foi testado na Etapa 19 e **revertido** (quebra a detecção de payloads
com `&`/entidades e a propriedade de casar em qualquer ponto da URL).

## Decisão

Fechar os dois gaps **delegando a um serviço satélite em Go**, que conversa com o que já temos — **não** reimplementando
em C#.

- **Motor primário (candidato):** [Coraza](https://coraza.io) — a implementação Go do SecLang/ModSecurity mantida pela
  comunidade do Core Rule Set. Ela **roda o CRS de verdade**: transformações, avaliação por `ARGS`, anomaly scoring com
  limiar **e** libinjection. É a forma de obter paridade real sem reescrever nada — porque o sidecar **é** o CRS.
- **Alternativa mínima:** um microserviço Go só com o detector **libinjection** (via o port Go de libinjection), se num
  primeiro momento quisermos apenas o SQLi/XSS de qualidade, sem o resto do ModSecurity.
- **Integração:** sidecar consultado pelo Core por **gRPC/HTTP local** (loopback ou Unix socket), com estas travas:
  - **fail-open**: se o sidecar cair ou estourar o tempo, o Core segue com o motor leve atual — **nunca** derruba a
    aplicação nem bloqueia por indisponibilidade;
  - **monitor-only por padrão**: enriquece o evento OCSF com o veredito/score do CRS real; só entra na **decisão de
    bloqueio** quando explicitamente habilitado (coerente com a postura do projeto);
  - **sem dados sensíveis reais** no canal; mTLS ou UDS; nada de tokens/credenciais de usuário em claro.
- **O Core continua leve e sem dependências pesadas.** O motor em-processo (catálogo de assinaturas + `CrsAnomalyScorer`)
  permanece a **primeira linha**, offline e determinística; o sidecar Go é o caminho **opt-in de paridade plena**. Eles
  **compõem**: o Core decide; o sidecar informa (ou, se habilitado, acrescenta evidência). Para custo baixo, o Core pode
  consultar o sidecar só quando o motor leve já suspeita, ou por amostragem.
- **Multi-nuvem** (regra do projeto): o sidecar roda ao lado em qualquer ambiente — container em GKE/EKS/AKS, sidecar no
  Cloud Run, ou junto do nginx/Envoy. A prova de paridade (suíte FTW do incremento 3) passa a ter como medir o caminho
  **com sidecar** e comparar com o motor leve.

## Consequências e limites

- **Ganho:** paridade real com o CRS (o sidecar é o CRS) **sem** inchar o Core nem reimplementar o ModSecurity; fecha os
  dois gaps da Etapa 19 de uma vez.
- **Custo:** um novo artefato operacional (processo Go), um protocolo de borda, latência de uma chamada loopback por
  requisição inspecionada (mitigável por "só quando já suspeito"/amostragem), e a superfície de segurança do canal.
- **Licenças** (diretriz: só Apache-2.0-compatível): Coraza é **Apache-2.0**; libinjection é **BSD-3-Clause** — ambas
  compatíveis. Confirmar no vendoring da implementação.
- **Não-objetivo:** continuar **não** reimplementando o ModSecurity em C#. A ADR 028 segue valendo; esta ADR é a forma de
  obter o que a 028 deixou de fora, por composição com o motor canônico em Go.

## Alternativas consideradas

- **Reimplementar libinjection + transformações em C# no Core** — descartado (peso no Core; reimplementação do que já
  existe maduro em Go/C; alto risco de divergência sutil).
- **Casar por valor de `ARGS` dentro do inspetor atual** — testado e revertido na Etapa 19 (regressão de detecção).
- **Só o microserviço libinjection** — fecha o gap de detecção de SQLi/XSS, mas não o contexto ModSecurity; fica como
  degrau menor, caso Coraza seja adiado.
