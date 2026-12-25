# Changelog

Todas as mudanças notáveis do KestrelWard são documentadas aqui.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento é [SemVer](https://semver.org/lang/pt-BR/).

## [Não lançado]

### Adicionado
- **Oráculo CRS externo — modo de bloqueio opt-in** (Etapa 20, incremento 4 — ADR 029): nova opção
  `CrsOracle.BlockOnVerdict` (padrão `false` → segue **monitor-only**). Ligada, o veredito do oráculo passa a **entrar na
  decisão de bloqueio**, mas de forma composta e segura: quando o veredito está disponível, marca `blocked` e atinge
  `CrsOracle.BlockMinAnomalyScore` (padrão 0 = basta `blocked`; suba para exigir mais confiança, ex.: score do Coraza
  ≥ 15), o Core emite o sinal de abuso **`KW-CRS-ORACLE-BLOCK`** (severidade 5) e o entrega ao **motor de resposta
  graduada** (Etapa 9). Assim o bloqueio só se aplica com `Response` em **Enforce**, e respeita allowlist, freio de
  contenções, tetos e pontuação por ator — nunca é um bloqueio automático e isolado na borda. **Fail-open**: sidecar
  indisponível não emite sinal, logo nunca bloqueia. API puramente aditiva → verb inalterado. 8 testes novos (6 de
  política em `CrsOracleSignals.FromVerdict` + 4 de integração ponta a ponta: bloqueia em Enforce, não bloqueia em
  Monitor, fail-open com bloqueio ligado, score abaixo do limiar não bloqueia). `docs/CRS-ORACLE.md`.
- **Oráculo CRS externo — sidecar Coraza (CRS completo)** (Etapa 20, incremento 3 — ADR 028/029): o sidecar Go agora
  escolhe o motor em tempo de execução pela variável `CRS_ORACLE_ENGINE`, **sem mudar o contrato HTTP** nem o lado .NET —
  `libinjection` (padrão, leve) ou **`coraza`**, que roda o **OWASP Core Rule Set completo de verdade** (SecLang/
  ModSecurity em Go via [Coraza](https://coraza.io) + `coraza-coreruleset`): transformações, avaliação por `ARGS` já
  normalizado, anomaly scoring com limiar **e** libinjection. Isso **fecha os dois gaps assumidos na ADR 028** (detecção
  de SQLi/XSS por libinjection **e** o contexto ModSecurity), por composição — sem reimplementar o ModSecurity no Core,
  que segue leve. O veredito traz o anomaly score real do CRS (lido da regra 949110) e os IDs reais das regras
  (ex.: `942100`/`941100`/`930120`). As regras do CRS vêm **embutidas no binário** (`embed.FS`), então a imagem segue
  estática (distroless, ~19,5 MB). O sidecar sintetiza `Host: localhost` quando ausente para não gerar falso-positivo da
  920280. **Compilado e testado** com Go 1.27.5 (`go vet`, `go test` para ambos os motores com as regras reais do CRS),
  imagem Docker construída e validada, e **prova ponta a ponta `.NET → container Coraza`** (teste e2e agnóstico de motor,
  gated por `KW_CRS_ORACLE_URL`). Build exige Go >= 1.26 (requisito do coraza). Documentação em `docs/CRS-ORACLE.md` e
  `tools/crs-oracle/README.md`.
- **Oráculo CRS externo — wiring no pipeline** (Etapa 20, incremento 2 — ADR 029): com `CrsOracle.Enabled=true`, o
  `CanaryTrapMiddleware` consulta o oráculo uma vez por requisição (pulando rotas de infra/estáticas) e grava o veredito
  no bloco OCSF `detection.crs_oracle` (`available`/`blocked`/`anomaly_score`/`matched_rule_ids`/`messages`).
  **Monitor-only e fail-open**: o veredito nunca entra na decisão de bloqueio do Core, e erro/timeout/exceção do sidecar
  jamais derrubam a requisição. Política de canal "Equilibrada" (decisão do operador): envia método + URI + corpo (texto,
  com teto) + cabeçalhos seguros (`User-Agent`/`Content-Type`/`Referer`/`Accept-Language`); **nunca** `Authorization`/
  `Cookie` nem valores com o prefixo de token isca — sem credenciais/segredos no canal. Provado ponta a ponta contra o
  **container Go real** (teste gated por `KW_CRS_ORACLE_URL`), além dos testes de integração com oráculo stub (monitor-only
  em Enforce, fail-open, política de canal). A imagem Docker do sidecar foi construída e validada (distroless, ~7,4 MB).
- **Oráculo CRS externo — fundação .NET** (Etapa 20, incremento 1 — ADR 029): integração opt-in (`CrsOracle.Enabled`,
  padrão desligado) em que o Core consulta um serviço satélite em Go para detecção de WAF com paridade. Entrega o
  contrato `ICrsOracle` (HTTP+JSON), o cliente `HttpCrsOracle` **fail-open** (timeout/erro/5xx → `Unavailable`, o Core
  segue com o motor local) e o registro no DI (`NullCrsOracle` quando desligado — não consulta nada, Core segue leve).
  O sidecar em Go (microserviço **libinjection** para SQLi/XSS) está em `tools/crs-oracle/`, **compilado e testado** com
  Go 1.27.5 (`go vet`, `go test` cobrindo SQLi/XSS, benignos, dedup e contrato, e smoke HTTP ponta a ponta), com `go.sum`
  fixado; avalia o corpo `application/x-www-form-urlencoded` por ARG, como o ModSecurity/CRS. Contrato e postura em
  `docs/CRS-ORACLE.md`. O wiring no pipeline (monitor-only) e o sidecar Coraza (CRS completo) são os próximos incrementos.
- **Paridade medida contra a suíte FTW do OWASP CRS** (Etapa 19, incremento 3): como o ambiente não tem Go, um *runner*
  FTW em C# (`FtwTestRunner`) lê o mesmo formato YAML da `go-ftw` e roda os testes de regressão in-process contra o nosso
  motor alimentado com as regras do CRS traduzidas (incremento 1), carregadas via novo `SignatureCatalog.FromRules`
  (sem exigir `sample`; o `SelfTest` pula regra regex sem exemplo). A decisão pode usar o score de anomalia do
  incremento 2 (limiar 5), como o CRS decide. Número medido no CRS v4.9.0, em PL1 (padrão do CRS): **31,7% de detecção
  nos positivos** e **79,6% dos negativos sem falso-positivo** (PL4: 64,5%/65,4%), com análise honesta dos dois gaps
  assumidos (cobertura ~19% e falta do contexto ModSecurity) em `docs/CRS-PARITY.md`. Reproduzível com `KW_CRS_DIR`
  apontando para um checkout do CRS; não vendorizamos o CRS.
- **Scoring de anomalia compatível com o OWASP CRS** (Etapa 19, incremento 2 — `CrsAnomalyScorer`, opt-in via
  `CrsAnomalyScoringEnabled`, padrão desligado): soma por severidade das famílias detectadas e compara a um limiar de
  entrada (`CrsInboundAnomalyThreshold`, padrão 5, como o CRS). **Somente telemetria**: enriquece o evento OCSF
  (`crs_anomaly_score`, `crs_would_block`) e **nunca** altera a decisão de bloqueio, que segue sendo da pontuação por
  ator (Etapa 9). Provado ponta a ponta: em `Enforce` com limiar 1, uma requisição XSS (sev 3) marca
  `crs_would_block=true` mas **não é bloqueada**. ADR 028.
- **Importador SecLang do OWASP CRS** (Etapa 19, incremento 1 — `CrsSecLangImporter`, opt-in, não altera o pipeline):
  traduz o subconjunto traduzível das regras `SecRule` do CRS para o catálogo do KestrelWard. Cada `@rx` é compilado
  contra o motor real `NonBacktracking` (o que não compila — lookaround, backreference — é pulado e **contado**);
  `@detectSQLi`/`@detectXSS` (libinjection), `@pmFromFile`, operador negado e regras `chain` também são pulados com
  motivo. A saída traz `CrsCoverage` com a **fração traduzida** — a métrica honesta de paridade. ADR 028,
  `docs/CRS-PARITY.md`.

### Corrigido
- **Importador CRS: recusa regex ampla demais** (`regex_ampla_demais`) — não só padrões degenerados (`.`, `\w+`), mas
  também os **contadores de caractere/delimitador** do CRS (ex.: 942430/431/432, 920230, 932190) que, fora do contexto
  do ModSecurity, dispariam em requisições benignas. A regex é testada contra um corpo de requisições benignas realistas,
  normalizadas como o inspetor faz. Elevou os negativos limpos de 35,9% para **79,6%** em PL1. Gap exposto pela suíte FTW.

### Documentação
- **ADR 029 — paridade plena por serviço satélite em Go**: decisão de escopo da próxima etapa. Fechar os dois gaps da
  paridade (libinjection para SQLi/XSS + contexto ModSecurity completo) delegando a um sidecar em Go (candidato: Coraza),
  consultado pelo Core, fail-open e monitor-only por padrão — sem reimplementar o ModSecurity em C# e sem pesar o Core.

## [0.16.1] — 2026-12-24 — Etapa 18: correções do cluster real

Primeira validação contra um cluster de verdade (k3s, Falco 0.45, Tetragon 1.8). Substitui a 0.16.0, que não deve ser
usada com o sensor de runtime ligado. Prova: `docs/provas/etapa18-runtime-k3s.md`.

### Corrigido
- **Pod errado proposto para contenção.** Falco e Tetragon rodam um por nó e entregam eventos de todos os pods, mas todo
  sinal virava um pedido contra o próprio app. Agora só valem eventos do pod do app (`Workload:InstanceId` ou `HOSTNAME`,
  e `RuntimeSensor:PodNamespace` opcional); os demais são contados e descartados, com um aviso no log.
- **O Responder não iniciava em Kubernetes** (desde a Etapa 11): exigia uma chave privada dentro do `ca.crt` do cluster.
- **Leitura do token da conta de serviço não era reconhecida**: o sensor vê o caminho real (`/run/secrets/…/..<data>/token`),
  não o link. Incluídos os tokens de identidade de workload do EKS e do Azure.
- **Todo processo comum virava anomalia** com o Tetragon, que emite cada `exec` e não só os suspeitos.
- **App em Python, Perl etc. virava "shell no contêiner"** por qualquer regra do Falco. Agora só se o evento for um `exec`.
- O workload de um evento do Falco é o nome do pod, não o do contêiner.

### Adicionado
- Laboratório reproduzível (`tools/KestrelWard.Adversary/k8s-lab`), prova ponta a ponta `RuntimeK8sLabTests` (ignorada fora
  do laboratório) e eventos reais gravados para regressão (`RuntimeLabRecordingTests`).

## [0.16.0] — 2026-12-24 — Etapa 18: sensor de runtime plugável

Fechamento da Etapa 18. **Core 0.15.0 → 0.16.0**: API aditiva e opt-in (`RuntimeSensor:Enabled` é `false` por padrão).
O `KestrelWard.Responder` precisa ser atualizado junto: a versão anterior recusa os sinais `KW-RUNTIME-*`.
**Fora desta versão:** as fases 18b (sensor próprio, `/proc` e eBPF) e 18c (resposta no kernel) foram adiadas até haver
um cluster Linux de laboratório. A prova desta etapa usa eventos sintéticos, não um Falco/Tetragon real.

### Corrigido
Defeitos da fase 18a, encontrados pelo cenário Red de runtime (nenhum chegou a um pacote lançado):
- **O Responder recusava todo sinal `KW-RUNTIME-*`** com `403 signal_not_allowed`: ele só consultava o catálogo
  `KW-WORKLOAD-*`. Os testes da 18a usavam um emissor falso e não viam isso. Agora os dois catálogos valem.
- **Sinais do Falco com prioridade `NOTICE` eram descartados** pelo `MinSeverity` padrão (3), inclusive "Terminal shell
  in container" e o acesso ao serviço de metadados. Para sinal de natureza reconhecida vale agora também a severidade
  do catálogo.
- **Deduplicação furada**: a tupla `fd.name` do Falco entrava inteira, com a porta efêmera, e cada conexão virava um
  alerta. Agora só o host de destino.
- **Argumentos da linha de comando na evidência assinada** quando o evento não trazia `proc.exepath`: podiam conter
  senha. Agora vai só o binário.

### Segurança
- Um caso só com sinais `KW-RUNTIME-*` **nunca é executado automaticamente**, mesmo com `Approval=Automatic` e
  `AllowAutomatic`: sempre espera um humano. Evidência `KW-WORKLOAD-*` mantém o comportamento anterior.

### Adicionado
- **Cenário Red de runtime** (Etapa 18, `runtime_corpus.json` + `runtime_campaign.py` + `runtime_proof.py`): eventos
  sintéticos de Falco/Tetragon atravessam o caminho real (parser → monitor → emissor assinado → Responder) no teste
  `RuntimePurpleTeamTests`, e a prova offline confere o resultado contra a auditoria encadeada.
  `docs/provas/etapa18-runtime-local.md`.
- **Sensor de runtime plugável** (Etapa 18, fase 18a — `KestrelWard.Core.Runtime`, opt-in): ingere sinais de um
  detector in-workload (Falco/Tetragon, Apache-2.0) e os encaminha ao caminho de contenção **assinado + aprovação
  humana** da Etapa 11. `RuntimeSignal` normalizado + `IRuntimeSignalSource` plugável (`ChannelRuntimeSignalSource`
  para webhook/push); adaptadores `FalcoEventParser`/`TetragonEventParser` (best-effort); sinais `KW-RUNTIME-*`
  (process-spawn, sensitive-file, egress, privesc, anomaly); `RuntimeSignalMonitor` (filtra por severidade/allowlist)
  e `AddKestrelWardRuntimeSensor`. KestrelWard **não** responde no kernel (eBPF é fase futura; Cloud Run nem permite).
  API aditiva (verb inalterado; bump de versão fica para o fim da etapa). +15 testes (374 no total, .NET 8 real).
  ADR 027, `docs/RUNTIME-SENSOR.md`.
- **Mapa do sistema gerado + gate anti-drift** (`tools/KestrelWard.Map`, stdlib-only, sem mudança no Core): gera
  `docs/SYSTEM-MAP.md` a partir do código (sinais `KW-*` com metadados, índice de todos os códigos por família,
  opções/defaults, campos OCSF, famílias do catálogo e grafo de projetos). `mapgen.py --check` falha se o mapa
  versionado divergir do código; novo job de CI `system-map` roda esse check — o mapa não apodrece. ADR 026.

## [0.15.0] — 2026-12-24 — Etapa 17: pente-fino Purple Team

Fechamento da Etapa 17. **Core 0.14.0 → 0.15.0** (primeiro bump desde a Etapa 13): os incrementos de inspeção de corpo,
inspeção de resposta e sinais BOLA/CSRF/upload são **API puramente aditiva** (tudo opt-in e monitor/alerta) — o
consumidor `verb` sobe a versão sem nenhuma outra mudança (build 0/0, 216/216 unitários). Os incrementos de cenários
Red de lógica de negócio e checagem de postura são só ferramental (não tocam o Core). Validação final sob o runtime
**.NET 8 real**: build 0/0, 359/359, 0 pacotes vulneráveis.

### Corrigido
- **3 avisos `CS1998` em código de teste** (métodos `async` sem `await`): dois `DisposeAsync` de testes de integração
  desta etapa e um `[Fact]` do Responder (da Etapa 11, que usa tempo virtual e não precisava ser assíncrono) —
  normalizados para um gate de build genuinamente **0 avisos** sob o SDK .NET 8.
- **CI (gate .NET) vermelha desde a Etapa 14**: 3 regex do catálogo embutido estouravam o limite de autômato do
  `RegexOptions.NonBacktracking` no runtime .NET 8 (quantificador limitado grande sobre classe ampla). Trocadas por
  `+`/`*` (laço único, tempo linear, sem ReDoS). 308/308 sob .NET 8 e .NET 10. (PR #20)
- **CI (gate .NET) vermelha desde a Etapa 14**: 3 regex do catálogo embutido estouravam o limite de autômato do
  `RegexOptions.NonBacktracking` no runtime .NET 8 (quantificador limitado grande sobre classe ampla). Trocadas por
  `+`/`*` (laço único, tempo linear, sem ReDoS). 308/308 sob .NET 8 e .NET 10. (PR #20)

### Adicionado
- **Matriz de cobertura/lacunas Purple Team** (`docs/PURPLE-TEAM-COBERTURA.md`): Red × Blue nas 4 categorias, com o
  limite honesto do que uma borda genérica não decide sozinha (IDOR/pagamento/race) → sinal + gancho.
- **Guarda de prompt injection de ENTRADA no analista RAG** (`tools/KestrelWard.Analyst/prompt_guard.py`): detecta
  injeção direta (pergunta) e indireta (contexto recuperado), **blinda** o system prompt (contexto = dado não
  confiável) e **sinaliza** `injection_findings` — sem bloquear a análise (um analista examina payloads) e sem logar
  o valor cru. Defesa estrutural real = guarda de saída + propõe-nunca-executa. +6 testes (27 no total). Sem mudança
  no Core.
- **Inspeção de corpo na borda** (`BodyInspectionEnabled`, Core): o motor passa a inspecionar o **corpo** da
  requisição (novo alvo `target: body`) com as assinaturas de conteúdo mais a nova família `KW-SIG-LLM01` de **injeção
  de prompt** (OWASP LLM01). **Opt-in e monitor-only**: lê o corpo uma vez (com `EnableBuffering` e teto
  `MaxBodyInspectionBytes`, só tipos textuais) e emite o campo OCSF `body_signatures` — **nunca** entra sozinho na
  decisão de bloqueio. Pega injeção de prompt nos endpoints de IA do cliente e SQLi/XSS enviados no body. API
  puramente aditiva (verb inalterado). +8 testes (316 no total), validados sob o runtime .NET 8 real. ADR 019.
- **Inspeção de resposta** (`ResponseInspectionEnabled`, Core): detecta vazamentos que **saem** para o cliente —
  stack-trace / erro interno (.NET/Java/Python/Node/SGBD), formatos de segredo (chave AWS/Google/GitHub/Slack, chave
  privada, JWT, string de conexão), CORS curinga com credenciais e divulgação de versão em cabeçalho. **Opt-in e
  alerta-apenas**: um `ResponseCaptureStream` captura só os primeiros `MaxResponseInspectionBytes` bytes (o resto passa
  direto, sem bufferizar a resposta inteira) e os achados vão para o campo OCSF `response_findings` — a resposta
  **nunca** é alterada nem bloqueada e o valor casado **nunca** é logado. API aditiva (verb inalterado). +11 testes
  (327 no total), validados sob o runtime .NET 8 real. ADR 020.
- **Sinal BOLA/IDOR dedicado** (`KW-API-BOLA`, Core): refina a detecção de enumeração — uma corrida de IDs
  **consecutivos** (ex.: `1001,1002,1003…`) com resposta negada, no mesmo ator/rota, caracteriza sondagem deliberada
  de IDOR/BOLA, mais específica que a enumeração por volume (`KW-API-ENUM`). Pontua o ator, mas **não bloqueia a
  requisição sozinho** (`MayBlock=false`): a enumeração por volume segue sendo o gatilho de bloqueio. Limiar
  `AuthAbuse:BolaSequentialRun` (padrão 6).
- **Sinal CSRF na borda** (`KW-AUTH-CSRF`, Core): uma mutação (`POST`/`PUT`/`PATCH`/`DELETE`) que carrega **cookie de
  sessão** e cuja origem declarada (`Origin`, ou `Referer` na falta dele) está **fora da origem da aplicação** vira
  alerta. **Só alerta** (`AlertOnly`): a requisição parte do navegador da vítima, então a borda nunca pontua nem
  bloqueia esse ator — seria punir a vítima; a defesa real continua sendo o cookie `SameSite` e o antiforgery do app.
  Requisições sem cookie (APIs `Bearer`) são ignoradas, o que evita ruído. Opções `AuthAbuse:CsrfDetectionEnabled`
  (padrão `true`), `CsrfTrustedOrigins`, `CsrfFlagMissingOriginReferer`. API puramente aditiva (verb inalterado).
  +16 testes (343 no total), validados sob o runtime .NET 8 real. ADR 021.
- **Inspeção de upload na borda** (`UploadInspectionEnabled`, Core): em corpos `multipart/form-data`, o `UploadInspector`
  examina cada parte de arquivo por **extensão perigosa** (script/executável/conteúdo ativo), **dupla extensão**
  (`nota.php.jpg`), **conteúdo executável/ativo** pelos primeiros bytes (magic bytes: PE/ELF/Mach-O/classe Java/shebang/
  PHP e HTML/SVG com script) e **tamanho**. **Opt-in e monitor-only**: só lê os primeiros bytes de cada parte, limita o
  número de partes e não parseia corpos acima de `MaxUploadBytes` (emite `KW-UPLOAD-OVERSIZE`); os achados vão para o
  campo OCSF `upload_findings` — **só códigos**, nunca o nome do arquivo ou o conteúdo — e **nunca** entram na decisão
  de bloqueio (a borda não conhece a política de upload do app). Não é antivírus; é visibilidade. Opções
  `MaxUploadBytes`, `MaxUploadPartsInspected`, `DangerousUploadExtensions`. API puramente aditiva (verb inalterado).
  +16 testes (359 no total), validados sob o runtime .NET 8 real. ADR 022.
- **CI endurecida — SCA + segredos (gate de merge)**: o workflow ganhou três jobs novos — **SCA .NET**
  (`dotnet list package --vulnerable --include-transitive`, falha se houver advisory), **SCA pip** (`pip-audit` nos
  três `requirements.txt`) e **gitleaks** (varredura de segredos com allowlist estreita só para tokens sintéticos do
  projeto; marcadores PEM em testes/detector usam `gitleaks:allow` inline). Novo `.gitleaks.toml`. ADR 023.
- **Cenários Red de lógica de negócio** (`tools/KestrelWard.Adversary`, sem mudança no Core): quatro ataques que a
  borda **não decide sozinha** — mass-assignment no corpo, valor/quantidade negativos, race de cupom e bypass de
  webhook de pagamento. `applogic_campaign.py` monta as sondas (só marcadores `kw-synthetic-*`); `lab_backend.py`
  ganha os endpoints com **as travas do app** (força `role=user`, rejeita valor negativo, uso único de cupom, verifica
  HMAC do PSP) e registra um marcador `applock` no hits-log; `applogic_proof.py` cruza offline os registros + hits-log
  + OCSF e afirma, por cenário, que **a trava do app segurou** e, onde cabe, que **o sinal da borda disparou**
  (mass-assignment → `KW-SIG-MASSASSIGN`). Modo CLI `adversary.py --mode applogic` (exige grant assinado com as quatro
  técnicas novas, registradas em `scope_grant`). Honestidade: verde ≠ "a borda bloqueou lógica de negócio" — a borda
  dá visibilidade, o app decide. +24 testes (119 na suíte do Adversary). ADR 024.
- **Checagens de postura multi-nuvem** (`tools/KestrelWard.Posture`, stdlib-only, sem mudança no Core): analisador
  **offline, read-only e opt-in** que roda sobre um snapshot de configuração exportado pelo operador da SUA infra
  autorizada — não toca a rede nem credenciais. Regras: **TLS** (HTTPS forçado, versão mínima >= 1.2, HSTS),
  **buckets** (leitura/escrita pública, bloqueio de acesso público) e **banco de dados** (ingresso `0.0.0.0/0`, TLS
  obrigatório), mais o **opt-in da própria borda KestrelWard**. Adaptadores para **AWS, GCP, Azure, Cloudflare e
  nginx** e `load_many` para avaliar várias nuvens de uma vez (regra multi-nuvem). CLI `posture_scan.py` emite relatório
  Markdown + JSON e sai != 0 a partir de uma severidade (`--fail-on`, padrão `high`). É script de conformidade — aponta
  e recomenda, **não** corrige postura nem bloqueia na borda; não substitui um CSPM completo. +24 testes. ADR 025.

### Corrigido (CI)
- **Job `python-syntax` defasado**: usava lista fixa de pastas e não validava `Analyst`, `Soc` nem `ThreatIntel`.
  Passou a varrer `tools` + `ml-pipeline` por `find` (62 arquivos), à prova de novas pastas.

## [Etapa 16] — 2026-12-23 (SOC: correlação, dashboard e SIEM; sem mudança no pacote Core)

### Adicionado
- `tools/KestrelWard.Soc/` (stdlib-only): **correlação de kill-chain** por ator (recon → tentativa → canary → reuso →
  contenção), com findings `KW-CORR-KILLCHAIN` para casos significativos (reuso, contenção ou cadeia ≥3 estágios).
- **Dashboard SOC** estático, offline e auto-contido (sem servidor/JS/CDN; dados escapados contra XSS).
- **Conectores SIEM**: Splunk (HEC), Elastic (`_bulk`), Loki (streams) e Chronicle (GCP). Envio **opt-in** com
  credenciais só do ambiente; sem `--push`, apenas formata.
- MCP `list_kill_chains` (escopo `read`) expõe as kill-chains ao analista Blue Team.
- Docs: `docs/SOC-CORRELATION.md`, ADR 018, prova `docs/provas/etapa16-soc-correlacao.md`.

### Observações
- **Sem mudança no `KestrelWard.Core`** → sem novo pacote; `verb` inalterado. Correlação/dashboard/export são análise
  fora do hot-path; a contenção segue no motor (Etapas 9/11), com humano no controle.

## [Etapa 15] — 2026-12-23 (assistente RAG, sem mudança no pacote Core)

Etapa 15 (ticket **KestrelWard-123320**): **assistente RAG — a "nossa IA" analista** (`tools/KestrelWard.Analyst/`).
Abstração de provedor plugável (`stub`/`ollama` locais; `anthropic`/`deepseek`/`gemini` externos, chave só por env),
recuperação **BM25 leve** (stdlib) sobre OCSF + threat-intel + catálogo, e três garantias de código: **nunca PII para
API externa** (`pii_guard`, padrão *block*, opção *redact*), **a LLM propõe mas nunca executa** (system prompt + guarda
de saída), e **LLMOps** (evals determinísticos offline + trace). **Sem alteração no `KestrelWard.Core`** → sem novo
pacote; verb inalterado.

## [Etapa 14] — 2026-12-23 (MLOps, sem mudança no pacote Core)

Etapa 14 (ticket **KestrelWard-123319**): **loop de retreino de ML automatizado e medido (MLOps)**. Novo job agnóstico
de nuvem (`ml-pipeline/retrain_job.py`) retreina o IsolationForest numa janela deslizante do OCSF, **versiona** modelos
num registro (`models/registry.json`) com proveniência (fingerprint dos dados), mede **deriva (PSI)** vs. a produção e
**recomenda** — mas **nunca promove**. A troca do `.onnx` que o .NET carrega exige **token Ed25519 de um aprovador
humano** (`promote_model.py`). Exposição: CLI `ml-registry` e ferramenta MCP `list_model_versions`. **Sem alteração no
`KestrelWard.Core`** (o deploy é só a troca do arquivo de modelo), então **não há novo pacote** nem mudança no verb.

## [0.14.0] — 2026-12-23

Etapa 13 (ticket **KestrelWard-123318**): **threat-intel agendado + proposta de regras com aprovação humana**. Um job
agnóstico de nuvem (`tools/KestrelWard.ThreatIntel/`) puxa feeds públicos (CISA KEV, NVD, MITRE ATT&CK, abuse.ch,
GreyNoise), normaliza, armazena numa base encadeada por hash e **propõe** assinaturas/reputação/notas de cobertura.
**Nada vindo da web se aplica sozinho:** o `SignatureCatalog` passa a **recusar carregar** famílias com `status`
diferente de `approved`, e a promoção exige token Ed25519 de um aprovador humano. **`KestrelWard.Core` 0.13.0 → 0.14.0.**
`Deception.Sql` 0.2.0 e `Detection.Onnx` 0.6.0 inalterados. Ferramenta MCP nova: `list_intel_proposals` (escopo `read`).

## [0.13.0] — 2026-12-23

Etapa 12 (ticket **KestrelWard-123317**): **abuso e flood na camada 7**. Rajada, flood sustentado e martelo de rota
cara passam a alimentar a pontuação por ator do motor de resposta; flood distribuído e surto global viram alerta e
recomendação de regra na borda de rede. **Não é mitigação de DDoS.** **`KestrelWard.Core` 0.12.0 → 0.13.0.**
`Deception.Sql` 0.2.0 e `Detection.Onnx` 0.6.0 inalterados.

### Adicionado
- **Detecção de flood L7** (`KestrelWard.Core.Abuse.L7FloodDetector`, sinais `KW-L7-*`): `BURST` (rajada por ator),
  `SUSTAINED` (flood sustentado), `ROUTE-HAMMER` (rota cara martelada por um ator), `DISTRIBUTED` e `GLOBAL-SURGE`
  (sem ator atribuível — só alerta). Janelas deslizantes em memória por ator e por rota cara, linha de base global por
  EWMA, cooldown anti-ruído e poda por inatividade. Nenhum sinal bloqueia uma requisição isolada.
- Seção de configuração `KestrelWard:Flood` (`L7FloodOptions`) e bloco OCSF `l7_flood`.
- **Adversary:** `flood_campaign.py` (flood LIMITADO contra laboratório, perfis burst/sustained/route-hammer) e
  `flood_proof.py`. 5ª trava `ScopeGuard.authorize_flood`: tetos rígidos de RPS (150), duração (15 s) e total (2000),
  e alvo obrigatoriamente loopback/privado. Técnica `l7_flood` nos grants.
- **MCP:** `list_l7_flood_events` e `recommend_rate_limit_rule` (multi-nuvem: Cloud Armor, AWS WAF, Azure Front Door,
  Cloudflare, nginx).
- Docs: `docs/L7-FLOOD.md`, ADR 014 e a prova local `docs/provas/etapa12-flood-l7-e2e-local.md`.

## [0.12.0] — 2026-12-22

Etapa 11 (ticket **KestrelWard-123316**): **contenção de workload**. Quando a evidência diz que o atacante já passou
da borda, o app pede, por um pedido assinado, que um serviço separado isole o workload. Padrão: **DryRun e aprovação
humana**. **`KestrelWard.Core` 0.11.0 → 0.12.0.** `Deception.Sql` 0.2.0 e `Detection.Onnx` 0.6.0 inalterados.

### Adicionado
- **Evidências de workload** (`KW-WORKLOAD-*`, severidade 5, alerta OCSF 2004 com bloco `workload`):
  credencial isca reusada de dentro da rede (`CANARY-INTERNAL`, T1552), script em pasta de upload respondendo 2xx
  (`WEBSHELL`, T1505.003; também pontua o ator), isca saindo pelo egress (`EGRESS-CANARY`, T1552.001) e chamada a
  metadados de nuvem (`EGRESS-METADATA`, T1552.005).
- **Guarda de egress** para `HttpClient`: `AddKestrelWardEgressGuard()`, em Monitor (padrão) ou Enforce (403
  sintético), conferindo também o IP resolvido (pega DNS rebinding para `169.254.169.254`).
- **`WorkloadContainmentEmitter`**: assina o pedido (ECDSA P-256, ES256, sobre os bytes exatos do corpo), com nonce,
  validade curta, deduplicação e fila em segundo plano. Configuração em `KestrelWard:Workload`; a chave privada fica fora
  do appsettings.
- **`KestrelWard.Responder`** (novo serviço, não é pacote NuGet; `Dockerfile.responder`): valida assinatura, nonce,
  validade, política, severidade e raio de impacto; o **alvo vem da política, nunca do pedido**. Aprovação humana por
  token (`Bearer`, guardado como SHA-256), teto de 1 isolamento por hora, nunca a última réplica saudável, rollback por
  TTL que não sobrescreve mudança humana (`ReleaseSkippedDrift`), freio de emergência, auditoria JSONL encadeada por
  hash (`verify-audit`), estado persistido e aviso ao SOC por webhook HMAC.
- **Adaptadores:** Cloud Run (tira a revisão do tráfego por `PATCH` só de `traffic`, com `etag`), Kubernetes
  (NetworkPolicy deny-all, rótulo de quarentena, saída do Service) e Docker (desconecta as redes e pausa).
- **Adversary:** `workload_campaign.py` (pós-exploração e abuso do Responder: pedido forjado, adulterado, replay,
  aprovação sem token, força bruta), `workload_proof.py` (aprovação humana de laboratório e relatório) e `lab_platform.py`
  (Cloud Run v2 simulado em loopback). Técnicas `workload_postexploit` e `responder_abuse` nos grants.
- **MCP:** `list_workload_evidence` e `summarize_containment_audit` (confere a cadeia de hashes); recomendações para
  T1505.003, T1552 e T1552.005.
- Docs: `docs/WORKLOAD-CONTAINMENT.md`, ADR 013 e a prova local `docs/provas/etapa11-contencao-workload-e2e-local.md`.

### Alterado
- `ml-pipeline/dataset_extractor.py` ignora alertas derivados (`class_uid` 2004): eles duplicavam o incidente no
  dataset e, no caso do egress, traziam features zeradas. O relatório conta os ignorados (`skipped_findings`).

### Segurança (ferramentas e testes)
- `tools/KestrelWard.Adversary/lab_backend.py` não tem mais senha nem assinatura literais: `LabSecrets` gera valores
  aleatórios por execução (`secrets.token_urlsafe`), compara em tempo constante e nunca os imprime (`repr` redigido).
  Valor fixo para depuração só via `KW_LAB_PASSWORD` / `KW_LAB_SIGNATURE`, fora do repositório.
- `AuthAbuseIntegrationTests`: a credencial sintética do backend de teste também passa a ser gerada por execução.

## [0.11.0] — 2026-12-22

Etapa 10 (ticket **KestrelWard-123315**): **abuso de autenticação e de API na borda**. Força bruta, credential
stuffing, JWT forjado, token roubado e enumeração de objetos (IDOR/BOLA) passam a alimentar a pontuação por ator do
motor de resposta. Continua **Monitor por padrão**.
**`KestrelWard.Core` 0.10.0 → 0.11.0.** `Deception.Sql` 0.2.0 e `Detection.Onnx` 0.6.0 inalterados.

### Adicionado
- **`IAuthAbuseDetector` / `AuthAbuseDetector`** (Core, `KestrelWard.Core.Abuse`): força bruta e stuffing por ator,
  sucesso após rajada de falhas, conta atacada por muitos IPs e onda global (só alerta), forja e replay de JWT inferidos
  pelo 401 do backend, token aceito de muitas origens (só alerta), enumeração de IDs com maioria negada e varredura em volume.
- **`JwtEdgeInspector`:** inspeção estrutural do JWT sem chave (`alg=none`/assinatura removida, `jwk`/`jku`/`x5u`
  injetados, `kid` com injeção, confusão de algoritmo com `ExpectedJwtAlgorithms`, datas forjadas, token antigo, malformado).
- **`AbuseSignal` / `AuthAbuseSignals`:** catálogo de 17 sinais com severidade, CWE e MITRE.
- **Motor de resposta:** `ActiveResponseInput.Behavior` e `AfterResponse` (evidência pós-backend nunca decide "bloquear
  esta requisição"); `IActiveResponseEngine.RaiseStandaloneAlert` para alertas sem ator, sob o teto global.
- **OCSF:** bloco `auth_abuse` (`signals`, `cwes`, `login_outcome`, `account_ref` pseudônimo, `jwt_alg`); o
  `finding_info` usa o sinal mais severo quando não há assinatura; alertas `KW-RESPONSE-AUTH-*`.
- **Opções** `KestrelWard:AuthAbuse:*` (ver `docs/AUTH-ABUSE.md`).
- **Adversary:** técnicas `auth_bruteforce`, `jwt_forgery` e `api_enumeration` (contas, senhas e tokens sintéticos);
  `--login-path`, `--auth-api-path`, `--objects-path`; corpo de requisição no cliente; `lab_backend.py` (só 127.0.0.1)
  e `auth_proof.py` (detecção, primeiro bloqueio, vazamento após o bloqueio, higiene da telemetria).
- **MCP:** ferramenta `list_auth_abuse_events`; `summarize_attack_telemetry` ganhou `auth_abuse_signals`;
  `recommend_defensive_rule` cobre T1110.*, T1550.001 e T1606.
- **Docs:** `docs/AUTH-ABUSE.md`, ADR 012 e a prova local em `docs/provas/etapa10-abuso-auth-e2e-local.md`.

### Alterado
- `HighFidelityAlertPublisher.Publish` aceita título e técnica MITRE opcionais.
- `CanaryTrapMiddleware` recebe `IAuthAbuseDetector` (registrado por `AddKestrelWard`).

### Segurança
- A conta (e-mail/CPF/usuário) nunca é registrada: vira HMAC-SHA256 com chave aleatória por processo. A senha nunca é
  lida. O token vira SHA-256 truncado, só em memória.

## [0.10.0] — 2026-12-22

Etapa 9 (ticket **KestrelWard-123314**): **motor de resposta graduada**. O KestrelWard passa a **detectar e agir** na
medida da certeza: alerta silencioso, bloqueio da requisição ou contenção do atacante. **Monitor por padrão**, então o
upgrade não muda o tráfego até o operador escolher `Response:Mode = Enforce`.
**`KestrelWard.Core` 0.9.0 → 0.10.0.** `Deception.Sql` 0.2.0 e `Detection.Onnx` 0.6.0 inalterados.

### Adicionado
- **`IActiveResponseEngine` / `ActiveResponseEngine`** (Core, `KestrelWard.Core.Response`): pontuação por requisição
  (severidade da família, regras e famílias adicionais, isca, anomalia corroborada) e por ator (janela deslizante); escada
  alerta (12) → bloqueio da requisição (6) → contenção do ator (30, TTL 15 min); `Release(ip)`.
- **Resposta silenciosa** (padrão): 404 sem corpo e sem cabeçalhos `X-KestrelWard-*`. Também há os estilos `Forbidden` e `Deceive` (`200 {}`).
- **Alertas de alta fidelidade:** evento OCSF Detection Finding (`class_uid` 2004) separado do tráfego, deduplicado por
  ator/nível e com teto global; `IHighFidelityAlertSink` plugável; `WebhookAlertSink` com HMAC-SHA256 + timestamp, fila
  limitada e retentativas fora do hot-path.
- **Anti-abuso da resposta:** freio de emergência (`MaxContainmentsPerMinute`), teto de contidos/rastreados, agregação de
  eventos de ator contido (`suppressed_hits`), `AllowlistCidrs` (fail-fast), `MonitorOnlyFamilies`, `AuditOnly` força Monitor.
- **OCSF:** bloco `response` (`mode`, `action`, `enforced`, `request_score`, `actor_score`, `reasons`, `contained_until`,
  `circuit_open`, `silent`, `suppressed_hits`) e `action = WouldBlock` em Monitor.
- **Opções** `KestrelWard:Response:*` (ver `docs/ACTIVE-RESPONSE.md`).
- **Adversary:** técnicas `response_campaign` (8 payloads de alta severidade + requisição limpa) e `xff_spoof` (XFF forjado,
  IP isca restrito à RFC 5737); `ScopeGuard.authorize_action(..., also_requires)`; `--decoy-ip`; `response_proof.py`
  (bloqueio, tempo até a contenção, vazamento pós-contenção, atribuição ao IP forjado, alertas, visão do atacante).
- **MCP:** ferramenta `list_high_fidelity_alerts`. `summarize_attack_telemetry` ganhou `high_fidelity_alerts` e `response_actions`.
- **Docs:** `docs/ACTIVE-RESPONSE.md`, ADR 011 e a prova local em `docs/provas/etapa9-resposta-e2e-local.md`.

### Alterado
- `CanaryTrapMiddleware`: as assinaturas são avaliadas **antes** da isca e do backend, para que a decisão aconteça antes
  de a requisição ser encaminhada. Um ator contido não recebe mais iscas.
- **Segurança de dependência:** YamlDotNet 16.3.0 → **18.1.2** (GHSA-r5w3-c3gf-w53h: recursão em `GetHashCode` de nós
  YAML derruba o processo com `StackOverflowException` via `YamlStream.Load`). O KestrelWard só usa `DeserializerBuilder` com
  YAML do operador, então a exposição era baixa, mas a versão vulnerável era arrastada para os consumidores do pacote.

### Corrigido
- MCP: `list_canary_breaches` contaria bloqueios do motor de resposta e alertas 2004 como reuso de canary, e o resumo
  contaria cada alerta duas vezes. Agora são separados.
- Relatórios `signature_proof.py` / `response_proof.py` não abortam mais em consoles Windows (cp1252) ao imprimir emoji.

### Verificado
- `dotnet build -c Release` 0/0; `dotnet test` **104/104** (+33: 24 unitários do motor e 9 ponta-a-ponta); pytest Adversary
  **52/52** e MCP **16/16**; `py_compile` OK.
- Corpus benigno (247 requisições do **mesmo** ator, Enforce): 0 bloqueios, contenções ou alertas. Corpus do Adversary como
  campanha: 48/48 barradas, contenção na 5ª sonda.
- Prova ponta-a-ponta local (Gateway em Enforce + agente + `response_proof`): 1ª sonda bloqueada, **ator contido na 3ª em
  0,87 s**, 0 requisições do ator contido no backend, **0 eventos atribuídos ao IP forjado**, 2 alertas e todos os eventos com
  engajamento verificado.

## [0.9.0] — 2026-12-21

Etapa 8 (ticket **KestrelWard-123313**): **catálogo de assinaturas expandido**, de 5 regex fixas para **3.196 regras**
YAML mapeadas a OWASP Top 10 / CWE / MITRE, com prova automatizada e prova ponta-a-ponta via Adversary.
**`KestrelWard.Core` 0.6.0 → 0.9.0** (alinha com o repositório; 0.7/0.8 foram só ferramental/docs). `Deception.Sql` 0.2.0 e
`Detection.Onnx` 0.6.0 inalterados.

### Adicionado
- **`SignatureCatalog`** (Core): catálogo YAML embutido (`Detection/Catalog/*.yaml`, 27 famílias: SQLi, XSS, Traversal, arquivos
  sensíveis, CMDi, LFI/RFI, SSTI, SSRF, XXE, desserialização, JNDI/Log4Shell, OGNL/SpEL, NoSQLi, CRLF, open redirect, LDAP, XPath,
  prototype pollution, code injection, web shells, scanners (User-Agent), OAST, recon, CVEs explorados, evasão, GraphQL, mass assignment).
  Validação com fail-fast na carga, composição com YAML do operador e `SelfTest()` (o sample de cada regra precisa dispará-la).
- **Motor híbrido** no `RegexRequestSignatureInspector`: Aho-Corasick para frases + regex `NonBacktracking` (tempo linear) com
  pré-filtro literal; normalização anti-evasão (URL-decode duplo, entidades HTML, comentários SQL, espaços); alvos `url`/`path`/`user_agent`.
- **Opções:** `SignatureParanoiaLevel` (1..4, padrão 1), `DisabledSignatureRules` (regra ou família), `SignatureCatalogPaths`,
  `IncludeBuiltInSignatureCatalog`.
- **OCSF:** `detection.rules` (ids exatos) e `detection.cwes`. `RequestSignatureMatch` ganhou `RuleIds`, `Cwe` e `Owasp`.
- **Interface:** `IRequestSignatureInspector.InspectRequest(pathAndQuery, userAgent)` com implementação padrão (compatível).
- **Adversary:** técnica `signature_probe` (grant Ed25519), corpus `signature_corpus.json` (48 sondas inertes em 25 famílias),
  marcador `kw_probe`, e `signature_proof.py`, que correlaciona as sondas com o OCSF do defensor e gera o relatório Markdown/JSON.
- **CLI:** `cli.py signatures`, relatório de cobertura (Markdown/JSON).
- **Docs:** `docs/SIGNATURE-CATALOG.md`, ADR 010 e a prova local em `docs/provas/etapa8-assinaturas-e2e-local.md`. O roadmap
  ganhou a trilha **gate de validação pré-merge**.

### Corrigido
- Eventos de **Canary Trap** (`Deceived`) não passavam pelo inspetor de assinaturas: um scanner em `/.env` gerava o evento sem
  `KW-SIG-FILE`/`KW-SIG-SCANNER`. Agora carregam o bloco `detection`. A falha foi encontrada pela prova ponta-a-ponta e tem teste de regressão.

### Verificado
- `dotnet build -c Release` 0/0; `dotnet test` **71/71** (Etapa 5: 49 → +22); pytest Adversary **33/33** e MCP **12/12**; `py_compile` OK.
- Zero falso-positivo em PL1 no corpus benigno (247 requisições) e em uma varredura de 6.424 linhas de texto real de UI do verb-gerencia.
- Latência: cerca de 34 µs por requisição benigna; pior caso patológico em ~4 ms.
- Prova ponta-a-ponta local (Gateway + agente Adversary + `signature_proof`): **48/48** sondas detectadas, 133 regras distintas, 22 CWEs,
  todos os eventos com rótulo de engajamento verificado.

## [0.8.1] — 2026-12-21

Documentação (ticket **KestrelWard-123310**): **guia completo** de uso de ponta a ponta.

### Adicionado
- **`docs/GUIA-COMPLETO.md`:** o que o KestrelWard previne; componentes e "edições" (defesa, defesa+teste, teste); instalação/download dos pacotes; ativação (`AddKestrelWard`/`UseKestrelWard`) e referência de configuração; execução em ambiente seguro SEC na GCP (exemplo `verb-gerencia-sectest`); defesa em produção; leitura de logs OCSF; como o agente **aprende** (IsolationForest→ONNX); distinção entre **ataques de teste** (rótulo de engajamento) e **ataques reais**; uso do MCP e da LLM Blue Team; visão honesta de "como a LLM funciona"; roadmap de melhorias; e como **plugar outras IAs** (Ollama/Llama, DeepSeek, Claude, Gemini) na defesa e no ataque, com guarda-trilhos.

## [0.8.0] — 2026-12-21

Etapa 7 (ticket **KestrelWard-123309**): **empacotamento de release publish-ready**. Padronização dos metadados NuGet dos três pacotes e geração de artefatos reproduzíveis (nupkg + snupkg), prontos para consumo em feed privado e para o SEC da GCP — sem alterar versões nem o runtime. (Versões mantidas: `Core 0.6.0`, `Deception.Sql 0.2.0`, `Detection.Onnx 0.6.0`.)

### Adicionado
- **`Directory.Build.props`** na raiz: metadados comuns de todos os pacotes — `Authors`, `Company`, `Product`, `Copyright`, `PackageLicenseExpression=Apache-2.0`, `PackageProjectUrl`, `RepositoryUrl`/`RepositoryType`, `PackageTags` e `PackageReadmeFile` (empacota o `README.md`).
- **Builds reproduzíveis:** `Deterministic=true` + `EmbedUntrackedSources=true` — o `.nuspec` embute `RepositoryUrl` e o commit de origem.
- **Pacotes de símbolos `.snupkg`** (`IncludeSymbols` + `SymbolPackageFormat=snupkg`) para depuração.
- **`docs/PUBLISHING.md`:** guia de release (gerar, validar e publicar com `dotnet nuget push`) — a publicação é manual/explícita, nunca automática.
- **`.gitignore`:** `dist/`, `*.nupkg`, `*.snupkg` (artefatos de build não versionados).

### Notas
- Propriedades que poderiam gerar avisos (`GenerateDocumentationFile`, `Nullable`) ficaram **fora** do `Directory.Build.props`, por projeto, para preservar o gate de **0 avisos** (inclusive no projeto de testes).
- **Prontidão GCP/SEC:** o `Dockerfile` do verb copia a pasta `packages/`, então o `Core 0.6.0` entra na imagem sem mudança de config; o pipeline `cloudbuild-security.yaml` já liga o KestrelWard no SEC. Ver `C:\verb\docs\runbooks\kestrelward-sec-gcp-deploy.md`.
- Verificado: `dotnet build -c Release` 0/0, `dotnet test` 49/49, `dotnet pack` dos 3 pacotes (6 artefatos), `.nuspec` validado (README, licença, repositório, dependências).

## [0.7.0] — 2026-12-21

Etapa 6 (ticket **KestrelWard-123307**): **autenticação no servidor MCP**. O `KestrelWard.McpServer` passa a exigir um **token de capacidade** com escopos para expor telemetria de segurança e disparar ações — fechando o acesso que antes era aberto a qualquer cliente MCP conectado. (Ferramental Python; `KestrelWard.Core` permanece em `0.6.0`.)

### Adicionado
- **`auth.py`** (`McpAuthenticator`): autorização por token de capacidade com escopos `read`/`write`, **comparação em tempo constante** (`hmac.compare_digest`) e **fingerprint** SHA-256 do token para auditoria (o token em claro nunca é logado).
- **`auth_token` em todas as ferramentas** do `server.py`, cada uma exigindo o escopo adequado: leitura (`get_recent_ocsf_events`, `summarize_attack_telemetry`, `list_canary_breaches`, `recommend_defensive_rule`) e escrita (`create_jira_security_ticket`). Acesso negado retorna `{"status":"unauthorized"}` **antes** de ler dados ou preparar efeitos.
- **Auditoria** de cada decisão de autorização no `stderr` (o `stdout` é reservado ao protocolo MCP via stdio): `tool`, `scope`, `granted`, `principal`, `token_fp`, `reason`.
- **Testes**: 12 novos (`test_mcp_auth.py`) — escopos, fail-closed, modo inseguro, não-vazamento do token na auditoria e negação sem leitura de dados.

### Segurança
- **Secure-by-default (fail-closed):** sem token configurado e sem `KESTRELWARD_MCP_ALLOW_INSECURE=1`, o servidor nega **todas** as ferramentas (modo `locked`), anunciado no startup.
- **Menor privilégio:** um token somente-leitura (`KESTRELWARD_MCP_READONLY_TOKEN`) não consegue abrir ticket no Jira (escopo `write`). O token em claro nunca aparece em log/auditoria — apenas o fingerprint.
- **Modo inseguro é explícito e ruidoso:** só vale quando nenhum token está configurado e é logado como aviso no startup e em cada decisão (`principal=insecure`).

### Como usar
1. Defina os tokens no ambiente do servidor: `KESTRELWARD_MCP_TOKEN` (operador: read+write) e, opcionalmente, `KESTRELWARD_MCP_READONLY_TOKEN` (somente leitura).
2. O cliente MCP passa `auth_token` ao invocar cada ferramenta.
3. Para desenvolvimento local confiável sem token: `KESTRELWARD_MCP_ALLOW_INSECURE=1` (não use em rede).

## [0.6.0] — 2026-12-21

Etapa 5 (ticket **KestrelWard-123306**): **motor de detecção** — assinaturas de ataque nativas no Core + inferência de anomalia por **ONNX** (pacote opt-in). O KestrelWard passa a classificar tráfego suspeito por dois sinais complementares, enriquecendo a telemetria OCSF. Ambos são **somente detecção**: não alteram decisões de bloqueio (que seguem atreladas ao reuso de Canary Credential).

### Adicionado
- **Camada de assinaturas** (`KestrelWard.Core.Detection`): `IRequestSignatureInspector` + `RegexRequestSignatureInspector` com assinaturas compiladas e **anti-ReDoS** (timeout de 50&#160;ms por regex) para SQLi, XSS, Path Traversal, Command Injection e LFI/RFI — inspirado no OWASP CRS/Coraza, porém nativo e minimalista (não é uma porta do Coraza/Go). Inspeciona a URL bruta e a decodificada (pega ofuscação por URL-encoding).
- **Abstração do motor de anomalia**: `IAnomalyDetectionEngine` + `AnomalyScore` + `NullAnomalyDetectionEngine` (inerte por padrão). O Core não carrega dependência nativa de ML.
- **Pacote opt-in `KestrelWard.Detection.Onnx`**: `OnnxAnomalyDetectionEngine` (via `Microsoft.ML.OnnxRuntime`) carrega o modelo IsolationForest exportado pelo `ml-pipeline` e pontua cada requisição; `AddKestrelWardOnnxDetection(...)` sobrescreve o motor inerte. Degradação graciosa: sem modelo/erro → inerte, nunca lança no hot-path. Modelo carregado uma vez (singleton); inferência CPU-only (respeita a regra do hot-path do CLAUDE.md).
- **Bloco OCSF `detection`** em `OcsfSecurityEvent`: `{ model_loaded, model_flagged_anomaly, anomaly_score, signatures[] }`. Achados nomeados (`KW-SIG-*`, `KW-ANOMALY-001`) com MITRE ATT&CK e severidade; o evento prioriza a assinatura de maior severidade.
- **Opções** `KestrelWard:SignatureInspectionEnabled` e `KestrelWard:AnomalyDetectionEnabled` (ambas padrão `true`).
- **Testes**: 12 novos (8 de assinaturas + 4 do motor ONNX, incluindo degradação graciosa), total **49/49**.

### Segurança
- **Detecção, não enforcement.** Os dois motores apenas enriquecem a telemetria e elevam a severidade do evento; **não** bloqueiam por si só — preserva a postura de "sem surpresa de enforcement" e evita falso-positivo derrubando tráfego legítimo. O bloqueio continua exclusivo do reuso de Canary Credential.
- Regex com timeout rígido (anti-ReDoS) e fail-open local por assinatura; a inferência ONNX é isolada por `try/catch` e degrada para inerte.

### Como usar
1. Treine/export e o modelo: `python ml-pipeline/train_anomaly_detector.py` (gera `ml-pipeline/models/kestrelward_anomaly.onnx`).
2. No consumidor, após `AddKestrelWard(...)`, ative o ONNX: `services.AddKestrelWardOnnxDetection(configuration);` (seção `KestrelWard:Onnx`, ou delegate). Sem isso, as **assinaturas** já funcionam (motor de anomalia fica inerte).
3. Os eventos OCSF passam a trazer o bloco `detection`; o pipeline ML e o SOC ganham sinais nomeados.

### Alterado
- Versão do pacote `KestrelWard.Core` elevada para `0.6.0`. Novo pacote `KestrelWard.Detection.Onnx` `0.6.0`.

## [0.5.0] — 2026-12-21

Etapa 4 (ticket **KestrelWard-123305**): **ciclo de validação de regras de Cyber Deception**. Um validador autoritativo no `KestrelWard.Core` verifica, no startup e em CI, que cada Canary Trap realmente engana e alimenta a defesa ativa — transformando erros de configuração mudos (isca sem credencial isca rastreável, regra sombreada, caminho malformado) em feedback explícito.

> Nota de versão: o pacote `KestrelWard.Core` sobe de `0.3.0` para `0.5.0` para alinhar a versão do pacote à do repositório — a `0.4.0` cobriu apenas ferramental do Adversary (Etapa 3), sem alterar o Core.

### Adicionado
- **`CanaryRuleValidator`** (`ICanaryRuleValidator`) no Core: valida o catálogo de Canary Traps e devolve um `RuleValidationReport` estruturado (achados com severidade `Error`/`Warning` e código estável). Checagens: `KW-RULEVAL-EMPTY-ID`, `-DUP-ID`, `-NO-PATHS`, `-BAD-PATH`, `-DUP-PATH`, `-METHOD`, **`-NO-CANARY`** (erro: `response_body` sem `{{CANARY_TOKEN}}` quebra o bloqueio de reuso), `-STATUS`, `-SEVERITY`, `-MITRE`, `-DELAY` e **`-SHADOWED`** (regra morta, coberta por outra anterior). O sombreamento reutiliza o próprio `YamlCanaryRuleProvider.Match` (fonte única de verdade do matcher).
- **`RuleValidationStartupService`** (`IHostedService`): no startup, valida as regras e registra os achados no log; com fail-fast opcional.
- **Opções** `KestrelWard:ValidateRulesOnStartup` (padrão `true`, apenas loga) e `KestrelWard:ThrowOnInvalidRulesAtStartup` (padrão `false`, aborta o boot se houver erros).
- **CLI `validate-rules`** (`tools/KestrelWard.Cli/cli.py`): lint estrutural de pré-voo do YAML para CI/pré-deploy (subconjunto das checagens; usa PyYAML se presente). **Complementa, não substitui**, o validador autoritativo do Core.
- **Testes**: 15 novos testes xUnit do validador, incluindo um que garante que o catálogo embarcado `default-canary-rules.yaml` valida sem erros.

### Segurança
- **A checagem `KW-RULEVAL-NO-CANARY` é a mais crítica:** uma isca sem `{{CANARY_TOKEN}}` responde de forma verossímil, mas não emite credencial isca rastreável — então o reuso jamais seria bloqueado (403). Antes, essa falha era silenciosa; agora é um **erro** visível no boot (e pode abortar o deploy via fail-fast).
- A detecção de sombreamento (`KW-RULEVAL-SHADOWED`) evita a falsa sensação de cobertura por regras que nunca são alcançadas.

### Como usar
1. **CI / pré-deploy:** `python tools/KestrelWard.Cli/cli.py validate-rules --file rules/attack-patterns/default-canary-rules.yaml` (exit code ≠ 0 em erros).
2. **Runtime:** a validação roda automaticamente no startup (loga os achados). Para bloquear o deploy em caso de erro, defina `KestrelWard:ThrowOnInvalidRulesAtStartup=true`.
3. **Programático:** injete `ICanaryRuleValidator` e chame `Validate(provider.GetRules())`.

### Alterado
- Versão do pacote `KestrelWard.Core` elevada para `0.5.0`.

## [0.4.0] — 2026-12-21

Etapa 3 (ticket **KestrelWard-123304**): **escopo assinado (Ed25519) + laço de agente plugável** no `KestrelWard.Adversary`. O agente ofensivo controlado ganha um laço autônomo **Perceptor → Planner → Executor** e uma **4ª trava**: nenhuma ação autônoma sem uma autorização criptograficamente assinada. (Ferramental do Adversary; `KestrelWard.Core` permanece em `0.3.0`.)

### Adicionado
- **`ed25519_pure.py`** — Ed25519 (RFC 8032) em Python puro, *stdlib-only* (só `hashlib`/`os`). Correção validada por vetor conhecido e por **interop com a lib `cryptography`** quando presente.
- **`scope_grant.py`** — autorização de escopo **assinada (Ed25519)**: `ScopeGrant` cobre alvos, técnicas permitidas, janela temporal e **orçamento de requisições**, assinado sobre a forma canônica (JSON ordenado). CLI do emissor **offline**: `keygen`, `issue`, `inspect`. A semente privada vem SOMENTE da env `KESTRELWARD_SCOPE_SIGNING_SEED`.
- **4ª trava no `ScopeGuard`** (`authorize_action`): no modo autônomo, recusa (fail-closed) qualquer ação sem grant válido, não vigente/expirado, fora de alvo/técnica autorizados, ou acima do orçamento. **Aditiva** — as travas 1–3 (allowlist+DNS, rate limit, kill-switch) continuam aplicadas em cada requisição.
- **`agent_core.py`** — laço **Perceptor → Planner → Executor** com `Planner` plugável. Padrão `HeuristicPlanner`: determinístico, **offline (sem LLM)**, reativo (encerra cedo quando o defensor aciona contenção de IP).
- **`adversary.py`**: novo `--mode {scenarios,agent}` (padrão `scenarios`, inalterado), `--grant`, `--issuer-pubkey` (ou env `KESTRELWARD_SCOPE_PUBLIC_KEY`), `--max-steps`. No modo `agent`, o `engagement_id` passa a ser, por padrão, o do grant — amarrando o ground-truth da Etapa 2 à autorização assinada.
- **Testes** (`test_ed25519.py`, `test_scope_grant.py`, `test_agent_core.py`): vetor Ed25519 + interop, round-trip de assinatura, adulteração/chave errada/janela/orçamento recusados, e o laço reativo com cliente simulado.

### Segurança
- **Separação de privilégio.** O emissor guarda a semente privada (offline); o host do agente só tem a chave pública e **não consegue forjar a própria autorização** (vantagem do assimétrico sobre o HMAC simétrico da Etapa 2).
- **Ed25519 complementa, não substitui, o HMAC da Etapa 2** (defesa em profundidade): Ed25519 governa *autorização* (4ª trava, verificada pelo agente); HMAC governa *rotulagem* por requisição (telemetria, verificada pelo defensor). Ver [ADR 005](docs/adr/005-signed-scope-and-agent-loop.md).
- **Autonomia fail-closed.** O modo `agent` recusa execução sem grant assinado; a assinatura cobre a forma canônica (qualquer adulteração de alvo/técnica/janela/orçamento invalida o grant); a chave pública embutida no arquivo é só identificação — a verificação usa sempre a chave confiável configurada fora de banda.

### Como usar
1. **Emissor (offline):** gere o par de chaves — `python tools/KestrelWard.Adversary/scope_grant.py keygen`. Guarde a semente privada em cofre; publique a chave pública.
2. **Emissor (offline):** emita um grant limitado —
   `KESTRELWARD_SCOPE_SIGNING_SEED=<hex> python tools/KestrelWard.Adversary/scope_grant.py issue --subject "red-team" --target localhost --technique health_probe --technique canary_discovery --ttl 3600 --max-requests 50 --out grant.json`.
3. **Host do agente (ambiente autorizado):** rode o laço autônomo —
   `KESTRELWARD_SCOPE_PUBLIC_KEY=<hex> python tools/KestrelWard.Adversary/adversary.py --mode agent --grant grant.json --target http://localhost:8080`.
   Opcionalmente, defina também `KESTRELWARD_ENGAGEMENT_KEY` (Etapa 2) para rotular o dataset.
4. Verifique um grant a qualquer momento: `python tools/KestrelWard.Adversary/scope_grant.py inspect --grant grant.json --issuer-pubkey <hex>`.

## [0.3.0] — 2026-12-19

Etapa 2 (ticket **KestrelWard-123303**): **rótulo de engajamento** — o alicerce do dataset rotulado. Cada requisição pode carregar um identificador de engajamento assinado; o KestrelWard o verifica e grava o rótulo (ground-truth) em cada evento OCSF, distinguindo tráfego de **simulação de ataque autorizada** de tráfego real não rotulado.

### Adicionado
- **Rótulo de engajamento (`KestrelWard.Core.Engagement`)**: `IEngagementLabeler` + `HmacEngagementLabeler`. Lê o cabeçalho `X-KestrelWard-Engagement` no formato `v1.<id>.<expiryUnix>.<b64url(hmac)>`, valida a assinatura **HMAC-SHA256** (comparação de tempo constante) e a expiração, e resolve um `EngagementLabel { Present, Verified, EngagementId }`.
- **Bloco OCSF `engagement`** em `OcsfSecurityEvent`: `{ present, verified, engagement_id, is_authorized_test }`. `is_authorized_test = present && verified` é o rótulo confiável do dataset. Tráfego sem claim fica com `engagement: null` (não rotulado).
- **`EngagementLabelingOptions`** (subseção `KestrelWard:Engagement`): `Enabled` (padrão `true`), `HeaderName`, `SigningKey`, `ClockSkewSeconds`, `MaxEngagementIdLength`.
- **`KestrelWard.Adversary`**: assina e envia o token de engajamento em **toda** requisição. Novos argumentos `--engagement-id`, `--engagement-header-name`, `--engagement-ttl`. A **chave HMAC vem somente** da variável de ambiente `KESTRELWARD_ENGAGEMENT_KEY` (nunca por argumento, evitando vazamento em `argv`/logs).
- **`dataset_extractor.py`**: cada registro RAG e de fine-tuning passa a carregar `label` (`attack_sim_authorized` vs `unlabeled`), `engagement_id` e `is_authorized_test`, derivados de `engagement.is_authorized_test`.

### Segurança
- **O rótulo é exclusivamente telemetria e nunca altera a defesa.** Tráfego rotulado como teste autorizado continua sujeito a 100% da deception e do bloqueio. Logo, um cabeçalho forjado por um atacante real **não** funciona como bypass — no máximo é registrado como claim **não verificado** (`verified: false`), que é, ele próprio, um sinal de tentativa de forjar o rótulo.
- O identificador de engajamento é saneado (`[A-Za-z0-9_-]`, comprimento limitado) antes de ser registrado; o rótulo **não** entra no vetor de features de ML (evita vazamento de rótulo no treino).

### Como usar
1. Defina a mesma chave secreta nos dois lados: no defensor via `KestrelWard:Engagement:SigningKey` (ou env `KestrelWard__Engagement__SigningKey`); no atacante via env `KESTRELWARD_ENGAGEMENT_KEY`.
2. Rode o Adversary no ambiente autorizado: `KESTRELWARD_ENGAGEMENT_KEY=... python tools/KestrelWard.Adversary/adversary.py --target http://localhost:8080 --engagement-id eng-2026-001`.
3. Os eventos OCSF resultantes terão `engagement.is_authorized_test = true`. Gere o dataset rotulado com `python ml-pipeline/dataset_extractor.py`.

### Alterado
- Versão do pacote `KestrelWard.Core` elevada para `0.3.0`.

## [0.2.0] — 2026-12-19

Estabilização da v0.1 (ticket **KestrelWard-123301**): correções de segurança no núcleo, estado de deception compartilhável entre réplicas e portão de CI completo.

### Adicionado
- **`KestrelWard.Deception.Sql`** — novo projeto/pacote: backend de estado de Cyber Deception sobre **Postgres** (ex.: Cloud SQL), compartilhado entre réplicas. Usa cache *write-through* + sincronização em background; o hot-path HTTP lê apenas de memória (respeita a regra do CLAUDE.md de não fazer I/O de rede síncrono no `CanaryTrapMiddleware`).
  - **Como usar:** após `AddKestrelWard(...)`, chame `AddKestrelWardPostgresDeception(configuration)` e defina a connection string na seção `KestrelWard:Postgres` (ou via env `KestrelWard__Postgres__ConnectionString`). Sem connection string o backend fica **inerte** (opera só com cache local, como na v0.1). O serviço cria as tabelas `kestrelward_blocked_ips` e `kestrelward_canary_tokens` automaticamente.
- **`KestrelWardOptions.TrustForwardedForHeader`** (padrão `false`): opt-in explícito para derivar o IP de origem do cabeçalho `X-Forwarded-For`. Mantido apenas para ambientes com borda confiável que sobrescreve o cabeçalho e onde `UseForwardedHeaders` não é viável.
- **`ICanaryStateStore`** + `InMemoryCanaryStateStore`: abstração do estado distribuível (tokens isca + blocklist de IP), permitindo backends alternativos sem duplicar o parsing de requisições, que permanece no Core.

### Corrigido
- **[Segurança] Spoofing de IP via `X-Forwarded-For` (BUG 1).** O `CanaryTrapMiddleware` confiava no primeiro valor do cabeçalho `X-Forwarded-For` bruto, controlado pelo cliente. Isso permitia (1) escapar da contenção de IP trocando o cabeçalho e (2) forçar o bloqueio do IP de um usuário legítimo (negação de serviço dirigida). Agora o IP de origem é, por padrão, o `Connection.RemoteIpAddress` já resolvido pelo host via `UseForwardedHeaders`.
- **[Correção] Contenção de IP inconsistente entre réplicas (BUG 2).** A blocklist de IP vivia na memória de cada instância; no Cloud Run (`min-instances=0`, múltiplas réplicas) um IP contido numa instância não era bloqueado nas demais, e o scale-to-zero zerava o estado. Com o backend Postgres, a blocklist passa a ser consistente entre réplicas em poucos segundos. (O bloqueio de *reuso de token* já era resiliente entre réplicas pela heurística de prefixo criptográfico isca.)

### Alterado
- `InMemoryCanaryCredentialStore` renomeado para **`CanaryCredentialStore`**: agora delega a persistência a um `ICanaryStateStore` injetado, centralizando todo o parsing de requisições no Core (DRY). Consumidores que só usam `AddKestrelWard(...)` não precisam de alteração.
- **CI** (`.github/workflows/kestrelward-codeguard.yml`): além do CodeGuard SAST, agora roda `dotnet build` + `dotnet test` (gate de build .NET) e `py_compile` de todos os scripts Python, conforme o fluxo obrigatório do CLAUDE.md.
- Versão do pacote `KestrelWard.Core` elevada para `0.2.0`.

### Notas de migração
- Nenhuma mudança de API para quem embute via `AddKestrelWard(...)` + `UseKestrelWard()`.
- Atrás de proxy/Load Balancer (ex.: Cloud Run), garanta `app.UseForwardedHeaders(...)` configurado corretamente — o KestrelWard passa a confiar no IP resolvido por ele. Se não usar `UseForwardedHeaders`, avalie `KestrelWard:TrustForwardedForHeader=true` (ciente do risco descrito acima).

## [0.1.0] — 2026-12

- MVP inicial: `Core` (.NET 8), `Gateway` (YARP), Canary Traps YAML, bloqueio 403 no reuso de credencial isca, modos `AuditOnly`/`Enforce`, telemetria OCSF v1.1 com sanitização LGPD, `CodeGuard` SAST pré-commit, CLI, `McpServer` e pipeline ML (IsolationForest → ONNX).
