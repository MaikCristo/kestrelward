# ADR 027 — Sensor de runtime plugável (Etapa 18, fase 18a)

- Status: aceito
- Data: 2026-12-24
- Etapa: 18 (branch `KestrelWard-123323`)

## Contexto

KestrelWard observa a borda HTTP. Ataques que se consumam **dentro** do workload — shell aberto no contêiner, leitura
de segredo montado, conexão ao endpoint de metadados da nuvem, escape/privilege escalation — não aparecem no tráfego
HTTP. Ferramentas dedicadas de runtime (Falco, Tetragon; ambas Apache-2.0, gratuitas) já detectam isso bem.

O que falta não é reinventar o detector, e sim **dar a esses sinais um caminho de resposta graduada** — a contenção
assinada e com aprovação humana que o KestrelWard já tem desde a Etapa 11.

## Decisão

Fase **18a**: um contrato de ingestão plugável no Core (`KestrelWard.Core.Runtime`), sem reinventar detecção:

- **`RuntimeSignal`** normalizado (independente de sensor) + **`IRuntimeSignalSource`** (fonte plugável: tail de
  arquivo, webhook, fila). `ChannelRuntimeSignalSource` pronto para push.
- **Adaptadores** `FalcoEventParser` e `TetragonEventParser` (best-effort sobre os campos comuns da saída JSON de cada
  um), com heurística compartilhada (`RuntimeHeuristics`) para classificar em `RuntimeSignalKind`.
- **Sinais** `KW-RUNTIME-*` (padrão `AbuseSignal`): ProcessSpawn, SensitiveFile, Egress, PrivEsc, Anomaly. Todos
  `MayBlock=false`/`AlertOnly=false` (são fora da borda HTTP; propõem contenção, não pontuam ator de requisição).
- **`RuntimeSignalMonitor`** (opt-in, `BackgroundService`): consome a fonte, filtra por severidade/allowlist e chama
  `IWorkloadContainmentEmitter.Report(...)` — **reusa inteiramente** o caminho assinado (ES256) + DryRun + aprovação
  humana da Etapa 11. Alvo sempre `Self` (o sensor observa o próprio workload).
- **`AddKestrelWardRuntimeSensor`** (opt-in, registrado após `AddKestrelWard`).

## Alternativas consideradas

- **KestrelWard virar um sensor de runtime (eBPF próprio) já agora** — rejeitado para a 18a: é caro, específico de
  kernel, não roda em serverless (Cloud Run não permite eBPF) e duplicaria Falco/Tetragon. Fica para as fases 18b/18c
  do roadmap, sempre atrás do mesmo contrato `IRuntimeSignalSource` (trocar a fonte não muda o resto).
- **Responder isolar automaticamente ao receber um sinal de runtime** — rejeitado: mantém-se DryRun + aprovação humana
  por padrão (princípio 7, "a resposta não pode virar arma"). Um sinal de runtime forjado não deve isolar nada sozinho.
- **Parser do schema completo de cada sensor** — desnecessário; o best-effort sobre os campos comuns cobre os casos de
  maior valor e é honesto quanto ao limite (documentado).

## Consequências

- Os sinais de runtime de Falco/Tetragon passam a ter resposta graduada, assinada e auditável, sem o KestrelWard tocar
  o kernel. Multi-nuvem/multi-plataforma (tabela em `docs/RUNTIME-SENSOR.md`).
- **Toca o Core** (novo namespace `Runtime` + opção `RuntimeSensor` + sinais): API aditiva (tudo opt-in) → bump de
  versão do NuGet e reteste do `verb` ficam para o fim da Etapa 18. +15 testes (374 no total, .NET 8 real).
- O mapa do sistema (`docs/SYSTEM-MAP.md`) capturou automaticamente os novos sinais e a opção — o gate anti-drift
  (ADR 026) exigiu a regeneração, como previsto.
- Pendente (próximos incrementos da 18): fases 18b/18c (sensor próprio/eBPF).

## Adendo — o que o cenário Red mudou (2026-12-24)

O corpus Red, passado pelo caminho real até o Responder, mostrou que a 18a **não funcionava de ponta a ponta**: o
Responder não conhecia os sinais `KW-RUNTIME-*` e recusava todos. Também descartava os alertas `NOTICE` do Falco, furava
a deduplicação com a porta efêmera e podia levar argumentos de comando na evidência. Tudo corrigido, com as decisões:

- **O Responder aceita os dois catálogos**, mas um caso só de runtime **nunca** executa automaticamente. Se depois chega
  evidência `KW-WORKLOAD-*` para o mesmo caso, a execução automática (quando ligada) vale para ela, para que um sinal de
  runtime não atrase uma resposta que já existia.
- **As severidades do catálogo não mudaram.** `EGRESS` e `SENSITIVE-FILE` seguem em 4, só alerta com o Responder padrão,
  porque SDKs de nuvem fazem as duas coisas legitimamente.
- **Lição:** um teste com emissor falso prova o monitor, não o caminho. Integração entre serviços precisa de um teste que
  use os dois lados reais.

## Adendo — fechamento da etapa (2026-12-24)

A Etapa 18 fecha no Core 0.16.0 com a 18a e o cenário Red. As fases **18b e 18c ficam adiadas** até haver um cluster Linux
de laboratório: sensor `/proc`, eBPF e resposta no kernel não podem ser provados na máquina de desenvolvimento Windows, e
código de kernel sem prova não entra. O mesmo cluster deve validar a 18a com Falco/Tetragon reais.

## Adendo — cluster real (2026-12-24, 0.16.1)

A premissa "o sensor observa o próprio workload" estava errada: Falco e Tetragon são DaemonSets e veem o nó inteiro. Decisões:

- **O monitor descarta eventos de outros pods** em vez de o pedido passar a nomear o pod. Deixar o emissor escolher o alvo
  daria a um app comprometido o poder de isolar vizinhos, o que a Etapa 11 proíbe de propósito.
- **Consequência:** um coletor central que recebe eventos de vários apps não funciona com um só emissor. Cada app recebe os
  seus. Um emissor de confiança por nó fica para a 18b, com política própria no Responder.
- **Eventos não reconhecidos do Tetragon não alertam** por padrão, pois são telemetria e não detecção.
- **Lição:** o corpus sintético repetia as suposições do código. Só a gravação de eventos reais as derrubou.
