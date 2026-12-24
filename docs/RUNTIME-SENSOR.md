# Sensor de runtime plugável (Etapa 18)

KestrelWard observa a borda HTTP (requisição/resposta). O que acontece **dentro** do workload — um shell aberto no
contêiner, leitura de um segredo montado, uma conexão para o endpoint de metadados da nuvem — é visível a um sensor
de **runtime**. A Etapa 18 pluga esses sinais no KestrelWard e os encaminha ao **mesmo caminho de contenção assinado
e com aprovação humana** da Etapa 11.

> **Honestidade.** KestrelWard **não** é um sensor de runtime nem responde no kernel. Ele **consome** os sinais de um
> detector dedicado (Falco ou Tetragon, ambos Apache-2.0 e gratuitos) e os transforma em uma **proposta de contenção**
> (DryRun + aprovação humana por padrão). Resposta no kernel (eBPF) é fase futura do roadmap — e o Cloud Run sequer
> permite eBPF. Não substitui o Falco/Tetragon; complementa, dando a eles o caminho de resposta graduada do KestrelWard.

## Como funciona

```
Falco / Tetragon  ──(JSON)──►  Adaptador  ──►  IRuntimeSignalSource  ──►  RuntimeSignalMonitor
(detector in-workload)         (parser)        (fila/webhook/tail)         │
                                                                           ▼
                                               WorkloadContainmentEmitter (Etapa 11):
                                               dedup + alerta OCSF + pedido ASSINADO (ES256)
                                               ao Responder → DryRun + aprovação humana
```

- **`RuntimeSignal`** (normalizado, independente de sensor): `Kind` (ProcessSpawn, SensitiveFileAccess,
  SuspiciousEgress, PrivilegeEscalation, Unknown), `Source`, `RuleName`, `Workload`, `Path`, `EgressHost`,
  `SeverityHint`. **Só metadados** — nunca o conteúdo de um segredo.
- **`IRuntimeSignalSource`**: a fonte plugável. O cliente registra a sua (tail do arquivo de alertas do Falco, um
  endpoint de webhook que recebe eventos do Tetragon, uma fila…). `ChannelRuntimeSignalSource` vem pronto para o caso
  webhook/push.
- **Adaptadores**: `FalcoEventParser` (saída JSON do Falco) e `TetragonEventParser` (eventos `process_exec`/
  `process_kprobe`/…). Best-effort sobre os campos comuns — não são parsers do schema completo.
- **`RuntimeSignalMonitor`** (opt-in, `BackgroundService`): consome a fonte, filtra por severidade mínima e allowlist
  de regras, e chama `IWorkloadContainmentEmitter.Report(...)`. Fail-safe: fonte vazia ou sinal malformado nunca
  derrubam o laço.

## Sinais (`KW-RUNTIME-*`)

| Id | Sev | CWE | MITRE |
|----|-----|-----|-------|
| `KW-RUNTIME-PROCESS-SPAWN` | 5 | CWE-77 | T1059 |
| `KW-RUNTIME-PRIVESC` | 5 | CWE-269 | T1068 |
| `KW-RUNTIME-SENSITIVE-FILE` | 4 | CWE-552 | T1552.001 |
| `KW-RUNTIME-EGRESS` | 4 | CWE-200 | T1048 |
| `KW-RUNTIME-ANOMALY` | 3 | CWE-693 | T1562 |

Todos com `MayBlock=false` e `AlertOnly=false`: não pontuam um ator de requisição (são fora da borda HTTP), mas
propõem contenção.

**O que cada severidade faz no Responder.** O `MinSeverity` padrão do Responder é 5. Portanto, sem mudar nada:
- severidade 5 (`PROCESS-SPAWN`, `PRIVESC`) abre um caso que espera aprovação humana;
- severidade 3 e 4 gera **só o alerta OCSF**; o Responder recusa o pedido (`below_min_severity`) e registra na auditoria.
  É proposital: SDKs de nuvem leem o token montado e chamam o serviço de metadados em operação normal. Quem quiser casos
  para eles baixa `Responder:MinSeverity` para 4, o que vale para todos os emissores.

**Sempre com humano.** Um caso só com sinais `KW-RUNTIME-*` nunca é executado automaticamente, mesmo com
`Approval=Automatic` e `AllowAutomatic`: um `kubectl exec` legítimo também dispara "Terminal shell in container".

**Só o próprio pod.** O sensor é um por nó e vê todos os pods, mas o pedido de contenção mira sempre o app que o emite.
Por isso eventos de outro pod são descartados (contador `Foreign` e um aviso no log). O pod do app vem de
`KestrelWard:Workload:InstanceId` ou `HOSTNAME`. Defina o `InstanceId` pela Downward API (`metadata.name`) se o pod usa
`hostNetwork` ou tem nome com mais de 63 caracteres, casos em que `HOSTNAME` não é o nome do pod. Preencha também
`RuntimeSensor:PodNamespace` se houver pods de mesmo nome em outros namespaces.

**Sondas com shell.** Um `livenessProbe` do tipo `exec: sh -c …` é um shell real no contêiner. Com o Tetragon ele gera
`PROCESS-SPAWN`: prefira sondas HTTP ou filtre na política do sensor.

**Eventos não reconhecidos do Tetragon** ficam abaixo do `MinSeverity` padrão: o Tetragon emite todo `exec` e toda chamada
que casa com uma política, não só o que é suspeito.

**Regra de metadados do Falco.** As regras de acesso ao serviço de metadados são *incubating* e não vêm ligadas na
instalação padrão. Carregue `falco-incubating_rules.yaml` para ter o sinal `KW-RUNTIME-EGRESS`.

Se o emissor tem `AllowedSignals` preenchido, inclua nele os `KW-RUNTIME-*` desejados. Vazio aceita todos.

## Ativação

```csharp
// depois de AddKestrelWard(...)
var source = new ChannelRuntimeSignalSource();           // alimentada por um endpoint de webhook, p.ex.
builder.Services.AddKestrelWardRuntimeSensor(source);
```

```jsonc
// appsettings — seção KestrelWard:RuntimeSensor (opt-in)
"RuntimeSensor": {
  "Enabled": true,         // padrão false
  "MinSeverity": 3,        // sinal reconhecido: maior entre sensor e catálogo; não reconhecido: só a do sensor
  "IgnoredRuleNames": [ "known-benign-rule" ]
}
```

Um endpoint de ingestão típico recebe o JSON do sensor, chama `FalcoEventParser.ParseLine`/`TetragonEventParser.ParseLine`
e `source.Publish(signal)`.

## Multi-nuvem e plataformas

| Plataforma | Sensor recomendado | eBPF? |
|------------|--------------------|-------|
| Kubernetes (GKE/EKS/AKS, on-prem) | Falco ou Tetragon (DaemonSet) | sim |
| VM / bare-metal (Linux) | Falco ou Tetragon | sim |
| Cloud Run / Fargate / ACI (serverless) | Falco em modo *userspace* (`/proc`), limitado | **não** (sem acesso ao kernel) |

A contenção efetiva depende do adaptador de plataforma do `KestrelWard.Responder` (Cloud Run v2 / K8s / Docker, ver
`docs/WORKLOAD-CONTAINMENT.md`), com aprovação humana por padrão.

## Roadmap (fases seguintes)

- **18a (feita)**: contrato `IRuntimeSignalSource` + adaptadores Falco/Tetragon + encaminhamento à contenção da Etapa 11.
- **Cenário Red (feito)**: `runtime_corpus.json` + `runtime_proof.py`, ver `docs/provas/etapa18-runtime-local.md`.
- **Cluster real (feito, 0.16.1)**: k3s + Falco + Tetragon, ver `docs/provas/etapa18-runtime-k3s.md`.
- **18b (a fazer)**: sensor próprio opcional `KestrelWard.Sensor` em espaço de usuário (`/proc`) e, onde houver kernel, eBPF CO-RE.
- **18c (a fazer)**: resposta no kernel (bloqueio in-workload) — sempre atrás da mesma assinatura e aprovação.

O cliente escolhe a fonte via `IRuntimeSignalSource`; trocar Falco por Tetragon ou pelo sensor próprio não muda o
resto do sistema.
