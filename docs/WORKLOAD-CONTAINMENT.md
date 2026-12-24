# Contenção de workload (Etapa 11)

> **Resumo honesto.** Quando há evidência forte de que o atacante **já passou da borda**, bloquear o IP não resolve:
> o servidor pode estar comprometido. O KestrelWard **detecta** essa evidência no app e **pede** a contenção. Quem
> isola é outro serviço, o **KestrelWard.Responder**, que roda fora do app, com outra conta de serviço e privilégio
> mínimo. O padrão é **DryRun com aprovação humana**: nada é isolado sem um humano aprovar, a menos que você configure
> outra coisa de forma explícita. Isto **não é um EDR**: não vê processos, arquivos nem syscalls dentro do contêiner.

## Por que o app não isola a si mesmo

Se o app foi comprometido, o atacante controla tudo o que mora nele, inclusive a defesa. Um app com permissão para
mexer na infraestrutura vira um alvo enorme: quem o invade ganha um botão para derrubar o ambiente. Por isso:

1. o app (ou o Gateway) só **emite** um pedido de contenção **assinado** (ECDSA P-256, ver ADR 013);
2. o **Responder** valida a assinatura, a política, a severidade e o raio de impacto;
3. o **alvo vem da política do Responder**, nunca do pedido: o pedido só traz uma "dica" de instância (a revisão, o
   nome do pod) ou o IP de origem. O adaptador confere se a dica pertence ao serviço que a política autoriza;
4. um humano aprova (padrão) e o adaptador da plataforma executa;
5. o isolamento expira sozinho (TTL) e é desfeito, **a não ser que alguém tenha mexido na plataforma desde então**:
   nesse caso o Responder não sobrescreve a mudança humana (`ReleaseSkippedDrift`).

```
 app/Gateway (KestrelWard.Core)                 KestrelWard.Responder (conta própria)          plataforma
 ┌──────────────────────────┐  POST assinado   ┌────────────────────────────────────┐  API   ┌────────────┐
 │ evidência de workload    │ ───────────────▶ │ assinatura · nonce · validade       │ ─────▶ │ Cloud Run  │
 │ alerta OCSF 2004 (sev 5) │                  │ política · teto · última réplica    │        │ Kubernetes │
 └──────────────────────────┘                  │ aprovação humana · TTL · auditoria  │        │ Docker     │
                                               └────────────────────────────────────┘        └────────────┘
```

## Evidências (sinais `KW-WORKLOAD-*`, todos severidade 5)

| Sinal | O que significa | MITRE / CWE | Alvo pedido |
|---|---|---|---|
| `KW-WORKLOAD-CANARY-INTERNAL` | Credencial isca reusada **de dentro da rede** (RFC1918/ULA): um workload interno foi comprometido e está se movendo lateralmente | T1552 / CWE-522 | o IP de origem (`source_ip`) |
| `KW-WORKLOAD-WEBSHELL` | Um script (`.php`, `.jsp`, `.aspx`…) **dentro de uma pasta de upload** respondeu 2xx | T1505.003 / CWE-434 | o próprio workload (`self`) |
| `KW-WORKLOAD-EGRESS-CANARY` | O **próprio app** tentou mandar para fora uma credencial isca (prefixo `kw_canary_` ou SHA-256 de isca plantada) | T1552.001 / CWE-522 | `self` |
| `KW-WORKLOAD-EGRESS-METADATA` | O **próprio app** chamou o serviço de metadados da nuvem (SSRF ou atacante já dentro) | T1552.005 / CWE-918 | `self` |

Cada evidência gera um alerta OCSF de alta fidelidade (`class_uid` 2004) com um bloco `workload`. Um pedido só sai se
o Responder estiver configurado. A mesma evidência não gera pedidos repetidos dentro do `CooldownSeconds`.

### Guarda de egress

As duas evidências de egress só existem se você ligar o guarda nos `HttpClient` que importam, principalmente o que busca
URLs vindas de usuário (webhooks, importação por URL, preview de link):

```csharp
builder.Services.AddKestrelWard(builder.Configuration);
builder.Services.AddHttpClient("webhooks").AddKestrelWardEgressGuard();   // confere host e IP resolvido
```

- `Workload:EgressGuardMode = Monitor` (padrão): alerta e deixa a chamada seguir.
- `Enforce`: a chamada perigosa recebe um 403 sintético e não sai.
- Com `guardResolvedAddresses: true` (padrão), o IP é conferido **depois** da resolução de DNS: um nome que resolve
  para `169.254.169.254` (DNS rebinding) também é pego.

O guarda **não** cobre clientes que você não ligou, sockets crus nem processos filhos. Também não inspeciona o corpo da
chamada de saída.

## Configuração do app (`KestrelWard:Workload`)

| Chave | Padrão | O que faz |
|---|---|---|
| `Enabled` | `true` | Liga a detecção de evidências (sem `ResponderUrl` elas viram só alerta). |
| `ResponderUrl` | — | URL do Responder. `https`, ou `http` só em loopback. |
| `EmitterId` | — | Identidade deste app na política do Responder. |
| `SigningKeyPem` | — | Chave **privada** P-256 (PKCS#8). **Nunca em appsettings**: use Secret Manager ou variável de ambiente. |
| `InstanceId` | `K_REVISION` → `HOSTNAME` | Dica de instância. No Cloud Run, `K_REVISION` já é o nome da revisão. |
| `InternalNetworks` | RFC1918 + `fc00::/7` | Redes "de dentro" para `CANARY-INTERNAL`. Loopback fica de fora. |
| `UploadPaths` / `ScriptExtensions` | pastas e extensões comuns | O que conta como web shell. |
| `PlantedDecoySha256` | `[]` | SHA-256 de iscas plantadas no workload (arquivos, variáveis falsas). |
| `EgressGuardMode` | `Monitor` | `Monitor` ou `Enforce`. |
| `MetadataHosts` / `MetadataNetworks` | GCP, AWS, Azure, Alibaba | Destinos de metadados. |
| `RequestTtlSeconds` / `CooldownSeconds` | `300` / `600` | Validade do pedido e intervalo mínimo entre pedidos iguais. |

## O Responder

Projeto `src/KestrelWard.Responder` (não é pacote NuGet; é um serviço). Imagem em `Dockerfile.responder` (non-root).

```bash
# chaves e tokens: gerados uma vez, guardados FORA do repositório
dotnet KestrelWard.Responder.dll keygen --emitter-id verb-sec      # privada → app; pública → Responder
dotnet KestrelWard.Responder.dll approver-token --name soc-oncall  # token → humano; hash → Responder
dotnet KestrelWard.Responder.dll verify-audit /caminho/audit.jsonl  # confere a cadeia de hashes
```

### Endpoints

| Método e rota | Quem chama | Autenticação |
|---|---|---|
| `GET /healthz` | plataforma | nenhuma |
| `POST /v1/containment-requests` | o app | assinatura ES256 do emissor (responde só `code` e `case_id`) |
| `GET /v1/status`, `GET /v1/cases?status=`, `GET /v1/cases/{id}` | humano/SOC | `Bearer` de aprovador |
| `POST /v1/cases/{id}/approve` · `reject` · `release` | humano/SOC | `Bearer` de aprovador |

### Salvaguardas (todas ativas por padrão)

| Salvaguarda | Padrão | Chave |
|---|---|---|
| Só planeja, não executa | `DryRun` | `ExecutionMode` (`DryRun` / `Enforce`) |
| Aprovação humana | `Required` | `Approval` (`Required` / `Automatic`; automático exige também `AllowAutomatic` no emissor e nunca vale para caso só com sinais `KW-RUNTIME-*`) |
| Teto de isolamentos | 1 por hora | `MaxContainmentsPerHour` |
| Nunca a última réplica/revisão saudável | ≥ 1 restante | `MinHealthyRemaining` (por emissor) |
| Rollback automático | 60 min | `ContainmentTtlMinutes` |
| Caso pendente expira | 30 min | `PendingApprovalMinutes` |
| Severidade mínima (do catálogo, não do pedido) | 5 | `MinSeverity` |
| Anti-replay, relógio, validade máxima | nonce · ±60 s · ≤ 1 h | `ClockSkewSeconds` |
| Limite por emissor / fila de pendentes | 30/min · 20 | `SubmissionsPerEmitterPerMinute`, `MaxPendingCases` |
| Força bruta de aprovador | 10 falhas/min por IP | `FailedApproverAuthPerMinute` |
| Freio de emergência | — | `KillSwitch`, `KW_RESPONDER_KILL_SWITCH=1` ou arquivo em `KillSwitchPath` |
| Trilha de auditoria | JSONL encadeado por SHA-256 | `AuditLogPath` (`verify-audit` acusa adulteração) |
| Estado sobrevive a restart | — | `StatePath` |
| Aviso ao SOC | webhook assinado (HMAC) com link de aprovação | `NotifyWebhookUrl`, `NotifyWebhookSecret` (segredo fora do appsettings) |

### Adaptadores

| Plataforma | Isolamento | Desfazer (TTL ou `release`) | O que fica manual |
|---|---|---|---|
| **Cloud Run** (`cloudrun`) | `PATCH` só do `traffic` do serviço (com `etag`): a parte da revisão suspeita vai para a maior revisão saudável, ou para `FallbackRevision`; as tags da suspeita saem | devolve o tráfego original, só se ninguém mexeu desde então | revogar IAM da conta de serviço, rotacionar segredos, exportar logs (o plano lista os passos). **Cloud Run não tem "pausar"**: a revisão sai do tráfego, mas continua existindo para perícia. |
| **Kubernetes** (`kubernetes`) | NetworkPolicy `kestrelward-quarantine` (nega tudo, nos dois sentidos) + rótulo de quarentena no pod + remoção dos rótulos do seletor (sai do Service e do ReplicaSet) | devolve os rótulos e tira a quarentena | `cordon` do nó e perícia. **A NetworkPolicy só funciona se o CNI a suportar** (ver abaixo). |
| **Docker** (`docker`) | desconecta de todas as redes e faz `pause` (a memória fica preservada para perícia, ao contrário de `kill`) | `unpause` e reconecta | perícia da imagem e do volume. |

### Kubernetes: qual plugin de rede (CNI) aplica a quarentena

A NetworkPolicy é só um objeto na API; quem a faz valer é o CNI. Se o CNI não a implementa, o objeto é aceito **e
ignorado em silêncio**, e o pod "em quarentena" continua falando com a rede.

| Ambiente | Aplica NetworkPolicy? |
|---|---|
| **Cilium** (eBPF) | Sim |
| **Calico** | Sim |
| **Antrea**, **kube-router** | Sim |
| **Canal** (Flannel + Calico) | Sim (a política vem do Calico) |
| **k3s** padrão | Sim (controlador embutido do kube-router; testado) |
| **Flannel** sozinho, **kubenet** | **Não** |
| **GKE** | Sim com **Dataplane V2** (Cilium; padrão no Autopilot) ou com `--enable-network-policy` (Calico) |
| **EKS** | Sim com o **VPC CNI** ≥ 1.14 e a política de rede habilitada no add-on, ou com Calico/Cilium |
| **AKS** | Sim com Azure Network Policy Manager, Calico ou Azure CNI powered by Cilium |

Teste antes de confiar: aplique a política num pod de teste e confira que um `curl` a partir dele falha.

### Privilégio mínimo do Responder (Cloud Run)

- Conta de serviço **própria**, diferente da do app.
- `roles/run.developer` **só no serviço protegido** (precisa de `run.services.get` e `run.services.update`). Dependendo da
  configuração do serviço, atualizar o tráfego pode exigir também `iam.serviceAccounts.actAs` sobre a conta de execução
  do app. Conceda só se o `PATCH` falhar com 403, e só nessa conta.
- O Responder **não** recebe permissão de IAM do projeto nem de Secret Manager: revogar e rotacionar fica com um humano,
  de propósito. Um Responder comprometido não deve ser capaz de dar acesso a ninguém.
- Ingress do Responder: interno ou atrás de IAP. O endpoint de pedidos aceita só emissores com chave cadastrada, e o de
  aprovação só tokens de aprovador.

## Prova

`tools/KestrelWard.Adversary/workload_campaign.py` (sob as 4 travas e um grant assinado) simula a pós-exploração e
tenta forçar um isolamento indevido; `workload_proof.py` mede e confere. Execução local:
[`docs/provas/etapa11-contencao-workload-e2e-local.md`](provas/etapa11-contencao-workload-e2e-local.md).

## Limites (o que esta etapa NÃO faz)

- **Não é EDR.** Não vê processo, arquivo, syscall nem conexão crua dentro do contêiner. As evidências vêm do que a
  borda e o `HttpClient` guardado enxergam. A evolução prevista é a Etapa 18: sensor de runtime plugável (Falco, Tetragon ou um sensor próprio, à escolha do cliente).
- **Uma instância do Responder.** O estado (casos, nonces, tetos) é de um processo, persistido em arquivo. Duas
  réplicas teriam tetos independentes. Rode com `max-instances=1`.
- **Cloud Run validado só contra uma API simulada** (mesmo formato v2, `etag` conferido). A validação na API real é no SEC.
- **Kubernetes** foi validado num k3s de laboratório de um nó ([prova](provas/etapa18-runtime-k3s.md)), não em GKE, EKS ou AKS.
- **Docker** está coberto por testes contra uma API simulada.
- **Web shell depende do caminho.** Um web shell fora das `UploadPaths`, ou com extensão fora da lista, não é visto.
- **O prefixo `kw_canary_` pode ser reconhecido** por um atacante que conheça o KestrelWard. Prefira iscas plantadas
  com hash (`PlantedDecoySha256`), que não têm marca.
- **O app comprometido ainda pode mentir**: pode deixar de emitir, ou emitir pedidos falsos *dentro da própria política*.
  O pior que um emissor consegue é pedir o isolamento de si mesmo, limitado pelo teto, pela última réplica saudável e
  pela aprovação humana. Ele não consegue apontar para outro serviço.
