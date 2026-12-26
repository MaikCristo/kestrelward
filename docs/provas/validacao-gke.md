# Runbook de validação: sensor de runtime num GKE real (fases 18b/18c)

> **Status: preparado, aguardando execução no seu cluster.** Este runbook NÃO roda daqui — ele exige o seu
> cluster GKE. A prova em k3s de laboratório ([etapa18-runtime-k3s.md](etapa18-runtime-k3s.md)) já PASSOU; aqui
> fechamos o que ela honestamente **não** provou: um CNI de produção (GKE Dataplane V2), identidade federada
> (Workload Identity) em vez de token estático, egress real do sensor e vários nós.

## Travas (inegociáveis, valem em cada passo)

- **Alvo só o seu cluster GKE autorizado de laboratório.** NUNCA rodar `KestrelWard.Adversary` nem as técnicas
  contra cluster de produção, de terceiros ou domínios públicos.
- **Só dado sintético** (`kw_canary_*`), **isca só RFC 5737** (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- **Conta de serviço de menor privilégio**: só `get`/`patch` de pods e `create` de NetworkPolicy, só no
  namespace `kw-lab`. Nada de cluster-admin.
- **Kill switch** do ScopeGuard sempre à mão; rate limit e allowlist ativos.
- **Nada de segredo/credencial/PII real** em log, dataset ou canal — nem do cluster, nem do app.

## Pré-requisitos

1. **Cluster GKE com Dataplane V2** (Cilium). É o ponto central: o Dataplane V2 aplica `NetworkPolicy`
   nativamente — diferente do k3s, que trouxe um controlador próprio. Sem isso o isolamento não é provado.
   ```bash
   gcloud container clusters create kw-lab-gke \
     --enable-dataplane-v2 \
     --workload-pool="<SEU-PROJETO>.svc.id.goog" \
     --num-nodes=2 --machine-type=e2-standard-4 \
     --region="<REGIAO>" --project="<SEU-PROJETO>"
   gcloud container clusters get-credentials kw-lab-gke --region="<REGIAO>" --project="<SEU-PROJETO>"
   kubectl create namespace kw-lab
   ```
   Confirme o Dataplane V2: `kubectl -n kube-system get pods -l k8s-app=cilium` deve listar pods `Running`.

2. **Falco (modern_ebpf) + Tetragon** via Helm, iguais à prova k3s (Falco 0.45.x, Tetragon 1.8.x):
   ```bash
   helm repo add falcosecurity https://falcosecurity.github.io/charts
   helm repo add cilium https://helm.cilium.io
   helm install falco falcosecurity/falco -n falco --create-namespace \
     --set driver.kind=modern_ebpf --set tty=true
   helm install tetragon cilium/tetragon -n kube-system
   ```

3. **Conta de serviço de menor privilégio + Workload Identity** (substitui o token estático do k3s):
   ```bash
   # GSA (Google) + KSA (Kubernetes) ligadas por Workload Identity
   gcloud iam service-accounts create kw-responder --project="<SEU-PROJETO>"
   kubectl -n kw-lab create serviceaccount kw-responder
   gcloud iam service-accounts add-iam-policy-binding \
     "kw-responder@<SEU-PROJETO>.iam.gserviceaccount.com" \
     --role roles/iam.workloadIdentityUser \
     --member "serviceAccount:<SEU-PROJETO>.svc.id.goog[kw-lab/kw-responder]"
   kubectl -n kw-lab annotate serviceaccount kw-responder \
     iam.gke.io/gcp-service-account="kw-responder@<SEU-PROJETO>.iam.gserviceaccount.com"
   ```
   RBAC restrito ao `kw-lab` (nada além disto):
   ```bash
   kubectl -n kw-lab create role kw-responder \
     --verb=get,list,patch --resource=pods \
     --verb=create --resource=networkpolicies.networking.k8s.io
   kubectl -n kw-lab create rolebinding kw-responder \
     --role=kw-responder --serviceaccount=kw-lab:kw-responder
   ```

## Execução

Reaproveita `tools/KestrelWard.Adversary/k8s-lab/run.sh`, apontando o `kubectl` para o GKE e o namespace `kw-lab`.
As técnicas inofensivas rodam em pods do `kw-lab`; o Falco as detecta; os eventos atravessam parser → monitor →
emissor (pedido **assinado**, HTTP) → Responder em `Enforce` → adaptador Kubernetes.

1. Deploy do app alvo com réplicas no `kw-lab` (para provar que o `ReplicaSet` repõe a réplica isolada).
2. Rodar as técnicas conhecidas pelas regras do Falco (process-spawn, sensitive-file, egress, anomaly, privesc).
3. Deixar o emissor enviar o pedido assinado ao Responder (egress real de dentro do GKE — não provado no k3s).

## Verificações (espelham a prova k3s)

| Verificação | Esperado |
|---|---|
| Eventos do Falco | detectados, inclusive 1+ de pod vizinho |
| Eventos do vizinho | descartados; nenhum pedido contra o app por causa deles |
| Alertas OCSF | process-spawn, sensitive-file, egress, anomaly, privesc |
| Caso no Responder | 1, com os dois sinais de severidade 5; os outros ficam só em alerta |
| Aprovação **sem** token | recusada (401) e auditada |
| Isolamento (Dataplane V2) | saída e entrada do pod cortadas pela `NetworkPolicy` nativa do GKE |
| Perícia | pod vivo, fora do `Service` |
| Disponibilidade | o `ReplicaSet` repõe a réplica |
| Liberação | rótulos e rede restaurados |
| Auditoria | cadeia de linhas válida |

**O que o GKE acrescenta sobre o k3s:** CNI de produção (Dataplane V2/Cilium aplicando `NetworkPolicy`);
identidade federada (Workload Identity, sem token estático); egress real do sensor; 2+ nós.

## Multi-nuvem (mesma prova, outro provedor)

A trava é multi-nuvem — o mesmo roteiro vale com as trocas de identidade e CNI:

- **EKS (AWS):** CNI com NetworkPolicy aplicada (VPC CNI com enforcement, ou Calico); identidade via **IRSA**
  (IAM Roles for Service Accounts) no lugar do Workload Identity.
- **AKS (Azure):** Azure CNI (ou Cilium); identidade via **Microsoft Entra Workload Identity**.

## O que isto NÃO prova (honesto)

- **Evasão:** as técnicas são as conhecidas pelas regras do Falco; não cobre bypass novo.
- **Tetragon:** só a classificação dos eventos reais, não o caminho até o isolamento (igual ao k3s).
- **Responder dentro do cluster:** aqui ele pode rodar dentro (com a KSA/Workload Identity) ou fora; provar as
  duas topologias é um passo extra.
- **Escala real:** 2 nós provam o básico multi-nó; não é teste de carga.

## Pós-validação (higiene)

```bash
kubectl delete namespace kw-lab
helm uninstall falco -n falco; helm uninstall tetragon -n kube-system
gcloud container clusters delete kw-lab-gke --region="<REGIAO>" --project="<SEU-PROJETO>"
# revogue a GSA se não for reusar:
gcloud iam service-accounts delete "kw-responder@<SEU-PROJETO>.iam.gserviceaccount.com" --project="<SEU-PROJETO>"
```
