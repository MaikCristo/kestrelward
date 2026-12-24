# Prova: sensor de runtime num cluster real (Etapa 18, k3s de laboratório)

**Resultado: PASSOU** (2026-12-24)

Ambiente: k3s v1.37.4 em VM Ubuntu 26.04 (kernel 7.0), rede NAT privada; Falco 0.45.2 (`modern_ebpf`), Tetragon 1.8.0.
Reproduzir: `tools/KestrelWard.Adversary/k8s-lab/run.sh`.

## Ponta a ponta (Falco → Responder → Kubernetes)

Técnicas inofensivas são executadas em pods do namespace `kw-lab`; o Falco as detecta; os eventos atravessam o parser, o
monitor, o emissor (pedido assinado, HTTP), o Responder em `Enforce` e o adaptador Kubernetes, com uma conta de serviço
que só pode ler e alterar pods e criar NetworkPolicy nesse namespace.

| Verificação | Resultado |
|---|---|
| Eventos do Falco | 8, sendo 2 de um pod vizinho |
| Eventos do vizinho | descartados; nenhum pedido contra o app por causa deles |
| Alertas OCSF | process-spawn, sensitive-file, egress, anomaly, privesc |
| Caso no Responder | 1, com os dois sinais de severidade 5; os outros três ficam só em alerta |
| Antes da aprovação | o pod continua com rede |
| Aprovação sem token | recusada (401) e auditada |
| Depois da aprovação | saída e entrada cortadas em cerca de 0,6 s; pod vivo para perícia, fora do Service |
| Disponibilidade | o ReplicaSet repôs a terceira réplica |
| Liberação | rótulos e rede restaurados |
| Auditoria | 8 linhas, cadeia válida |

O isolamento funcionou com o k3s padrão, que traz um controlador de NetworkPolicy.

## Gravação para regressão

`k8s-lab/recorded/` guarda os eventos reais do Falco e do Tetragon. `RuntimeLabRecordingTests` os reproduz sem cluster.

## O que isto NÃO prova

- Do Tetragon, só a classificação dos eventos reais foi provada, não o caminho até o isolamento.
- O transporte sensor → app: a prova lê os eventos do log do Falco. O endpoint de ingestão é do cliente.
- Escala, vários nós ou outros CNIs; GKE, EKS e AKS; o Responder rodando dentro do cluster (aqui ele rodou fora, com um
  token de curta duração da conta de serviço).
- Evasão: as técnicas são as conhecidas pelas regras do Falco.
