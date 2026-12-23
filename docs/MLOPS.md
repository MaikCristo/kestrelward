# Loop de retreino de ML automatizado e medido — MLOps (Etapa 14)

> **A ideia em uma frase:** o detector de anomalias **reaprende** o tráfego periodicamente, **mede se o mundo mudou**
> (deriva), e **nunca troca o modelo em produção sozinho** — a troca é um ato humano aprovado.

## O ciclo

```
janela deslizante do OCSF → treina CANDIDATO → mede deriva vs. produção → registra → recomenda → [humano aprova] → troca
```

Tudo até "recomenda" é automático (um job agendado). A **troca do modelo que o .NET carrega** só acontece por
aprovação humana assinada.

## Por que não medimos "acurácia"

O detector é o **IsolationForest**, não-supervisionado: não há rótulo "certo/errado" para calcular acurácia. O que dá
para medir honestamente é **deriva distribucional** — o tráfego de agora ainda se parece com o que o modelo aprendeu?

### Deriva: PSI (Population Stability Index)

Para cada uma das 5 features (`url_entropy`, `payload_length`, `special_char_ratio`, `requests_per_minute_by_ip`,
`is_canary_triggered`), comparamos a distribuição do período novo com a de referência (o que a produção aprendeu):

| PSI | Leitura |
|---|---|
| < 0.10 | estável — sem deriva relevante |
| 0.10–0.25 | deriva moderada — observar |
| > 0.25 | deriva significativa — investigar / considerar promover |

**Honestidade:** PSI diz que a *distribuição mudou*, não que o modelo ficou *pior* — sem rótulos, "pior" não é
observável. Por isso a deriva é **sinal para revisão humana**, nunca gatilho de deploy automático.

## Versionamento e registro

Cada retreino escreve um **candidato versionado** em `ml-pipeline/models/versions/vN/model.onnx` e uma entrada no
**registro** (`ml-pipeline/models/registry.json`) com: versão, status (`candidate`/`production`/`archived`),
`trained_at`, janela de dados, contagens de amostra, **fingerprint** (hash da matriz de treino — prova de QUAIS dados
geraram o modelo), métricas (`separation_gap`), deriva vs. produção, e as **referências por feature** (para medir a
deriva do próximo ciclo).

O `.onnx` que o **.NET carrega** é um caminho fixo e estável (`ml-pipeline/models/kestrelward_anomaly.onnx`). O
retreino **nunca** o toca; a promoção copia o candidato aprovado para esse caminho.

## O portão de deploy (aprovação humana)

Mesma separação de privilégio das Etapas 11 e 13: promover exige um **token Ed25519** de um aprovador humano, amarrado
ao **hash do arquivo de modelo** e à **versão**. O host do agente não aprova a si mesmo; se o `.onnx` mudar após a
assinatura, o hash não bate e a promoção é recusada.

```bash
# 1) par de chaves do aprovador (seed SÓ no ambiente, nunca versionada)
python ml-pipeline/promote_model.py keygen

# 2) aprovador humano assina a versão
KW_MODEL_APPROVER_SEED=<seed> python ml-pipeline/promote_model.py approve --version 2 --out approval.json

# 3) promover (verifica a assinatura e troca o modelo de produção que o .NET carrega)
python ml-pipeline/promote_model.py promote --version 2 --approval approval.json --approver-pubkey <pub>
```

## Rodando o retreino

```bash
# janela de 14 dias do OCSF; registra candidato e mede deriva; NÃO promove:
python ml-pipeline/retrain_job.py --input logs/kestrelward-ocsf.jsonl --window-days 14

# ver a linhagem:
python tools/KestrelWard.Cli/cli.py ml-registry
```

Em produção, se a janela tiver menos de **50 amostras reais**, o job **segura** (HOLD) em vez de treinar com massa
sintética — não se coloca um modelo de produção treinado em dados inventados. Para bootstrap em laboratório, há o
`--allow-synthetic`.

### Agnóstico de nuvem

É um CLI; qualquer agendador roda:

| Nuvem | Como agendar |
|---|---|
| **GCP** | Cloud Scheduler → Cloud Run Job |
| **AWS** | EventBridge Scheduler → Fargate/ECS task |
| **Azure** | Container Apps Job (cron) |
| **On-prem / qualquer** | `cron`, `systemd timer` |

## Exposição (observabilidade da ML)

- **CLI** `ml-registry`: linhagem (versões, produção, deriva, candidatos aguardando aprovação).
- **CLI** `ml-status`: curva histórica do `separation_gap` por ciclo (`training_history.jsonl`).
- **MCP** `list_model_versions` (escopo `read`): a mesma linhagem para um humano/LLM revisar.

## Limites honestos

- Deriva mede mudança de distribuição, não degradação de desempenho (não há rótulos). É sinal para revisão.
- O modelo depende da qualidade e do volume do OCSF coletado; abaixo do mínimo, o loop segura.
- Troca de modelo é sempre humana — o loop acelera a decisão, não a toma.
- A promoção é por réplica/deploy: distribuir o novo `.onnx` ao fleet é responsabilidade do pipeline de deploy.
