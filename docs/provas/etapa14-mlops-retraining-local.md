# Prova da Etapa 14 (local): loop de retreino de ML com deploy sob aprovação humana

**Ambiente:** laboratório local, offline. OCSF **sintético** (280 eventos, com `ml_features` e timestamps), treino
real de IsolationForest→ONNX num venv com as dependências de ML. Nenhum alvo externo, nenhuma nuvem.

**O que esta prova mostra:** o ciclo completo e honesto — *janela → candidato → deriva → registro → recomenda →
humano aprova → troca* — com a garantia de que **o modelo em produção nunca troca sozinho**.

## 1. Janela deslizante recorta o período

Dos 280 eventos, 240 caíram na janela de 14 dias e 40 (com 30–60 dias) ficaram de fora:

```
retrain -> status=candidate-registered v=1 | in-window 240 of 280 | gap 0.2469 | drift baseline | rec promote-first-model
```

## 2. Candidato registrado, NÃO promovido

O retreino escreveu `models/versions/v1/model.onnx` e registrou v1 como `candidate`. A produção continuou **nenhuma**
(o primeiro modelo também precisa de aprovação humana). `registry.json` guarda versão, fingerprint da matriz de treino,
métricas, deriva e as referências por feature.

## 3. Promoção exige assinatura humana (Ed25519)

```
promote_model.py approve  --version 1   (aprovador humano; seed só no ambiente)
promote_model.py promote  --version 1 --approval ... --approver-pubkey <pub>
```

- promover com **chave errada** → `promoção RECUSADA: assinatura Ed25519 inválida`;
- promover com a **chave do aprovador** → `promovido (aprovação humana verificada): v1 -> kestrelward_anomaly.onnx`
  (o `.onnx` que o .NET carrega foi trocado de forma atômica);
- se o `.onnx` mudar **após** a assinatura, o hash não bate e a promoção é recusada.

## 4. Segundo ciclo: deriva medida, recomendação honesta

Com o mesmo tráfego, o v2 viu **deriva estável** e recomendou **hold** (não trocar — sem deriva, sem motivo para
churn):

```
retrain -> status=candidate-registered v=2 | gap 0.2469 | drift stable | rec hold
```

A suíte `test_mlops.py` também prova o caminho oposto: com uma janela de distribuição **deslocada**, o PSI acusa
deriva `significant` e a recomendação vira `recommend-promote` — mas a produção **continua v1** até um humano aprovar.

## 5. Linhagem visível

```
kestrelward ml-registry
=== Registro de Modelos KestrelWard (MLOps) | 2 versão(ões) ===
Produção vigente: v1
v1  production  ... gap 0.2469  baseline
v2  candidate   ... gap 0.2469  stable
1 candidato(s) aguardando aprovação humana.
```

## Testes

- `ml-pipeline/test_mlops.py`: **13 testes** passam no venv com as libs de ML; no Python sem as libs, os 8 testes de
  lógica (janela, registro, promoção Ed25519, fingerprint) passam e os 5 de treino/PSI **pulam** de forma limpa.
- MCP `list_model_versions`: 2 testes (lista a linhagem; exige escopo `read`).

## O que esta prova NÃO cobre

- **Dados reais** (OCSF de produção do SEC): pendente. Aqui o tráfego é sintético.
- Deriva mede mudança de distribuição, **não** degradação de desempenho (detector não-supervisionado, sem rótulos).
- Distribuir o `.onnx` promovido para o fleet é papel do pipeline de deploy (por réplica).
