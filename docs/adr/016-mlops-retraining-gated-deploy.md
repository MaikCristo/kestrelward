# ADR 016 — Loop de retreino de ML com deploy sob aprovação humana

- **Status:** aceito
- **Data:** 2026-12-23
- **Etapa:** 14 (`KestrelWard-123319`)
- **Relacionado:** ADR 007 (IsolationForest→ONNX), Etapa 11 e 13 (aprovação humana + assinatura Ed25519).

## Contexto

O detector de anomalias (IsolationForest exportado para ONNX) é treinado uma vez e envelhece: o tráfego muda, novas
rotas surgem, o comportamento normal evolui. Um loop de retreino mantém o modelo atual. Mas retreinar e **trocar o
modelo em produção automaticamente** é arriscado: um modelo ruim (dados insuficientes, período atípico, deriva mal
interpretada) degradaria a detecção sem ninguém perceber.

## Decisão

1. **Retreino como job agnóstico de nuvem.** Um CLI (`ml-pipeline/retrain_job.py`) treina sobre uma **janela
   deslizante** do OCSF. Qualquer agendador roda (Cloud Run Job, Fargate, Container Apps Job, cron).

2. **Versionamento + registro.** Cada retreino gera um candidato versionado (`models/versions/vN/model.onnx`) e uma
   entrada no `registry.json` com proveniência (fingerprint da matriz de treino), métricas e deriva. O registro é a
   fonte de verdade da linhagem.

3. **Deriva por PSI, como sinal — não gatilho.** Sendo não-supervisionado, não há acurácia a medir; medimos deriva
   distribucional (PSI por feature) vs. o que a produção aprendeu. PSI alto sinaliza revisão humana, nunca dispara
   deploy.

4. **O retreino NUNCA promove.** O `.onnx` que o .NET carrega é um caminho fixo; o retreino não o toca. A produção só
   muda por promoção.

5. **Promoção sob aprovação humana (Ed25519).** Promover exige token assinado por um aprovador humano, amarrado ao
   hash do modelo e à versão (mesma separação de privilégio das Etapas 11 e 13). Caminho comum: PR/revisão.

6. **HOLD em dados insuficientes.** Abaixo de um mínimo de amostras reais na janela, o job segura em vez de treinar com
   massa sintética — nada de modelo de produção treinado em dados inventados.

## Alternativas consideradas

- **Auto-deploy do melhor modelo.** Rejeitada: viola "humano aprova" e arrisca degradação silenciosa.
- **Medir acurácia.** Impossível honestamente sem rótulos num detector não-supervisionado; usar um proxy supervisionado
  seria enganoso. PSI é a métrica honesta disponível.
- **Bootstrap sintético sempre.** Rejeitada para produção: poluiria a deriva e mascararia falta de dados.

## Consequências

- **Positivas:** modelo acompanha o tráfego; linhagem auditável com proveniência; deriva visível (CLI/MCP); troca de
  produção sempre sob controle humano e à prova de adulteração.
- **Custos:** não detecta "modelo pior" automaticamente (só deriva); exige coleta de OCSF suficiente; a troca depende de
  um humano e da distribuição do novo `.onnx` pelo pipeline de deploy.
