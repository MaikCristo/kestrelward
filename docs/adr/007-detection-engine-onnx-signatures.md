# ADR 007 — Motor de Detecção: Assinaturas Nativas + Anomalia ONNX (opt-in)

- **Status:** Aceito (v0.6.0)
- **Data:** 2026-12-21
- **Ticket:** KestrelWard-123306
- **Autores:** KestrelWard Core Security Architecture

## Contexto

Até a Etapa 4, a detecção de tráfego suspeito no caminho normal dependia de uma única heurística
(entropia de Shannon + proporção de caracteres especiais). Isso gera achados genéricos ("anomalia
heurística") e não aproveita (a) padrões conhecidos de ataque nem (b) o modelo de ML
(`IsolationForest → ONNX`) que o `ml-pipeline` já exporta. O roadmap previa um "motor
Coraza/Semgrep + ONNX no Core".

Duas tensões a resolver:
1. **Dependência nativa.** `Microsoft.ML.OnnxRuntime` traz binários nativos pesados e específicos de
   plataforma. Embuti-lo no `KestrelWard.Core` penalizaria todos os consumidores (ex.: `verb`).
2. **Segurança do enforcement.** Um WAF/ML que bloqueia introduz risco de falso-positivo derrubando
   tráfego legítimo — contrário à postura do KestrelWard de enforcement previsível (bloqueio só no
   reuso de Canary Credential).

## Decisão

1. **Camada de assinaturas nativa no Core** (`IRequestSignatureInspector` /
   `RegexRequestSignatureInspector`). Inspiração no OWASP CRS/Coraza, mas **nativa em .NET e
   minimalista** — não é uma porta do Coraza (Go). Regex **compiladas** com `matchTimeout` de 50&#160;ms
   (**anti-ReDoS**); em estouro, a assinatura é tratada como não-casada (fail-open local). Inspeciona a
   URL bruta e a decodificada (captura ofuscação por URL-encoding). Cobre SQLi, XSS, Path Traversal,
   Command Injection e LFI/RFI, cada uma com MITRE ATT&CK e severidade.
2. **Motor de anomalia como abstração no Core** (`IAnomalyDetectionEngine` + `NullAnomalyDetectionEngine`
   inerte por padrão) e **implementação ONNX em pacote opt-in** (`KestrelWard.Detection.Onnx`, via
   `Microsoft.ML.OnnxRuntime`) — espelhando o padrão de `KestrelWard.Deception.Sql`. O consumidor ativa
   com `AddKestrelWardOnnxDetection(...)` (última resolução vence). Assim, a dependência nativa fica
   **fora** do Core.
3. **Somente detecção/telemetria.** Ambos os sinais apenas enriquecem o evento OCSF (bloco `detection`)
   e elevam a severidade do achado — **não** bloqueiam. O enforcement permanece exclusivo do reuso de
   Canary Credential. Preserva a postura de "sem surpresa de enforcement" e evita derrubar tráfego
   legítimo por falso-positivo de ML/assinatura.
4. **Degradação graciosa e hot-path seguro.** O modelo ONNX é carregado uma vez (singleton); a
   inferência é CPU-only, sem I/O (respeita a regra do CLAUDE.md). Sem modelo, erro de carga ou de
   inferência ⇒ motor inerte, nunca lança no hot-path.

## Consequências

- **Positivas:** achados nomeados e acionáveis (SQLi/XSS/etc. + MITRE), fechando o laço com o
  `ml-pipeline` (treina → exporta ONNX → Core pontua online); Core permanece leve (sem dependência
  nativa); nenhum risco novo de indisponibilidade por bloqueio automático.
- **Trade-offs:** a camada de assinaturas é deliberadamente simples (não substitui um WAF completo);
  o scoring ONNX real só é exercitado em testes quando há um modelo presente (a exportação é validada
  pelo próprio `ml-pipeline`; a validação ponta-a-ponta ocorre no ambiente SEC).
- **Compatibilidade:** `AddKestrelWard` + `UseKestrelWard` inalterados; assinaturas ligadas por padrão,
  ONNX desligado até opt-in. Pacotes `KestrelWard.Core` e `KestrelWard.Detection.Onnx` em `0.6.0`.
- **Evolução futura:** calibrar um limiar de score para elevar severidade de forma graduada; permitir
  (sob flag explícita e auditada) que um score extremo alimente contenção — sempre como decisão
  consciente do operador, nunca padrão.
