# Arquitetura KestrelWard — Padrão de 4 Ambientes e Ciclo Purple Team Autônomo

O **KestrelWard** foi projetado para operar em qualquer organização — independente da linguagem do backend — adotando o **Padrão de 4 Ambientes Isolados** (`DEV`, `HOMOLOG`, `SEC`, `PROD`), garantindo que simulações ofensivas nunca degradem dados reais de clientes.

## 1. Fluxo de Defesa Ativa & Aprendizado Contínuo

```mermaid
flowchart LR
    Adversary["KestrelWard.Adversary\n(Red Team Ético + ScopeGuard)"] -->|"HTTP controlado\n(apenas DEV/SEC)"| Gateway["KestrelWard.Gateway\n(.NET 8 + YARP)"]
    Internet["Tráfego Externo"] --> Gateway
    Gateway --> Core["KestrelWard.Core\nCanaryTrapMiddleware +\nCanaryAuthHandler +\nMlFeatureExtractor"]
    Core -->|"Goal Displacement\n(Canary Credential)"| Adversary
    Core -->|"Reuso Detectado\n(HTTP 403 + IP Block)"| Adversary
    Core -->|"Tráfego Legítimo"| Backend["Qualquer Backend\n(.NET / Java / Node / Python / Go)"]
    Core -->|"System.Threading.Channels\n(Async, LGPD Sanitized)"| Ocsf[("logs/kestrelward-ocsf.jsonl\nOCSF v1.1")]
    Ocsf --> ML["ml-pipeline/\nIsolationForest -> ONNX\n& RAG/LM Datasets"]
    Ocsf --> MCP["KestrelWard.McpServer\n(Blue Team + Jira)"]
    MCP --> Agent["Claude Code / Antigravity\n(Analista Blue Team)"]
```

## 2. Padrão de 4 Ambientes Isolados

| Ambiente | Propósito | Banco de Dados | Agente Red Team (`Adversary`) | Política KestrelWard |
|---|---|---|---|---|
| **DEV** | Desenvolvimento diário de features e novas regras YAML | Dados sintéticos | Permitido (`localhost` / Docker) | `LogAllRequests=true`, `BlockIpOnCanaryReuse=false` ou `true` em testes |
| **HOMOLOG** | Validação funcional pré-release (UAT) | Limpo (sem massa fake) | **Proibido** | Canary Traps ativas, `LogAllRequests=false` |
| **SEC** | **Arena Purple Team** (CI/CD DevSecOps, OWASP ZAP, `KestrelWard.Adversary`, treino ML/RAG) | Dados sintéticos realistas | **Autorizado** (via `.authorized-targets.json` dedicado) | Espelho de PROD + `LogAllRequests=true` para gerar datasets OCSF/ONNX |
| **PROD** | Operação oficial com clientes reais | Limpo / Oficial (isolado em projeto próprio) | **TERMINANTEMENTE PROIBIDO** | `BlockIpOnCanaryReuse=true`, alertas SOC via Cloud Logging/MCP, zero segredos em logs |

## 3. Componentes e Responsabilidades

1. **`KestrelWard.Core` (.NET 8 Class Library):**
   - Pode ser embutido diretamente em qualquer API/WebApp ASP.NET Core via `AddKestrelWard()` + `UseKestrelWard()`, ou executado dentro do `KestrelWard.Gateway`.
   - **`CanaryTrapMiddleware`:** Carrega rotas isca YAML (`rules/attack-patterns/default-canary-rules.yaml`) e aplica *Goal Displacement*, emitindo Canary Credentials únicas (`kw_canary_*`).
   - **`CanaryAuthHandler`:** Intercepta a reutilização de qualquer Canary Credential em cabeçalhos, cookies, query string ou corpo compacto, respondendo com `403 Forbidden`, bloqueando o IP e emitindo alerta crítico (`MITRE T1078`).
   - **`MlFeatureExtractor`:** Extrai `url_entropy`, `payload_length`, `special_char_ratio`, `requests_per_minute_by_ip` e `is_canary_triggered` em tempo constante.
   - **`OcsfSecurityLogger`:** Gravação assíncrona via `Channel<OcsfSecurityEvent>` limitado (`DropOldest`) com sanitização LGPD (`PiiSanitizer`).
2. **`KestrelWard.Gateway` (.NET 8 + YARP):**
   - Proxy reverso agnóstico que protege sistemas legados ou modernos em Java, Node.js, Python, Go ou .NET sem alterar uma única linha do backend protegido.
3. **`KestrelWard.Adversary` (Python):**
   - Agente Red Team ético com 3 guardrails inegociáveis: `.authorized-targets.json` (+ SHA-256 lock + anti-DNS-rebinding), rate limiter com teto rígido e `KILL_SWITCH` verificado antes de cada requisição.
4. **`KestrelWard.McpServer` (Python MCP):**
   - Expõe os eventos OCSF, brechas de Canary Credential e integração Jira Cloud diretamente para agentes de IA Blue Team (Claude Code / Google Antigravity).
5. **`ml-pipeline/` (Python + scikit-learn + ONNX):**
   - `train_anomaly_detector.py`: lê logs OCSF e exporta `IsolationForest` em `.onnx` para inferência de baixa latência em .NET.
   - `dataset_extractor.py`: gera datasets anonimizados (IPs com HMAC-SHA256 + scrubbing PII) para RAG e Fine-Tuning.
