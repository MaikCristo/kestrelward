# KestrelWard

**Autonomous Purple Team, Cyber Deception & Active Defense Engine** (Open Source — Apache License 2.0)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0_LTS-512BD4.svg)](https://dotnet.microsoft.com/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB.svg)](https://www.python.org/)
[![OCSF](https://img.shields.io/badge/Telemetry-OCSF_v1.1-0A7E8C.svg)](https://schema.ocsf.io/)

O **KestrelWard** combina **Cyber Deception** (*Canary Traps* + *Goal Displacement*), **Defesa Ativa** (`403 Forbidden` + contenção automática em reuso de credenciais isca), **Telemetria OCSF v1.1 sanitizada (LGPD)**, **Machine Learning (IsolationForest → ONNX)** e **integração MCP para agentes de IA Blue Team**.

Graças ao **KestrelWard.Gateway** (baseado em Microsoft YARP), ele protege aplicações em **qualquer linguagem** (C#/.NET, Java/Spring, Node.js, Python, Go) ou pode ser embutido nativamente em apps ASP.NET Core.

Ele também traz um **catálogo de 3.196 assinaturas de ataque** (OWASP Top 10, CWE, MITRE ATT&CK) com motor anti-ReDoS e
zero falso-positivo medido no nível padrão. Desde a 0.10.0, um **motor de resposta graduada** converte esses sinais em
ação proporcional à certeza: alerta silencioso, bloqueio da requisição ou contenção do atacante. Ele vem em modo Monitor
por padrão, com freios contra o próprio abuso. Desde a 0.11.0, ele também enxerga **abuso de autenticação e de API**:
força bruta, credential stuffing, JWT forjado, token roubado e enumeração de objetos (BOLA), sem registrar conta, senha
ou token. Desde a 0.12.0, quando a evidência diz que o atacante **já passou da borda** (web shell respondendo, isca
reusada de dentro da rede, o app chamando metadados de nuvem), o app pede a **contenção do workload** a um serviço
separado, o `KestrelWard.Responder`, que valida a assinatura e a política e, com aprovação humana por padrão, tira a
revisão do tráfego (Cloud Run), coloca o pod em quarentena (Kubernetes) ou pausa o contêiner (Docker). Não é um EDR.
Desde a 0.13.0, ele também vê **abuso e flood na camada 7** (rajada, flood sustentado, rota cara martelada) e recomenda
a regra de rate limit para a borda da sua nuvem (GCP, AWS, Azure, Cloudflare) — sem se vender como anti-DDoS, que é coisa
da borda de rede. Desde a 0.14.0, um job de **threat-intel** (agnóstico de nuvem) acompanha feeds públicos (CISA KEV,
NVD, MITRE ATT&CK, abuse.ch, GreyNoise) e **propõe** regras — que um **humano aprova** antes de qualquer aplicação;
nada vindo da web entra no motor sozinho. Detalhes em [`docs/SIGNATURE-CATALOG.md`](docs/SIGNATURE-CATALOG.md), [`docs/ACTIVE-RESPONSE.md`](docs/ACTIVE-RESPONSE.md),
[`docs/AUTH-ABUSE.md`](docs/AUTH-ABUSE.md), [`docs/WORKLOAD-CONTAINMENT.md`](docs/WORKLOAD-CONTAINMENT.md), [`docs/L7-FLOOD.md`](docs/L7-FLOOD.md) , [`docs/THREAT-INTEL.md`](docs/THREAT-INTEL.md) , [`docs/MLOPS.md`](docs/MLOPS.md) [`docs/RAG-ANALYST.md`](docs/RAG-ANALYST.md) e [`docs/SOC-CORRELATION.md`](docs/SOC-CORRELATION.md).

## Origem

O KestrelWard está em desenvolvimento e melhoria contínua **há meses**. Ele não nasceu como produto. Começou
**embutido no `verb-gerencia`**, o ERP que o autor criou para a gestão do negócio da esposa, como a camada de
defesa daquele sistema real: iscas, contenção de atacantes e telemetria de cada tentativa. Depois de **validado na
prática ali**, com tráfego e ataques de verdade num ambiente de segurança dedicado, o motor foi **desacoplado** do
ERP e liberado como biblioteca open source para a comunidade, para proteger outras aplicações .NET e, via Gateway,
aplicações em qualquer linguagem.

O compromisso que veio dessa origem também vale aqui: o KestrelWard **não promete "bloquear qualquer ataque"**.
Ele promete detectar pós-exploração com quase-zero falso-positivo e **medir** a própria melhoria, provando cada
capacidade com o agente de ataque controlado (`KestrelWard.Adversary`) antes de afirmá-la.

---

## Estrutura do Repositório

```text
kestrelward/
├── KestrelWard.sln
├── src/
│   ├── KestrelWard.Core/           # Class Library .NET 8 (Canary Traps, Auth Handler, OCSF Logger, ML Feature Extractor)
│   ├── KestrelWard.Deception.Sql/  # Backend Postgres do estado de deception compartilhado entre réplicas (ICanaryStateStore)
│   └── KestrelWard.Gateway/        # Proxy Reverso Agnóstico (.NET 8 + YARP)
├── tools/
│   ├── KestrelWard.Adversary/      # Validador controlado (Allowlist + Rate Limit + KILL_SWITCH)
│   ├── KestrelWard.Cli/            # CLI (logs OCSF, ml-status, posture, relatório executivo/engenharia)
│   ├── KestrelWard.CodeGuard/      # Pacote avulso SAST Pré-Commit / PR (OWASP/CWE + SARIF + Git Hook)
│   └── KestrelWard.McpServer/      # Servidor MCP em Python (Claude Code / Antigravity <-> OCSF Logs & Jira)
├── ml-pipeline/
│   ├── train_anomaly_detector.py   # Treina scikit-learn IsolationForest sobre logs OCSF e exporta ONNX + histórico
│   └── dataset_extractor.py        # Extrai datasets anonimizados (LGPD) para RAG e Fine-Tuning
├── rules/
│   ├── attack-patterns/
│   │   └── default-canary-rules.yaml
│   └── codeguard/
│       └── owasp-default-rules.yaml
├── scripts/
│   └── pack-editions.ps1           # Empacotamento NuGet de KestrelWard.Core
├── tests/
│   └── KestrelWard.Core.Tests/     # Testes xUnit (Canary Traps, AuditOnly vs Enforce, OCSF, LGPD, Bloqueio 403)
├── docs/
│   ├── ARCHITECTURE.md             # Padrão de 4 Ambientes (DEV, HOMOLOG, SEC, PROD)
│   ├── EDITIONS.md                 # Guia das 4 Edições Modulares (Defense, CodeGuard, SOC, Suite)
│   └── adr/
│       └── 001-agnostic-gateway-and-deception.md
├── pyproject.toml                  # Extras Python modulares: [codeguard], [soc], [full]
├── Dockerfile.gateway              # Container endurecido (non-root) do Gateway YARP
├── docker-compose.yml              # Perfis modulares (--profile defense | soc | full)
├── .authorized-targets.json        # Allowlist estrita (localhost, 127.0.0.1, redes internas Docker)
├── CLAUDE.md                       # Governança para agentes de IA
├── SECURITY.md                     # Política de uso ético e divulgação responsável
└── LICENSE                         # Apache License 2.0
```

---

## Quickstart

### 1. Build e Testes (.NET 8)
```bash
dotnet restore KestrelWard.sln
dotnet build KestrelWard.sln -c Release
dotnet test KestrelWard.sln -c Release
```

### 2. Embutir diretamente em uma aplicação ASP.NET Core
```csharp
using KestrelWard.Core.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddKestrelWard(builder.Configuration);

var app = builder.Build();
app.UseKestrelWard();
app.Run();
```

### 3. Proteger qualquer backend via Gateway Agnóstico (YARP)
Aponte `ReverseProxy:Clusters:protected-backend:Destinations:primary:Address` em `src/KestrelWard.Gateway/appsettings.json` para sua aplicação (Java, Node, Python, Go ou .NET) e execute:
```bash
dotnet run --project src/KestrelWard.Gateway/KestrelWard.Gateway.csproj --urls http://localhost:8080
```

### 4. Validar Defesa Ativa com o Red Team Ético (somente ambiente autorizado)
```bash
python tools/KestrelWard.Adversary/adversary.py --target http://localhost:8080
```
> Para abortar imediatamente qualquer execução, crie um arquivo `KILL_SWITCH` na raiz do repositório.

### 5. Pipeline ML (ONNX) e Datasets RAG / Fine-Tuning
```bash
pip install -r ml-pipeline/requirements.txt
python ml-pipeline/train_anomaly_detector.py --input logs/kestrelward-ocsf.jsonl
python ml-pipeline/dataset_extractor.py --input logs/kestrelward-ocsf.jsonl
```

### 6. Conectar o Servidor MCP ao Claude Code / Google Antigravity
```bash
pip install -r tools/KestrelWard.McpServer/requirements.txt
python tools/KestrelWard.McpServer/server.py
```

---

## Licença
Distribuído sob a licença **Apache License 2.0**. Consulte [LICENSE](LICENSE) e [SECURITY.md](SECURITY.md).
