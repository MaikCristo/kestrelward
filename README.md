# KestrelWard

**Autonomous Purple Team, Cyber Deception & Active Defense Engine** (Open Source — Apache License 2.0)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0_LTS-512BD4.svg)](https://dotnet.microsoft.com/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB.svg)](https://www.python.org/)
[![OCSF](https://img.shields.io/badge/Telemetry-OCSF_v1.1-0A7E8C.svg)](https://schema.ocsf.io/)

O **KestrelWard** combina **Cyber Deception** (*Canary Traps* + *Goal Displacement*), **Defesa Ativa** (`403 Forbidden` + contenção automática em reuso de credenciais isca), **Telemetria OCSF v1.1 sanitizada (LGPD)**, **Machine Learning (IsolationForest → ONNX)** e **integração MCP para agentes de IA Blue Team**.

Graças ao **KestrelWard.Gateway** (baseado em Microsoft YARP), ele protege aplicações em **qualquer linguagem** (C#/.NET, Java/Spring, Node.js, Python, Go) ou pode ser embutido nativamente em apps ASP.NET Core.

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
