# Edições e Pacotes Modulares — KestrelWard

O **KestrelWard** foi arquitetado para permitir adoção gradual: cada empresa escolhe exatamente o nível de proteção, telemetria e análise de código que deseja instalar e ativar.

## Matriz de Edições

| Edição | O que inclui | Como instalar / executar |
|---|---|---|
| **1. `KestrelWard.Defense`** *(Produção / Reduzido)* | `KestrelWard.Core` (NuGet) + `KestrelWard.Gateway` (YARP/Docker) + `DetectionMode` (`AuditOnly` / `Enforce`) + Logs OCSF | NuGet (`.\scripts\pack-editions.ps1`) ou `docker compose --profile defense up -d` |
| **2. `KestrelWard.CodeGuard`** *(Pré-Commit / PR Avulso)* | Analisador SAST OWASP/CWE (`scanner.py`), hook Git `pre-commit` e GitHub Action SARIF | `pip install ".[codeguard]"` + `.\tools\KestrelWard.CodeGuard\install-pre-commit.ps1 -TargetRepo <seu-repo>` |
| **3. `KestrelWard.SOC`** *(Intermediário)* | Defesa (`Core` + `Gateway`) + CLI (`logs`, `ml-status`, `report`) + `McpServer` (IA Blue Team + Jira) + ML (`IsolationForest` → ONNX + RAG/Fine-Tuning) — **sem pre-commit** | `pip install ".[soc]"` + `docker compose --profile soc up -d` |
| **4. `KestrelWard.Suite`** *(Completo)* | Tudo integrado: Defesa + `CodeGuard` (pré-commit/CI) + SOC/ML/MCP + Validador de Postura (`posture`) + `kestrelward-cli` | `pip install ".[full]"` + `docker compose --profile full up -d` |

## Alternando entre `AuditOnly` (Baseline) e `Enforce` (Proteção Ativa)

Em qualquer ambiente (`.NET` direto ou via `KestrelWard.Gateway`), altere apenas uma variável de ambiente:

```bash
# Modo observação (não bloqueia; registra action="WouldBlock" para provar impacto antes de ligar bloqueio)
KestrelWard__Enabled=true
KestrelWard__DetectionMode=AuditOnly

# Modo produção (bloqueia imediatamente com HTTP 403 + contenção de IP)
KestrelWard__Enabled=true
KestrelWard__DetectionMode=Enforce
```

## Comandos da CLI (`kestrelward`)

```bash
# 1. Visualizar eventos OCSF filtrados
python tools/KestrelWard.Cli/cli.py logs --input logs/kestrelward-ocsf.jsonl --min-severity 3

# 2. Acompanhar curva de evolução da ML (IsolationForest -> ONNX)
python tools/KestrelWard.Cli/cli.py ml-status

# 3. Gerar relatório executivo e técnico (Markdown ou JSON)
python tools/KestrelWard.Cli/cli.py report --input logs/kestrelward-ocsf.jsonl --output reports/security-report.md

# 4. Rodar SAST pré-commit em qualquer repositório
python tools/KestrelWard.CodeGuard/scanner.py --path C:\seu-projeto --fail-on High
```
