# crs-oracle — sidecar de detecção de WAF em Go

Serviço satélite que o KestrelWard consulta para detecção com paridade (ADR 029, `docs/CRS-ORACLE.md`). O **motor é
escolhido em tempo de execução** pela variável `CRS_ORACLE_ENGINE`, **sem mudar o contrato HTTP**:

| `CRS_ORACLE_ENGINE` | Motor | O que faz |
| --- | --- | --- |
| *(vazio)* / `libinjection` | **libinjection** (padrão) | SQLi/XSS de alta confiança, zero configuração, rápido e leve (~7,4 MB). O degrau mínimo. |
| `coraza` | **Coraza + OWASP CRS** | O CRS completo de verdade (SecLang/ModSecurity em Go): transformações, avaliação por `ARGS`, anomaly scoring com limiar **e** libinjection. Paridade plena (ADR 028/029). Imagem ~19,5 MB. |

Os dois **compõem**: o Core decide, o sidecar informa; escolha o motor por ambiente. O Coraza embute as regras do CRS no
próprio binário (`embed.FS` do módulo `coraza-coreruleset`), então a imagem final **não precisa de arquivos de regra
externos** — segue um container estático.

> **Verificação:** compilado e testado com **Go 1.27.5** — `go vet`, `go test` verdes para **ambos os motores**
> (libinjection: SQLi/XSS, benignos, dedup, contrato; coraza: SQLi/XSS/path-traversal bloqueados com as regras reais do
> CRS — 942100/941100/930120 — e benignos limpos). `go.sum` fixado. O lado .NET (`HttpCrsOracle`, fail-open, contrato)
> está testado e gated, com prova ponta a ponta `.NET → container Coraza`. **Imagens Docker construídas e validadas**
> (multi-estágio → distroless static; `go mod download`/`verify` = *all modules verified* dentro do container Linux;
> smoke HTTP no container verde para os dois motores).
>
> **Nota (Windows):** o Windows Defender pode pôr em quarentena um *fixture de teste* do CRS no cache de módulos (ex.:
> `933111.yaml`, um payload de ataque) marcando-o como "vírus" — é **falso-positivo** de antivírus com amostras de
> ataque e **não afeta o binário** (as regras são embutidas em tempo de compilação) nem o build Docker (Linux). Se o
> `go mod verify` local reclamar disso, o build de referência é o container.

## Contrato (espelha `KestrelWard.Core.Detection.Crs.ICrsOracle`)

`POST /evaluate`

```jsonc
// entrada
{ "method": "GET", "uri": "/busca?q=1' or 1=1", "headers": { "User-Agent": "..." }, "body": "" }
// saída (libinjection)        { "blocked": true, "anomaly_score": 5, "matched_rule_ids": ["libinjection-sqli"], "messages": ["SQL injection (...)"] }
// saída (coraza / CRS real)   { "blocked": true, "anomaly_score": 15, "matched_rule_ids": ["913100","942100"], "messages": ["... via libinjection | Matched Data: ..."] }
```

`GET /healthz` → `{"status":"ok","engine":"coraza"}` (ou `libinjection`).

## Build e execução

```bash
# com Go (exige Go >= 1.26 por causa do coraza)
cd tools/crs-oracle
go build -o crs-oracle .
CRS_ORACLE_ADDR=127.0.0.1:8099 ./crs-oracle                         # motor libinjection (padrão)
CRS_ORACLE_ENGINE=coraza CRS_ORACLE_ADDR=127.0.0.1:8099 ./crs-oracle # CRS completo

# ou com Docker
docker build -t crs-oracle tools/crs-oracle
docker run --rm -p 127.0.0.1:8099:8099 crs-oracle                          # libinjection
docker run --rm -e CRS_ORACLE_ENGINE=coraza -p 127.0.0.1:8099:8099 crs-oracle # coraza / CRS
```

## Ligando no KestrelWard

```jsonc
// appsettings — seção KestrelWard
"CrsOracle": { "Enabled": true, "Endpoint": "http://127.0.0.1:8099/evaluate", "TimeoutMs": 50 }
```

## Postura de segurança

- Roda em **loopback** (ou Unix socket), ao lado do app; **nunca** exposto à rede.
- O Core trata timeout/erro como **fail-open** (segue com o motor local; nunca derruba a requisição).
- **Monitor-only** por padrão no Core (enriquece a telemetria; só bloqueia quando habilitado explicitamente — degrau futuro).
- Nunca envie segredos/credenciais reais no canal.
