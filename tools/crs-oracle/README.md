# crs-oracle — sidecar de detecção de WAF em Go

Serviço satélite que o KestrelWard consulta para detecção com paridade (ADR 029, `docs/CRS-ORACLE.md`). Esta primeira
versão usa **libinjection** (SQLi/XSS) — o detector que falta ao motor em-processo. Um próximo passo troca/soma o motor
**Coraza** (CRS completo: transformações, avaliação por `ARGS`, anomaly scoring) **sem mudar o contrato HTTP**.

> **Verificação:** compilado e testado com **Go 1.27.5** — `go vet`, `go test` (SQLi/XSS, benignos, dedup, contrato)
> e smoke HTTP ponta a ponta verdes. `go.sum` fixado (libinjection-go v0.2.0). O lado .NET (`HttpCrsOracle`, fail-open,
> contrato) está testado e gated. **Imagem Docker construída e validada** (multi-estágio → distroless static,
> ~7,4 MB; `go mod download`/`verify` contra o `go.sum` fixado; smoke HTTP ponta a ponta no container verde).

## Contrato (espelha `KestrelWard.Core.Detection.Crs.ICrsOracle`)

`POST /evaluate`

```jsonc
// entrada
{ "method": "GET", "uri": "/busca?q=1' or 1=1", "headers": { "User-Agent": "..." }, "body": "" }
// saída
{ "blocked": true, "anomaly_score": 5, "matched_rule_ids": ["libinjection-sqli"], "messages": ["SQL injection (...)"] }
```

`GET /healthz` → `ok`.

## Build e execução

```bash
# com Go
cd tools/crs-oracle
go mod tidy
go build -o crs-oracle .
CRS_ORACLE_ADDR=127.0.0.1:8099 ./crs-oracle

# ou com Docker
docker build -t crs-oracle tools/crs-oracle
docker run --rm -p 127.0.0.1:8099:8099 crs-oracle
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
