# Oráculo CRS externo (sidecar em Go)

Integração opt-in em que o KestrelWard consulta um **serviço satélite em Go** para detecção de WAF com paridade — o que
o motor em-processo, leve e offline, não cobre (libinjection para SQLi/XSS e, adiante, o contexto ModSecurity completo via
Coraza). Decisão e arquitetura em [ADR 029](adr/029-paridade-plena-sidecar-go.md).

**Desligado por padrão**: sem configuração, o Core resolve um `NullCrsOracle` e nunca consulta nada.

## Estado

| Parte | Estado |
|---|---|
| Lado .NET — contrato `ICrsOracle`, cliente HTTP fail-open, registro no DI | **feito e testado** (Etapa 20, incr. 1) |
| Sidecar Go — libinjection (SQLi/XSS) | **compilado e testado** (Go 1.27.5: `go vet` + `go test` + smoke HTTP ponta a ponta; avalia corpo form-urlencoded por ARG) em `tools/crs-oracle/`; **imagem Docker construída e validada** (distroless static, ~7,4 MB; smoke no container verde) |
| Wiring no pipeline (consultar por requisição, enriquecer OCSF, bloquear opt-in) | próximo incremento |
| Sidecar Coraza (CRS completo: transformações + ARGS + anomaly scoring) | degrau seguinte |

## Contrato (HTTP + JSON)

`POST {Endpoint}` — padrão `http://127.0.0.1:8099/evaluate`:

```jsonc
// entrada  (CrsOracleRequest; camelCase do System.Text.Json)
{ "method": "GET", "uri": "/busca?q=1' or 1=1", "headers": { "User-Agent": "..." }, "body": "" }
// saída    (CrsOracleVerdict)
{ "blocked": true, "anomaly_score": 5, "matched_rule_ids": ["libinjection-sqli"], "messages": ["..."] }
```

Quando o sidecar não responde (timeout, erro, 5xx, desligado), o cliente devolve `CrsOracleVerdict.Unavailable`
(`Available=false`) — **fail-open**, com aviso no log; o Core segue com o motor local.

## Configuração

```jsonc
// appsettings — seção KestrelWard
"CrsOracle": {
  "Enabled": true,
  "Endpoint": "http://127.0.0.1:8099/evaluate",
  "TimeoutMs": 50
}
```

## Postura

- **Loopback/UDS**, sidecar ao lado do app, nunca exposto à rede; nunca enviar segredos reais no canal.
- **Fail-open**: indisponibilidade nunca bloqueia nem derruba a requisição.
- **Monitor-only** por padrão: quando o wiring entrar, o veredito do oráculo enriquece a telemetria OCSF; só entra na
  decisão de bloqueio quando habilitado explicitamente.
- **Core continua leve**: o motor em-processo é a primeira linha; o sidecar é o caminho opt-in de paridade plena. Eles
  compõem.

Build e execução do sidecar: `tools/crs-oracle/README.md`.
