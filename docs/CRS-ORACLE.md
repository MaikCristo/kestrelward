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
| Wiring no pipeline (consultar por requisição, enriquecer OCSF) | **feito e testado** (Etapa 20, incr. 2 — monitor-only, fail-open; prova ponta a ponta contra o container Go real) |
| Sidecar Coraza — CRS completo (transformações + `ARGS` + anomaly scoring + libinjection) | **feito e testado** (Etapa 20, incr. 3 — motor selecionável por `CRS_ORACLE_ENGINE=coraza`; `go test` com as regras reais do CRS; imagem distroless ~19,5 MB validada; prova ponta a ponta `.NET → container Coraza`) |
| Modo "bloquear pelo veredito do oráculo" (opt-in explícito) | **feito e testado** (Etapa 20, incr. 4 — `CrsOracle.BlockOnVerdict`; o veredito vira sinal de abuso no motor de resposta; Enforce/allowlist/fail-open respeitados) |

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

## Wiring no pipeline (Etapa 20, incr. 2)

Com `CrsOracle.Enabled=true`, o `CanaryTrapMiddleware` consulta o oráculo uma vez por requisição (pulando rotas de
infra/estáticas ruidosas) e grava o veredito no bloco OCSF `detection.crs_oracle`:

```jsonc
"detection": {
  "crs_oracle": {
    "available": true,          // false => sidecar não respondeu (fail-open); demais campos são o fallback neutro
    "blocked": true,            // o que um WAF CRS faria — NÃO bloqueia aqui
    "anomaly_score": 5,
    "matched_rule_ids": ["libinjection-sqli"],
    "messages": ["SQL injection (...)"]
  }
}
```

**Monitor-only por padrão**: o campo é só telemetria — o veredito do oráculo **não** entra na decisão de bloqueio do
Core, a menos que o modo de bloqueio seja ligado (abaixo). Ausente quando o oráculo está desligado ou a requisição não
foi consultada.

### Modo de bloqueio opt-in (Etapa 20, incr. 4)

Por padrão o veredito é só telemetria. Com `CrsOracle.BlockOnVerdict = true`, o veredito **entra na decisão de
bloqueio** — mas de forma segura e composta, **nunca** como um bloqueio automático e isolado na borda:

- Quando o veredito está disponível, marca `blocked` e atinge `BlockMinAnomalyScore` (padrão 0 = basta `blocked`), o
  Core emite o sinal de abuso **`KW-CRS-ORACLE-BLOCK`** (severidade 5) e o entrega ao **motor de resposta graduada**
  (Etapa 9), como qualquer outro sinal.
- Logo, o bloqueio só se aplica com `Response` em **Enforce** (e o Core em Enforce), e **respeita** a allowlist, o freio
  de contenções, os tetos e a pontuação por ator — um ator reincidente acaba contido, não só a requisição barrada.
- **Fail-open**: se o sidecar não responde, nenhum sinal é emitido; indisponibilidade **nunca** bloqueia.
- `BlockMinAnomalyScore` permite exigir mais confiança (ex.: só bloquear quando o score do CRS real do Coraza ≥ 15).

Duas chaves precisam estar alinhadas para bloquear de fato: `CrsOracle.BlockOnVerdict` **e** `Response` em Enforce. É
a postura conservadora do projeto: detecção e resposta são camadas distintas, e a resposta passa por um ponto de
decisão único com todas as travas anti-abuso.

```jsonc
"CrsOracle": {
  "Enabled": true,
  "Endpoint": "http://127.0.0.1:8099/evaluate",
  "TimeoutMs": 50,
  "BlockOnVerdict": true,      // opt-in: deixa o veredito entrar no bloqueio (padrão false = monitor-only)
  "BlockMinAnomalyScore": 0    // 0 = basta o veredito marcar blocked; suba para exigir mais confiança
}
```

### O que o Core envia (política "Equilibrada")

Para um WAF detectar injeção, ele precisa ver conteúdo; mas uma trava do projeto é *não enviar segredos/credenciais/PII
no canal*. O equilíbrio adotado (decisão do operador):

- **Envia**: método + URI (path+query) + **corpo** (texto, com teto `MaxBodyInspectionBytes`, só tipos textuais) + um
  conjunto **seguro** de cabeçalhos (`User-Agent`, `Content-Type`, `Referer`, `Accept-Language`).
- **Nunca envia**: `Authorization`, `Cookie`, `Proxy-Authorization` nem qualquer valor que carregue o prefixo de token
  isca. O corpo vai **só** ao sidecar em loopback e **nunca** é logado, versionado ou mandado a serviço externo.

## Motor do sidecar: `libinjection` x `coraza` (Etapa 20, incr. 3)

O sidecar escolhe o motor em tempo de execução pela variável `CRS_ORACLE_ENGINE`, **sem mudar o contrato HTTP acima** —
o lado .NET (`HttpCrsOracle`) e o wiring são os mesmos para qualquer motor:

| `CRS_ORACLE_ENGINE` | Motor | Fecha os gaps da [ADR 028](adr/028-paridade-owasp-crs.md)? |
|---|---|---|
| *(vazio)* / `libinjection` | libinjection (padrão) | Só o gap de **detecção** de SQLi/XSS; rápido e leve. |
| `coraza` | Coraza + OWASP CRS completo | **Os dois**: detecção (libinjection é parte do CRS) **e** contexto ModSecurity — transformações, avaliação por `ARGS` já normalizado e anomaly scoring com limiar. |

Com `coraza`, o veredito traz o **anomaly score real do CRS** (lido da regra de bloqueio 949110 quando o limiar de
inbound é excedido) e os **IDs reais das regras** que casaram (ex.: `942100` SQLi via libinjection, `941100` XSS,
`930120` OS file access). Regras de init/setup/somatório do CRS (900xxx/901xxx/949xxx/980xxx) são filtradas do veredito.
As regras do CRS vêm **embutidas no binário** (`embed.FS`), então a imagem segue estática e sem arquivos externos.

O sidecar sintetiza um `Host: localhost` quando o chamador não envia um (a política "Equilibrada" não manda `Host`):
sem isso o CRS dispararia a 920280 ("Missing Host Header") em todo request benigno. O oráculo avalia **conteúdo de
ataque**, não roteamento de virtual-host; um `Host` real enviado pelo chamador é usado como veio.

## Postura

- **Loopback/UDS**, sidecar ao lado do app, nunca exposto à rede; nunca enviar segredos reais no canal.
- **Fail-open**: indisponibilidade (timeout/erro/exceção) nunca bloqueia nem derruba a requisição.
- **Monitor-only**: o veredito do oráculo enriquece a telemetria OCSF; não bloqueia (bloqueio por oráculo fica para um
  degrau futuro, opt-in explícito).
- **Core continua leve**: o motor em-processo é a primeira linha; o sidecar é o caminho opt-in de paridade plena. Eles
  compõem.

Build e execução do sidecar: `tools/crs-oracle/README.md`.
