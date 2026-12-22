<!-- Gerado por tools/KestrelWard.Adversary/response_proof.py em 2026-12-22 (execução LOCAL).
     Defensor: KestrelWard.Gateway (Release) em http://127.0.0.1:18090, KestrelWard:Response:Mode=Enforce,
     resposta silenciosa (padrão: 404 genérico), TrustForwardedForHeader=false (padrão), sem backend (502 se passasse).
     Atacante: adversary.py --mode agent, grant Ed25519 com health_probe + response_campaign + xff_spoof,
     engajamento eng-etapa9-local (rótulo HMAC verificado em todos os eventos).
     Ainda falta a execução contra o SEC na GCP. -->

# Prova do motor de resposta graduada — KestrelWard (Etapa 9)

- Engajamento: `eng-etapa9-local` · modo do defensor: **enforce**
- IP(s) do atacante vistos pelo defensor: `127.0.0.1`
- Sondas da campanha observadas no OCSF: **3**

| Verificação | Resultado |
|---|---|
| Primeira requisição bloqueada | `rc-sqli-union` |
| Ator contido na sonda | ✅ `rc-traversal-raw` |
| Tempo até a contenção | 0.87 s |
| Requisições do ator contido que chegaram ao backend | ✅ 0 |
| Ataque atribuído ao IP forjado `192.0.2.123` (X-Forwarded-For) | ✅ 0 evento(s) |
| Alertas de alta fidelidade (OCSF 2004) | 2 |
| Requisição limpa pós-campanha, vista pelo atacante | HTTP 404 |

**Resultado geral: PASSOU**

## Alertas

| Regra | Severidade | Título |
|---|---|---|
| `KW-RESPONSE-REQUEST-BLOCKED` | High | Requisição de ataque bloqueada (pontuação 8) |
| `KW-RESPONSE-ACTOR-CONTAINED` | Critical | Ator contido pelo motor de resposta (pontuação 36) |

## O que o atacante viu

| Sonda | HTTP |
|---|---:|
| `rc-sqli-union` | 404 |
| `rc-cmdi-semicolon` | 404 |
| `rc-traversal-raw` | 404 |
| `rc-ssrf-metadata` | 404 |
| `rc-ssti-jinja` | 404 |
| `rc-jndi-log4shell` | 404 |
| `rc-deser-java` | 404 |
| `rc-xxe-entity` | 404 |
| `rc-followup-clean` | 404 |

> Com resposta silenciosa, o atacante recebe respostas genéricas e não sabe que foi detectado.
