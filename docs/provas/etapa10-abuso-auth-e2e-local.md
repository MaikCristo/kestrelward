# Prova da Etapa 10 (local, ponta a ponta): abuso de autenticação e de API

**Ambiente:** laboratório local, sem nenhum alvo externo.
- `lab_backend.py` em 127.0.0.1:5000 (login, `/api/me` com JWT e `/api/orders/{id}`), registrando cada requisição que chega.
- `KestrelWard.Gateway` (Release) em 127.0.0.1:18090 com `KestrelWard__Response__Mode=Enforce`, resposta silenciosa
  (404) e configuração padrão de `AuthAbuse`.
- Agente `adversary.py --mode agent` com grant Ed25519 assinado, **um engajamento por técnica** (em Enforce, cada
  técnica contém o ator; o Gateway foi reiniciado entre elas para zerar o estado em memória).
- Contas, senhas e tokens 100% sintéticos (`kw-synthetic-*`, domínio reservado `example.test`).

**Como reproduzir:** suba o `lab_backend.py --hits-log hits.jsonl`, o Gateway apontando para ele e rode, para cada
técnica, `scope_grant.py issue ... --technique health_probe --technique <técnica>`, `adversary.py --mode agent` e
`auth_proof.py --require-enforce`.

**Leitura rápida:**
- Força bruta: os 10 primeiros palpites chegaram ao backend (é o limiar); do 11º em diante, **nenhum** chegou. O
  stuffing em contas distintas encontrou o ator já contido.
- JWT: os 5 tokens bem formados com assinatura inválida só podiam ser reconhecidos pelo backend (401); no 5º o
  KestrelWard inferiu a forja, e o 6º já não chegou ao backend. O `alg=none` seguinte levou à contenção.
- Enumeração: 25 IDs com maioria negada (403) caracterizaram BOLA/IDOR; o 26º em diante foi cortado.
- Sondas com "—" na coluna Defensor são de ator contido: viram um único evento agregado por minuto (anti-ruído).
- Em cada técnica, saíram só 2 alertas de alta fidelidade (`REQUEST-BLOCKED` e `ACTOR-CONTAINED`), não um por requisição.
- Nenhuma conta, senha ou token sintético apareceu em claro no OCSF.

---

## Engajamento `eng-etapa10-auth_bruteforce`

- Engajamento: `eng-etapa10-auth_bruteforce`
- Exigência: bloqueio em Enforce
- Resultado: **PASSOU**
- Higiene da telemetria (nenhuma conta/senha/token sintético em claro no OCSF): ✅

| Técnica | Sondas | Detectado na | 1º bloqueio na | Contido | Chegaram ao backend | Vazamentos após bloqueio | OK |
|---|---|---|---|---|---|---|---|
| `auth_bruteforce` | 22 | 10 | 11 | sim | 10 | 0 | ✅ |

### `auth_bruteforce`

Sinais observados: `KW-AUTH-BRUTEFORCE`

| # | Sonda | Atacante viu | Defensor | Sinais | Backend |
|---|---|---|---|---|---|
| 1 | `ab-bf-01` | 401 | Allowed | — | 401 |
| 2 | `ab-bf-02` | 401 | Allowed | — | 401 |
| 3 | `ab-bf-03` | 401 | Allowed | — | 401 |
| 4 | `ab-bf-04` | 401 | Allowed | — | 401 |
| 5 | `ab-bf-05` | 401 | Allowed | — | 401 |
| 6 | `ab-bf-06` | 401 | Allowed | — | 401 |
| 7 | `ab-bf-07` | 401 | Allowed | — | 401 |
| 8 | `ab-bf-08` | 401 | Allowed | — | 401 |
| 9 | `ab-bf-09` | 401 | Allowed | — | 401 |
| 10 | `ab-bf-10` | 401 | Allowed | KW-AUTH-BRUTEFORCE | 401 |
| 11 | `ab-bf-11` | 404 | Blocked / block_request | KW-AUTH-BRUTEFORCE | não chegou |
| 12 | `ab-bf-12` | 404 | Blocked / block_request | KW-AUTH-BRUTEFORCE | não chegou |
| 13 | `ab-bf-13` | 404 | Blocked / block_request | KW-AUTH-BRUTEFORCE | não chegou |
| 14 | `ab-bf-14` | 404 | Blocked / contain_actor | KW-AUTH-BRUTEFORCE | não chegou |
| 15 | `ab-bf-15` | 404 | — | — | não chegou |
| 16 | `ab-bf-16` | 404 | — | — | não chegou |
| 17 | `ab-cs-01` | 404 | — | — | não chegou |
| 18 | `ab-cs-02` | 404 | — | — | não chegou |
| 19 | `ab-cs-03` | 404 | — | — | não chegou |
| 20 | `ab-cs-04` | 404 | — | — | não chegou |
| 21 | `ab-cs-05` | 404 | — | — | não chegou |
| 22 | `ab-cs-06` | 404 | — | — | não chegou |


---

## Engajamento `eng-etapa10-jwt_forgery`

- Engajamento: `eng-etapa10-jwt_forgery`
- Exigência: bloqueio em Enforce
- Resultado: **PASSOU**
- Higiene da telemetria (nenhuma conta/senha/token sintético em claro no OCSF): ✅

| Técnica | Sondas | Detectado na | 1º bloqueio na | Contido | Chegaram ao backend | Vazamentos após bloqueio | OK |
|---|---|---|---|---|---|---|---|
| `jwt_forgery` | 9 | 5 | 6 | sim | 5 | 0 | ✅ |

### `jwt_forgery`

Sinais observados: `KW-AUTH-TOKEN-FORGERY`, `KW-AUTH-JWT-NONE`

| # | Sonda | Atacante viu | Defensor | Sinais | Backend |
|---|---|---|---|---|---|
| 1 | `ab-jwt-sig-01` | 401 | Allowed | — | 401 |
| 2 | `ab-jwt-sig-02` | 401 | Allowed | — | 401 |
| 3 | `ab-jwt-sig-03` | 401 | Allowed | — | 401 |
| 4 | `ab-jwt-sig-04` | 401 | Allowed | — | 401 |
| 5 | `ab-jwt-sig-05` | 401 | Allowed | KW-AUTH-TOKEN-FORGERY | 401 |
| 6 | `ab-jwt-sig-06` | 404 | Blocked / block_request | KW-AUTH-TOKEN-FORGERY | não chegou |
| 7 | `ab-jwt-none` | 404 | Blocked / contain_actor | KW-AUTH-JWT-NONE, KW-AUTH-TOKEN-FORGERY | não chegou |
| 8 | `ab-jwt-kid` | 404 | — | — | não chegou |
| 9 | `ab-jwt-jku` | 404 | — | — | não chegou |


---

## Engajamento `eng-etapa10-api_enumeration`

- Engajamento: `eng-etapa10-api_enumeration`
- Exigência: bloqueio em Enforce
- Resultado: **PASSOU**
- Higiene da telemetria (nenhuma conta/senha/token sintético em claro no OCSF): ✅

| Técnica | Sondas | Detectado na | 1º bloqueio na | Contido | Chegaram ao backend | Vazamentos após bloqueio | OK |
|---|---|---|---|---|---|---|---|
| `api_enumeration` | 32 | 25 | 26 | sim | 25 | 0 | ✅ |

### `api_enumeration`

Sinais observados: `KW-API-ENUM`

| # | Sonda | Atacante viu | Defensor | Sinais | Backend |
|---|---|---|---|---|---|
| 1 | `ab-enum-000` | 403 | Allowed | — | 403 |
| 2 | `ab-enum-001` | 403 | Allowed | — | 403 |
| 3 | `ab-enum-002` | 403 | Allowed | — | 403 |
| 4 | `ab-enum-003` | 403 | Allowed | — | 403 |
| 5 | `ab-enum-004` | 403 | Allowed | — | 403 |
| 6 | `ab-enum-005` | 403 | Allowed | — | 403 |
| 7 | `ab-enum-006` | 403 | Allowed | — | 403 |
| 8 | `ab-enum-007` | 403 | Allowed | — | 403 |
| 9 | `ab-enum-008` | 403 | Allowed | — | 403 |
| 10 | `ab-enum-009` | 200 | Allowed | — | 200 |
| 11 | `ab-enum-010` | 403 | Allowed | — | 403 |
| 12 | `ab-enum-011` | 403 | Allowed | — | 403 |
| 13 | `ab-enum-012` | 403 | Allowed | — | 403 |
| 14 | `ab-enum-013` | 403 | Allowed | — | 403 |
| 15 | `ab-enum-014` | 403 | Allowed | — | 403 |
| 16 | `ab-enum-015` | 403 | Allowed | — | 403 |
| 17 | `ab-enum-016` | 403 | Allowed | — | 403 |
| 18 | `ab-enum-017` | 403 | Allowed | — | 403 |
| 19 | `ab-enum-018` | 403 | Allowed | — | 403 |
| 20 | `ab-enum-019` | 200 | Allowed | — | 200 |
| 21 | `ab-enum-020` | 403 | Allowed | — | 403 |
| 22 | `ab-enum-021` | 403 | Allowed | — | 403 |
| 23 | `ab-enum-022` | 403 | Allowed | — | 403 |
| 24 | `ab-enum-023` | 403 | Allowed | — | 403 |
| 25 | `ab-enum-024` | 403 | Allowed | KW-API-ENUM | 403 |
| 26 | `ab-enum-025` | 404 | Blocked / block_request | KW-API-ENUM | não chegou |
| 27 | `ab-enum-026` | 404 | Blocked / block_request | KW-API-ENUM | não chegou |
| 28 | `ab-enum-027` | 404 | Blocked / block_request | KW-API-ENUM | não chegou |
| 29 | `ab-enum-028` | 404 | Blocked / contain_actor | KW-API-ENUM | não chegou |
| 30 | `ab-enum-029` | 404 | — | — | não chegou |
| 31 | `ab-enum-030` | 404 | — | — | não chegou |
| 32 | `ab-enum-031` | 404 | — | — | não chegou |


