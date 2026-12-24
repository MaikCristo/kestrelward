# Abuso de autenticação e de API na borda — KestrelWard (Etapa 10)

A Etapa 9 deu ao KestrelWard a capacidade de **agir** (bloquear a requisição, conter o ator). A Etapa 10 dá a ele
**olhos para a autenticação**: força bruta, credential stuffing, JWT forjado, token roubado e enumeração de objetos
(IDOR/BOLA). Esses ataques não têm "payload" para uma assinatura casar: um palpite de senha é uma requisição
perfeitamente normal. O que denuncia o atacante é o **padrão**: a repetição, a variedade de contas, o 401 que se
repete, o ID que só cresce.

Cada sinal entra na **mesma pontuação por ator** do motor de resposta. Não existe um segundo motor de bloqueio: o modo
(`Monitor`/`Enforce`), a resposta silenciosa, a allowlist, o freio de emergência e os alertas de alta fidelidade são os
mesmos da [resposta graduada](ACTIVE-RESPONSE.md).

## O que é detectado

| Sinal | Sev. | Bloqueia a requisição? | Como é visto | MITRE | CWE |
|---|---|---|---|---|---|
| `KW-AUTH-BRUTEFORCE` | 4 | sim, a partir do limiar | ≥ 10 falhas de login do mesmo ator em 5 min | T1110.001 | CWE-307 |
| `KW-AUTH-STUFFING` | 5 | sim, a partir do limiar | falhas em ≥ 5 contas distintas a partir do mesmo ator | T1110.004 | CWE-307 |
| `KW-AUTH-BRUTEFORCE-SUCCESS` | 5 | não (já passou) | login com sucesso logo após a rajada de falhas | T1078 | CWE-307 |
| `KW-AUTH-ACCOUNT-TARGETED` | 4 | **só alerta** | a mesma conta falhando a partir de ≥ 5 atores | T1110.003 | CWE-307 |
| `KW-AUTH-STUFFING-WAVE` | 4 | **só alerta** | ≥ 120 falhas de login por minuto, somando todos | T1110.004 | CWE-307 |
| `KW-AUTH-JWT-NONE` | 5 | sim | `alg=none` ou assinatura removida | T1606 | CWE-347 |
| `KW-AUTH-JWT-KEY-INJECTION` | 5 | sim | `jwk` embutido, ou `jku`/`x5u` fora de `TrustedJwksHosts` | T1606 | CWE-347 |
| `KW-AUTH-JWT-KID-INJECTION` | 5 | sim | `kid` com `../`, aspas, `;`, `|`, `/dev/`… | T1606 | CWE-22 |
| `KW-AUTH-JWT-ALG-CONFUSION` | 4 | sim | algoritmo fora de `ExpectedJwtAlgorithms` (se configurado) | T1606 | CWE-327 |
| `KW-AUTH-JWT-TIME-FORGED` | 4 | sim | `iat` mais de 1 dia no futuro (ou `nbf` mais de 1 ano) | T1606 | CWE-345 |
| `KW-AUTH-TOKEN-FORGERY` | 4 | sim, a partir do limiar | ≥ 5 JWTs distintos, não vencidos, rejeitados (401) pelo backend | T1606 | CWE-347 |
| `KW-AUTH-TOKEN-REPLAY` | 3 | não | o mesmo JWT não vencido rejeitado 10, 20, 30… vezes | T1550.001 | CWE-294 |
| `KW-AUTH-JWT-STALE` | 3 | não | JWT vencido há mais de 7 dias reapresentado | T1550.001 | CWE-613 |
| `KW-AUTH-JWT-MALFORMED` | 2 | não | formato de JWT (`eyJ…`) que não decodifica | T1606 | CWE-20 |
| `KW-AUTH-TOKEN-MULTI-ORIGIN` | 4 | **só alerta** | o mesmo token aceito a partir de ≥ 4 IPs em 5 min | T1550.001 | CWE-384 |
| `KW-API-ENUM` | 4 | sim, na rota enumerada | ≥ 25 IDs distintos na mesma rota com ≥ 60% negados (401/403/404) | T1190 | CWE-639 |
| `KW-API-SCRAPE` | 3 | não | ≥ 100 IDs distintos na mesma rota, mesmo com sucesso | T1119 | CWE-639 |
| `KW-API-BOLA` | 4 | não (pontua o ator) | corrida de ≥ 6 IDs **consecutivos** negados na mesma rota/ator | T1190 | CWE-639 |
| `KW-AUTH-CSRF` | 3 | **só alerta** | mutação cross-origin com cookie de sessão e `Origin`/`Referer` fora da aplicação | T1189 | CWE-352 |

A severidade vale os mesmos pontos das assinaturas (5 = 10, 4 = 6, 3 = 3, 2 = 1). Com os limiares padrão do motor
(bloqueio 6, contenção 30), isso significa:
- **um único `alg=none`** já é bloqueado (10 ≥ 6), e três tokens forjados contêm o ator;
- a **força bruta** deixa passar os 10 primeiros palpites (é o limiar, e o backend continua com o próprio rate limit),
  bloqueia o 11º em diante e contém o ator na 4ª tentativa bloqueada;
- um **JWT malformado** isolado vale 1 ponto e nunca bloqueia: pode ser bug de cliente.

### Por que alguns sinais são só alerta

Em três casos a borda **não sabe quem é o atacante**:
- **sessão usada de várias origens:** o atacante e a vítima usam o mesmo token, e conter um IP pode ser conter a vítima;
- **ataque distribuído a uma conta:** bloquear a conta daria ao atacante um botão para trancar a vítima;
- **onda global de stuffing:** cada IP aparece poucas vezes.

Nesses casos o KestrelWard gera um alerta de alta fidelidade (`KW-RESPONSE-AUTH-*`) e deixa a decisão para quem
tem contexto: o SOC, o IdP ou o próprio backend (revogar a sessão, exigir MFA, step-up).

## Antes e depois do backend

O detector olha a requisição em dois momentos.

**Antes do backend** (pode bloquear em Enforce):
- inspeção estrutural do JWT do `Authorization: Bearer`;
- "este ator já está em força bruta / stuffing / forja de token / enumeração desta rota?": se sim, a tentativa
  seguinte nem chega ao backend.

**Depois do backend** (só pontua, alerta ou contém para as próximas):
- o status do login (falha/sucesso), o 401 para um JWT e o 401/403/404 para um objeto. A requisição já passou: o motor
  recebe `AfterResponse = true` e nunca decide "bloquear esta requisição", só acumula e, se for o caso, contém o ator.

## Privacidade (LGPD)

- **A conta nunca é registrada em claro.** O campo do corpo (`email`, `username`, `cpf`…) vira um HMAC-SHA256 com chave
  aleatória gerada no startup e mantida só em memória. Na telemetria aparece só `account_ref`, os 12 primeiros
  caracteres desse HMAC: correlaciona as tentativas de uma execução, não é reversível e muda a cada reinício.
- **A senha nunca é lida.** Só os campos de `AccountFields` são extraídos.
- **O token nunca é guardado nem registrado.** Ele vira um SHA-256 truncado, só em memória. O cabeçalho `Authorization`
  já era removido da telemetria.
- CPF com e sem máscara (`111.444.777-35` e `11144477735`) viram a mesma conta.

## Configuração (`KestrelWard:AuthAbuse`)

| Opção | Padrão | Para que serve |
|---|---|---|
| `Enabled` | `true` | Liga a detecção. |
| `LoginPaths` | `/login`, `/signin`, `/account/login`, `/api/login`, `/api/auth/login`, `/api/token`, `/connect/token`, `/oauth/token` | Caminhos de login (comparação exata, só `POST`). **Ajuste para a sua aplicação.** |
| `LoginFailureStatusCodes` | `[401, 403]` | Status que significam credencial errada. |
| `LoginSuccessStatusCodes` | `[]` | Para logins que devolvem 200 na falha (MVC): o que estiver fora desta lista é falha. |
| `AccountFields` | `username`, `email`, `login`, `user`, `cpf` | Campos do corpo (JSON de primeiro nível ou formulário) que identificam a conta. Vazio desliga a leitura do corpo. |
| `MaxLoginBodyBytes` | `8192` | Corpos maiores (ou sem `Content-Length`) não são lidos. |
| `WindowSeconds` | `300` | Janela deslizante das contagens. |
| `BruteForceFailuresPerActor` | `10` | Limiar de força bruta. |
| `StuffingDistinctAccountsPerActor` | `5` | Limiar de stuffing. |
| `TargetedAccountDistinctActors` | `5` | Alerta de conta atacada por muitos IPs. |
| `GlobalLoginFailuresPerMinute` | `120` | Alerta de onda global. |
| `ExpectedJwtAlgorithms` | `[]` | Algoritmos aceitos (ex.: `["HS256"]`). Vazio desliga a regra de confusão de algoritmo. |
| `TrustedJwksHosts` | `[]` | Hosts aceitos em `jku`/`x5u` (só `https`). |
| `StaleJwtDays` | `7` | Idade a partir da qual um JWT vencido conta como reapresentação suspeita. |
| `ForgedTokenRejectionsPerActor` | `5` | JWTs distintos rejeitados para caracterizar forja. |
| `RejectedTokenReplaysPerActor` | `10` | Reapresentações do mesmo JWT rejeitado. |
| `MaxOriginsPerToken` | `4` | IPs distintos com o mesmo token aceito. |
| `EnumerationDistinctIds` | `25` | IDs distintos na mesma rota. |
| `EnumerationDeniedRatio` | `0.6` | Fração de negados para caracterizar BOLA. |
| `EnumerationScrapeIds` | `100` | IDs distintos para caracterizar varredura em volume. |
| `BolaSequentialRun` | `6` | Comprimento da corrida de IDs **consecutivos** negados que caracteriza sondagem de BOLA (`KW-API-BOLA`). |
| `CsrfDetectionEnabled` | `true` | Liga a heurística de CSRF (`KW-AUTH-CSRF`, só alerta). |
| `CsrfTrustedOrigins` | `[]` | Origens legítimas, além da própria, aceitas em mutações cross-origin (host; ex.: um SPA em outro domínio). |
| `CsrfFlagMissingOriginReferer` | `false` | Também marca mutação com cookie quando **nem** `Origin` **nem** `Referer` vêm (ruidoso). |
| `MaxTrackedKeys` | `50000` | Teto de memória por tabela; sob inundação, o detector para de rastrear chaves novas (falha aberto). |

Exemplo (o verb: login por CPF, JWT HS256):

```json
"KestrelWard": {
  "AuthAbuse": {
    "LoginPaths": [ "/api/auth/login" ],
    "AccountFields": [ "cpf" ],
    "ExpectedJwtAlgorithms": [ "HS256" ]
  }
}
```

### Caminho recomendado para ligar

1. Suba em **Monitor** (padrão) com os `LoginPaths` certos e observe por alguns dias: `list_auth_abuse_events` no MCP,
   ou `auth_abuse.signals` no OCSF.
2. Confira quem aparece. Escritórios atrás de NAT corporativo concentram muitos usuários num IP: se várias pessoas
   erram a senha na mesma manhã, o IP pode cruzar o limiar de força bruta. Ponha essas redes em `Response:AllowlistCidrs`
   ou suba `BruteForceFailuresPerActor`.
3. Ligue `Response:Mode = Enforce`.

## Telemetria OCSF

O evento de tráfego (`class_uid` 4002) ganha o bloco `auth_abuse`:

```json
"auth_abuse": {
  "signals": ["KW-AUTH-BRUTEFORCE"],
  "cwes": ["CWE-307"],
  "login_outcome": "failure",
  "account_ref": "3f9a1c0b7d2e",
  "jwt_alg": "HS256"
}
```

Quando não há assinatura de ataque, o `finding_info` passa a ser o sinal mais severo (ex.: `rule_id = KW-AUTH-JWT-NONE`,
`mitre_attack_id = T1606`). Os alertas sem ator viram `class_uid` 2004 com `rule_id = KW-RESPONSE-AUTH-TOKEN-MULTI-ORIGIN`,
`KW-RESPONSE-AUTH-ACCOUNT-TARGETED` ou `KW-RESPONSE-AUTH-STUFFING-WAVE`.

## Prova (Adversary)

Três técnicas novas, cada uma autorizada separadamente no grant assinado, todas com contas, senhas e tokens
**sintéticos** (`kw-synthetic-*`, domínio reservado `example.test`):

| Técnica | O que faz |
|---|---|
| `auth_bruteforce` | 16 palpites numa conta sintética e depois 6 contas sintéticas distintas (stuffing). |
| `jwt_forgery` | 6 JWTs bem formados com assinatura inválida e depois `alg=none`, `kid` com travessia e `jku` do atacante. |
| `api_enumeration` | 32 IDs sequenciais em `--objects-path` (padrão `/api/orders/{id}`). |

Em Enforce cada técnica contém o ator, então a prova completa usa **um engajamento por técnica**. O
`lab_backend.py` (só 127.0.0.1) simula o backend e registra o que de fato chegou a ele. O `auth_proof.py` cruza o
transcript do agente, o OCSF do defensor e esse registro:

```bash
python lab_backend.py --port 5000 --hits-log lab-hits.jsonl &
python scope_grant.py issue --subject etapa10 --target 127.0.0.1 --technique health_probe \
    --technique auth_bruteforce --engagement-id eng-etapa10-bf --out grant.json
python adversary.py --mode agent --target http://127.0.0.1:18090 --grant grant.json --engagement-id eng-etapa10-bf \
    --max-steps 60 --json-out agente.json
python auth_proof.py --ocsf logs/kestrelward-ocsf.jsonl --agent-json agente.json --hits-log lab-hits.jsonl \
    --engagement-id eng-etapa10-bf --require-enforce
```

A prova falha se a técnica não for detectada, se (com `--require-enforce`) nada for bloqueado, se alguma sonda posterior
ao primeiro bloqueio chegar ao backend ou se qualquer conta, senha ou token sintético aparecer em claro no OCSF.
Resultado local: [`provas/etapa10-abuso-auth-e2e-local.md`](provas/etapa10-abuso-auth-e2e-local.md).

## Limites (o que esta etapa NÃO faz)

- **Não valida a assinatura do JWT.** A chave fica no IdP/backend. A forja que só a assinatura revela é inferida pelo
  401 do backend, depois de alguns tokens rejeitados.
- **Não vê o interior do IdP/servidor OAuth** (fluxos de consentimento, refresh token dentro do corpo, PKCE). Cobrimos
  sinais na borda HTTP.
- **Ator = IP.** Um atacante com milhares de IPs residenciais (proxy rotativo) fica abaixo do limiar por IP. Os
  sinais que sobram são os só de alerta (conta atacada, onda global).
- **Estado por réplica.** Com N réplicas, cada uma conta sozinha.
- **JWT só no `Authorization: Bearer`.** Tokens em cookie ou em outro cabeçalho não são inspecionados.
- **Enumeração só de IDs numéricos no caminho.** IDs em query string, GUIDs e GraphQL ficam de fora. Um backend que
  devolve 404 por defeito de rota faria um usuário legítimo parecer enumerador; por isso o sinal exige 25 IDs distintos.
- **Login que responde 200 na falha** precisa de `LoginSuccessStatusCodes`; senão a falha passa despercebida.
- **Não substitui** rate limit por conta, MFA e bloqueio progressivo no próprio backend. O KestrelWard é uma camada a
  mais, antes dele.
