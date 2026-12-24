# ADR 024 — Cenários Red de lógica de negócio (prova da trava do app, não bloqueio na borda)

- Status: aceito
- Data: 2026-12-24
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

A matriz de cobertura Purple Team (`docs/PURPLE-TEAM-COBERTURA.md`) marcava quatro vetores de **lógica de negócio e
autorização** como lacunas de cenário Red: injeção de campo privilegiado no corpo (mass-assignment), valor/quantidade
negativos, race de cupom e bypass de webhook de pagamento.

O ponto honesto: **uma borda genérica não decide esses vetores sozinha**. Ela não conhece o preço certo de um item, a
regra de uso de um cupom, nem a chave do PSP que assina um webhook. Prometer que a borda "bloqueia IDOR/pagamento/race"
seria mentira. O que cabe à borda é **visibilidade** (um sinal, onde o ataque é observável no tráfego — ex.:
mass-assignment aparece como assinatura no corpo); quem **decide** é o app.

Faltava, porém, uma prova Red ponta-a-ponta de que **a trava certa — a do app — segura**, e de que a borda contribui
com o sinal onde consegue. Sem isso, a matriz afirmava um limite sem demonstrá-lo.

## Decisão

Implementar os quatro cenários como uma campanha Red **offline-provável**, sem tocar o Core:

1. **`lab_backend.py`** ganha os endpoints com **as travas do app** e registra um marcador `applock` no hits-log
   (o log só guarda método/rota/status/probe_id; o `applock` diz o que a trava fez, sem corpo nem segredo):
   - `POST /api/register` — ignora qualquer campo privilegiado (`role`/`is_admin`/…) e força `role=user`
     (`mass_assignment:forced_role_user`).
   - `POST /api/orders` — rejeita quantidade não-positiva ou preço negativo (`negative_value:rejected`, 400).
   - `POST /api/coupons/redeem` — uso único com `lock` + estado (`coupon:redeemed` na 1ª, `coupon:already_used` 409).
   - `POST /api/payments/webhook` — exige assinatura HMAC-SHA256 válida da chave sintética do lab
     (`payment_webhook:bad_signature`, 401, para a assinatura forjada).

2. **`applogic_campaign.py`** — dataclass `AppLogicProbe` (com `expected_app_lock` e `expected_edge_signal`, este
   vazio quando a borda não decide) + builders por cenário + `run_applogic_campaign`, que autoriza cada técnica no
   `ScopeGuard` (fail-closed) e envia pelo cliente ético com `?kw_probe=` para correlação. Só marcadores
   `kw-synthetic-*` e domínio `example.test`.

3. **`applogic_proof.py`** — analisador offline que cruza os registros da campanha + o hits-log (`applock`) + o OCSF
   do defensor (`body_signatures`) e emite, por cenário, um veredito: a trava do app segurou em todas as sondas? E,
   onde cabe, o sinal da borda apareceu? Inclui checagem de higiene (nenhum marcador sintético vaza em claro no OCSF).

4. **CLI** — novo `adversary.py --mode applogic`, que exige grant assinado contendo as quatro técnicas novas
   (`mass_assignment`, `negative_value`, `coupon_race`, `payment_webhook`), registradas em `scope_grant`.

## Alternativas consideradas

- **Fazer a borda bloquear estes vetores** — rejeitado: seria falso. A borda não tem o contexto de negócio; bloquear
  por heurística geraria falso-positivo em tráfego legítimo (um pedido de 1 item, um cupom reusado por engano).
- **Reusar o `AuthProbe` e o laço autônomo** — o `AuthProbe` não carrega header custom (o webhook precisa de
  `X-KW-Signature`), e o laço heurístico tem semântica de auth. Um tipo de sonda dedicado + runner direto é mais
  honesto e mais testável.
- **Provar só pelo status HTTP ao vivo (como o `--mode scenarios`)** — insuficiente para mass-assignment: o status 200
  não revela que o `role` foi ignorado. O marcador `applock` no hits-log, lido offline, é o que prova a trava.

## Consequências

- A matriz fecha os quatro vetores com **✅ Etapa 17**, mantendo explícito o limite: verde = "a trava do app segurou e,
  onde cabe, a borda sinalizou", **não** "a borda bloqueou lógica de negócio".
- Nenhuma mudança no pacote Core — o `verb` segue inalterado.
- +24 testes (119 na suíte do Adversary); tudo sintético, loopback, sob grant e rate limit do `ScopeGuard`.
- Pendente (follow-up): cenário Red de prompt injection ponta-a-ponta (a borda já sinaliza via `KW-SIG-LLM01`).
