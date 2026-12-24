# ADR 021 — Sinais de borda para BOLA/IDOR sequencial e CSRF

- Status: aceito
- Data: 2026-12-23
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

O pente-fino Purple Team deixou duas lacunas na categoria "Controle de acesso quebrado":

- **IDOR/BOLA (linha 27)**: o detector já tinha enumeração por volume (`KW-API-ENUM`: muitos IDs distintos com alta
  taxa de resposta negada) e varredura (`KW-API-SCRAPE`). Faltava o indicador **mais específico** de BOLA — a corrida
  de IDs *consecutivos* (`1001,1002,1003…`), que é a assinatura de uma sondagem deliberada e não de acesso legítimo.
- **CSRF (linha 46)**: nada observava mutações cross-origin com cookie de sessão.

Os dois são "sinais", não bloqueios autônomos, e alimentam o mesmo pipeline do `AuthAbuseDetector` (Etapa 10) e do
motor de resposta graduada (Etapa 9).

## Decisão

1. **`KW-API-BOLA` (refinamento do `EnumerationState`)**: em cada ID negado novo, mede o comprimento da corrida de IDs
   **consecutivos, negados e dentro da janela** que passa por ele (`DeniedRunAround`). Ao cruzar `BolaSequentialRun`
   (padrão 6), emite o sinal uma vez por janela. `MayBlock=false`: **pontua o ator, mas não bloqueia a requisição
   sozinho** — a enumeração por volume (`KW-API-ENUM`, que já bloqueia) continua sendo o gatilho de bloqueio, e o BOLA
   entra como marcador de alta precisão para o SOC e para a correlação de kill-chain. Paginar os próprios recursos
   devolve `200`, não entra na corrida (sem falso positivo).

2. **`KW-AUTH-CSRF` (`CsrfEdgeInspector`, estático e stateless)**: uma mutação (`POST`/`PUT`/`PATCH`/`DELETE`) que
   carrega **cookie de sessão** e cuja origem declarada (`Origin`, ou `Referer` na falta dele) tem host **diferente**
   do host da aplicação (e não está em `CsrfTrustedOrigins`) é marcada. **`AlertOnly=true`**: a requisição parte do
   navegador da **vítima**, então pontuar ou bloquear a origem seria punir quem foi atacado. O sinal entra num canal
   novo da observação (`PreAlertSignals`), **fora** da lista de pontuação (`PreSignals`), e é publicado como alerta
   autônomo — exatamente como os sinais de flood distribuído e de conta-alvo já faziam.

3. **Comparação por host** (ignora esquema e porta): evita o falso positivo atrás de um proxy que termina TLS (onde o
   `Origin` diz `https` e a borda vê `http`), ainda pegando o caso real de CSRF, em que o atacante está num domínio
   totalmente diferente.

4. **Exigir cookie** antes de marcar CSRF: uma API que só aceita `Authorization: Bearer` não é alvo de CSRF (o site do
   atacante não forja esse cabeçalho). Ignorar requisições sem cookie elimina o ruído em APIs puras.

5. **API puramente aditiva** (novos campos de opções com default seguro, novo canal `PreAlertSignals`, sinais novos no
   catálogo) → o `verb` e qualquer consumidor existente seguem inalterados.

## Honestidade / limites

- **CSRF é visibilidade, não defesa.** A defesa real é o cookie `SameSite` e o token antiforgery do app. A borda não
  pode, sozinha e sem falso positivo, distinguir uma mutação cross-origin maliciosa de uma legítima aprovada por CORS;
  por isso só alerta. Clientes legítimos que omitem `Origin` e `Referer` não são marcados por padrão
  (`CsrfFlagMissingOriginReferer=false`).
- **BOLA sequencial é heurística de borda.** A borda vê o padrão de acesso e o status, não a regra de autorização do
  objeto. Um `200` para um objeto de outro usuário (BOLA *bem-sucedido*) é visto pela varredura (`KW-API-SCRAPE`), não
  por este sinal, que mira a fase de *sondagem* (respostas negadas). O veredito final é do app.
- **Estado por processo.** Como o resto do detector, a corrida é contada por réplica; com várias réplicas, um atacante
  espalhado precisa de mais tentativas para cruzar o limiar.

## Alternativas consideradas

- **Criar `KW-AUTH-BOLA`** (como o plano original dizia): descartado por coerência — o sinal é sobre objeto de API, e a
  família `KW-API-*` já existe (`ENUM`/`SCRAPE`). Ficou `KW-API-BOLA`.
- **Fazer o BOLA bloquear sozinho (`MayBlock=true`)**: descartado para não mudar o comportamento de bloqueio do `verb`
  e por honestidade — a corrida sequencial dispara antes do limiar de volume; mantê-lo como pontuação preserva a
  enumeração por volume como gatilho de bloqueio e evita surpresa.
- **Pontuar/bloquear o CSRF**: rejeitado — penalizaria a vítima.
- **Comparar origem completa (esquema+host+porta)**: rejeitado por gerar falso positivo atrás de proxy TLS.

## Consequências

- `+2` sinais no catálogo (`KW-API-BOLA`, `KW-AUTH-CSRF`); `+4` opções em `AuthAbuseOptions`; `+1` canal
  (`PreAlertSignals`) na observação; `+16` testes (343 no total), validados sob o runtime **.NET 8 real**.
- O SOC passa a ver IDOR/BOLA *sequencial* e CSRF como achados nomeados, correlacionáveis na kill-chain.
