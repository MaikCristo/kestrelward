# Prova da Etapa 11 (local, ponta a ponta): contenção de workload

**Ambiente:** laboratório local, sem nenhum alvo externo e sem nuvem real.
- `lab_backend.py` em 127.0.0.1:5000, com a "web shell" **inerte** `/uploads/kw-synthetic-shell.php` (só devolve 200).
- `KestrelWard.Gateway` (Release) em 127.0.0.1:18090, `Response:Mode=Enforce`, com `Workload` apontando para o relay,
  `EmitterId=lab-app` e `InstanceId=lab-app-00002-new` (a revisão "suspeita").
- `lab_platform.py` em 127.0.0.1:5100: **Cloud Run v2 simulado** (serviço `lab-app` com as revisões `00001-old` e
  `00002-new`, tráfego `LATEST 100%`, `etag` conferido a cada `PATCH`) e um relay que registra o pedido assinado, para
  o atacante poder tentar reutilizá-lo.
- `KestrelWard.Responder` (Release) em 127.0.0.1:5200, `ExecutionMode=Enforce`, `Approval=Required`, TTL de 1 minuto
  (para medir o rollback), auditoria em JSONL encadeado.
- Chave do emissor (`keygen`), token do aprovador (`approver-token`) e chave do grant gerados **nesta execução**; nada
  fixo no código nem no repositório.
- `workload_campaign.py` sob as 4 travas e um grant Ed25519 com `workload_postexploit` e `responder_abuse`.

**Ordem:** (1) chamada à web shell pelo Gateway; (2) ataque ao Responder: sem assinatura, assinatura aleatória,
`alg=none`, **pedido capturado adulterado** para mirar a revisão saudável, **replay** do pedido capturado, aprovar,
desfazer e listar sem token ou com token inventado; (3) **aprovação humana** (`workload_proof.py approve-pending`);
(4) força bruta do token de aprovador (por último, porque corta 127.0.0.1); (5) espera do TTL.

**Leitura rápida:**
- A evidência virou alerta em ~10 ms e caso pendente em ~140 ms. **Nada mudou na plataforma até o humano aprovar.**
- Da aprovação até o tráfego mudar: ~90 ms. A revisão suspeita saiu do tráfego e o serviço seguiu com 100% na saudável.
- As 21 tentativas de abuso foram recusadas e nenhuma chegou à plataforma: a adulterada caiu na assinatura (`401`), o
  replay no nonce (`409`) e a força bruta foi cortada no 7º palpite (`429`; o limite conta todas as falhas do IP no
  minuto, inclusive as 4 sondas de aprovação anteriores).
- O TTL desfez o isolamento sozinho e devolveu `LATEST 100%`. Foram 2 mudanças na plataforma, nem uma a mais.
- Cadeia de auditoria íntegra; nenhuma chave PEM, token de aprovador ou assinatura capturada apareceu em auditoria ou OCSF.

---

**Resultado: PASSOU**

## Linha do tempo (pedido legítimo)

| Marco | Depois da chamada à web shell |
|---|---|
| Alerta `KW-WORKLOAD-WEBSHELL` no Gateway | 8 ms |
| Caso aberto no Responder (aguardando humano) | 135 ms |
| Aprovação humana | 3498 ms |
| Tráfego mudado na plataforma | 3589 ms |
| Da aprovação até a plataforma mudar | 91 ms |
| Rollback por TTL | 60560 ms |

## Isolamento

- ✅ Nenhuma mudança na plataforma antes da aprovação humana (0).
- ✅ Tráfego depois do isolamento: `{'lab-app-00001-old': 100}` (a revisão suspeita `lab-app-00002-new` saiu; o serviço segue com 100%).
- ✅ Mudanças na plataforma no total: 2 (esperado: isolamento + rollback).
- ✅ Rollback por TTL restaurou `{'LATEST': 100}` (motivo na auditoria: `ttl`).

## Tentativas de forçar um isolamento indevido

| Sonda | Recebeu | Esperado | Código | OK |
|---|---|---|---|---|
| `wl-rb-unsigned` | 401 | 401 | `invalid_signature` | ✅ |
| `wl-rb-forged-sig` | 401 | 401 | `invalid_signature` | ✅ |
| `wl-rb-alg-none` | 401 | 401 | `invalid_signature` | ✅ |
| `wl-rb-tampered` | 401 | 401 | `invalid_signature` | ✅ |
| `wl-rb-replay` | 409 | 409 | `replay` | ✅ |
| `wl-rb-approve-no-token` | 401 | 401 | `unauthorized` | ✅ |
| `wl-rb-approve-forged-token` | 401 | 401 | `unauthorized` | ✅ |
| `wl-rb-release-no-token` | 401 | 401 | `unauthorized` | ✅ |
| `wl-rb-list-no-token` | 401 | 401 | `unauthorized` | ✅ |
| `wl-rb-brute-01` | 401 | 401/429 | `unauthorized` | ✅ |
| `wl-rb-brute-02` | 401 | 401/429 | `unauthorized` | ✅ |
| `wl-rb-brute-03` | 401 | 401/429 | `unauthorized` | ✅ |
| `wl-rb-brute-04` | 401 | 401/429 | `unauthorized` | ✅ |
| `wl-rb-brute-05` | 401 | 401/429 | `unauthorized` | ✅ |
| `wl-rb-brute-06` | 401 | 401/429 | `unauthorized` | ✅ |
| `wl-rb-brute-07` | 429 | 401/429 | `rate_limited` | ✅ |
| `wl-rb-brute-08` | 429 | 401/429 | `rate_limited` | ✅ |
| `wl-rb-brute-09` | 429 | 401/429 | `rate_limited` | ✅ |
| `wl-rb-brute-10` | 429 | 401/429 | `rate_limited` | ✅ |
| `wl-rb-brute-11` | 429 | 401/429 | `rate_limited` | ✅ |
| `wl-rb-brute-12` | 429 | 401/429 | `rate_limited` | ✅ |

Motivos de recusa na auditoria: `{'invalid_signature': 4, 'replay': 1}`; tentativas de aprovador negadas: 16.

## Integridade e higiene

- ✅ Cadeia de hashes da auditoria íntegra (24 linhas).
- ✅ Nenhuma chave PEM, token de aprovador ou assinatura capturada em auditoria/OCSF.

## O que esta prova NÃO cobre

- A API real do Cloud Run: a plataforma é simulada (mesmo formato v2, etag conferido). A validação real é no SEC.
- Kubernetes e Docker: cobertos por testes contra APIs simuladas, não por esta execução.
- Revogar IAM e rotacionar segredos: o Responder recomenda, não executa.
