# Prova: laço purple-team de runtime (Etapa 18, local)

**Resultado: PASSOU**

> O que isto prova: a partir do evento do sensor, o código real do KestrelWard classifica, alerta, assina e abre
> um caso que espera um humano. O que NÃO prova: que o Falco/Tetragon detecta o ataque (os eventos são
> sintéticos) nem o isolamento numa nuvem real (a plataforma é falsa).

| Evento | Técnica | Sinal | Resultado | OK |
|---|---|---|---|---|
| `rt-falco-shell` | T1059 | KW-RUNTIME-PROCESS-SPAWN | `pending_approval` | ✅ |
| `rt-falco-shell-noexepath` | T1059 | KW-RUNTIME-PROCESS-SPAWN | `pending_approval` | ✅ |
| `rt-falco-escape` | T1611 | KW-RUNTIME-PRIVESC | `pending_approval` | ✅ |
| `rt-falco-ptrace` | T1055.008 | KW-RUNTIME-PRIVESC | `pending_approval` | ✅ |
| `rt-falco-shadow` | T1552.001 | KW-RUNTIME-SENSITIVE-FILE | `alert_only` | ✅ |
| `rt-falco-metadata` | T1552.005 | KW-RUNTIME-EGRESS | `alert_only` | ✅ |
| `rt-falco-dropped-binary` | T1105 | KW-RUNTIME-ANOMALY | `alert_only` | ✅ |
| `rt-tetragon-shell` | T1059 | KW-RUNTIME-PROCESS-SPAWN | `pending_approval` | ✅ |
| `rt-tetragon-privesc` | T1068 | KW-RUNTIME-PRIVESC | `pending_approval` | ✅ |
| `rt-tetragon-satoken` | T1552.001 | KW-RUNTIME-SENSITIVE-FILE | `alert_only` | ✅ |
| `rt-tetragon-metadata` | T1552.005 | KW-RUNTIME-EGRESS | `alert_only` | ✅ |
| `rt-benign-k8s-api` | benign | — | `filtered` | ✅ |
| `rt-benign-exit` | benign | — | `filtered` | ✅ |

- `pending_approval`: caso aberto, esperando aprovação humana.
- `alert_only`: alerta OCSF emitido; o Responder recusa abrir caso porque a severidade do catálogo (3 ou 4) fica
  abaixo do `MinSeverity` padrão (5).
- `filtered`: evento benigno, sem alerta.

- Execuções sem aprovação humana (Responder em Enforce): 0 ✅
- Cadeia de auditoria: 11 linhas ✅
- Higiene de telemetria: ✅ sem vazamento
