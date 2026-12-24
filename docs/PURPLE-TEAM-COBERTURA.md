# Pente-fino Purple Team — matriz de cobertura e lacunas (Etapa 17, passo 1)

> Papel: arquiteto Purple Team, honesto. Este documento é o **levantamento** Red (Adversary) × Blue (motor/ML/gateway)
> contra a matriz pedida. Ele separa o que está **coberto**, **parcial**, **lacuna a implementar** e **fora do escopo
> de um layer de borda por design** (com a forma honesta de cobrir cada caso). Nenhuma promessa de "pega tudo 100%".

## Princípio honesto que atravessa tudo

O KestrelWard vive na **borda da aplicação/API**. Ele vê **requisições e respostas HTTP**; ele **não** conhece a
lógica de negócio nem o modelo de autorização do app (quem é dono de qual pedido, qual cupom é válido, qual preço é
correto). Logo:
- Vetores de **injeção/exposição** (A01–A10) são território natural dele → cobrimos por assinatura + anomalia.
- Vetores de **autorização e lógica de negócio** (IDOR real, bypass de pagamento, race de cupom, valor negativo) **não
  podem ser decididos com certeza na borda** sem contexto do app. O que a borda faz, honestamente, é **detectar o
  padrão de ataque** (velocidade, enumeração sequencial, muitos 403, campos suspeitos) e **dar o gancho** para o app
  confirmar. Prometer que a borda "bloqueia IDOR" seria mentira; o que entregamos é **sinal + gancho de integração**.

Legenda: ✅ coberto · 🟡 parcial · ❌ lacuna (vamos implementar) · ⚪ fora de escopo de borda (cobrir por integração).

---

## Categoria 1 — Exploração de Acesso e Lógica

| Vetor | Red testa? | Blue detecta/bloqueia? | Veredito |
|-------|-----------|------------------------|----------|
| Enumeração de `/admin`, rotas de recon | ✅ `signature`/recon | ✅ `a05-recon-paths`, `a05-scanner-ua` | ✅ |
| IDOR/BOLA (IDs sequenciais na URL/JSON) | ✅ `auth_campaign.api_enumeration` | ✅ **sinal BOLA dedicado** (`KW-API-BOLA`): corrida de IDs *consecutivos* com resposta negada, mais específico que a enumeração por volume; pontua o ator sem bloquear sozinho | ✅ Etapa 17 |
| Injeção de campo privilegiado (`admin`/`premium`) no cadastro | ✅ `applogic_campaign.mass_assignment` (Etapa 17) | ✅ `a04-mass-assignment` sinaliza no corpo | ✅ Etapa 17: a **borda sinaliza** (`KW-SIG-MASSASSIGN`) e o **app força `role=user`** — provado offline por `applogic_proof` |
| Valores negativos (`-1` item), preço adulterado | ✅ `applogic_campaign.negative_value` (Etapa 17) | ⚪ é lógica de negócio (a borda não sabe o preço certo) | ✅ Etapa 17: a **trava do app** rejeita (400) — provado; a borda não decide |
| Bypass de pagamento (webhook/Pix falso) | ✅ `applogic_campaign.payment_webhook` (Etapa 17) | ⚪ exige validar assinatura do PSP (lógica do app) | ✅ Etapa 17: o **app verifica o HMAC do PSP** e rejeita a assinatura forjada (401) — provado |
| Abuso de cupom em paralelo (Race Condition) | ✅ `applogic_campaign.coupon_race` (Etapa 17) | ⚪ concorrência é no app/DB; a borda não serializa | ✅ Etapa 17: o **uso único é do app** — provado (1ª redenção 200, repetições 409) |
| Força-bruta de códigos (OTP/cupom) | 🟡 brute-force de auth | ✅ rate limiting + `KW-AUTH-BRUTEFORCE` | 🟡 estender a **rotas de código/cupom** |
| Prompt Injection direto/indireto em endpoints de IA | 🟡 cenário Red pende | ✅ **guarda de entrada no analista** (`prompt_guard`) + **família de borda** `KW-SIG-LLM01` sobre o corpo (`BodyInspectionEnabled`, monitor-only), Etapa 17 | 🟡 falta cenário Red |

## Categoria 2 — Injeção, APIs e Exposição

| Vetor | Red testa? | Blue detecta/bloqueia? | Veredito |
|-------|-----------|------------------------|----------|
| SQLi / XSS / CMDi / SSTI / NoSQLi / LDAPi / XPathi | ✅ `signature_corpus` | ✅ famílias `a03-*` | ✅ |
| SSRF / OAST / XXE / deserialização / log4shell | ✅ | ✅ `a10-*`, `a05-xxe`, `a08-*`, `a06-jndi` | ✅ |
| Exposição de `.env`/dotfiles e arquivos sensíveis | ✅ | ✅ `a01-sensitive-files`, `a01-traversal` | ✅ |
| Vazamento de segredo no Git / bundle frontend | 🟡 CodeGuard (SAST) no CI | ⚪ fora de runtime (é CI/SCM) | ✅ **job gitleaks** no CI (allowlist só p/ tokens sintéticos); scan de bundle frontend fica p/ quando houver um |
| Permissões abertas em bucket/DB | ⚪ é postura de nuvem (IaC/CSPM), não borda | ✅ `KestrelWard.Posture` (opt-in, offline, read-only): bucket público (leitura/escrita), bloqueio público desligado, DB com ingresso `0.0.0.0/0` ou sem TLS — AWS/GCP/Azure | ✅ Etapa 17 (aponta e recomenda; não corrige nem bloqueia) |
| Headers de segurança / CORS mal configurado | ❌ | ✅ **inspeção de resposta** (`ResponseInspectionEnabled`): CORS curinga+credenciais e divulgação de versão viram `response_findings` (alerta) | ✅ Etapa 17 (monitor/alerta) |
| Upload malicioso | 🟡 `workload` web shell (hit pós-upload) | ✅ **inspeção de upload** (`UploadInspectionEnabled`): em `multipart/form-data`, extensão perigosa/dupla extensão/conteúdo executável-ativo pelos magic bytes/tamanho viram `upload_findings` (monitor); + `a05-webshell` no hit pós-upload | ✅ Etapa 17 (monitor) |
| CSRF | ❌ | ✅ **sinal CSRF** (`KW-AUTH-CSRF`): mutação cross-origin com cookie de sessão e `Origin`/`Referer` não confiável vira alerta (só visibilidade; nunca pontua/bloqueia a vítima) | ✅ Etapa 17 (alerta) |
| SCA (dependências desatualizadas) | n/a | ✅ **job SCA** no CI: `dotnet list --vulnerable` (.NET, diretos+transitivos) + `pip-audit` (requirements Python) como gate de merge | ✅ Etapa 17 |
| Vazamento de stack trace / segredo em erros | ❌ | ✅ **inspeção de resposta** (`ResponseInspectionEnabled`): stack-trace e formatos de segredo nos 1ºs bytes da resposta viram `response_findings` (alerta, sem logar o valor) | ✅ Etapa 17 (monitor/alerta) |

## Categoria 3 — Detecção e Bloqueio em Tempo Real

| Requisito | Estado | Veredito |
|-----------|--------|----------|
| Rate limiting / picos de requisição | ✅ `KW-L7-*` + detector de flood (Etapa 12) | ✅ |
| Adivinhação repetida de códigos/cupons | 🟡 cobre auth; não há regra específica de cupom/código | 🟡 estender rate a rotas de código |
| Payloads anômalos antes da lógica de negócio | ✅ assinaturas + anomalia ML (Etapa 5/14) na borda | ✅ |
| Logs estruturados, imutáveis, sem PII | ✅ OCSF + trilha encadeada por hash (Responder) + sanitização de PII | ✅ |
| Alimenta alertas/playbooks em tempo real | ✅ alertas alta-fidelidade + MCP + SIEM (Etapa 16) | ✅ |

## Categoria 4 — Governança, Guardrails e Conformidade

| Requisito | Estado | Veredito |
|-----------|--------|----------|
| Red Team com allowlist de alvos + kill-switch | ✅ `scope_guard` (allowlist assinada) + kill-switch | ✅ |
| Não causar indisponibilidade real em prod | ✅ regras CLAUDE.md + escopo; flood só no lab | ✅ |
| TLS ativo | ✅ `KestrelWard.Posture` checa HTTPS forçado, versão mínima >= 1.2 e HSTS em AWS/GCP/Azure/Cloudflare/nginx (opt-in) | ✅ Etapa 17 |
| Retenção/exclusão de dados funcionando | 🟡 TTL de canary; sem teste de retenção/exclusão | ❌ **prova de retenção** |
| Avisos de transparência de IA | 🟡 `EngagementLabeling` é só telemetria | 🟡 documentar + cabeçalho opcional de transparência |

---

## O que a Etapa 17 vai implementar (das lacunas ❌ priorizadas)

Ordem proposta (do maior valor/menor risco ao mais integrado):

1. **Prompt injection** — nova família de assinaturas `a?-prompt-injection.yaml` (padrões diretos e indiretos:
   "ignore previous instructions", exfiltração de system prompt, delimitadores) + cenário Red + guardrail no
   `KestrelWard.Analyst` (a IA já tem guarda de saída; adicionar guarda de **entrada** para conteúdo recuperado).
2. **Inspeção de resposta** (opt-in, fora do hot-path crítico): detectar **stack trace** e **segredos** vazando no
   corpo/headers de erro, e **CORS**/headers de segurança ausentes/perigosos. Emite alerta (não reescreve a resposta
   por padrão — honestidade sobre latência).
3. **Sinal BOLA/IDOR** ✅ *(feito, Etapa 17)* — refinamento comportamental: corrida de IDs **consecutivos** com
   resposta negada por ator/rota → sinal `KW-API-BOLA` (família `KW-API-*`, mais específico que a enumeração por
   volume). Pontua o ator, mas **não bloqueia sozinho** (a enumeração por volume continua sendo o gatilho de bloqueio).
4. **Sinal CSRF** ✅ *(feito, Etapa 17)* — mutação (POST/PUT/PATCH/DELETE) com **cookie de sessão** e `Origin`/`Referer`
   fora da origem da aplicação → `KW-AUTH-CSRF`. **Só alerta**: a requisição parte do navegador da vítima, então a
   borda nunca pontua nem bloqueia (seria punir a vítima); a defesa real é o `SameSite` e o antiforgery do app.
5. **Regras de upload** ✅ *(feito, Etapa 17)* — em `multipart/form-data`, `UploadInspector` examina cada parte de
   arquivo por extensão perigosa, dupla extensão, conteúdo executável/ativo (magic bytes dos 1ºs bytes) e tamanho →
   `upload_findings` (OCSF). **Opt-in e monitor-only** (só código, nunca o nome/conteúdo); não é antivírus.
6. **Cenários Red de lógica de negócio** ✅ *(feito, Etapa 17)* — `applogic_campaign` (mass-assignment no corpo,
   valor negativo, race de cupom, bypass de webhook) exercendo o lab (`lab_backend` com as travas do app e marcador
   `applock` no hits-log); `applogic_proof` cruza registros + hits-log + OCSF e afirma, por cenário, que **a trava do
   app segurou** e, onde cabe, **o sinal da borda disparou**. Modo CLI `adversary.py --mode applogic` (exige grant com
   as 4 técnicas). Honestidade: a borda dá o sinal, o app decide — verde ≠ "a borda bloqueou lógica de negócio".
7. **CI** ✅ *(feito, Etapa 17)* — jobs **SCA .NET** (`dotnet list --vulnerable`, diretos+transitivos), **SCA pip**
   (`pip-audit` nos requirements) e **gitleaks** (allowlist só p/ tokens sintéticos; marcadores PEM em testes/detector
   usam `gitleaks:allow`). O job `python-syntax` deixou de usar lista fixa (estava defasado: faltavam Analyst/Soc/
   ThreatIntel) e passou a varrer `tools`+`ml-pipeline` por `find` — 62 arquivos. O gate .NET em si (regex
   `NonBacktracking` que estourava no .NET 8) já havia sido reverdecido no PR #20.
8. **Checagens de postura** ✅ *(feito, Etapa 17)* — `tools/KestrelWard.Posture` (stdlib-only, sem mudança no Core):
   analisador **offline, read-only e opt-in** sobre um snapshot de configuração que o operador exporta da SUA infra
   autorizada. Regras: TLS (HTTPS forçado, versão mínima >= 1.2, HSTS), buckets (leitura/escrita pública, bloqueio
   público) e DB (ingresso `0.0.0.0/0`, TLS obrigatório), mais o opt-in da própria borda KestrelWard. Adaptadores
   multi-nuvem: **AWS, GCP, Azure, Cloudflare e nginx**; `load_many` avalia várias nuvens de uma vez. É script de
   conformidade, **não** bloqueio de borda — aponta e recomenda; não substitui um CSPM completo. ADR 025.

## Plano de validação ponta-a-ponta (a detalhar na implementação)

Uma simulação Purple Team única (`adversary.py purple --lab`) que: sobe o lab, roda cada cenário Red, e **afirma** que
cada ataque gerou o alerta/bloqueio esperado no OCSF — um teste verde = "este vetor é detectado e mitigado". Para os
vetores ⚪ (lógica de negócio), o verde prova que **a trava do app** segurou e **o sinal da borda** disparou, deixando
explícito o limite.
