# Runbook — Provas das Etapas 8–16 no SEC (GCP / Cloud Run)

**Objetivo.** Reexecutar, **contra o ambiente SEC deployado** (não o laboratório local), as provas ponta a ponta das
Etapas 8 a 16, correlacionando o ataque controlado com a telemetria OCSF real do SEC. Cada prova já foi validada
localmente (`docs/provas/etapaN-*-local.md`); aqui é a versão "no SEC".

> **Quem executa.** Estas provas são **ação do operador**: rodam contra o SEC deployado na GCP e, em alguns casos,
> tocam recursos vivos (Cloud Armor, feeds públicos, provedores de LLM, SIEM). O deploy do SEC é pré-condição — ver
> `verb/docs/runbooks/kestrelward-sec-gcp-deploy.md`. Este runbook dá os comandos prontos; **nada aqui roda sozinho**.

---

## 0. Travas de segurança (LEIA ANTES — valem para TODAS as provas)

- **Alvo só o SEC autorizado.** O `KestrelWard.Adversary` só pode apontar para a **URL do SEC**, que precisa estar em
  `.authorized-targets.json`. **NUNCA** produção (`verb-gerencia`), domínios públicos ou terceiros. É proibido adicionar
  IP público/host externo ao allowlist sem autorização escrita.
- **As 4 travas do ScopeGuard permanecem**: allowlist + checagem de DNS, teto de taxa, `KILL_SWITCH`, e escopo assinado
  **Ed25519** (modo `agent`/`applogic` exige grant válido, fail-closed). Não contornar nenhuma.
- **Sem dados reais.** Só contas/senhas **sintéticas** (`kw-synthetic-*@example.test`), tokens isca em claro apenas
  `kw_canary_*`, IP isca só de faixas de documentação **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
  **Nunca** logar/commitar/exportar PII, JWT de usuário real, CPF, e-mail real ou chave de API.
- **Rótulo de engajamento.** Rotule o exercício (HMAC) para a telemetria nascer como teste autorizado
  (`is_authorized_test=true`). Chave **só** por variável de ambiente (nunca em argumento/commit).
- **Kill switch.** Para abortar tudo: crie o arquivo `KILL_SWITCH` na raiz do repo ou em `tools/KestrelWard.Adversary/`.

---

## 1. Pré-condições (uma vez)

1. **SEC deployado e no ar** (runbook de deploy do verb). Anote a URL pública: `export SEC=https://<URL-SECTEST>`.
2. **KestrelWard ligado no SEC** com telemetria em stdout (já é o padrão do `cloudbuild-security.yaml`:
   `KestrelWard__Enabled=true`, `EnvironmentName=SEC`, `EmitToStdout=true`, `LogAllRequests=true`).
3. **Python 3.12** e as libs já usadas nas etapas (`pytest`, `pyyaml`; para a Etapa 14, o venv ML com numpy/sklearn/skl2onnx).
4. **Allowlist** do atacante contém só o host do SEC:
   ```bash
   # .authorized-targets.json deve conter o host do SEC (NUNCA prod)
   cat .authorized-targets.json
   ```
5. **Chave de engajamento** (mesma dos dois lados). No SEC, opcional mas recomendado (ver seção "Opcional" do runbook de
   deploy: criar o segredo `verb-kestrelward-engagement-key` e ligar no `--set-secrets`). No atacante:
   ```bash
   export KESTRELWARD_ENGAGEMENT_KEY="<a-mesma-chave-do-SEC>"
   export KW_ENGAGEMENT_ID="prova-sec-$(date +%Y%m%d)"
   ```

### 1.1 Emitir o escopo assinado (grant Ed25519) — para os modos `agent`/`applogic`

```bash
cd tools/KestrelWard.Adversary
# 1) par de chaves do emissor (semente privada SÓ via env; não commitar)
export KESTRELWARD_SCOPE_SIGNING_SEED="$(python scope_grant.py keygen | sed -n 's/^seed=//p')"   # ver --help do seu build
python scope_grant.py keygen   # imprime a chave pública -> exporte:
export KESTRELWARD_SCOPE_PUBLIC_KEY="<pubkey-hex>"

# 2) emitir o grant com o host do SEC e SÓ as técnicas da prova (lista completa: python scope_grant.py issue --help)
python scope_grant.py issue \
  --subject "red-team-maik" \
  --target "<HOST-DO-SEC>" \
  --technique health_probe --technique canary_discovery \
  --ttl 3600 --max-requests 200 --out grant-sec.json
python scope_grant.py inspect --grant grant-sec.json   # confira alvo/técnicas/validade
```

> Acrescente `--technique <nome>` por prova. **Técnicas conhecidas** (de `scope_grant.py`): `health_probe`,
> `canary_discovery`, `canary_reuse`, `anomaly_probe`, `signature_probe`, `response_campaign`, `xff_spoof`,
> `auth_bruteforce`, `jwt_forgery`, `api_enumeration`, `workload_postexploit`, `responder_abuse`, `l7_flood`,
> `mass_assignment`, `negative_value`, `coupon_race`, `payment_webhook`.

### 1.2 Exportar a telemetria OCSF do SEC (para as provas `*_proof.py` correlacionarem)

Como `EmitToStdout=true`, os eventos vão ao Cloud Logging do serviço SEC. Exporte para um JSONL local **antes** de rodar
cada `*_proof.py`:

```bash
# utilitário já existente no verb (ajuste projeto/serviço SEC)
./deploy/gcp/export-kestrelward-logs.ps1   # -> salva p/ um .jsonl
# ou, direto:
gcloud logging read 'resource.labels.service_name="verb-gerencia-sectest" AND jsonPayload.class_uid!=""' \
  --project="<SEU-PROJETO-SECTEST>" --format=json > sec-ocsf.jsonl
export OCSF=sec-ocsf.jsonl
```

---

## 2. Matriz das provas (8–16)

| Etapa | Prova / técnica | Precisa de recurso vivo além do SEC? |
|---|---|---|
| 8 Assinaturas | `signature_probe` + `signature_proof.py` | não |
| 9 Resposta graduada | `response_campaign` (+`xff_spoof`) + `response_proof.py` | não |
| 10 Abuso auth/API | `auth_bruteforce`/`jwt_forgery`/`api_enumeration` + `auth_proof.py` | não |
| 11 Contenção de workload | `workload_postexploit` + `workload_proof.py` | **sim**: Responder no Cloud Run + aprovador humano |
| 12 Flood L7 | `l7_flood` + `flood_proof.py` | **sim**: Cloud Armor (comparar a regra sugerida) |
| 13 Threat-intel | `intel_job.py run --live` + `intel_promote.py` | **sim**: rede pública (feeds); GreyNoise exige key |
| 14 MLOps | `retrain_job.py` sobre OCSF real + `promote_model.py` | **sim**: OCSF real do SEC; venv ML |
| 15 RAG analyst | `analyst.py ask` com provedor | **sim** (se pago/Ollama): chave por env / Ollama local |
| 16 SOC | `soc.py export --push` + `dashboard` | **sim**: endpoint SIEM real (credencial por env) |

---

## 3. Provas, uma a uma

Em todos os modos `agent`, use `--max-steps >= 60` quando a técnica varre um corpus (ex.: `signature_probe`).

### Etapa 8 — catálogo de assinaturas (detecção)
```bash
# grant: health_probe, canary_discovery, signature_probe
python adversary.py --mode agent --target "$SEC" --grant grant-sec.json --max-steps 60
# exportar OCSF do SEC (seção 1.2), depois:
python signature_proof.py --ocsf "$OCSF" --min-detection-rate 0.9 --json-out prova8-sec.json
```
**Verifica:** requisições com payloads do corpus geram `detection.signatures[]` (ex.: `KW-SIG-SQLI`, MITRE T1190).
**Limite honesto:** é detecção na borda — as assinaturas **não bloqueiam** sozinhas (isso é a Etapa 9).

### Etapa 9 — resposta graduada (bloqueio/contenção)
```bash
# grant: response_campaign, xff_spoof. SEC precisa de Response em Enforce para bloquear de fato.
python adversary.py --mode agent --target "$SEC" --grant grant-sec.json --decoy-ip 203.0.113.7 --max-steps 40
python response_proof.py --ocsf "$OCSF" --json-out prova9-sec.json
```
**Verifica:** campanha multi-família do mesmo ator sobe o `actor_score` até `BlockRequest`/`ContainActor`; o `xff_spoof`
com IP RFC 5737 **não** atribui o ataque à vítima nem a contém (anti-weaponização). Bloco OCSF `response`.

### Etapa 10 — abuso de autenticação/API
```bash
# grant: auth_bruteforce, jwt_forgery, api_enumeration. Só contas/senhas SINTÉTICAS.
python adversary.py --mode agent --target "$SEC" --grant grant-sec.json \
  --login-path /api/auth/login --auth-api-path /api/me --objects-path '/api/orders/{id}' --max-steps 40
python auth_proof.py --ocsf "$OCSF" --json-out prova10-sec.json
```
**Verifica:** `auth_abuse` no OCSF (bruteforce/stuffing/JWT forjado/enumeração), `account_ref` = HMAC (senha nunca lida).
**Limite honesto:** o JWT forjado é inferido pela resposta 401 do backend; a borda não valida a assinatura do app.

### Etapa 11 — contenção de workload *(precisa do Responder no Cloud Run)*
Pré-requisito: `Dockerfile.responder` **buildado e deployado** com adaptador Cloud Run, chave ES256 e token de aprovador;
`KestrelWard:Workload:ResponderUrl` apontando para ele. Mantenha **DryRun + aprovação humana** (padrão).
```bash
# grant: workload_postexploit (+ responder_abuse para provar que a forja é recusada)
python adversary.py --mode agent --target "$SEC" --grant grant-sec.json --max-steps 30
python workload_proof.py --ocsf "$OCSF" --json-out prova11-sec.json
```
**Verifica:** evidência de web shell (`KW-WORKLOAD-WEBSHELL`) → pedido de contenção **assinado** ao Responder, aplicado só
após aprovação; o `responder_abuse` (forja/replay) é **recusado**. **Nunca** a última réplica saudável; teto 1/h.
**Atenção:** isolar um serviço do SEC é disruptivo **de propósito** — rode num serviço descartável do SEC, não em algo compartilhado.

### Etapa 12 — flood L7 *(comparar com Cloud Armor)*
```bash
# grant: l7_flood. Tetos RÍGIDOS no código (<=150 RPS, <=15s, <=2000 req) + alvo obrigatoriamente do allowlist.
python adversary.py --mode agent --target "$SEC" --grant grant-sec.json --max-steps 30
python flood_proof.py --ocsf "$OCSF" --json-out prova12-sec.json
```
**Verifica:** `l7_flood` no OCSF (burst/sustained/route-hammer atribuíveis; distribuído/surto global só alerta); o ator é
contido após o cooldown. **NÃO é anti-DDoS** — compare a regra sugerida (`recommend_rate_limit_rule`, saída multi-nuvem:
cloudarmor/aws-waf/azure-frontdoor/cloudflare/nginx) com a política do Cloud Armor do SEC e ajuste na borda da nuvem.

### Etapa 13 — threat-intel *(toca a rede pública)*
```bash
cd tools/KestrelWard.ThreatIntel
# GreyNoise só com chave: export KW_GREYNOISE_API_KEY=... (sem key, o feed é pulado)
python intel_job.py run --live --feeds cisa-kev nvd mitre-attack urlhaus \
  --store intel/intel-sec.jsonl --proposals intel/proposals --json-out prova13-sec.json
# propostas nascem INERTES (status: proposed); o Core recusa carregá-las. Promoção = passo humano Ed25519:
python intel_promote.py approve --proposal intel/proposals/<arquivo>.yaml --out approval.json   # com a semente do aprovador
python intel_promote.py promote --proposal intel/proposals/<arquivo>.yaml --approval approval.json --approver-pubkey <hex>
```
**Verifica:** feeds reais normalizados em `IntelRecord`; propostas de assinatura/reputação **inertes** até a aprovação
humana assinada; o Core **recusa** família com `status != approved`. **Limite:** só propõe quando há frase literal.

### Etapa 14 — MLOps (retreino) *(precisa do OCSF real do SEC)*
```bash
# venv ML (numpy/sklearn/skl2onnx). Treina em janela deslizante do OCSF real; NUNCA promove sozinho.
python ml-pipeline/retrain_job.py --input "$OCSF" --window-days 14 --json-out prova14-sec.json
# HOLD se < 50 amostras reais. Promoção de modelo = passo humano Ed25519:
python ml-pipeline/promote_model.py keygen         # chave do aprovador de modelo
python ml-pipeline/promote_model.py approve --version <vN> ...   # ver --help do seu build
python ml-pipeline/promote_model.py promote --version <vN> --approver-pubkey <hex>
```
**Verifica:** versiona o modelo com fingerprint + métricas + deriva (PSI por feature); recomenda promote/hold/hold-review,
**nunca** promove; a troca do `.onnx` de produção exige aprovação humana assinada. **Limite:** HOLD sem dados reais
suficientes (não treina com sintético, salvo `--allow-synthetic` só em lab).

### Etapa 15 — RAG analyst *(provedor local grátis ou pago por env)*
```bash
cd tools/KestrelWard.Analyst
python analyst.py providers   # mostra quais são locais (stub/ollama) e quais externos
# local/offline (sem rede): --provider stub   | local: --provider ollama (Ollama no host)
# pago (chave SÓ por env: ANTHROPIC_API_KEY / DEEPSEEK_API_KEY / GEMINI_API_KEY):
python analyst.py ask "Resuma os incidentes do exercício e proponha regras" --provider anthropic --pii-policy block
```
**Verifica:** o analista **PROPÕE, nunca executa** (guardrail de saída reescreve "bloqueei/contive"→proposta); a guarda de
PII **bloqueia** CPF/email/JWT/chave antes de chamar provedor externo (provider local vê o cru, on-prem). **Limite:**
retrieval é BM25 leve (casa termos/identificadores, não semântica cross-idioma).

### Etapa 16 — SOC (correlação, dashboard, export SIEM) *(push exige SIEM real)*
```bash
cd tools/KestrelWard.Soc
python soc.py dashboard --input "$OCSF" --out prova16-sec.html   # HTML estático offline
python soc.py export --siem splunk --input "$OCSF" --out prova16-splunk.ndjson        # só formata
# push OPT-IN (credenciais SÓ do ambiente): splunk SPLUNK_HEC_URL/TOKEN | elastic ELASTIC_URL/API_KEY |
#   loki LOKI_URL(+TENANT) | chronicle CHRONICLE_URL/API_KEY
python soc.py export --siem loki --input "$OCSF" --push
```
**Verifica:** kill-chains reconstruídas (recon→attempt→canary→reuse→containment) viram `KW-CORR-KILLCHAIN`; o dashboard
é um retrato estático seguro (tudo escapado); o export formata sempre e só faz `push` com a credencial presente no
ambiente. **Limite:** correlação por IP fragmenta sob NAT/proxy rotativo.

---

## 4. Higiene pós-prova

- Apague os JSONL/relatórios locais do exercício que contenham qualquer dado do SEC quando não forem mais necessários.
- Confirme que nenhum artefato exportado carrega PII ou segredo real (só marcadores sintéticos). **Não** commitar
  `*-sec.json`/`sec-ocsf.jsonl` (o `.gitignore` cobre `*.jsonl`/datasets; confirme antes de `git add`).
- Em Etapa 11, **libere** qualquer contenção de teste no Responder (comando `Release`/TTL) e confirme o serviço de volta.
- Registre o resultado de cada prova (verde/vermelho + número) para o dossiê; o doc privado por etapa fica em
  `C:\kestrelward-aprendizado\`.

> Dúvidas de comando exato de cada ferramenta: rode `--help` (as CLIs evoluíram por etapa). Este runbook fixa a **ordem,
> as travas e o que cada prova verifica**; os flags canônicos estão no `--help` do seu build.
