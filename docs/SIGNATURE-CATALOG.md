# Catálogo de Assinaturas — KestrelWard (Etapa 8)

O `KestrelWard.Core` traz um catálogo de **3.222 assinaturas de ataque** (2.663 ativas por padrão, em
paranoia 1), em YAML, mapeadas a **OWASP Top 10 (2021)**, **CWE** e **MITRE ATT&CK**. Ele substitui as
5 regex fixas da Etapa 5. O catálogo em si só **detecta**: enriquece o evento OCSF. Desde a 0.10.0 (Etapa 9), quem
decide bloquear ou conter a partir dessas detecções é o **motor de resposta graduada**; ver
[`ACTIVE-RESPONSE.md`](ACTIVE-RESPONSE.md).

> **O que ele NÃO é:** não é o OWASP CRS completo, não é WAF e não é anti-DDoS. É um catálogo curado e
> explicável de indicadores, que roda na borda app/API com custo baixo e em que cada regra prova que dispara.

## Cobertura

Para gerar a tabela atualizada, rode `python tools/KestrelWard.Cli/cli.py signatures` (ou `--format json`).

| Família | Categoria | OWASP | CWE | Regras | PL1 |
|---|---|---|---|---:|---:|
| `KW-SIG-CMDI` | Command Injection (Unix + Windows + reverse shells) | A03 | CWE-78 | 419 | 370 |
| `KW-SIG-FILE` | Acesso a arquivos sensíveis (alvos de LFI/Traversal, segredos) | A01 | CWE-538 | 406 | 350 |
| `KW-SIG-XSS` | Cross-Site Scripting (tags, ~170 handlers, sinks DOM, ofuscação) | A03 | CWE-79 | 402 | 361 |
| `KW-SIG-SQLI` | SQL Injection (MySQL/MSSQL/Postgres/Oracle/SQLite, blind/time/error/stacked) | A03 | CWE-89 | 280 | 216 |
| `KW-SIG-RECON` | Sondagem por wordlist (caminhos de painéis/ferramentas) | A05 | CWE-200 | 256 | 138 |
| `KW-SIG-SSTI` | Server-Side Template Injection (Jinja, Twig, Freemarker, Velocity, ERB…) | A03 | CWE-1336 | 148 | 131 |
| `KW-SIG-CODEI` | Injeção de código no servidor (PHP/ASP/Node/Ruby/Python) | A03 | CWE-94 | 146 | 129 |
| `KW-SIG-SCANNER` | Ferramentas de ataque/varredura (User-Agent) + Shellshock | A05 | CWE-200 | 120 | 96 |
| `KW-SIG-DESER` | Desserialização insegura (Java, .NET, PHP, Python, Ruby, Node) | A08 | CWE-502 | 117 | 107 |
| `KW-SIG-CVE` | Endpoints de vulnerabilidades conhecidas e exploradas (com `references`) | A06 | CWE-1395 | 107 | 99 |
| `KW-SIG-SSRF` | SSRF (metadados de nuvem, loopback, esquemas exóticos, IP ofuscado) | A10 | CWE-918 | 96 | 84 |
| `KW-SIG-NOSQLI` | NoSQL Injection (MongoDB, CouchDB, Redis) | A03 | CWE-943 | 92 | 84 |
| `KW-SIG-WEBSHELL` | Acesso a web shells/backdoors | A05 | CWE-506 | 69 | 62 |
| `KW-SIG-ELI` | Expression Language (OGNL, SpEL, EL, Spring4Shell) | A03 | CWE-917 | 66 | 62 |
| `KW-SIG-JNDI` | Log4Shell / lookups JNDI (inclusive ofuscados) | A06 | CWE-917 | 61 | 60 |
| `KW-SIG-REDIRECT` | Open Redirect | A01 | CWE-601 | 57 | 10 |
| `KW-SIG-TRAVERSAL` | Path Traversal (bruto, codificado, duplo, overlong, `..;/`) | A01 | CWE-22 | 51 | 49 |
| `KW-SIG-LFI` | Inclusão de arquivo local/remoto (wrappers PHP, RFI) | A03 | CWE-98 | 48 | 46 |
| `KW-SIG-OAST` | Domínios de interação out-of-band (Burp Collaborator, interactsh…) | A10 | CWE-918 | 45 | 34 |
| `KW-SIG-XXE` | XML External Entity / XSLT | A05 | CWE-611 | 43 | 38 |
| `KW-SIG-CRLF` | CRLF / Header Injection / Response Splitting | A03 | CWE-113 | 37 | 29 |
| `KW-SIG-EVASION` | Abuso de codificação (null byte, overlong, %u, dupla/tripla) | A03 | CWE-172 | 37 | 33 |
| `KW-SIG-MASSASSIGN` | Parâmetros de elevação de privilégio | A04 | CWE-915 | 25 | 0 |
| `KW-SIG-XPATHI` | XPath Injection | A03 | CWE-643 | 22 | 22 |
| `KW-SIG-LDAPI` | LDAP Injection | A03 | CWE-90 | 20 | 20 |
| `KW-SIG-PROTO` | Prototype Pollution | A08 | CWE-1321 | 15 | 15 |
| `KW-SIG-GRAPHQL` | Introspecção GraphQL | A05 | CWE-200 | 11 | 0 |

**Lacunas assumidas:** A02 (falhas criptográficas), A07 (falhas de autenticação) e A09 (falhas de
log/monitoração) **não** se detectam por assinatura de URL. Bloqueio por assinatura de alta fidelidade entra na Etapa 9, abuso de autenticação/API na Etapa 10 e inspeção de corpo na Etapa 17 (paridade com o CRS).
O catálogo também não inspeciona o **corpo** da requisição. Ele olha a URL, a query e o User-Agent: ler o
corpo no hot-path exige bufferização, e isso é uma decisão separada (ver ADR 010).

## Como o motor casa (e por que é rápido e seguro)

1. **Normalização anti-evasão** (equivalente às *transformations* do ModSecurity). Cada entrada vira até
   3 variantes: bruta em minúsculas; URL-decodificada em até 2 passadas + entidades HTML decodificadas;
   e canônica (`+`→espaço, comentários SQL `/* */` removidos, `/*!50000` do MySQL preservado, espaços colapsados).
2. **Frases** (`phrase`) são casadas por **Aho-Corasick**: uma passada linear por variante, que **não depende**
   do número de frases do catálogo.
3. **Regex** (`regex`) são compiladas com `RegexOptions.NonBacktracking`, o que dá **tempo linear garantido**
   (ReDoS impossível por construção), mais um timeout de 50 ms como defesa extra. Uma regex com
   `prefilter` só roda se o literal aparecer na entrada, como no Hyperscan/CRS.
4. A entrada é truncada em 8 KiB (URL) e 1 KiB (User-Agent).

> **Regra de ouro ao escrever regex (NonBacktracking):** evite quantificadores **limitados grandes** sobre classes
> amplas (ex.: `[^>]{0,200}`, `[^&\s]{1,200}`). Sob `NonBacktracking` cada repetição limitada vira estados no
> autômato, e o .NET **recusa** a regex quando o autômato passa de ~1000 nós (`NotSupportedException` na carga —
> fail-fast). Prefira `*`/`+` (ilimitado = um laço, barato; e o tempo segue linear, sem ReDoS). O limite de nós pode
> variar entre versões do runtime .NET, então deixe folga — a CI valida sob o runtime-alvo (.NET 8).

Medido nos testes (máquina de desenvolvimento): cerca de **34 µs por requisição benigna** com o catálogo
inteiro carregado, e no máximo **~4 ms** no pior caso patológico (8 KB desenhados contra backtracking).

## Paranoia (PL) e falso-positivo

| PL | Uso | Ruído medido no corpus benigno (247 req.) |
|---|---|---|
| **1** (padrão) | Produção. Indicadores de quase-zero falso-positivo. | **0** |
| 2 | Ambientes com tolerância a triagem (SEC, homologação). | 15 |
| 3–4 | Caça (threat hunting) e baseline. Inclui clientes HTTP genéricos, `/swagger`, `__typename`… | 23 |

Garantias testadas a cada build:

- `tests/KestrelWard.Core.Tests/Fixtures/benign-requests.txt`: **nenhuma** requisição benigna pode disparar
  em PL1. O corpus inclui rotas Blazor, OAuth/OIDC, OData, filtros com aspas, nomes com apóstrofo
  (`O'Brien`, `D'Ávila`), acentos, emoji e user-agents reais. **Todo falso-positivo encontrado em campo
  entra neste arquivo antes de a regra ser ajustada.**
- **Auto-teste:** o `sample` de cada uma das 3.196 regras (ou a própria frase) precisa disparar
  *exatamente aquela regra*. Não existe regra morta.
- Varredura manual feita na Etapa 8: 6.424 linhas de texto real de UI e mensagens do ERP verb-gerencia, mais
  as 57 rotas dele, passaram em PL1. Só dispararam trechos que de fato eram HTML/JS
  (`<option`, `javascript:void(0)`), nunca texto de usuário.

Para ajustar sem editar o catálogo, use `appsettings.json`:

```json
"KestrelWard": {
  "SignatureParanoiaLevel": 1,
  "DisabledSignatureRules": [ "KW-SIG-RECON", "KW-SIG-FILE-0187" ],
  "SignatureCatalogPaths": [ "rules/signatures/minha-empresa.yaml" ]
}
```

Desligar uma **família** inteira (por exemplo `KW-SIG-RECON`) é o caminho quando o Gateway protege uma
aplicação que de fato serve aqueles caminhos (por exemplo, um WordPress).

## Formato do YAML (para regras próprias)

```yaml
catalog_version: 1
family: KW-SIG-ACME            # KW-SIG-<FAMÍLIA>; ids das regras = <family>-NNNN
category: 'Regra interna ACME'
owasp: 'A04:2021'
cwe: CWE-20
mitre: T1190
severity: 3                    # 1..5 (OCSF)
target: url                    # url (path+query) | path (só caminho) | user_agent | body (Etapa 17, monitor-only)
rules:
  - { id: KW-SIG-ACME-0001, phrase: 'acme-debug-backdoor', pl: 1 }
  - { id: KW-SIG-ACME-0002, name: 'pedido negativo', regex: '[?&]pedido=-\d+',
      prefilter: 'pedido=', sample: '/p?pedido=-1', pl: 1, references: ['TICKET-42'] }
```

Regras de validação (aplicadas na carga, com **fail-fast no startup** e nunca no hot-path):

- `id` único em todas as fontes, no formato `<family>-NNNN`;
- exatamente um de `phrase` ou `regex`;
- `phrase` e `prefilter` em minúsculas e sem espaços duplos (a entrada é normalizada antes);
- `regex` compatível com NonBacktracking (sem backreference, lookaround ou grupo atômico) e acompanhada de `sample`;
- `cwe` no formato `CWE-n` e `mitre` no formato `Tnnnn[.nnn]`; `pl` entre 1 e 4; `severity` entre 1 e 5.

**Ids são estáveis.** Uma regra nova entra no **final** da família com o próximo número, e uma regra removida
não tem o id reaproveitado. É isso que deixa dashboards, `DisabledSignatureRules` e o histórico do OCSF confiáveis.

### Inspeção de corpo (`target: body`, Etapa 17)

Além de URL/path/User-Agent, o motor pode inspecionar o **corpo** da requisição — onde chegam a injeção de prompt
em endpoints de IA e os mesmos payloads de SQLi/XSS enviados em JSON/form. Características **deliberadas e honestas**:

- **Opt-in:** só quando `BodyInspectionEnabled = true`. Desligado por padrão.
- **Monitor-only:** as detecções de corpo vão para o campo OCSF `body_signatures` e **nunca** entram sozinhas na
  decisão de bloqueio. A borda vê o HTTP, não a lógica de negócio do endpoint; cabe ao operador validar com tráfego
  real antes de qualquer reforço.
- **Limites de hot-path:** o corpo é lido **uma vez** (com `EnableBuffering`, para o backend ainda relê-lo), com teto
  `MaxBodyInspectionBytes` (64 KiB por padrão) e apenas para tipos textuais (JSON, form, multipart, XML, `text/*`,
  GraphQL). Binários e corpos grandes demais são ignorados sem erro.
- **Regras aplicadas:** as de conteúdo (alvo `url`) valem igualmente para o corpo, mais as de alvo `body` (ex.: a
  família `KW-SIG-LLM01` de injeção de prompt). Marcadores literais têm recall baixo (paráfrase evade): é um sinal de
  triagem, não garantia — a defesa real de um endpoint de IA é estrutural (ver `docs/RAG-ANALYST.md`).

## Telemetria OCSF

O bloco `detection` ganhou `rules` (ids das regras exatas) e `cwes`. O campo `signatures` continua trazendo
as famílias, como na Etapa 5:

```json
"detection": {
  "model_loaded": false, "model_flagged_anomaly": false, "anomaly_score": 0,
  "signatures": ["KW-SIG-SQLI"],
  "rules": ["KW-SIG-SQLI-0001", "KW-SIG-SQLI-0123"],
  "cwes": ["CWE-89"]
}
```

Desde a Etapa 8, eventos de **isca** (`action = "Deceived"`) também trazem o bloco `detection`. Assim, um
scanner que cai em `/.env` aparece com `KW-CANARY-002` **e** `KW-SIG-FILE`/`KW-SIG-SCANNER`.

## Prova (Adversary)

- **Offline (a cada build):** `tools/KestrelWard.Adversary/signature_corpus.json` tem 48 payloads inertes em
  25 famílias. O teste .NET `AdversaryProofCorpus_EveryProbeIsDetectedByItsFamily` exige 100% de detecção.
- **Ao vivo:** a técnica `signature_probe` do laço de agente envia o corpus ao alvo autorizado (escopo
  Ed25519 + ScopeGuard + rótulo de engajamento). Cada requisição leva o marcador `kw_probe=<id>`. Depois,
  `signature_proof.py` cruza o que foi enviado com o OCSF do defensor e gera o relatório.

```bash
# 1) Grant com a técnica signature_probe (emissor, fora do host do agente)
python tools/KestrelWard.Adversary/scope_grant.py issue --subject red-team --target <host-sec> \
  --technique health_probe --technique signature_probe --engagement-id eng-etapa8 --max-requests 80 --out grant.json
# 2) Laço de agente contra o SEC
python tools/KestrelWard.Adversary/adversary.py --mode agent --target https://<host-sec> --grant grant.json --max-steps 70
# (Com o motor de resposta em Enforce, rode esta prova com Response:Mode=Monitor ou num engajamento separado.)
# 3) Relatório de prova a partir do OCSF exportado do Cloud Logging
python tools/KestrelWard.Adversary/signature_proof.py --ocsf ocsf-export.jsonl --engagement-id eng-etapa8 \
  --out-md docs/provas/etapa8-sec.md --min-detection-rate 1.0
```

Resultado da execução local contra o `KestrelWard.Gateway`: **48/48 detectadas**, 133 regras distintas
e 22 CWEs. Está em [`docs/provas/etapa8-assinaturas-e2e-local.md`](provas/etapa8-assinaturas-e2e-local.md).
A execução contra o **SEC na GCP** ainda precisa ser feita e documentada antes de qualquer material de venda.
