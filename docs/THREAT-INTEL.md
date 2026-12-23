# Threat-intel agendado + proposta de regras (Etapa 13)

> **A ideia em uma frase:** a sua defesa **acompanha o cenário global de ameaças**, mas **nada vindo da web se aplica
> sozinho** — toda proposta passa por um humano.

## O que é (e o que não é)

O KestrelWard puxa, num job agendado, **feeds públicos de advisory** e os transforma em **propostas** de regra que um
humano revisa e, só então, promove. É um ciclo honesto:

```
puxar feeds  ->  normalizar  ->  armazenar (trilha à prova de adulteração)  ->  PROPOR  ->  [humano aprova]  ->  aplicar
```

- **NÃO é** um feed de bloqueio automático. O job nunca altera o catálogo vivo.
- **NÃO** envia nenhum dado seu para fora. Só **lê** JSON público de advisory.
- **NÃO** depende de nuvem específica: é um CLI que qualquer agendador roda (ver abaixo).

## Feeds (os cinco)

| Feed | Tipo | Chave | O que vira |
|---|---|---|---|
| **CISA KEV** | CVEs explorados no mundo real | não | nota de cobertura (severidade máxima); mapeado por CWE à família que já cobrimos |
| **NVD/CVE** | catálogo de vulnerabilidades + CVSS | não | nota de cobertura; severidade derivada do CVSS |
| **MITRE ATT&CK** | técnicas | não | cruzamento: a técnica já é mapeada por alguma família nossa? |
| **abuse.ch (URLhaus)** | URLs de malware | não | proposta de **assinatura** (caminho da URL) + reputação de host |
| **GreyNoise** | IPs de varredura/abuso | **sim** (`KW_GREYNOISE_API_KEY`, só no ambiente) | proposta de **reputação** de IP |

Sem a API key do GreyNoise, o feed ao vivo é **pulado** (vira aviso, não erro); em modo fixture ele usa a cópia local.

## Tipos de proposta

1. **Assinatura** (`KW-SIG-INTEL-*`, `status: proposed`): só quando há uma **frase literal** concreta a casar (ex.: o
   caminho `/panel/gate.php` de uma URL de malware). **Nunca inventamos o payload de um CVE** a partir da descrição —
   isso seria chute e geraria falso-positivo. Sai no formato do catálogo, mas **inerte** (ver o portão abaixo).
2. **Reputação** (lista de IP/host): indicadores de abuso que **alimentariam a pontuação por ator (Etapa 9)**, também
   inertes até aprovação.
3. **Nota de cobertura**: para um CVE/técnica que não vira frase, dizemos a que família **nossa** ele se relaciona (via
   CWE) ou se a técnica MITRE já é coberta. É contexto para o revisor, não uma regra.

## O portão de aprovação humana (duas camadas)

1. **No motor (Core):** `SignatureCatalog` **recusa carregar** qualquer família com `status: proposed` (ou qualquer
   status diferente de `approved`). Enquanto o campo estiver lá, a regra é inerte — não importa onde o arquivo esteja.
   Essa é a garantia forte: uma proposta **fisicamente não entra** no motor sem um humano mudar o status.
2. **Na promoção (`intel_promote.py`):** promover exige um **token de aprovação assinado (Ed25519)** por um aprovador
   humano, amarrado ao **hash do arquivo**. O host do agente não aprova a si mesmo (mesma separação de privilégio da
   Etapa 11), e um token não serve para outro arquivo. O caminho comum continua sendo o **PR revisado**.

```bash
# 1) gerar par de chaves do aprovador (seed fica SÓ no ambiente, nunca versionada)
python intel_promote.py keygen

# 2) aprovador humano assina a proposta
KW_INTEL_APPROVER_SEED=<seed> python intel_promote.py approve \
    --proposal proposals/signatures/KW-SIG-INTEL-2026-12-23.yaml --out approval.json

# 3) promover (verifica a assinatura; recusa se o arquivo mudou ou a chave não confere)
python intel_promote.py promote \
    --proposal proposals/signatures/KW-SIG-INTEL-2026-12-23.yaml \
    --approval approval.json --approver-pubkey <pubkey> --out approved.yaml
```

## Rodando o job

Offline por padrão (fixtures); `--live` toca a rede pública.

```bash
# offline (determinístico, para CI e teste):
python intel_job.py run --store intel/intel.jsonl --proposals proposals --json-out summary.json

# ao vivo, feeds escolhidos:
python intel_job.py run --live --feeds cisa-kev mitre-attack abusech-urlhaus --store intel/intel.jsonl

# conferir a integridade da base (hash-chain):
python intel_job.py verify --store intel/intel.jsonl
```

### Agnóstico de nuvem

O job é um CLI; qualquer agendador o executa a cada 1–3 dias:

| Nuvem | Como agendar |
|---|---|
| **GCP** | Cloud Scheduler → Cloud Run Job |
| **AWS** | EventBridge Scheduler → Fargate/ECS task |
| **Azure** | Container Apps Job (cron) ou Logic Apps |
| **On-prem / qualquer** | `cron`, `systemd timer`, agendador do orquestrador |

## Integridade da base

A base de conhecimento é um JSONL **append-only encadeado por hash** (como a auditoria do Responder). Cada linha
referencia o hash da anterior; adulterar ou remover uma linha quebra a cadeia, e `verify` detecta. A ingestão é
deduplicada: reingerir o mesmo indicador só gera linha nova se o conteúdo material mudou.

## Revisão por LLM (MCP)

A ferramenta MCP `list_intel_proposals` (escopo `read`) resume as propostas — assinaturas (com proveniência),
reputação, notas de cobertura e o checklist de revisão — para um humano ou LLM **revisar**. Ela deixa explícito que
tudo está inerte. A LLM **propõe/explica**; quem promove é um humano (coerente com o princípio de manter a LLM fora
do caminho de execução).

## Limites honestos

- Não substitui um feed comercial de threat-intel com curadoria 24/7; é uma camada aberta e complementar.
- Só propõe assinatura quando há frase literal; a maior parte dos CVEs vira **nota de cobertura**, não regra.
- Reputação de IP sofre com NAT/CGNAT e IPs efêmeros — por isso **alimenta a pontuação**, não bloqueia sozinha.
- A qualidade das propostas depende da qualidade do feed; o humano é o filtro final, por projeto.
