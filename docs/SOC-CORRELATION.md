# SOC: correlação de kill-chain, dashboard e conectores SIEM (Etapa 16)

> Ferramenta: `tools/KestrelWard.Soc/` (Python, stdlib-only). É **análise** sobre a telemetria OCSF já emitida, fora
> do caminho da requisição. **Não decide bloqueio** — a contenção é do motor de resposta (Etapas 9 e 11), com humano
> no controle. Esta etapa não muda o `KestrelWard.Core`: nenhum pacote novo, o `verb` segue intacto.

## 1. Por que correlação

Um evento OCSF isolado diz pouco: "assinatura X casou", "canary acionado". O valor está em **ligar a sequência de um
mesmo ator ao longo do tempo** e contar a história do ataque. É a diferença entre "1000 alertas" e "1 atacante que
fez reconhecimento, tentou SQLi, mordeu a isca, reutilizou a credencial e foi contido".

## 2. A kill-chain

Mapeamos cada evento para um estágio (por `rule_id`, `action` e campos de canary):

| Estágio | Como é detectado | Significado |
|---------|------------------|-------------|
| **recon** | `KW-SIG-RECON/SCANNER/OAST` | varredura/sondagem |
| **attempt** | `KW-SIG-*`, `KW-L7-*`, `KW-AUTH-*` | tentativa de exploração/flood/abuso de auth |
| **canary** | `ml_features.is_canary_triggered=1` ou `canary_carrier` | mordeu a isca |
| **reuse** | `canary_token_id` + severidade máxima / `Blocked` | **reuso de credencial isca = malícia confirmada** |
| **containment** | `KW-RESPONSE-*CONTAINED` / `action=contain_actor` | a defesa agiu sobre o ator |

A ordem dá a "profundidade" do caso (nº de estágios distintos). Um caso é **significativo** quando:
- há **reuso** (malícia confirmada), **ou**
- houve **contenção**, **ou**
- a cadeia tem **≥3 estágios**.

Casos significativos viram findings `KW-CORR-KILLCHAIN`, com narrativa em português, técnicas MITRE agregadas, janela
de tempo e flag de contenção. É o que o dashboard destaca e o que o MCP expõe (`list_kill_chains`) ao analista.

### Chave de correlação — limite honesto
Correlacionamos por **ator = IP de origem**. Um atacante atrás de NAT/CGNAT ou proxy rotativo fragmenta a cadeia
(cada IP vira um caso raso). O motor em tempo real correlaciona por mais sinais; aqui, na camada de análise, a chave é
o IP — e está desenhada para evoluir (ex.: incluir fingerprint/sessão) sem quebrar o resto.

## 3. Dashboard SOC

`python soc.py dashboard` gera **uma página HTML estática, offline e auto-contida**: sem servidor, sem JavaScript, sem
nenhum recurso externo (nada de CDN). O cliente abre o arquivo e "vê a defesa dele" — KPIs (eventos, alertas, atores
contidos, casos de kill-chain), o funil por estágio, eventos por severidade e a tabela de casos significativos.

Decisões e por quê:
- **Estático/offline**: self-host trivial, CSP-friendly, sem telemetria, sem vazar dados para terceiros ao abrir.
- **Sem JS/CDN**: nada para bloquear num ambiente restrito; funciona de um compartilhamento de arquivos.
- **Tudo escapado** (`html.escape`): o painel embute dados controlados pelo atacante (caminho, técnica, user-agent);
  escapar impede que o próprio dashboard vire um XSS armazenado.
- **Retrato, não tempo real**: é a foto do arquivo no momento da geração. Para tempo real, use o SIEM (§4) ou
  regenere periodicamente. Não substitui o SIEM.

## 4. Conectores SIEM

Saímos de "SIEM-ready" (emitimos OCSF) para "SIEM-integrado" (entregamos no formato de ingestão de cada SIEM):

| SIEM | Formato gerado | Push (opt-in) lê do ambiente |
|------|----------------|------------------------------|
| **Splunk** | HEC NDJSON (`{time, sourcetype, event}`) | `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN` |
| **Elastic** | `_bulk` NDJSON (enriquecimento ECS-ish + OCSF cru em `kestrelward`) | `ELASTIC_URL`, `ELASTIC_API_KEY` |
| **Loki** | `{streams:[{stream, values}]}` | `LOKI_URL` (+ `LOKI_TENANT`) |
| **Chronicle** (GCP) | unstructured log entries | `CHRONICLE_URL`, `CHRONICLE_API_KEY` |

**Postura de segurança (igual à dos provedores de LLM na Etapa 15):**
- Sem `--push`, a ferramenta só **formata** (arquivo/stdout) — o operador revisa e manda como preferir.
- O **push é opt-in** e lê credenciais **só do ambiente**. Faltando uma variável, recusa **sem efeito colateral**
  (`status: skipped`) — nada é enviado, nada vaza.
- Nenhum segredo é versionado; o código referencia só os **nomes** das variáveis.
- Multi-stack por princípio (GCP + autogerido): novos destinos entram pelo mesmo contrato `SiemConnector`.

## 5. Uso

```bash
cd tools/KestrelWard.Soc
python soc.py correlate --input ../../logs/kestrelward-ocsf.jsonl           # casos + findings KW-CORR-KILLCHAIN
python soc.py dashboard --input ../../logs/kestrelward-ocsf.jsonl --out soc.html
python soc.py export --siem splunk --input ../../logs/kestrelward-ocsf.jsonl --out splunk.ndjson
python soc.py export --siem loki --push        # envio opt-in; recusa se faltar credencial no ambiente
python -m pytest -q                             # 16 testes offline
```

Via MCP (analista Blue Team): `list_kill_chains` (escopo `read`) devolve os casos e findings de correlação.

## 6. O que esta camada NÃO é

- Não é um SIEM (não armazena/indexa/retém; **alimenta** o seu SIEM).
- Não decide nem aplica bloqueio (isso é do motor, Etapas 9/11).
- Não é tempo real no dashboard (é um retrato; o tempo real é o SIEM).
- Não substitui EDR nem anti-DDoS — é a camada de aplicação/API, complementar.
