# KestrelWard.Soc (Etapa 16)

SOC do KestrelWard: **correlação de kill-chain**, **dashboard estático** e **conectores SIEM**. Tudo é análise
sobre a telemetria OCSF já emitida (lote/quase-tempo-real), **fora do hot-path**. Correlacionar e apresentar não
decide bloqueio — a contenção é do motor (Etapa 9/11), com humano no controle.

Stdlib-only (sem dependências). Veja `docs/SOC-CORRELATION.md` para o guia completo.

## Correlação (kill-chain)

Liga a sequência de um **mesmo ator** numa narrativa:

```
recon → tentativa (assinatura/flood/abuso de auth) → canary (mordeu a isca) → reuso (credencial isca reutilizada =
malícia confirmada) → contenção (a defesa agiu)
```

Um caso é **significativo** quando há reuso confirmado, contenção, ou cadeia de ≥3 estágios. Esses viram findings
`KW-CORR-KILLCHAIN`.

```bash
python soc.py correlate --input ../../logs/kestrelward-ocsf.jsonl
```

## Dashboard SOC

Uma página **HTML estática, offline e auto-contida** — sem servidor, sem JavaScript, sem CDN. O cliente abre o arquivo
e vê a defesa dele. Dados do atacante são escapados (o painel não vira alvo de XSS).

```bash
python soc.py dashboard --input ../../logs/kestrelward-ocsf.jsonl --out soc-dashboard.html
```

## Conectores SIEM

Exporta OCSF para **Splunk** (HEC), **Elastic** (`_bulk`), **Loki** (streams) e **Chronicle** (GCP). O **envio é
opt-in** e usa credenciais **só do ambiente** — nunca automático, nunca versionado. Sem `--push`, só gera o payload.

```bash
python soc.py export --siem splunk   --input ../../logs/kestrelward-ocsf.jsonl --out splunk.ndjson
python soc.py export --siem elastic  --input ../../logs/kestrelward-ocsf.jsonl --out elastic.ndjson
python soc.py export --siem loki     --input ../../logs/kestrelward-ocsf.jsonl --out loki.json
python soc.py export --siem chronicle --input ../../logs/kestrelward-ocsf.jsonl --out chronicle.json
python soc.py export --siem splunk --push   # envia; recusa se faltar SPLUNK_HEC_URL / SPLUNK_HEC_TOKEN
```

| SIEM | Formato | Variáveis de ambiente para `--push` |
|------|---------|-------------------------------------|
| splunk | HEC NDJSON (`event` wrapper) | `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN` |
| elastic | `_bulk` NDJSON (ECS-ish + OCSF cru) | `ELASTIC_URL`, `ELASTIC_API_KEY` |
| loki | streams JSON | `LOKI_URL` (+ `LOKI_TENANT` opcional) |
| chronicle | unstructured log entries | `CHRONICLE_URL`, `CHRONICLE_API_KEY` |

## Testes

```bash
python -m pytest -q      # 16 testes, stdlib-only, offline
```

## Limites honestos

- Correlação é por **ator = IP de origem**; atacante atrás de NAT/proxy rotativo fragmenta a cadeia (o motor
  correlaciona por mais sinais; aqui é a visão de análise). Dá para evoluir a chave de correlação.
- Export cobre 4 destinos comuns; outros entram pelo mesmo contrato `SiemConnector`.
- O dashboard é um retrato do arquivo no momento da geração — não é tempo real nem substitui o SIEM.
