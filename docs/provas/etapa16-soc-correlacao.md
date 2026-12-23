# Prova — Etapa 16 (SOC: correlação, dashboard, SIEM)

> Saídas reais de execução local (branch `KestrelWard-123321`), com um log OCSF sintético de 6 eventos (um ator com a
> cadeia completa recon→tentativa→canary→reuso→contenção, e um ator só com uma tentativa).

## 1. Correlação de kill-chain

```
$ python soc.py correlate --input ocsf.jsonl
cases 2 significant 1
  finding: Ator 203.0.113.9: reconhecimento → tentativa de exploração → mordeu a isca (canary) →
           reuso de credencial isca (malícia confirmada) → contido pelo motor. malícia CONFIRMADA.
           A defesa conteve o ator.
```

- O ator da cadeia completa é significativo (`KW-CORR-KILLCHAIN`); o ator de uma tentativa isolada **não** é.

## 2. Dashboard SOC estático

```
$ python soc.py dashboard --input ocsf.jsonl --out soc.html
dashboard escrito: ...soc.html (6 eventos, 1 caso(s) significativo(s))
  bytes: 5584 | recursos externos (http/https): 0 | tem seção kill-chain: sim
```

- **0 recursos externos** (sem CDN/JS): auto-contido e offline.
- Teste confirma que um `<script>` vindo dos dados sai **escapado** (`&lt;script&gt;`), nunca executável.

## 3. Conectores SIEM (formato)

```
$ for s in splunk elastic loki chronicle; do python soc.py export --siem $s --input ocsf.jsonl --out out.$s; done
  splunk:    1762 bytes   (HEC NDJSON com wrapper "event")
  elastic:   2785 bytes   (_bulk: pares ação+documento, ECS-ish + OCSF cru)
  loki:      1625 bytes   (streams, values ordenados por timestamp)
  chronicle: 1663 bytes   (unstructured log entries, log_type KESTRELWARD_OCSF)
```

## 4. Push é opt-in e recusa sem credencial

```
$ python soc.py export --siem splunk --push     # sem SPLUNK_HEC_URL/TOKEN no ambiente
  status: skipped        # nada foi enviado, nenhum efeito colateral
```

## 5. Testes

```
$ python -m pytest -q         # tools/KestrelWard.Soc
16 passed

$ python -m pytest -q         # tools/KestrelWard.McpServer (inclui list_kill_chains)
32 passed
```

## 6. Portão de verificação (Etapa 16)

- `dotnet build -c Release`: 0 erros / 0 avisos (Core inalterado).
- `dotnet test`: 308 aprovados (sem mudança em C#).
- pytest: Soc 16, McpServer 32, Adversary 95, ThreatIntel 20, Analyst 21, ml-pipeline 8 (+5 skip).
- `py_compile`: 7 diretórios OK.
- `dotnet list package --vulnerable`: nenhum pacote vulnerável.
- Sem segredos no diff (credenciais de SIEM são só nomes de variáveis de ambiente).
