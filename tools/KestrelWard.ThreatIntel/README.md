# KestrelWard.ThreatIntel (Etapa 13)

Job agendado que puxa **feeds públicos de advisory** (CISA KEV, NVD, MITRE ATT&CK, abuse.ch, GreyNoise), normaliza,
armazena numa base encadeada por hash e **propõe** regras — que um **humano aprova** antes de qualquer aplicação.

**Nada vindo da web se aplica sozinho.** Ver `../../docs/THREAT-INTEL.md` e `../../docs/adr/015-threat-intel-proposals.md`.

```bash
python intel_job.py run --store intel/intel.jsonl --proposals proposals   # offline (fixtures)
python intel_job.py run --live --feeds cisa-kev mitre-attack --store intel/intel.jsonl
python intel_job.py verify --store intel/intel.jsonl
python -m pytest -q
```

Agnóstico de nuvem: é um CLI; agende com Cloud Scheduler (GCP), EventBridge (AWS), Container Apps Job (Azure) ou cron.
