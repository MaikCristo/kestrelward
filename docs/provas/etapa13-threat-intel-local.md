# Prova da Etapa 13 (local): threat-intel agendado + proposta de regras com aprovação humana

**Ambiente:** laboratório local, offline. Nenhum feed real foi tocado — o job rodou contra **fixtures fixados** dos
cinco feeds. O fetch ao vivo (`--live`) fica para validação no SEC. Nenhum alvo externo, nenhuma nuvem.

**O que esta prova mostra:** o ciclo honesto completo — *puxar → normalizar → armazenar → PROPOR → humano aprova →
aplicar* — com a garantia de que **nada vindo da web se aplica sozinho**.

## 1. Job (offline)

```
python intel_job.py run --store intel/intel.jsonl --proposals proposals
-> mode=fixture records=9 added=9 sig=1 rep=4 cov=5 warnings=0
```

9 indicadores normalizados (2 CISA KEV + 1 NVD + 2 MITRE ATT&CK + 2 abuse.ch/URLhaus + 2 GreyNoise). Gerou **1
proposta de assinatura**, **4 de reputação** (2 IPs GreyNoise + 2 hosts URLhaus) e **5 notas de cobertura** (CVEs e
técnicas). Re-rodar é idempotente (`added=0`): a base só cresce quando o conteúdo de um indicador muda.

## 2. A proposta é INERTE (status: proposed)

```yaml
status: proposed
family: KW-SIG-INTEL
  # origem: abusech-urlhaus http://198.51.100.23/panel/gate.php — https://urlhaus.abuse.ch/url/900001/
  - { id: KW-SIG-INTEL-0001, phrase: '/panel/gate.php', pl: 1 }
```

Só virou assinatura o que tinha **frase literal** concreta (o caminho `.php` de uma URL de malware). A URL `.js` do
mesmo feed **não** virou regra (não é script executável) — evitamos inventar payload. O CVE de SQLi do NVD virou
**nota de cobertura** ("relaciona-se a CWE-89, já coberto pela família KW-SIG-SQLI"), não uma regra chutada.

## 3. Portão de aprovação no MOTOR (Core)

O `SignatureCatalog` **recusa carregar** qualquer família com `status` diferente de `approved`. Provado por
`ThreatIntelProposalGuardTests` (parte da suíte .NET, verde):

- família `status: proposed` → `SignatureCatalogException` com "aprovação humana";
- qualquer status não-`approved` (draft/review/…) → recusado;
- família promovida (`status: approved`) → carrega;
- família sem o campo `status` → carrega como antes (compatível com o catálogo existente).

Ou seja: uma proposta **fisicamente não entra** no motor sem um humano mudar o status. O guardião vive no Core, não
numa convenção de pasta.

## 4. Promoção exige assinatura humana (Ed25519)

```
python intel_promote.py approve  --proposal <prop>.yaml --out approval.json   (aprovador humano, seed só no ambiente)
python intel_promote.py promote  --proposal <prop>.yaml --approval approval.json --approver-pubkey <pub> --out approved.yaml
```

- promover com **chave errada** → `promoção RECUSADA: assinatura Ed25519 inválida`;
- promover com a **chave do aprovador** → `promovido (aprovação humana verificada)`, e o arquivo sai com
  `status: approved` (pronto para o humano integrar ao catálogo com ids definitivos, via PR revisado);
- se o arquivo mudar **depois** de assinado, o hash não confere e a promoção é recusada.

O host do agente não aprova a si mesmo (mesma separação de privilégio da Etapa 11).

## 5. Integridade da base

A base é um JSONL append-only **encadeado por hash**. `intel_job.py verify` confirma a cadeia; ao adulterar uma
linha (mudar uma severidade sem recalcular o hash), o verify acusa: `cadeia de integridade QUEBRADA: linha 0: hash
não confere`.

## O que esta prova NÃO cobre

- **Fetch ao vivo** dos feeds (pendente no SEC, com `--live`; GreyNoise exige `KW_GREYNOISE_API_KEY` no ambiente).
- A **qualidade** das propostas sobre dados reais — o humano é o filtro final, por projeto.
- Reputação de IP não bloqueia sozinha (NAT/IP efêmero): alimenta a pontuação por ator (Etapa 9).
