# ADR 026 — Mapa do sistema gerado do código, com gate anti-drift

- Status: aceito
- Data: 2026-12-24
- Etapa: ferramental entre a 17 e a 18 (branch `KestrelWard-123322-mapa`)

## Contexto

A cada mudança nos repositórios (sobretudo no `KestrelWard.Core`), é preciso re-mapear fatos transversais que estão
espalhados: o registro de sinais `KW-*` (severidade, se bloqueia, se é só alerta, CWE/MITRE), as opções de
configuração e seus defaults, os campos OCSF emitidos, as famílias do catálogo de assinaturas e o grafo de projetos
(em especial a superfície do Core que o `verb` consome). Hoje isso se redescobre por `grep` a cada tarefa.

Surgiu a ideia de um "knowledge graph" do sistema. O risco óbvio de qualquer mapa mantido **à mão** é o **drift**: ele
desatualiza em silêncio e passa a mentir — pior que não existir, porque induz a confiar nele. A regra de segurança do
projeto já exige confirmar que arquivo/função/flag ainda existem antes de recomendar.

## Decisão

Um mapa **gerado a partir do código** e **verificado na CI**, não mantido à mão:

- `tools/KestrelWard.Map/` (Python, stdlib-only): `extractors.py` lê os arquivos-fonte (regex determinístico) e extrai
  sinais `AbuseSignal`, índice de **todos** os códigos `KW-*` por família, opções (classe/seção/propriedade/default),
  campos OCSF (`JsonPropertyName`), famílias do catálogo (YAML) e o grafo de componentes (`.csproj`:
  TargetFramework, versão, referências de projeto e pacotes).
- `mapgen.py` renderiza `docs/SYSTEM-MAP.md` (determinístico, ordenado, quebras de linha `\n` explícitas).
- **Gate anti-drift**: `mapgen.py --check` regenera em memória e compara com o versionado; sai != 0 se divergir. Novo
  job de CI `system-map` roda o `--check`. Assim, mudar sinais/opções/OCSF/catálogo/projetos **sem** regenerar o mapa
  quebra a CI — o mapa não pode apodrecer.

## Alternativas consideradas

- **Grafo mantido à mão / servidor MCP de "memory"** — rejeitado: mesmo problema de drift, sem a amarra ao código.
- **Extração via Roslyn (compilador)** — mais preciso para a superfície pública completa, mas adiciona um projeto .NET
  e custo de build ao gate. Para os fatos transversais estruturados (que é o que se recomputa), o extrator por texto
  basta. A superfície pública completa continua sendo responsabilidade do compilador/testes (documentado no mapa).
- **Gerar também para o `verb`** — payoff baixo: é arquitetura em camadas padrão, bem mapeada por pastas. Se útil no
  futuro, o alvo seria só a fronteira `verb`↔`KestrelWard`, e o `verb` é outro repositório (fora deste gate de CI).

## Consequências

- Passa a existir um índice único e sempre-em-dia dos fatos transversais — acelera mudanças e análise de impacto, sem
  substituir a verdade do código nem o compilador/testes.
- O arquivo `docs/SYSTEM-MAP.md` é **gerado**; editá-lo à mão quebra a CI (por desenho). Honestidade preservada: o mapa
  é um extrato por texto, não uma prova formal da API.
- Nenhuma mudança no Core — `verb` inalterado.
