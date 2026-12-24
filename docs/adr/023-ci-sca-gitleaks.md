# ADR 023 — Endurecimento da CI: SCA (.NET + pip) + gitleaks + varredura Python completa

- Status: aceito
- Data: 2026-12-24
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

O pente-fino Purple Team apontou que a **segurança do nosso próprio pipeline** tinha lacunas:

- **Sem SCA**: dependências vulneráveis (NuGet ou pip) entravam sem barreira; o `dotnet list --vulnerable` era manual.
- **Sem varredura de segredos** no CI (só SAST do CodeGuard).
- **Job `python-syntax` defasado**: lista fixa de pastas que não incluía `Analyst`, `Soc` nem `ThreatIntel` — código
  Python novo podia quebrar sem o gate perceber.

Um sistema de defesa que não cuida do próprio pipeline perde autoridade moral. Era prioridade fechar isto.

## Decisão

Três jobs novos no workflow `kestrelward-codeguard.yml`, todos como **gate de pré-merge**:

1. **`dotnet-sca`**: `dotnet restore` + `dotnet list package --vulnerable --include-transitive`. Como o comando sai com
   código 0 mesmo havendo vulnerabilidade, o job **falha** se a saída contiver uma URL de advisory
   (`github.com/advisories`) — marcador determinístico e não localizado.

2. **`pip-sca`**: `pip-audit` nos três `requirements.txt` (ml-pipeline, Adversary, McpServer). O `pip-audit` sai
   diferente de zero quando há dependência vulnerável, falhando o gate.

3. **`gitleaks`**: varredura de segredos com `gitleaks/gitleaks-action@v2` (gratuito para repositório público de conta
   pessoal) usando um `.gitleaks.toml` que **estende as regras padrão** e adiciona uma allowlist **estreita** apenas
   para os tokens **sintéticos** do projeto (`kw_canary_*`, `kw-test-*`, `{{CANARY_TOKEN}}`). Marcadores pontuais com
   formato de segredo em testes e no detector (cabeçalhos PEM usados como padrão/placeholder) recebem o comentário
   inline `gitleaks:allow`, mantendo o scan forte em todo o resto.

4. **Conserto do `python-syntax`**: troca a lista fixa por `find tools ml-pipeline -name '*.py' -not -path
   '*/__pycache__/*' | xargs python -m py_compile` — pega toda pasta nova automaticamente (62 arquivos hoje) e nunca
   mais fica defasado.

## Honestidade / limites

- **SCA não é prova de ausência de vulnerabilidade**: só cobre o que está nas bases de advisory (GitHub Advisory / OSV)
  no momento do run. Uma falha zero-day não aparece. E, como os `requirements` usam `>=`, o `pip-audit` audita o que o
  resolvedor escolher no dia — uma advisory nova pode deixar o gate vermelho sem mudança de código (isso é o gate
  **funcionando**: avisa para atualizar).
- **gitleaks** cobre o estado atual da árvore / diff do PR; segredo que já tenha vazado e sido removido em commit antigo
  pode não aparecer dependendo do escopo. A allowlist é deliberadamente estreita para não virar um buraco.
- **Escopo de conta**: `gitleaks-action` é gratuito para repositório público de conta pessoal; se o projeto migrar para
  uma organização, precisará de `GITLEAKS_LICENSE` (gratuita) — anotado no próprio workflow.

## Alternativas consideradas

- **Baixar o binário do gitleaks fixado por versão**: mais autossuficiente, mas sem verificação de checksum fixado vira
  outro ponto de confiança; a action oficial, mantida e com escaneamento de PR pronto, é o caminho padrão e foi
  preferida.
- **Manter a lista fixa no `python-syntax`** corrigida à mão: rejeitado — foi exatamente o que ficou defasado; o `find`
  elimina a classe do problema.
- **Dependabot/Renovate em vez de SCA no CI**: complementares, não substitutos; o gate no CI barra o merge, o bot abre
  PR de atualização. Fica como melhoria futura.

## Consequências

- `+3` jobs de gate (`dotnet-sca`, `pip-sca`, `gitleaks`) + `python-syntax` à prova de defasagem; `+1` arquivo
  `.gitleaks.toml`; `+4` marcadores `gitleaks:allow` / reescrita de doc (sem segredo real no repo).
- Dependência vulnerável e segredo acidental passam a **barrar o merge**, não a entrar sem aviso.
