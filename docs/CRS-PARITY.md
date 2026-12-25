# Paridade com o OWASP CRS (Etapa 19)

O [OWASP CRS](https://coreruleset.org/) é o conjunto de regras de WAF padrão do mercado. Esta etapa mede e aproxima o
KestrelWard dele — com honestidade sobre o que é e o que não é traduzível. Ver ADR 028.

> **O que o KestrelWard NÃO é.** Não é o ModSecurity nem o Coraza. Não executa a linguagem SecLang completa (transações,
> `tx.*`, fases, `chain`). Ele **importa um subconjunto** do CRS e mede a cobertura. Quem precisa de 100% do CRS roda o
> Coraza; o KestrelWard complementa com deception, resposta graduada e telemetria OCSF.

## Incremento 1 — importador SecLang (feito)

`CrsSecLangImporter` (`src/KestrelWard.Core/Detection/Crs`) traduz `SecRule` do CRS para `SignatureRule` do catálogo.

### O que entra

| SecLang | Vira |
|---|---|
| `@rx <regex>` (compila em `NonBacktracking`) | regra regex |
| `@pm a b c` | uma regra de frase por palavra |
| `@contains` / `@within` | uma regra de frase |
| `ARGS`, `QUERY_STRING`, `REQUEST_URI`, `REQUEST_FILENAME`… | alvo `url` |
| `REQUEST_BODY`, `ARGS_POST` | alvo `body` |
| `REQUEST_HEADERS:User-Agent` | alvo `user_agent` |
| `severity`, `tag:'paranoia-level/N'`, `tag:'attack-*'`, `id`, `msg` | severidade, PL, família, metadados |

Uma regra que mira vários alvos vira uma regra por alvo suportado (ids com sufixo `-URL`, `-UA`, `-BODY`).

### O que é pulado (e contado)

| Motivo | Porquê |
|---|---|
| `regex_incompativel_nonbacktracking` | lookaround, backreference, grupo atômico — proibidos no motor linear (anti-ReDoS) |
| `libinjection_nao_suportado` | `@detectSQLi`/`@detectXSS` usam libinjection, não regex — **o maior buraco** |
| `regra_encadeada` | `chain`: múltiplas condições que uma regra única não representa |
| `pmfromfile_externo` | `@pmFromFile` lê um arquivo de fora |
| `operador_negado` | `!@rx`: o inspetor só casa positivamente |
| `operador_nao_mapeado` | `@eq`, `@ipMatch`, `@validateByteRange`… |
| `variavel_nao_mapeada` | alvo que não é URL/corpo/User-Agent (ex.: `REQUEST_COOKIES`) |

A cobertura (`CrsCoverage.TranslatedFraction`) é a fração de regras CRS que viraram ao menos uma regra nossa. **Essa é a
métrica honesta** — não "importamos o CRS", e sim "traduzimos X% dele, e aqui está o que faltou e por quê".

### Como usar

```csharp
var result = CrsSecLangImporter.Import(File.ReadAllText("REQUEST-942-APPLICATION-ATTACK-SQLI.conf"));
Console.WriteLine($"traduzidas {result.Coverage.CrsRulesImported}, " +
                  $"fração {result.Coverage.TranslatedFraction:P0}");
foreach (var (reason, n) in result.Coverage.SkippedByReason) Console.WriteLine($"  puladas {reason}: {n}");
```

Aponte-o para um checkout do CRS (`coreruleset/rules/*.conf`). O CRS **não** é versionado neste repositório.

## Incremento 2 — scoring compatível com o CRS (feito)

`CrsAnomalyScorer` soma, por requisição, o peso de severidade de cada família detectada (CRITICAL=5…NOTICE=2) e compara a
um limiar de entrada (`CrsInboundAnomalyThreshold`, padrão 5 — o mesmo do CRS). Liga-se com `CrsAnomalyScoringEnabled`
(padrão desligado).

É **somente telemetria**: o evento OCSF ganha `crs_anomaly_score` e `crs_would_block` (o que um WAF CRS faria), e isso
**nunca** entra na decisão de bloqueio — que continua sendo da pontuação por ator da Etapa 9. Provado ponta a ponta: em
`Enforce`, com o limiar em 1, uma requisição XSS marca `crs_would_block=true` e mesmo assim passa (HTTP 200).

```jsonc
// appsettings — seção KestrelWard
"CrsAnomalyScoringEnabled": true,
"CrsInboundAnomalyThreshold": 5
```

> Diferença honesta para o CRS: o peso é a severidade OCSF da nossa família, e a contagem por família aproxima a soma por
> regra do CRS. A paridade de verdade é medida pela suíte FTW no incremento 3 (abaixo).

## Incremento 3 — paridade medida contra a suíte FTW (feito)

A ferramenta oficial `go-ftw` roda os testes de regressão do CRS contra um WAF servindo HTTP. Como o ambiente não tem
Go nem servidor, reimplementamos o *runner* em C# (`FtwTestRunner`, no projeto de testes): ele lê o **mesmo formato YAML
FTW** e passa cada requisição direto pelo nosso inspetor — determinístico, offline, sem rede. As regras do CRS entram no
motor traduzidas pelo importador (incremento 1) e carregadas por `SignatureCatalog.FromRules` (que não exige `sample`; o
`SelfTest` pula regra regex sem exemplo).

Como os nossos ids de regra não são os do CRS, medimos **concordância de decisão**: dos testes que o CRS espera que
disparem, quantos sinalizamos; dos que espera que passem, quantos deixamos quietos. Medimos de dois jeitos — "qualquer
regra casou" e a decisão de verdade do CRS, **bloquear quando o score de anomalia cruza o limiar** (`CrsAnomalyScorer`,
incremento 2, limiar 5). Os dois quase coincidem porque as regras que traduzimos são quase todas CRITICAL (peso 5), e no
CRS uma regra crítica também já cruza o limiar sozinha.

### Número medido (OWASP CRS v4.9.0, commit `c53838d`) — 3 255 positivos, 604 negativos, 24 indeterminados

| Paranoia | Detecção (positivos) | Negativos limpos (sem FP) |
|---|---|---|
| **PL1 (padrão do CRS)** | **31,7%** (31,6% por score) | **79,6%** (80,3% por score) |
| PL4 (máxima agressividade) | 64,5% (60,1% por score) | 65,4% (67,5% por score) |

(144 de ~750 regras traduzidas, **19,1%**.) São **dois gaps distintos e assumidos**, não um "bug":

- **Detecção limitada pela cobertura de tradução (~19%)**: o que falta são sobretudo `@detectSQLi`/`@detectXSS`
  (libinjection — o maior buraco; trazer libinjection para o Core é incompatível com manter o Core leve), regras
  encadeadas (`chain`), `@pmFromFile` e regex com lookaround. Além disso, um teste FTW de uma regra PL4 não pode ser
  detectado em PL1 — nem pelo próprio CRS; por isso a detecção sobe de PL1 para PL4.
- **Falsos-positivos residuais**: uma regra `@rx` do CRS, no ModSecurity, roda sobre o **valor** de uma variável
  específica (cada `ARGS`) já **transformado** (`t:normalizePath`, `t:cmdLine`…) e muitas vezes dentro de uma cadeia.
  Nós aplicamos a regex à path+query inteira, sem esse contexto. Reescrever o inspetor para casar por valor de argumento
  foi tentado e **revertido**: quebra a detecção de payloads com `&`/entidades e a propriedade (desejada) de casar em
  qualquer ponto da URL. Fechar de verdade exige o pipeline de transformações do ModSecurity — que a ADR 028 declara
  **fora de escopo** (não reimplementamos o ModSecurity).

O harness pagou por si: expôs rapidamente as regras que **não dá para importar como assinatura isolada** — a regex `.`
(casa com tudo) e os **contadores de caractere/delimitador** do CRS (942430/431/432 contam `& = ( )`…, 920230 conta
`%`-encoding, 932190 casa o `?` separador). O importador agora recusa todas com o motivo `regex_ampla_demais`, testando
a regex contra um corpo de **requisições benignas realistas** avaliadas como o inspetor avalia. Isso sozinho levou os
negativos limpos de 35,9% para 79,6% em PL1.

### Como reproduzir

```bash
git clone --depth 1 --branch v4.9.0 https://github.com/coreruleset/coreruleset.git /tmp/crs
KW_CRS_DIR=/tmp/crs dotnet test --filter FullyQualifiedName~RealCrsSuite   # imprime o relatório
```

Sem `KW_CRS_DIR` o teste é pulado (não vendorizamos o CRS no repo). O teste sintético `SyntheticSuite_...` prova o runner
offline em CI. Arquivos que o antivírus bloqueia (payloads reais de web-shell) são pulados na leitura.

## Limites

- O importador faz uma verificação de sintaxe com o motor real, mas **semântica** de transformações (`t:...`) do CRS é só
  aproximada pela normalização do inspetor; não é idêntica ao ModSecurity.
- Regras importadas não têm o exemplo de auto-teste das regras curadas à mão.

## Próxima etapa — paridade plena por serviço satélite em Go

Fechar os dois gaps (libinjection para SQLi/XSS + contexto ModSecurity completo) **sem** reimplementar o ModSecurity em
C#: um **sidecar em Go** (candidato: **Coraza**, que roda o CRS de verdade) consultado pelo Core, fail-open e monitor-only
por padrão. O motor leve em-processo continua a primeira linha; o sidecar é o caminho opt-in de paridade plena, e os dois
compõem. Decisão e integração em [ADR 029](adr/029-paridade-plena-sidecar-go.md).
