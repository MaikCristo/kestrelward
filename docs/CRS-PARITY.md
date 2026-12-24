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

## Próximos incrementos

- **2 — scoring compatível com o CRS**: soma por severidade + limiar por requisição, ao lado do score por ator (Etapa 9).
  Exige relaxar o auto-teste (`Sample`) para as regras importadas — elas não trazem exemplo.
- **3 — go-ftw**: rodar a suíte de regressão oficial do CRS e publicar a taxa de acerto.

## Limites

- O importador faz uma verificação de sintaxe com o motor real, mas **semântica** de transformações (`t:...`) do CRS é só
  aproximada pela normalização do inspetor; não é idêntica ao ModSecurity.
- Regras importadas não têm o exemplo de auto-teste das regras curadas à mão.
