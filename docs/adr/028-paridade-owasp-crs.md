# ADR 028 — Paridade com o OWASP CRS: importar um subconjunto, medir, não reimplementar o ModSecurity

- **Status:** aceito (Etapa 19, ticket 123324) — os 3 incrementos feitos
- **Data:** 2026-12-24
- **Contexto:** o catálogo do KestrelWard (Etapa 8) é curado à mão e inspirado no CRS, mas não há como responder, com
  número, "o quanto o KestrelWard cobre em relação ao WAF padrão do mercado?". O OWASP CRS é esse padrão.

## Decisão

A paridade é perseguida em três incrementos, nesta ordem:

1. **Importador SecLang → catálogo** (`CrsSecLangImporter`, este incremento): traduz o subconjunto de `SecRule`
   expressável no nosso modelo de regra única. **Cada `@rx` é compilado contra o motor real**
   (`RegexOptions.NonBacktracking`, o mesmo do inspetor): o que compila entra; o que não compila (lookaround,
   backreference, grupo atômico) é **pulado e contado**. O que não é regex (`@detectSQLi`/`@detectXSS` via libinjection),
   lê arquivo externo (`@pmFromFile`), é negado (`!@`), ou é encadeado (`chain`) também é pulado e contado. A saída inclui
   uma **cobertura** (`CrsCoverage`) com a fração traduzida — a honestidade é estrutural, não um aviso no rodapé.
2. **Scoring de anomalia compatível com o CRS** (feito): um modo opcional, por requisição, que soma pesos por severidade
   (CRITICAL=5…NOTICE=2) e marca `crs_would_block` num limiar (padrão 5). É **somente telemetria** — roda **ao lado** do
   scoring por ator da Etapa 9 e **nunca** entra na decisão de bloqueio, que segue sendo dele.
3. **Suíte FTW** (incremento final, feito): rodar a suíte de regressão oficial do CRS e publicar a taxa de acerto. Como o
   ambiente não tem Go nem servidor, **reimplementamos o runner da `go-ftw` em C#** (lê o mesmo YAML FTW, roda in-process
   contra o inspetor) — decisão estrutural: determinístico e gatável em CI, sem servidor nem binário externo. As regras do
   CRS entram via `SignatureCatalog.FromRules` (carrega regra construída em código, sem exigir `sample`). A decisão pode
   usar o score de anomalia do incremento 2 (como o CRS decide). Número medido no CRS v4.9.0, em PL1 (padrão do CRS):
   31,7% de detecção nos positivos, 79,6% dos negativos sem falso-positivo (PL4: 64,5%/65,4%) — ver `docs/CRS-PARITY.md`
   para os dois gaps assumidos (cobertura de tradução ~19% e falta do contexto ModSecurity) e a reprodução. A medição
   expôs os contadores de caractere do CRS como não-importáveis; o importador passou a recusá-los (`regex_ampla_demais`).

## Por que importar em C#, no Core, e não num tradutor em Python

O oráculo de compatibilidade é o próprio motor de regex do inspetor. Um tradutor em Python teria de **adivinhar** quais
construções o `NonBacktracking` aceita; o importador em C# simplesmente **tenta compilar** e sabe a verdade. Também
constrói `SignatureRule` direto, sem um formato intermediário que pudesse divergir do catálogo.

## Consequências e limites assumidos

- **Não é o ModSecurity.** Sem transações, sem `setvar`/`tx.*`, sem fases, sem `chain`. Regras que dependem disso ficam de
  fora, por construção. A cobertura diz quanto.
- **Regras importadas não têm o auto-teste (`Sample`) das nossas.** O catálogo curado exige que toda regex traga um
  exemplo que ela casa; uma regra do CRS não traz. Ligar as regras importadas no catálogo vivo (incremento 2) exige
  **relaxar o auto-teste para a fonte importada** — elas não terão essa garantia, e isso será documentado onde forem
  ativadas.
- **`@detectSQLi`/`@detectXSS` são o maior buraco.** O CRS moderno concentra muita detecção neles (libinjection), que não
  é regex. Isso aparece na cobertura e é honesto: o KestrelWard tem as suas próprias regras de SQLi/XSS, mas não traduz
  essas do CRS. (Opção futura: avaliar um adaptador libinjection.)
- **Aditivo e inerte.** Este incremento adiciona uma biblioteca; não muda o pipeline nem ativa nada. Sem bump de versão
  até o fim da etapa.

## Alternativa considerada

- **Adaptador para o Coraza (engine CRS nativo em Go) como sidecar.** Daria o CRS completo, mas acrescenta um processo em
  outra linguagem e um ponto de deploy; fica como opção para quem precisa de 100% do CRS, documentada, não como o caminho
  padrão do KestrelWard.
