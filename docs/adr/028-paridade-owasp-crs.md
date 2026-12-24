# ADR 028 — Paridade com o OWASP CRS: importar um subconjunto, medir, não reimplementar o ModSecurity

- **Status:** aceito (Etapa 19, ticket 123324) — incremento 1 de 3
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
2. **Scoring de anomalia compatível com o CRS** (próximo incremento): um modo opcional, por requisição, que soma pesos
   por severidade (CRITICAL=5…NOTICE=2) e bloqueia num limiar (padrão 5), **ao lado** do scoring por ator da Etapa 9 — não
   no lugar dele.
3. **Suíte go-ftw** (incremento final): rodar a suíte de regressão oficial do CRS contra o KestrelWard e publicar a taxa
   de acerto, que é a métrica comparável do mercado.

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
