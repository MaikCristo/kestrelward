# ADR 010 — Catálogo de Assinaturas Extensível (YAML + Aho-Corasick + Regex NonBacktracking)

- **Status:** Aceito
- **Data:** 2026-12-21
- **Ticket:** KestrelWard-123313 (Etapa 8)
- **Autores:** KestrelWard Core Security Architecture

## Contexto

A Etapa 5 introduziu 5 regex fixas no código (`KW-SIG-SQLI/XSS/TRAVERSAL/CMDI/LFI`). Para virar produto,
a cobertura precisa crescer uma ordem de grandeza: a meta acordada foi passar de ~1000 regras, cobrindo o
OWASP Top 10, com mapeamento CWE/MITRE e sem sacrificar quatro coisas: (a) latência do hot-path,
(b) resistência a ReDoS, (c) falso-positivo quase zero e (d) explicabilidade da regra que disparou.

Opções consideradas:

1. **Importar o OWASP CRS e rodar via Coraza/ModSecurity.** Tem cobertura máxima, mas exige o motor SecLang
   (Go/C) fora do .NET e milhares de regras de anomaly scoring difíceis de explicar, e a licença e a manutenção
   ficariam acopladas ao CRS. Descartado por agora (pode virar adaptador opcional no futuro).
2. **N regex em `RegexOptions.Compiled` com timeout.** É simples, mas o custo cresce linearmente com o número
   de regras e o backtracking continua existindo (o timeout é só uma mitigação).
3. **Catálogo de dados + motor híbrido.** Escolhido.

## Decisão

- **Dados separados do motor.** As regras vivem em YAML (`src/KestrelWard.Core/Detection/Catalog/*.yaml`),
  embutido no assembly como `EmbeddedResource`. Assim o pacote NuGet já chega com o catálogo e o hot-path não
  faz I/O. O operador pode compor arquivos próprios (`SignatureCatalogPaths`) e desligar regras ou famílias
  (`DisabledSignatureRules`).
- **Dois tipos de regra.** `phrase` é um literal minúsculo casado por **Aho-Corasick**, com custo O(n) que
  independe do tamanho do catálogo. `regex` é compilada em **`NonBacktracking`**, com tempo linear garantido,
  e pode ter um **`prefilter`** literal que decide se ela é avaliada. Hoje são 2.637 frases e 559 regex.
- **Normalização anti-evasão** antes de casar: URL-decode duplo, entidades HTML, `+`→espaço, comentários SQL
  (preservando o `/*!` executável do MySQL) e colapso de espaços.
- **Paranoia levels (1..4)**, no estilo do CRS. O padrão é PL1, com quase-zero falso-positivo, garantido por um
  corpus benigno versionado.
- **Cada regra se prova:** o `sample` de cada regra precisa dispará-la (`SignatureCatalog.SelfTest`, rodado nos
  testes). O corpus do Adversary precisa ser 100% detectado pela família esperada.
- **Ids estáveis** `KW-SIG-<FAMÍLIA>-NNNN`. O `SignatureId` do match continua sendo a família (compatível com a
  Etapa 5), e as regras exatas vão em `RuleIds` e no OCSF `detection.rules`/`detection.cwes`.
- **Fail-fast na carga:** um catálogo inválido lança `SignatureCatalogException` no startup e nunca no hot-path.
- **Somente detecção.** Assinatura não bloqueia, e a postura das Etapas 5 e 6 se mantém.
- A interface `IRequestSignatureInspector` ganhou `InspectRequest(pathAndQuery, userAgent)` com
  **implementação padrão**, o que preserva implementações externas.
- **Eventos de isca também são inspecionados.** A prova ponta-a-ponta mostrou que `/.env` (uma Canary Trap)
  gerava o evento de deception sem a correlação de assinatura. Isso foi corrigido.

## Consequências

- **Positivas:** 3.196 regras (2.645 em PL1) em 27 famílias e 23 CWEs; cerca de 34 µs por requisição benigna;
  pior caso patológico em ~4 ms; regras auditáveis em YAML e revisáveis em PR; prova automatizada a cada build;
  base pronta para as Etapas 9 (resposta graduada usa `rules`/severidade/PL), 13 (threat-intel com aprovação humana gera YAML) e 17 (paridade com o CRS).
- **Negativas e limites:** não inspeciona o **corpo** da requisição (exigiria bufferização no hot-path, que é uma
  decisão separada); não cobre A02, A07 e A09 (não são detectáveis por assinatura de URL); um catálogo curado
  não substitui o CRS completo. As frases dependem da normalização: ofuscações fora das transformações
  suportadas (por exemplo `%uXXXX` decodificado) são cobertas só parcialmente, pela família `KW-SIG-EVASION`.
- **Versão:** `KestrelWard.Core` sobe de 0.6.0 para **0.9.0**, alinhando com a versão do repositório
  (as versões 0.7 e 0.8 foram só de ferramental e documentação). `Deception.Sql` e `Detection.Onnx` ficam inalterados.
