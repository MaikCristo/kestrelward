# ADR 009 — Empacotamento de Release e Publicação dos Pacotes

- **Status:** Aceito
- **Data:** 2026-12-21
- **Ticket:** KestrelWard-123309
- **Autores:** KestrelWard Core Security Architecture

## Contexto

Os pacotes (`KestrelWard.Core`, `KestrelWard.Deception.Sql`, `KestrelWard.Detection.Onnx`) já eram
consumidos pelo `verb-gerencia` via **feed NuGet local** (`C:\verb\packages`), mas carregavam
metadados mínimos (sem URL de repositório, tags, README embutido ou pacote de símbolos). Para deixá-los
**prontos para publicação** (seja num feed privado, seja futuramente no nuget.org) sem churn de versão
nem risco de regressão no consumo já testado pelo verb, era preciso padronizar os metadados e os
artefatos de release.

## Decisão

1. **Metadados centralizados em `Directory.Build.props`** na raiz do repositório: `Authors`, `Company`,
   `Product`, `Copyright`, `PackageLicenseExpression=Apache-2.0`, `PackageProjectUrl`, `RepositoryUrl`/
   `RepositoryType`, `PackageTags` e `PackageReadmeFile` (empacota o `README.md` da raiz). Cada `.csproj`
   mantém seu próprio `PackageId`, `Version` e `Description`.
2. **Artefatos reproduzíveis:** `Deterministic=true` + `EmbedUntrackedSources=true`; o `.nuspec` passa a
   embutir o `RepositoryUrl` e o **commit** de origem.
3. **Pacote de símbolos** `.snupkg` (`IncludeSymbols` + `SymbolPackageFormat=snupkg`) para depuração.
4. **Sem alterar versões.** Os pacotes nunca foram publicados em registro público, então os números
   atuais (`Core 0.6.0`, `Deception.Sql 0.2.0`, `Detection.Onnx 0.6.0`) não têm colisão. Evita-se re-pin
   no verb, que já consome e testou o `Core 0.6.0`.
5. **Propriedades que geram avisos ficam fora do props** (ex.: `GenerateDocumentationFile`, `Nullable`):
   permanecem por projeto, para não introduzir avisos no projeto de testes e manter o gate **0 avisos**.
6. **Publicação pública é um passo manual, explícito e separado** (ver `docs/PUBLISHING.md`). Não é
   executada pelo agente; exige credencial e decisão do mantenedor. O consumo local/privado basta para
   testar — inclusive no ambiente **SEC** da GCP, pois a imagem Docker do verb copia a pasta `packages/`.

## Consequências

- **Positivas:** artefatos publish-ready e reproduzíveis (nupkg + snupkg) gerados por `dotnet pack`;
  metadados completos; nenhum impacto no runtime nem nas versões consumidas; gate de build/testes intacto.
- **Trade-offs:** o `.nupkg` de `Core 0.6.0` em `dist/` tem metadados mais ricos que o `.nupkg 0.6.0`
  commitado no feed do verb (os assemblies são funcionalmente equivalentes). Ao atualizar o feed do verb
  a partir de `dist/`, fazer rebuild+test limpo. Os artefatos de `dist/` **não** são versionados (`.gitignore`).
- **Publicação futura:** `docs/PUBLISHING.md` traz os comandos `dotnet nuget push` (nupkg + snupkg). Para
  nuget.org, considerar bump de versão apenas se algum pacote já tiver sido distribuído externamente.
