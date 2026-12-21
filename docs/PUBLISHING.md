# Publicação dos Pacotes KestrelWard

Guia de release dos pacotes NuGet. **Nenhum comando aqui é executado automaticamente** — publicar em
um registro é uma ação externa e irreversível, feita manualmente pelo mantenedor.

## Pacotes

| Pacote | Versão | Observação |
|---|---|---|
| `KestrelWard.Core` | 0.6.0 | Biblioteca principal (deception, OCSF, validação de regras, assinaturas) |
| `KestrelWard.Deception.Sql` | 0.2.0 | Backend Postgres opt-in para estado de deception |
| `KestrelWard.Detection.Onnx` | 0.6.0 | Motor de anomalia ONNX opt-in (depende do Core 0.6.0) |

Licença: **Apache-2.0**. Metadados comuns ficam em `Directory.Build.props`.

## 1. Gerar os artefatos (nupkg + snupkg)

```bash
dotnet build KestrelWard.sln -c Release          # 0 erros / 0 avisos
dotnet test  KestrelWard.sln -c Release          # 100% aprovado
rm -rf dist
dotnet pack src/KestrelWard.Core/KestrelWard.Core.csproj                 -c Release -o dist
dotnet pack src/KestrelWard.Deception.Sql/KestrelWard.Deception.Sql.csproj -c Release -o dist
dotnet pack src/KestrelWard.Detection.Onnx/KestrelWard.Detection.Onnx.csproj -c Release -o dist
```

Os artefatos ficam em `dist/` (não versionado).

## 2. Validar antes de publicar

- Conferir o `.nuspec` embutido (id, version, license, readme, repository/commit, dependências).
- `dotnet nuget verify dist/*.nupkg` (se usar assinatura).
- Testar o consumo a partir de um feed local antes de publicar externamente:
  ```bash
  cp dist/*.nupkg <feed-local>/     # ex.: C:\verb\packages
  ```

## 3. Publicar (manual — requer credencial do mantenedor)

### Feed privado (recomendado para começar)
```bash
dotnet nuget push "dist/*.nupkg" --source <URL_DO_FEED_PRIVADO> --api-key <API_KEY>
```

### nuget.org (público — somente com decisão explícita do mantenedor)
```bash
dotnet nuget push "dist/KestrelWard.Core.0.6.0.nupkg"          --source https://api.nuget.org/v3/index.json --api-key <NUGET_ORG_KEY>
dotnet nuget push "dist/KestrelWard.Deception.Sql.0.2.0.nupkg" --source https://api.nuget.org/v3/index.json --api-key <NUGET_ORG_KEY>
dotnet nuget push "dist/KestrelWard.Detection.Onnx.0.6.0.nupkg" --source https://api.nuget.org/v3/index.json --api-key <NUGET_ORG_KEY>
```
Os `.snupkg` são enviados automaticamente junto dos `.nupkg` correspondentes.

> **Importante:** o nuget.org **não permite re-publicar a mesma versão**. Como esses pacotes nunca foram
> publicados publicamente, as versões atuais podem ir como estão. Qualquer mudança posterior exige novo
> número de versão (SemVer). **Nunca** commite a `<API_KEY>` — use variável de ambiente ou `--api-key`
> em sessão interativa.

## 4. Ordem de publicação

Publicar `KestrelWard.Core` **antes** de `KestrelWard.Detection.Onnx` (que depende dele).
