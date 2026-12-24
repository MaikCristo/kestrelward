namespace KestrelWard.Core.Detection;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;

/// <summary>
/// Configuração da inspeção de upload, derivada de <c>KestrelWard:*</c>.
/// </summary>
/// <param name="MaxUploadBytes">
/// Limite de tamanho do corpo multipart. Acima dele, emite <c>KW-UPLOAD-OVERSIZE</c> e <b>não</b> parseia (não lê um
/// corpo gigante na borda).
/// </param>
/// <param name="DangerousExtensions">Extensões (com ponto, minúsculas) tratadas como perigosas em nomes de arquivo.</param>
/// <param name="MaxPartsInspected">Teto de partes de arquivo inspecionadas, para limitar o custo.</param>
public sealed record UploadInspectionSettings(
    long MaxUploadBytes,
    IReadOnlySet<string> DangerousExtensions,
    int MaxPartsInspected);

/// <summary>
/// Inspeção de uploads na borda (Etapa 17): em corpos <c>multipart/form-data</c>, examina cada parte de arquivo por
/// <b>extensão perigosa</b>, <b>dupla extensão</b> (bypass clássico), <b>conteúdo executável/ativo</b> pelos primeiros
/// bytes (magic bytes) e <b>tamanho</b>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Somente monitoramento.</b> Devolve apenas <i>códigos</i> de achado (nunca o nome do arquivo nem o conteúdo); o
/// resultado enriquece a telemetria OCSF e <b>nunca</b> entra na decisão de bloqueio — a borda não conhece a política
/// de upload do app (quais tipos ele aceita de fato). É um sinal para o operador, não um antivírus.
/// </para>
/// <para>
/// <b>Custo e teto.</b> Opt-in. Só lê os primeiros bytes de cada parte (para os magic bytes) e limita o número de
/// partes; corpos acima de <see cref="UploadInspectionSettings.MaxUploadBytes"/> não são parseados (só marcam
/// <c>KW-UPLOAD-OVERSIZE</c>). Sem <c>Content-Length</c>, não inspeciona (não dá para limitar o custo com segurança).
/// </para>
/// <para>
/// <b>Honestidade.</b> Magic bytes e extensão são heurística: um arquivo pode ser renomeado, e formatos de container
/// (ZIP/OOXML) são ambíguos. Isto detecta os casos clássicos de web shell / XSS armazenado disfarçado, não prova que o
/// upload é seguro. A verificação definitiva (antivírus, sandbox, reescrita de nome) é do app/pipeline.
/// </para>
/// </remarks>
public static class UploadInspector
{
    /// <summary>Código: nome de arquivo com extensão perigosa (script/executável/conteúdo ativo).</summary>
    public const string DangerousExtension = "KW-UPLOAD-DANGEROUS-EXT";

    /// <summary>Código: dupla extensão com uma perigosa fora da posição final (ex.: <c>nota.php.jpg</c>).</summary>
    public const string DoubleExtension = "KW-UPLOAD-DOUBLE-EXT";

    /// <summary>Código: os primeiros bytes indicam um executável (PE/ELF/Mach-O/classe Java/shebang/PHP).</summary>
    public const string ExecutableContent = "KW-UPLOAD-EXECUTABLE-CONTENT";

    /// <summary>Código: os primeiros bytes indicam conteúdo ativo em HTML/SVG (vetor de XSS armazenado).</summary>
    public const string ActiveContent = "KW-UPLOAD-ACTIVE-CONTENT";

    /// <summary>Código: corpo do upload acima do limite configurado.</summary>
    public const string Oversize = "KW-UPLOAD-OVERSIZE";

    private const int MagicBytes = 64;

    /// <summary>
    /// Inspeciona o upload da requisição e devolve os códigos de achado (vazio quando não é multipart, está desligado
    /// ou nada foi encontrado). Lê o corpo com <c>EnableBuffering</c> e o rebobina para o backend poder relê-lo.
    /// </summary>
    public static async ValueTask<IReadOnlyList<string>> InspectAsync(
        HttpRequest request, UploadInspectionSettings settings, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(settings);

        var contentType = request.ContentType;
        if (string.IsNullOrEmpty(contentType) ||
            !contentType.StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase))
        {
            return Array.Empty<string>();
        }

        var length = request.ContentLength;
        if (length is null or <= 0)
        {
            // Sem Content-Length não dá para limitar o custo com segurança: não inspeciona.
            return Array.Empty<string>();
        }

        if (length > settings.MaxUploadBytes)
        {
            // Grande demais para parsear na borda: marca o tamanho e para (não lê o corpo inteiro).
            return new[] { Oversize };
        }

        string boundary;
        try
        {
            var media = MediaTypeHeaderValue.Parse(contentType);
            boundary = HeaderUtilities.RemoveQuotes(media.Boundary).Value ?? string.Empty;
        }
        catch (FormatException)
        {
            return Array.Empty<string>();
        }

        if (string.IsNullOrEmpty(boundary))
        {
            return Array.Empty<string>();
        }

        HashSet<string>? findings = null;
        request.EnableBuffering();
        try
        {
            var reader = new MultipartReader(boundary, request.Body);
            var parts = 0;
            MultipartSection? section;
            while (parts < settings.MaxPartsInspected && (section = await reader.ReadNextSectionAsync(ct).ConfigureAwait(false)) is not null)
            {
                if (!ContentDispositionHeaderValue.TryParse(section.ContentDisposition, out var disposition) ||
                    !disposition.IsFileDisposition())
                {
                    continue;
                }

                parts++;
                var fileName = HeaderUtilities.RemoveQuotes(
                    disposition.FileNameStar.HasValue ? disposition.FileNameStar : disposition.FileName).Value;

                InspectFileName(fileName, settings.DangerousExtensions, ref findings);
                await InspectMagicAsync(section.Body, ct, f => (findings ??= new HashSet<string>(StringComparer.Ordinal)).Add(f)).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or BadHttpRequestException or OperationCanceledException)
        {
            // Corpo truncado, multipart malformado ou conexão encerrada: sem inspeção, a requisição segue normalmente.
        }
        finally
        {
            request.Body.Position = 0;
        }

        return findings is null ? Array.Empty<string>() : findings.ToArray();
    }

    private static void InspectFileName(string? fileName, IReadOnlySet<string> dangerous, ref HashSet<string>? findings)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return;
        }

        // Só o nome, sem caminho (o cliente pode mandar separadores).
        var name = fileName.Replace('\\', '/');
        var slash = name.LastIndexOf('/');
        if (slash >= 0)
        {
            name = name[(slash + 1)..];
        }

        var segments = name.Split('.');
        if (segments.Length < 2)
        {
            return; // sem extensão
        }

        var lastExt = "." + segments[^1].ToLowerInvariant();
        if (dangerous.Contains(lastExt))
        {
            (findings ??= new HashSet<string>(StringComparer.Ordinal)).Add(DangerousExtension);
            return;
        }

        // Extensão perigosa fora da posição final (ex.: nota.php.jpg): bypass de upload clássico.
        for (var i = 1; i < segments.Length - 1; i++)
        {
            if (dangerous.Contains("." + segments[i].ToLowerInvariant()))
            {
                (findings ??= new HashSet<string>(StringComparer.Ordinal)).Add(DoubleExtension);
                return;
            }
        }
    }

    private static async ValueTask InspectMagicAsync(Stream body, CancellationToken ct, Action<string> add)
    {
        var head = new byte[MagicBytes];
        var read = 0;
        while (read < head.Length)
        {
            var n = await body.ReadAsync(head.AsMemory(read), ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            read += n;
        }

        var category = Classify(head.AsSpan(0, read));
        if (category is not null)
        {
            add(category);
        }
    }

    /// <summary>Classifica os primeiros bytes como executável, conteúdo ativo (HTML/SVG), ou nada.</summary>
    private static string? Classify(ReadOnlySpan<byte> head)
    {
        if (head.Length < 2)
        {
            return null;
        }

        // Executáveis binários por assinatura de bytes.
        if (head[0] == 0x4D && head[1] == 0x5A) // "MZ": PE (exe/dll)
        {
            return ExecutableContent;
        }

        if (head.Length >= 4)
        {
            if (head[0] == 0x7F && head[1] == 0x45 && head[2] == 0x4C && head[3] == 0x46) // ELF
            {
                return ExecutableContent;
            }

            // Mach-O (32/64, LE/BE) e classe Java / Mach-O fat (CA FE BA BE).
            uint m = (uint)(head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3]);
            if (m is 0xCAFEBABE or 0xFEEDFACE or 0xFEEDFACF or 0xCFFAEDFE or 0xCEFAEDFE)
            {
                return ExecutableContent;
            }
        }

        // Texto: shebang, PHP e HTML/SVG. Decodifica os bytes como Latin1 e procura marcadores.
        Span<char> chars = stackalloc char[head.Length];
        for (var i = 0; i < head.Length; i++)
        {
            var c = (char)head[i];
            chars[i] = char.IsWhiteSpace(c) ? ' ' : char.ToLowerInvariant(c);
        }

        var text = new string(chars).TrimStart();
        if (text.StartsWith("#!", StringComparison.Ordinal) || text.Contains("<?php", StringComparison.Ordinal))
        {
            return ExecutableContent;
        }

        if (text.StartsWith("<", StringComparison.Ordinal) &&
            (text.Contains("<script", StringComparison.Ordinal) ||
             text.Contains("<svg", StringComparison.Ordinal) ||
             text.Contains("<html", StringComparison.Ordinal) ||
             text.Contains("<!doctype html", StringComparison.Ordinal)))
        {
            return ActiveContent;
        }

        return null;
    }
}
