namespace KestrelWard.Core.Workload;

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Etapa 11: pedido de contenção de workload, emitido pelo app protegido e assinado (ECDSA P-256) para o
/// <c>KestrelWard.Responder</c>. É um <b>pedido</b>, não uma ordem: o Responder decide o alvo pela própria política,
/// confere a assinatura, a validade e o nonce, e por padrão aguarda aprovação humana.
/// </summary>
/// <remarks>
/// O pedido nunca carrega segredo, token, corpo de requisição nem dado pessoal: só ids de sinais, o caminho já
/// sanitizado e o id da credencial isca (não o valor).
/// </remarks>
public sealed record ContainmentRequest
{
    /// <summary>Versão do contrato.</summary>
    [JsonPropertyName("version")]
    public int Version { get; init; } = 1;

    /// <summary>Id único do pedido (auditoria e deduplicação).</summary>
    [JsonPropertyName("request_id")]
    public required string RequestId { get; init; }

    /// <summary>Identidade do emissor na política do Responder. Deve coincidir com o <c>kid</c> da assinatura.</summary>
    [JsonPropertyName("emitter_id")]
    public required string EmitterId { get; init; }

    /// <summary>
    /// Que workload o emissor aponta: <see cref="ContainmentTargetKinds.Self"/> (o próprio emissor) ou
    /// <see cref="ContainmentTargetKinds.SourceIp"/> (o workload interno dono do IP que reusou a isca).
    /// </summary>
    [JsonPropertyName("target_kind")]
    public required string TargetKind { get; init; }

    /// <summary>Dica de instância/revisão do emissor (ex.: <c>K_REVISION</c>). Nunca escolhe o alvo; o adaptador a confere.</summary>
    [JsonPropertyName("instance_hint")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? InstanceHint { get; init; }

    /// <summary>IP interno de origem, só quando <see cref="TargetKind"/> é <see cref="ContainmentTargetKinds.SourceIp"/>.</summary>
    [JsonPropertyName("source_ip")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SourceIp { get; init; }

    /// <summary>Sinais que motivaram o pedido.</summary>
    [JsonPropertyName("signals")]
    public required IReadOnlyList<ContainmentSignal> Signals { get; init; }

    /// <summary>Severidade OCSF (1–5) do sinal mais grave.</summary>
    [JsonPropertyName("severity_id")]
    public int SeverityId { get; init; }

    /// <summary>Evidência mínima, já sanitizada.</summary>
    [JsonPropertyName("evidence")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ContainmentEvidence? Evidence { get; init; }

    /// <summary>Emissão (Unix, segundos).</summary>
    [JsonPropertyName("issued_at")]
    public long IssuedAt { get; init; }

    /// <summary>Vencimento (Unix, segundos). Depois disso o Responder recusa o pedido.</summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }

    /// <summary>Valor aleatório de uso único (anti-replay).</summary>
    [JsonPropertyName("nonce")]
    public required string Nonce { get; init; }
}

/// <summary>Tipos de alvo de um <see cref="ContainmentRequest"/>.</summary>
public static class ContainmentTargetKinds
{
    /// <summary>O próprio workload emissor (web shell, credencial isca saindo pelo egress, acesso a metadados).</summary>
    public const string Self = "self";

    /// <summary>O workload interno dono do IP de origem (reuso de credencial isca de dentro da rede).</summary>
    public const string SourceIp = "source_ip";
}

/// <summary>Sinal resumido dentro do pedido de contenção.</summary>
/// <param name="Id">Id do sinal (ex.: <c>KW-WORKLOAD-WEBSHELL</c>).</param>
/// <param name="SeverityId">Severidade OCSF (1–5).</param>
/// <param name="MitreAttackId">Técnica MITRE ATT&amp;CK.</param>
/// <param name="Cwe">CWE associado.</param>
public sealed record ContainmentSignal(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("severity_id")] int SeverityId,
    [property: JsonPropertyName("mitre_attack_id")] string MitreAttackId,
    [property: JsonPropertyName("cwe")] string Cwe);

/// <summary>Evidência sanitizada que acompanha o pedido.</summary>
public sealed record ContainmentEvidence
{
    /// <summary>Caminho da requisição, já sanitizado.</summary>
    [JsonPropertyName("path")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Path { get; init; }

    /// <summary>Status HTTP observado.</summary>
    [JsonPropertyName("http_status")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? HttpStatus { get; init; }

    /// <summary>Id da credencial isca (nunca o valor).</summary>
    [JsonPropertyName("canary_key_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CanaryKeyId { get; init; }

    /// <summary>Host de destino da chamada de saída suspeita.</summary>
    [JsonPropertyName("egress_host")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EgressHost { get; init; }
}

/// <summary>
/// Assinatura dos pedidos de contenção: ECDSA P-256 com SHA-256 (formato IEEE P1363, <c>r||s</c>) sobre os bytes
/// exatos do corpo. O cabeçalho <see cref="HeaderName"/> leva <c>kid=&lt;emissor&gt;,alg=ES256,sig=&lt;base64url&gt;</c>.
/// </summary>
/// <remarks>
/// Assinatura assimétrica: o app guarda só a chave privada dele; o Responder guarda só as públicas. Quem compromete o
/// Responder não consegue se passar por um app, e cada app só fala por si.
/// </remarks>
public static class ContainmentSigning
{
    /// <summary>Cabeçalho HTTP da assinatura.</summary>
    public const string HeaderName = "X-KestrelWard-Containment-Signature";

    /// <summary>Algoritmo aceito.</summary>
    public const string Algorithm = "ES256";

    /// <summary>Opções JSON do contrato.</summary>
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        // Estrito: nomes exatos, números só como número, nada de comentários ou vírgula sobrando.
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 8,
    };

    /// <summary>Serializa o pedido nos bytes que serão assinados e enviados.</summary>
    public static byte[] Serialize(ContainmentRequest request) => JsonSerializer.SerializeToUtf8Bytes(request, JsonOptions);

    /// <summary>Lê um pedido; <c>null</c> se o JSON for inválido.</summary>
    public static ContainmentRequest? Deserialize(ReadOnlySpan<byte> body)
    {
        try
        {
            return JsonSerializer.Deserialize<ContainmentRequest>(body, JsonOptions);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Importa uma chave ECDSA P-256 (privada ou pública) em PEM. Recusa outras curvas.</summary>
    /// <exception cref="CryptographicException">PEM inválido ou curva diferente de P-256.</exception>
    public static ECDsa ImportKey(string pem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pem);
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            if (key.KeySize != 256)
            {
                throw new CryptographicException("A chave de contenção deve ser ECDSA P-256.");
            }

            return key;
        }
        catch (ArgumentException ex)
        {
            // ImportFromPem sinaliza PEM sem chave reconhecível com ArgumentException: normaliza para um único tipo.
            key.Dispose();
            throw new CryptographicException("PEM sem chave ECDSA reconhecível.", ex);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>Assina o corpo e devolve o valor do cabeçalho <see cref="HeaderName"/>.</summary>
    public static string Sign(ReadOnlySpan<byte> body, string keyId, ECDsa privateKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentNullException.ThrowIfNull(privateKey);
        var signature = privateKey.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"kid={keyId},alg={Algorithm},sig={Base64UrlEncode(signature)}";
    }

    /// <summary>Extrai <c>kid</c> e a assinatura do cabeçalho. <c>false</c> se o formato ou o algoritmo forem outros.</summary>
    public static bool TryParseHeader(string? header, out string keyId, out byte[] signature)
    {
        keyId = string.Empty;
        signature = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(header) || header.Length > 1024)
        {
            return false;
        }

        string? kid = null, alg = null, sig = null;
        foreach (var part in header.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0)
            {
                return false;
            }

            var name = part[..eq];
            var value = part[(eq + 1)..];
            switch (name)
            {
                case "kid" when kid is null: kid = value; break;
                case "alg" when alg is null: alg = value; break;
                case "sig" when sig is null: sig = value; break;
                default: return false; // campo repetido ou desconhecido: recusa (sem ambiguidade)
            }
        }

        if (string.IsNullOrEmpty(kid) || alg != Algorithm || sig is null || !TryBase64UrlDecode(sig, out var bytes) || bytes.Length != 64)
        {
            return false;
        }

        keyId = kid;
        signature = bytes;
        return true;
    }

    /// <summary>Confere a assinatura do corpo com a chave pública do emissor.</summary>
    public static bool Verify(ReadOnlySpan<byte> body, ReadOnlySpan<byte> signature, ECDsa publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        return signature.Length == 64 &&
            publicKey.VerifyData(body, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <summary>Base64url sem preenchimento.</summary>
    public static string Base64UrlEncode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Decodifica base64url (com ou sem preenchimento).</summary>
    public static bool TryBase64UrlDecode(string text, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (text.Length > 512)
        {
            return false;
        }

        var s = text.Replace('-', '+').Replace('_', '/');
        s = (s.Length % 4) switch { 2 => s + "==", 3 => s + "=", 0 => s, _ => string.Empty };
        if (s.Length == 0 && text.Length != 0)
        {
            return false;
        }

        var buffer = new byte[s.Length];
        if (!Convert.TryFromBase64String(s, buffer, out var written))
        {
            return false;
        }

        bytes = buffer[..written];
        return true;
    }

    /// <summary>Nonce aleatório de 128 bits em base64url.</summary>
    public static string NewNonce() => Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
}
