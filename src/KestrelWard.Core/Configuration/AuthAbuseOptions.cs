namespace KestrelWard.Core.Configuration;

/// <summary>
/// Configuração da detecção de abuso de autenticação e de API na borda (seção <c>KestrelWard:AuthAbuse</c>, Etapa 10).
/// </summary>
/// <remarks>
/// <para>
/// Os sinais produzidos aqui não bloqueiam nada sozinhos: eles alimentam a pontuação por ator do motor de resposta
/// graduada (Etapa 9), que decide observar, alertar, bloquear ou conter, conforme o modo (<c>Monitor</c>/<c>Enforce</c>).
/// </para>
/// <para>
/// <b>Escopo honesto:</b> vemos o que passa pela borda HTTP: o status da resposta do login, a estrutura do JWT e o
/// padrão de acesso a recursos. Não validamos a assinatura do JWT (a chave fica no IdP/backend) e não vemos o interior
/// do servidor OAuth. Uma rejeição de token é inferida do <c>401</c> devolvido pelo backend.
/// </para>
/// </remarks>
public sealed class AuthAbuseOptions
{
    /// <summary>Liga a detecção de abuso de autenticação/API. Padrão: <c>true</c>.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Caminhos de login (comparação exata, sem diferenciar maiúsculas), observados apenas em <c>POST</c>.
    /// O padrão cobre nomes comuns; ajuste para a sua aplicação (ex.: <c>/api/auth/login</c> no verb).
    /// </summary>
    public List<string> LoginPaths { get; set; } = new()
    {
        "/login",
        "/signin",
        "/account/login",
        "/api/login",
        "/api/auth/login",
        "/api/token",
        "/connect/token",
        "/oauth/token",
    };

    /// <summary>
    /// Status que indicam falha de login (padrão: <c>401</c> e <c>403</c>). Ignorado quando
    /// <see cref="LoginSuccessStatusCodes"/> estiver preenchido.
    /// </summary>
    public List<int> LoginFailureStatusCodes { get; set; } = new() { 401, 403 };

    /// <summary>
    /// Para logins que respondem <c>200</c> mesmo na falha (ex.: MVC que redesenha o formulário): quando preenchido, todo
    /// status fora desta lista conta como falha (ex.: <c>[302]</c> para um login que redireciona no sucesso).
    /// Erros de servidor (<c>5xx</c>) e <c>429</c> nunca contam como falha de credencial.
    /// </summary>
    public List<int> LoginSuccessStatusCodes { get; set; } = new();

    /// <summary>
    /// Campos do corpo do login (JSON de primeiro nível ou formulário) que identificam a conta, para detectar credential
    /// stuffing e ataques a uma conta. O valor é transformado em HMAC com chave aleatória do processo e nunca é
    /// registrado em claro. Campos de senha nunca são lidos. Lista vazia desliga a leitura do corpo.
    /// </summary>
    public List<string> AccountFields { get; set; } = new() { "username", "email", "login", "user", "cpf" };

    /// <summary>Tamanho máximo do corpo de login lido para extrair a conta (padrão 8 KiB). Corpos maiores são ignorados.</summary>
    public int MaxLoginBodyBytes { get; set; } = 8 * 1024;

    /// <summary>Janela deslizante das contagens de autenticação e de enumeração, em segundos (padrão 300).</summary>
    public int WindowSeconds { get; set; } = 300;

    /// <summary>
    /// Falhas de login do mesmo ator na janela que caracterizam força bruta (padrão 10). A partir daí, cada nova
    /// tentativa de login do ator é marcada antes de chegar ao backend (e bloqueada em Enforce).
    /// </summary>
    public int BruteForceFailuresPerActor { get; set; } = 10;

    /// <summary>
    /// Contas distintas com falha a partir do mesmo ator na janela que caracterizam credential stuffing (padrão 5).
    /// </summary>
    public int StuffingDistinctAccountsPerActor { get; set; } = 5;

    /// <summary>
    /// Atores distintos com falha na mesma conta, na janela, que caracterizam ataque distribuído a uma conta (padrão 5).
    /// Só gera alerta: bloquear a conta seria entregar ao atacante um botão para trancar a vítima.
    /// </summary>
    public int TargetedAccountDistinctActors { get; set; } = 5;

    /// <summary>
    /// Falhas de login por minuto, somando todos os atores, que caracterizam uma onda de stuffing distribuída (padrão 120).
    /// Só gera alerta.
    /// </summary>
    public int GlobalLoginFailuresPerMinute { get; set; } = 120;

    /// <summary>
    /// Algoritmos de JWT aceitos pela aplicação (ex.: <c>["RS256"]</c>). Vazio (padrão) desliga a regra de confusão de
    /// algoritmo; <c>none</c> é sempre suspeito.
    /// </summary>
    public List<string> ExpectedJwtAlgorithms { get; set; } = new();

    /// <summary>
    /// Hosts aceitos nos cabeçalhos <c>jku</c>/<c>x5u</c> do JWT. Fora desta lista (vazia por padrão), qualquer
    /// <c>jku</c>, <c>x5u</c> ou <c>jwk</c> embutido é tratado como tentativa de injetar a chave de verificação.
    /// </summary>
    public List<string> TrustedJwksHosts { get; set; } = new();

    /// <summary>
    /// Idade (dias desde o <c>exp</c>) a partir da qual um JWT vencido é tratado como token antigo/roubado sendo
    /// reapresentado (padrão 7). Tokens vencidos há pouco são comportamento normal de cliente e não pontuam.
    /// </summary>
    public int StaleJwtDays { get; set; } = 7;

    /// <summary>
    /// JWTs distintos e ainda válidos rejeitados (<c>401</c>) do mesmo ator na janela que caracterizam forja/adulteração
    /// de token (padrão 5).
    /// </summary>
    public int ForgedTokenRejectionsPerActor { get; set; } = 5;

    /// <summary>
    /// Reapresentações do mesmo JWT ainda válido já rejeitado (<c>401</c>) na janela que caracterizam replay de token
    /// revogado (padrão 10).
    /// </summary>
    public int RejectedTokenReplaysPerActor { get; set; } = 10;

    /// <summary>
    /// Origens (IPs) distintas aceitas com o mesmo token na janela a partir das quais se suspeita de sequestro ou
    /// compartilhamento de sessão (padrão 4). Só gera alerta: não há como saber, só pela borda, qual origem é a vítima.
    /// </summary>
    public int MaxOriginsPerToken { get; set; } = 4;

    /// <summary>
    /// IDs numéricos distintos acessados pelo mesmo ator na mesma rota, na janela, para avaliar enumeração (padrão 25).
    /// </summary>
    public int EnumerationDistinctIds { get; set; } = 25;

    /// <summary>
    /// Fração mínima de respostas negadas (<c>401</c>/<c>403</c>/<c>404</c>) entre esses IDs para caracterizar
    /// enumeração / BOLA (padrão 0,6). Usuários legítimos abrem recursos que existem e são deles.
    /// </summary>
    public double EnumerationDeniedRatio { get; set; } = 0.6;

    /// <summary>
    /// IDs distintos na mesma rota, mesmo com sucesso, que caracterizam varredura de objetos (padrão 100). Cobre o caso
    /// perigoso de BOLA real, em que o backend devolve <c>200</c> para objetos de outros usuários. Pontua pouco e não bloqueia.
    /// </summary>
    public int EnumerationScrapeIds { get; set; } = 100;

    /// <summary>
    /// Comprimento mínimo de uma corrida de IDs <b>consecutivos</b> com resposta negada, na mesma rota e ator, que
    /// caracteriza sondagem de IDOR/BOLA (<c>KW-API-BOLA</c>, padrão 6). É um sinal mais específico que a enumeração por
    /// volume: paginar recursos que existem devolve <c>200</c>, não entra na corrida. Pontua o ator, mas não bloqueia a
    /// requisição sozinho (a enumeração por volume continua sendo o gatilho de bloqueio).
    /// </summary>
    public int BolaSequentialRun { get; set; } = 6;

    /// <summary>
    /// Liga a heurística de CSRF na borda (padrão <c>true</c>). O sinal <c>KW-AUTH-CSRF</c> é <b>só de alerta</b>: nunca
    /// pontua nem bloqueia (a requisição parte do navegador da vítima). Só dá visibilidade; a defesa real é o cookie
    /// <c>SameSite</c> e o antiforgery do app.
    /// </summary>
    public bool CsrfDetectionEnabled { get; set; } = true;

    /// <summary>
    /// Origens legítimas, além da própria aplicação, aceitas em mutações cross-origin (ex.: um SPA em outro domínio).
    /// Aceita a forma completa (<c>https://app.exemplo.com</c>) ou o host nu (<c>app.exemplo.com</c>); só o host é
    /// comparado. Vazio (padrão): apenas a própria origem é confiável.
    /// </summary>
    public List<string> CsrfTrustedOrigins { get; set; } = new();

    /// <summary>
    /// Também marca como possível CSRF uma mutação com cookie quando <b>nem</b> <c>Origin</c> <b>nem</b> <c>Referer</c>
    /// vêm na requisição (padrão <c>false</c>, por ser ruidoso: muitos clientes legítimos omitem os dois).
    /// </summary>
    public bool CsrfFlagMissingOriginReferer { get; set; }

    /// <summary>Teto de chaves rastreadas por tabela (atores, contas, tokens, rotas). Padrão 50.000.</summary>
    public int MaxTrackedKeys { get; set; } = 50_000;
}
