# KestrelWard.Posture — checagem de postura multi-nuvem (opt-in)

Analisador de conformidade **offline, read-only e opt-in**. Você exporta a configuração da **sua** infraestrutura
autorizada para um *snapshot* JSON e o analisador aponta problemas de postura que impactam a superfície protegida pelo
KestrelWard. Ele **não** chama APIs de nuvem, **não** lê credenciais e **não** toca a rede — é a antítese do
`KestrelWard.Adversary`.

> Limite honesto: KestrelWard **aponta e recomenda**; não corrige postura de nuvem nem a bloqueia na borda. Isto **não
> substitui** um CSPM completo (Prowler, ScoutSuite, Defender for Cloud). Cobre os poucos itens de maior impacto.

## O que checa

| Regra | Severidade | Explicação |
|-------|-----------|------------|
| `KW-POSTURE-TLS-PLAINTEXT` | high | HTTPS não é forçado (aceita texto-claro / sem redirect) |
| `KW-POSTURE-TLS-WEAK-VERSION` | high | Versão mínima de TLS < 1.2 |
| `KW-POSTURE-TLS-VERSION-UNKNOWN` | low | Versão mínima de TLS não declarada |
| `KW-POSTURE-TLS-NO-HSTS` | low | HSTS ausente num endpoint que força HTTPS |
| `KW-POSTURE-BUCKET-PUBLIC-WRITE` | high | Bucket com escrita pública |
| `KW-POSTURE-BUCKET-PUBLIC-READ` | high | Bucket com leitura pública |
| `KW-POSTURE-BUCKET-NO-PUBLIC-BLOCK` | medium | Bloqueio de acesso público desligado (defesa em profundidade) |
| `KW-POSTURE-DB-PUBLIC-INGRESS` | high | Banco exposto à internet (`0.0.0.0/0` ou IP público) |
| `KW-POSTURE-DB-NO-TLS` | high | Banco sem TLS obrigatório |
| `KW-POSTURE-EDGE-DISABLED` | medium | Camada KestrelWard não montada nesta borda |
| `KW-POSTURE-OPTIN-OFF` | info | Opt-in monitor-only recomendado está desligado |

## Como rodar

```bash
cd tools/KestrelWard.Posture
# uma nuvem
python posture_scan.py --snapshot gcp.json --out relatorio.md --json achados.json
# multi-nuvem (avalia tudo de uma vez)
python posture_scan.py --snapshot aws.json --snapshot gcp.json --snapshot azure.json
```

Sai com código != 0 se houver achado de severidade `>= --fail-on` (padrão `high`), para servir de gate opcional no seu
pipeline.

## Formato dos snapshots

Cada arquivo é um objeto JSON com o campo `provider`. Adaptadores: `aws`, `gcp`, `azure`, `cloudflare`, `nginx` e
`normalized` (o formato interno). Os adaptadores mapeiam os **campos que as regras usam**, não toda a API do provedor.

### `normalized` (formato interno / para quem já exporta pronto)

```json
{
  "provider": "normalized",
  "environment": "sectest",
  "tls_endpoints": [{"name": "lb", "https_enforced": true, "min_tls_version": "1.3", "hsts": true}],
  "buckets": [{"name": "assets", "public_access_blocked": true, "public_read": false, "public_write": false}],
  "databases": [{"name": "pg", "public_ingress": false, "tls_required": true, "open_cidrs": ["10.0.0.0/8"]}],
  "edges": [{"name": "api", "kestrelward_enabled": true,
             "monitor_only_optins": {"BodyInspectionEnabled": true, "ResponseInspectionEnabled": true,
                                     "UploadInspectionEnabled": true, "CsrfDetectionEnabled": true}}]
}
```

### `aws`

```json
{
  "provider": "aws",
  "s3_buckets": [{"Name": "logs", "PublicAccessBlock": {"BlockPublicAcls": true, "BlockPublicPolicy": true,
                  "IgnorePublicAcls": true, "RestrictPublicBuckets": true}, "Grants": [], "PolicyIsPublic": false}],
  "rds_instances": [{"DBInstanceIdentifier": "pg", "PubliclyAccessible": false, "TlsRequired": true,
                     "IngressCidrs": ["10.0.0.0/8"]}],
  "load_balancers": [{"Name": "alb", "RedirectHttpToHttps": true, "Hsts": true,
                      "Listeners": [{"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]}]
}
```

### `gcp`

```json
{
  "provider": "gcp",
  "gcs_buckets": [{"name": "assets", "iamConfiguration": {"publicAccessPrevention": "enforced"}, "iam_members": []}],
  "cloudsql_instances": [{"name": "db", "settings": {"ipConfiguration": {"ipv4Enabled": false, "requireSsl": true,
                          "authorizedNetworks": []}}}],
  "tls_endpoints": [{"name": "lb", "httpsRedirect": true, "minTlsVersion": "TLS_1_2", "hsts": true}]
}
```

### `azure`

```json
{
  "provider": "azure",
  "storage_accounts": [{"name": "sa", "allowBlobPublicAccess": false, "containers": [{"name": "c", "publicAccess": "None"}]}],
  "sql_servers": [{"name": "sql", "publicNetworkAccess": "Disabled", "minimalTlsVersion": "1.2", "firewallRules": []}],
  "frontends": [{"name": "fd", "httpsOnly": true, "minProtocolVersion": "TLS1_2", "hsts": true}]
}
```

### `cloudflare`

```json
{
  "provider": "cloudflare",
  "zones": [{"name": "ex.test", "settings": {"ssl": "strict", "always_use_https": true, "min_tls_version": "1.2",
             "security_header": {"strict_transport_security": {"enabled": true}}}}]
}
```

> Atenção ao modo `flexible` da Cloudflare: ele cifra só até a Cloudflare; da Cloudflare à origem o tráfego vai em
> texto-claro. O analisador **não** conta `flexible` como HTTPS forçado.

### `nginx`

```json
{ "provider": "nginx", "config": "server { listen 443 ssl; server_name ex.test; ssl_protocols TLSv1.2 TLSv1.3; }" }
```

O parser de nginx é best-effort para padrões comuns (`listen ... ssl`, `ssl_protocols`, `return 30x https://`,
`add_header Strict-Transport-Security`); não é um parser completo de configuração. Para configs complexas, prefira o
formato `normalized`.
