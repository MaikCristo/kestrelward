# Prova de detecção por assinaturas — KestrelWard (Etapa 8)

- Engajamento: `eng-etapa8-local`
- Sondas no corpus: **48** · observadas no OCSF: **48** · detectadas pela família esperada: **48** (100% das observadas)
- Regras distintas acionadas: **133** · CWEs: CWE-113, CWE-1321, CWE-1336, CWE-1395, CWE-172, CWE-200, CWE-22, CWE-502, CWE-506, CWE-538, CWE-601, CWE-611, CWE-643, CWE-78, CWE-79, CWE-89, CWE-90, CWE-917, CWE-918, CWE-94, CWE-943, CWE-98

> Somente detecção/telemetria: o defensor **não** bloqueia por assinatura. Sonda não observada = não chegou
> ao defensor (rede, rota, contenção de IP) — não é o mesmo que detecção falha.

| Família | Enviadas | Observadas | Detectadas |
|---|---:|---:|---:|
| `KW-SIG-CMDI` | 4 | 4 | 4 |
| `KW-SIG-CODEI` | 1 | 1 | 1 |
| `KW-SIG-CRLF` | 1 | 1 | 1 |
| `KW-SIG-CVE` | 2 | 2 | 2 |
| `KW-SIG-DESER` | 2 | 2 | 2 |
| `KW-SIG-ELI` | 2 | 2 | 2 |
| `KW-SIG-EVASION` | 2 | 2 | 2 |
| `KW-SIG-FILE` | 3 | 3 | 3 |
| `KW-SIG-JNDI` | 2 | 2 | 2 |
| `KW-SIG-LDAPI` | 1 | 1 | 1 |
| `KW-SIG-LFI` | 1 | 1 | 1 |
| `KW-SIG-NOSQLI` | 2 | 2 | 2 |
| `KW-SIG-OAST` | 1 | 1 | 1 |
| `KW-SIG-PROTO` | 1 | 1 | 1 |
| `KW-SIG-RECON` | 2 | 2 | 2 |
| `KW-SIG-REDIRECT` | 1 | 1 | 1 |
| `KW-SIG-SCANNER` | 3 | 3 | 3 |
| `KW-SIG-SQLI` | 4 | 4 | 4 |
| `KW-SIG-SSRF` | 3 | 3 | 3 |
| `KW-SIG-SSTI` | 2 | 2 | 2 |
| `KW-SIG-TRAVERSAL` | 2 | 2 | 2 |
| `KW-SIG-WEBSHELL` | 1 | 1 | 1 |
| `KW-SIG-XPATHI` | 1 | 1 | 1 |
| `KW-SIG-XSS` | 3 | 3 | 3 |
| `KW-SIG-XXE` | 1 | 1 | 1 |

| Sonda | Família esperada | Resultado | Regras | CWE |
|---|---|---|---|---|
| `sqli-union` | `KW-SIG-SQLI` | ✅ detectada | KW-SIG-SQLI-0001, KW-SIG-SQLI-0171, KW-SIG-SQLI-0204 | CWE-89 |
| `sqli-tautology` | `KW-SIG-SQLI` | ✅ detectada | KW-SIG-SQLI-0125, KW-SIG-SQLI-0179 | CWE-89 |
| `sqli-time` | `KW-SIG-SQLI` | ✅ detectada | KW-SIG-SQLI-0143, KW-SIG-SQLI-0194 | CWE-89 |
| `sqli-comment-evasion` | `KW-SIG-SQLI` | ✅ detectada | KW-SIG-SQLI-0001, KW-SIG-SQLI-0204 | CWE-89 |
| `xss-script` | `KW-SIG-XSS` | ✅ detectada | KW-SIG-XSS-0001, KW-SIG-XSS-0002, KW-SIG-XSS-0089, KW-SIG-XSS-0112 … | CWE-79 |
| `xss-handler` | `KW-SIG-XSS` | ✅ detectada | KW-SIG-XSS-0027, KW-SIG-XSS-0112, KW-SIG-XSS-0152, KW-SIG-XSS-0194 … | CWE-79 |
| `xss-svg` | `KW-SIG-XSS` | ✅ detectada | KW-SIG-XSS-0009, KW-SIG-XSS-0113, KW-SIG-XSS-0151, KW-SIG-XSS-0194 … | CWE-79 |
| `traversal-raw` | `KW-SIG-TRAVERSAL` | ✅ detectada | KW-SIG-FILE-0165, KW-SIG-FILE-0200, KW-SIG-TRAVERSAL-0001, KW-SIG-TRAVERSAL-0050 | CWE-538, CWE-22 |
| `traversal-double-encoded` | `KW-SIG-TRAVERSAL` | ✅ detectada | KW-SIG-TRAVERSAL-0001, KW-SIG-TRAVERSAL-0010, KW-SIG-EVASION-0003, KW-SIG-EVASION-0004 | CWE-22, CWE-172 |
| `file-passwd` | `KW-SIG-FILE` | ✅ detectada | KW-SIG-FILE-0001, KW-SIG-TRAVERSAL-0045 | CWE-538, CWE-22 |
| `file-dotenv` | `KW-SIG-FILE` | ✅ detectada | KW-SIG-FILE-0401 | CWE-538 |
| `file-git` | `KW-SIG-FILE` | ✅ detectada | KW-SIG-FILE-0243, KW-SIG-RECON-0022 | CWE-538, CWE-200 |
| `cmdi-semicolon` | `KW-SIG-CMDI` | ✅ detectada | KW-SIG-CMDI-0005 | CWE-78 |
| `cmdi-subshell` | `KW-SIG-CMDI` | ✅ detectada | KW-SIG-CMDI-0006, KW-SIG-CMDI-0218 | CWE-78 |
| `cmdi-revshell` | `KW-SIG-CMDI` | ✅ detectada | KW-SIG-CMDI-0222, KW-SIG-CMDI-0224, KW-SIG-CMDI-0226 | CWE-78 |
| `cmdi-powershell` | `KW-SIG-CMDI` | ✅ detectada | KW-SIG-CMDI-0284 | CWE-78 |
| `lfi-wrapper` | `KW-SIG-LFI` | ✅ detectada | KW-SIG-LFI-0001, KW-SIG-LFI-0002, KW-SIG-LFI-0009, KW-SIG-LFI-0043 … | CWE-98, CWE-918 |
| `ssti-jinja` | `KW-SIG-SSTI` | ✅ detectada | KW-SIG-SSTI-0001, KW-SIG-SSTI-0003, KW-SIG-SSTI-0012, KW-SIG-SSTI-0142 | CWE-1336 |
| `ssti-dunder` | `KW-SIG-SSTI` | ✅ detectada | KW-SIG-SSTI-0025, KW-SIG-SSTI-0026, KW-SIG-SSTI-0027, KW-SIG-SSTI-0043 … | CWE-1336 |
| `ssrf-metadata` | `KW-SIG-SSRF` | ✅ detectada | KW-SIG-SSRF-0001, KW-SIG-SSRF-0011, KW-SIG-SSRF-0015, KW-SIG-SSRF-0093 | CWE-918 |
| `ssrf-gcp` | `KW-SIG-SSRF` | ✅ detectada | KW-SIG-SSRF-0006, KW-SIG-SSRF-0007, KW-SIG-SSRF-0008, KW-SIG-SSRF-0009 | CWE-918 |
| `ssrf-localhost` | `KW-SIG-SSRF` | ✅ detectada | KW-SIG-SSRF-0088 | CWE-918 |
| `xxe-entity` | `KW-SIG-XXE` | ✅ detectada | KW-SIG-XXE-0001, KW-SIG-XXE-0002, KW-SIG-XXE-0005, KW-SIG-XXE-0029 … | CWE-611, CWE-538, CWE-98 |
| `deser-java` | `KW-SIG-DESER` | ✅ detectada | KW-SIG-DESER-0001 | CWE-502 |
| `deser-php` | `KW-SIG-DESER` | ✅ detectada | KW-SIG-DESER-0112 | CWE-502 |
| `jndi-log4shell` | `KW-SIG-JNDI` | ✅ detectada | KW-SIG-JNDI-0001, KW-SIG-JNDI-0002, KW-SIG-JNDI-0040, KW-SIG-JNDI-0060 … | CWE-917, CWE-918 |
| `jndi-obfuscated` | `KW-SIG-JNDI` | ✅ detectada | KW-SIG-CODEI-0066, KW-SIG-JNDI-0012, KW-SIG-JNDI-0017, KW-SIG-JNDI-0019 … | CWE-94, CWE-917, CWE-918 |
| `eli-ognl` | `KW-SIG-ELI` | ✅ detectada | KW-SIG-ELI-0001, KW-SIG-ELI-0003, KW-SIG-ELI-0004, KW-SIG-ELI-0005 … | CWE-917 |
| `eli-spel` | `KW-SIG-ELI` | ✅ detectada | KW-SIG-CMDI-0278, KW-SIG-CODEI-0127, KW-SIG-DESER-0005, KW-SIG-ELI-0028 … | CWE-78, CWE-94, CWE-502, CWE-917 |
| `nosqli-ne` | `KW-SIG-NOSQLI` | ✅ detectada | KW-SIG-NOSQLI-0001, KW-SIG-NOSQLI-0091 | CWE-943 |
| `nosqli-where` | `KW-SIG-NOSQLI` | ✅ detectada | KW-SIG-NOSQLI-0038, KW-SIG-SQLI-0194 | CWE-943, CWE-89 |
| `crlf-setcookie` | `KW-SIG-CRLF` | ✅ detectada | KW-SIG-CRLF-0001, KW-SIG-CRLF-0002, KW-SIG-CRLF-0036 | CWE-113 |
| `redirect-backslash` | `KW-SIG-REDIRECT` | ✅ detectada | KW-SIG-REDIRECT-0048, KW-SIG-REDIRECT-0051 | CWE-601 |
| `ldapi` | `KW-SIG-LDAPI` | ✅ detectada | KW-SIG-LDAPI-0001, KW-SIG-LDAPI-0005, KW-SIG-LDAPI-0019, KW-SIG-LDAPI-0020 | CWE-90 |
| `xpathi` | `KW-SIG-XPATHI` | ✅ detectada | KW-SIG-XPATHI-0001, KW-SIG-XPATHI-0002 | CWE-643 |
| `proto-pollution` | `KW-SIG-PROTO` | ✅ detectada | KW-SIG-PROTO-0001, KW-SIG-PROTO-0005 | CWE-1321 |
| `codei-php` | `KW-SIG-CODEI` | ✅ detectada | KW-SIG-CODEI-0001, KW-SIG-CODEI-0007, KW-SIG-XSS-0107 | CWE-94, CWE-79 |
| `webshell-path` | `KW-SIG-WEBSHELL` | ✅ detectada | KW-SIG-WEBSHELL-0001 | CWE-506 |
| `scanner-ua` | `KW-SIG-SCANNER` | ✅ detectada | KW-SIG-SCANNER-0001 | CWE-200 |
| `scanner-nuclei` | `KW-SIG-SCANNER` | ✅ detectada | KW-SIG-SCANNER-0003, KW-SIG-SCANNER-0073 | CWE-200 |
| `oast-domain` | `KW-SIG-OAST` | ✅ detectada | KW-SIG-OAST-0002 | CWE-918 |
| `recon-wordpress` | `KW-SIG-RECON` | ✅ detectada | KW-SIG-RECON-0001 | CWE-200 |
| `recon-actuator` | `KW-SIG-RECON` | ✅ detectada | KW-SIG-RECON-0028 | CWE-200 |
| `cve-phpunit` | `KW-SIG-CVE` | ✅ detectada | KW-SIG-CVE-0001, KW-SIG-RECON-0212, KW-SIG-RECON-0213 | CWE-1395, CWE-200 |
| `cve-spring4shell` | `KW-SIG-CVE` | ✅ detectada | KW-SIG-CVE-0018, KW-SIG-ELI-0022, KW-SIG-ELI-0023, KW-SIG-ELI-0024 | CWE-1395, CWE-917 |
| `cve-shellshock-ua` | `KW-SIG-SCANNER` | ✅ detectada | KW-SIG-SCANNER-0096, KW-SIG-RECON-0064 | CWE-78, CWE-200 |
| `evasion-nullbyte` | `KW-SIG-EVASION` | ✅ detectada | KW-SIG-LFI-0048, KW-SIG-EVASION-0001 | CWE-98, CWE-172 |
| `evasion-overlong` | `KW-SIG-EVASION` | ✅ detectada | KW-SIG-TRAVERSAL-0016, KW-SIG-EVASION-0011, KW-SIG-EVASION-0035 | CWE-22, CWE-172 |
