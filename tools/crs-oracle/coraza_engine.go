// Motor coraza: roda o OWASP Core Rule Set de verdade via Coraza (SecLang/ModSecurity em Go). É o caminho de
// paridade plena da ADR 028/029 — transformações, avaliação por ARGS, anomaly scoring com limiar e libinjection,
// tudo o que o motor leve em C# do Core não faz. As regras do CRS vêm embutidas no módulo coraza-coreruleset
// (embed.FS), então o binário não precisa de arquivos externos em runtime — continua um container estático.
package main

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
)

const (
	maxReportedRules = 25 // teto de ids/mensagens no veredito, p/ não inchar o payload de volta
	corazaEngineName = "coraza"
)

// scoreRe extrai o total do anomaly score da mensagem da regra de bloqueio do CRS (949110):
// "Inbound Anomaly Score Exceeded (Total Score: 10)".
var scoreRe = regexp.MustCompile(`Score:\s*(\d+)`)

type corazaEngine struct {
	waf coraza.WAF
}

// newCorazaEngine constrói o WAF uma vez, carregando o CRS completo. SecRuleEngine On faz a regra 949110
// gerar interrupção quando o score passa do limiar — é assim que lemos "o CRS bloquearia" (o Core continua
// monitor-only por padrão; quem decide bloquear de fato é o Core, não o sidecar).
func newCorazaEngine() (*corazaEngine, error) {
	waf, err := coraza.NewWAF(
		coraza.NewWAFConfig().
			WithRootFS(coreruleset.FS).
			WithDirectives(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
SecRuleEngine On
`),
	)
	if err != nil {
		return nil, fmt.Errorf("coraza.NewWAF: %w", err)
	}
	return &corazaEngine{waf: waf}, nil
}

func (*corazaEngine) name() string { return corazaEngineName }

func (e *corazaEngine) evaluate(req evalRequest) evalResponse {
	resp := evalResponse{MatchedRuleIDs: []string{}, Messages: []string{}}

	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	method := req.Method
	if method == "" {
		method = "GET"
	}
	tx.ProcessConnection("127.0.0.1", 0, "127.0.0.1", 0)
	tx.ProcessURI(req.URI, method, "HTTP/1.1")

	// Popular ARGS_GET explicitamente: ProcessURI não garante alimentar os argumentos de query (doc da interface).
	if u, err := url.Parse(req.URI); err == nil {
		for k, vs := range u.Query() {
			for _, v := range vs {
				tx.AddGetRequestArgument(k, v)
			}
		}
	}

	hasContentLength := false
	hasHost := false
	for k, v := range req.Headers {
		if v == "" {
			continue
		}
		tx.AddRequestHeader(k, v)
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length":
			hasContentLength = true
		case "Host":
			hasHost = true
		}
	}
	// O canal loopback do Core (política "Equilibrada") não envia Host — o oráculo avalia conteúdo de ataque,
	// não roteamento de virtual-host. Sem um Host, o CRS dispara 920280 ("Missing Host Header") em TODO request
	// e marcaria benignos como bloqueados. Sintetiza um Host interno quando ausente; se o chamador mandar um
	// Host real (ataque de host header), ele é usado como veio.
	if !hasHost {
		tx.AddRequestHeader("Host", "localhost")
	}
	// Sem Content-Length, o CRS dispara a 920180 ("POST without Content-Length") — ruído que não é ataque.
	// O sidecar conhece o tamanho do corpo recebido, então preenche quando o chamador não mandou.
	if req.Body != "" && !hasContentLength {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(req.Body)))
	}
	tx.ProcessRequestHeaders()

	if req.Body != "" {
		_, _, _ = tx.WriteRequestBody([]byte(req.Body))
	}
	// Chamado mesmo sem corpo: é o que dispara as regras de fase 2 (SQLi 942xxx, XSS 941xxx) sobre a query.
	_, _ = tx.ProcessRequestBody()

	seen := map[int]bool{}
	for _, mr := range tx.MatchedRules() {
		id := mr.Rule().ID()

		// Regra de bloqueio do CRS: carrega o total do anomaly score na mensagem.
		if id == 949110 {
			if m := scoreRe.FindStringSubmatch(mr.Message()); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					resp.AnomalyScore = n
				}
			}
			continue
		}
		// Regras de infraestrutura/somatório do CRS, sem sinal de ataque:
		//   900xxx/901xxx — init e setup (ex.: 901340 "Enabling body inspection");
		//   949xxx        — avaliação de bloqueio/anomaly scoring por PL;
		//   980xxx        — correlação/sumário final.
		if id < 910000 || (id >= 949000 && id < 950000) || (id >= 980000 && id < 981000) {
			continue
		}
		if mr.Message() == "" || seen[id] {
			continue
		}
		seen[id] = true
		if len(resp.MatchedRuleIDs) >= maxReportedRules {
			continue
		}
		resp.MatchedRuleIDs = append(resp.MatchedRuleIDs, strconv.Itoa(id))
		msg := mr.Message()
		if d := mr.Data(); d != "" {
			msg = msg + " | " + d
		}
		resp.Messages = append(resp.Messages, msg)
	}

	// "O CRS bloquearia" = houve interrupção disruptiva (949110 excedeu o limiar de inbound).
	if it := tx.Interruption(); it != nil {
		resp.Blocked = true
		// Se por algum motivo a mensagem da 949110 não trouxe o número, garante score > 0 ao bloquear.
		if resp.AnomalyScore == 0 {
			resp.AnomalyScore = len(resp.MatchedRuleIDs) * 5
		}
	}
	return resp
}
