// Command crs-oracle é o serviço satélite em Go que o KestrelWard consulta para detecção de WAF com paridade
// (ADR 029). Esta primeira versão usa libinjection (SQLi/XSS) — o degrau mínimo. Um próximo passo troca/soma o
// motor Coraza (CRS completo: transformações, ARGS, anomaly scoring) sem mudar o contrato HTTP abaixo.
//
// Contrato (POST /evaluate), espelha KestrelWard.Core.Detection.Crs.ICrsOracle:
//
//	entrada : {"method":"GET","uri":"/x?q=...","headers":{"User-Agent":"..."},"body":"..."}
//	saída   : {"blocked":true,"anomaly_score":10,"matched_rule_ids":["libinjection-sqli"],"messages":["..."]}
//
// Postura: roda em loopback, ao lado do app; o Core trata timeout/erro como fail-open. Nunca receba segredos reais.
//
// Compilado e testado com Go 1.27.5 (go vet + go test verdes). Build/execução — ver README.md.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	libinjection "github.com/corazawaf/libinjection-go"
)

type evalRequest struct {
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type evalResponse struct {
	Blocked        bool     `json:"blocked"`
	AnomalyScore   int      `json:"anomaly_score"`
	MatchedRuleIDs []string `json:"matched_rule_ids"`
	Messages       []string `json:"messages"`
}

// candidates extrai os pontos que uma regra de WAF olharia: caminho, cada valor de query, valores de cabeçalho e corpo.
func candidates(req evalRequest) []string {
	var out []string
	if u, err := url.Parse(req.URI); err == nil {
		if u.Path != "" {
			out = append(out, u.Path)
		}
		for _, vs := range u.Query() {
			out = append(out, vs...)
		}
	} else {
		out = append(out, req.URI)
	}
	for _, v := range req.Headers {
		if v != "" {
			out = append(out, v)
		}
	}
	if req.Body != "" {
		out = append(out, req.Body)
		// Corpo form-urlencoded (application/x-www-form-urlencoded): avalia cada VALOR isolado — é assim
		// que o ModSecurity/CRS aplica a regra (por ARG). libinjection espera o valor de um parâmetro, não
		// o glob "a=...&b=..." inteiro; sem isto, um SQLi/XSS num campo de formulário passaria batido.
		if vals, err := url.ParseQuery(req.Body); err == nil {
			for _, vs := range vals {
				for _, v := range vs {
					if v != "" {
						out = append(out, v)
					}
				}
			}
		}
	}
	return out
}

func evaluate(req evalRequest) evalResponse {
	seen := map[string]bool{}
	resp := evalResponse{MatchedRuleIDs: []string{}, Messages: []string{}}

	add := func(id, msg string) {
		if seen[id] {
			return
		}
		seen[id] = true
		resp.MatchedRuleIDs = append(resp.MatchedRuleIDs, id)
		resp.Messages = append(resp.Messages, msg)
		resp.AnomalyScore += 5 // libinjection é alta confiança => peso CRITICAL, como no CRS
	}

	for _, c := range candidates(req) {
		if sqli, fingerprint := libinjection.IsSQLi(c); sqli {
			add("libinjection-sqli", "SQL injection (fingerprint "+fingerprint+")")
		}
		if libinjection.IsXSS(c) {
			add("libinjection-xss", "Cross-site scripting")
		}
	}

	resp.Blocked = len(resp.MatchedRuleIDs) > 0
	return resp
}

func handleEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	var req evalRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "json inválido", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(evaluate(req))
}

func main() {
	addr := os.Getenv("CRS_ORACLE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8099" // loopback: nunca exposto à rede
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/evaluate", handleEvaluate)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("crs-oracle (libinjection) ouvindo em %s", addr)
	log.Fatal(srv.ListenAndServe())
}
