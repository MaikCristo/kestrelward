package main

import (
	"sync"
	"testing"
)

// liEngine é o motor padrão (libinjection) sob teste; evaluate é um atalho para ele, mantendo os testes legíveis.
var liEngine = libinjectionEngine{}

func evaluate(req evalRequest) evalResponse { return liEngine.evaluate(req) }

// Testes do detector: SQLi/XSS precisam disparar, tráfego benigno realista NÃO pode (falso-positivo é o
// que mais custa num WAF). Espelham os casos que o KestrelWard.Core.Detection.Crs.HttpCrsOracle consome.

func TestEvaluate_Benign(t *testing.T) {
	cases := []evalRequest{
		{Method: "GET", URI: "/products?category=books&sort=price", Headers: map[string]string{"User-Agent": "Mozilla/5.0"}},
		{Method: "POST", URI: "/api/note", Headers: map[string]string{"User-Agent": "curl/8"}, Body: "Please review the Q3 report by Friday."},
		{Method: "GET", URI: "/search?q=green+tea+1kg", Body: ""},
		{Method: "GET", URI: "/users/42/profile", Body: ""},
	}
	for _, c := range cases {
		got := evaluate(c)
		if got.Blocked {
			t.Errorf("benigno foi bloqueado: uri=%q body=%q => %+v", c.URI, c.Body, got)
		}
		if got.AnomalyScore != 0 {
			t.Errorf("benigno com score != 0: uri=%q => %d", c.URI, got.AnomalyScore)
		}
	}
}

func TestEvaluate_SQLi(t *testing.T) {
	cases := []struct {
		name string
		req  evalRequest
	}{
		{"query-or", evalRequest{Method: "GET", URI: "/items?id=1' OR '1'='1"}},
		{"query-union", evalRequest{Method: "GET", URI: "/search?q=1 UNION SELECT username,password FROM users"}},
		{"body", evalRequest{Method: "POST", URI: "/login", Body: "user=admin'--&pass=x"}},
		{"header", evalRequest{Method: "GET", URI: "/", Headers: map[string]string{"X-Filter": "1;DROP TABLE users"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evaluate(c.req)
			if !got.Blocked {
				t.Fatalf("SQLi não detectado: %+v => %+v", c.req, got)
			}
			if !contains(got.MatchedRuleIDs, "libinjection-sqli") {
				t.Fatalf("faltou regra sqli: %+v", got.MatchedRuleIDs)
			}
			if got.AnomalyScore < 5 {
				t.Fatalf("score abaixo de CRITICAL: %d", got.AnomalyScore)
			}
		})
	}
}

func TestEvaluate_XSS(t *testing.T) {
	cases := []struct {
		name string
		req  evalRequest
	}{
		{"body-script", evalRequest{Method: "POST", URI: "/comment", Body: "<script>alert(document.cookie)</script>"}},
		{"query-img", evalRequest{Method: "GET", URI: "/p?q=<img src=x onerror=alert(1)>"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evaluate(c.req)
			if !got.Blocked {
				t.Fatalf("XSS não detectado: %+v => %+v", c.req, got)
			}
			if !contains(got.MatchedRuleIDs, "libinjection-xss") {
				t.Fatalf("faltou regra xss: %+v", got.MatchedRuleIDs)
			}
		})
	}
}

// Uma mesma regra não deve ser contada duas vezes mesmo batendo em vários candidatos.
func TestEvaluate_DedupesRuleIDs(t *testing.T) {
	req := evalRequest{
		Method:  "POST",
		URI:     "/x?a=1' OR '1'='1",
		Headers: map[string]string{"X-Y": "2' OR '2'='2"},
		Body:    "c=3' OR '3'='3",
	}
	got := evaluate(req)
	if n := count(got.MatchedRuleIDs, "libinjection-sqli"); n != 1 {
		t.Fatalf("regra sqli deveria aparecer 1x, apareceu %dx: %+v", n, got.MatchedRuleIDs)
	}
	if got.AnomalyScore != 5 {
		t.Fatalf("score deveria ser 5 (uma regra), foi %d", got.AnomalyScore)
	}
}

// Contrato: matched_rule_ids/messages nunca são nulos (serializam como [] para o Core).
func TestEvaluate_EmptySlicesNotNil(t *testing.T) {
	got := evaluate(evalRequest{Method: "GET", URI: "/healthy"})
	if got.MatchedRuleIDs == nil || got.Messages == nil {
		t.Fatalf("slices não podem ser nil: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// Motor coraza (CRS completo). Constrói o WAF uma vez por execução de teste.
// ---------------------------------------------------------------------------

var (
	corazaOnce sync.Once
	corazaEng  *corazaEngine
	corazaErr  error
)

func getCoraza(t *testing.T) *corazaEngine {
	t.Helper()
	corazaOnce.Do(func() { corazaEng, corazaErr = newCorazaEngine() })
	if corazaErr != nil {
		t.Fatalf("falha ao construir o motor coraza: %v", corazaErr)
	}
	return corazaEng
}

func TestCoraza_BlocksAttacks(t *testing.T) {
	eng := getCoraza(t)
	cases := []struct {
		name   string
		req    evalRequest
		wantID string // uma regra do CRS que deve aparecer
	}{
		{"sqli-query", evalRequest{Method: "GET", URI: "/items?id=1' OR 1=1--"}, "942100"},
		{"sqli-body", evalRequest{Method: "POST", URI: "/login", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "user=admin'--&pass=x"}, "942100"},
		{"xss-query", evalRequest{Method: "GET", URI: "/search?q=<script>alert(1)</script>"}, "941100"},
		{"path-traversal", evalRequest{Method: "GET", URI: "/?file=../../etc/passwd"}, "930120"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := eng.evaluate(c.req)
			if !got.Blocked {
				t.Fatalf("ataque não bloqueado pelo CRS: %+v => %+v", c.req, got)
			}
			if got.AnomalyScore <= 0 {
				t.Fatalf("score deveria ser > 0 ao bloquear: %d", got.AnomalyScore)
			}
			if !contains(got.MatchedRuleIDs, c.wantID) {
				t.Fatalf("faltou a regra %s do CRS: %+v", c.wantID, got.MatchedRuleIDs)
			}
			if got.MatchedRuleIDs == nil || got.Messages == nil {
				t.Fatalf("slices não podem ser nil: %+v", got)
			}
		})
	}
}

func TestCoraza_Benign(t *testing.T) {
	eng := getCoraza(t)
	// URIs percent-encoded, como o Core entrega (ASP.NET PathString+QueryString já vêm codificados).
	cases := []evalRequest{
		{Method: "GET", URI: "/products?category=books&sort=price", Headers: map[string]string{"User-Agent": "Mozilla/5.0"}},
		{Method: "GET", URI: "/search?q=green+tea+1kg"},
		{Method: "POST", URI: "/comment", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "name=Maria&note=ola+tudo+bem"},
	}
	for _, c := range cases {
		got := eng.evaluate(c)
		if got.Blocked {
			t.Errorf("benigno bloqueado pelo CRS: uri=%q body=%q => %+v", c.URI, c.Body, got)
		}
		if got.MatchedRuleIDs == nil || got.Messages == nil {
			t.Errorf("slices não podem ser nil: %+v", got)
		}
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func count(xs []string, v string) int {
	n := 0
	for _, x := range xs {
		if x == v {
			n++
		}
	}
	return n
}
