package main

import "testing"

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
