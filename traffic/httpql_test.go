package traffic

import "testing"

func txSample() []Transaction {
	return []Transaction{
		{RequestID: "1", Method: "GET", Path: "/", Status: 200, RespBody: "ok",
			RespHeaders: map[string][]string{"Content-Type": {"application/json"}}},
		{RequestID: "2", Method: "POST", Path: "/admin/login", Status: 500,
			RespBody:   "internal error: NullPointerException",
			ReqHeaders: map[string][]string{"Authorization": {"Bearer abc"}}},
		{RequestID: "3", Method: "GET", Path: "/admin/users", Status: 403,
			RespHeaders: map[string][]string{"Content-Type": {"text/html"}}},
	}
}

func TestHTTPQLBasicComparisons(t *testing.T) {
	out, err := FilterTransactions(`status >= 500`, txSample())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].RequestID != "2" {
		t.Fatalf("status>=500 matched %v", ids(out))
	}
}

func TestHTTPQLAndOrPrecedence(t *testing.T) {
	// AND binds tighter than OR: this is (method==GET AND path~/admin) OR status>=500
	out, err := FilterTransactions(`method == GET AND path ~ /admin OR status >= 500`, txSample())
	if err != nil {
		t.Fatal(err)
	}
	// req 3 (GET /admin/users) and req 2 (status 500)
	got := map[string]bool{}
	for _, tx := range out {
		got[tx.RequestID] = true
	}
	if !got["2"] || !got["3"] || got["1"] {
		t.Fatalf("precedence wrong, matched %v", ids(out))
	}
}

func TestHTTPQLParensAndNot(t *testing.T) {
	out, err := FilterTransactions(`NOT (status == 200)`, txSample())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("NOT status==200 matched %v", ids(out))
	}
}

func TestHTTPQLHeaderField(t *testing.T) {
	out, err := FilterTransactions(`req_header:Authorization ~ bearer`, txSample())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].RequestID != "2" {
		t.Fatalf("header match wrong: %v", ids(out))
	}
}

func TestHTTPQLQuotedValueAndRegex(t *testing.T) {
	out, err := FilterTransactions(`resp_body =~ "Null.*Exception"`, txSample())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].RequestID != "2" {
		t.Fatalf("regex match wrong: %v", ids(out))
	}
}

func TestHTTPQLErrors(t *testing.T) {
	bad := []string{
		`status >>= 500`,
		`bogusfield == 1`,
		`method ==`,
		`== GET`,
		`(status == 200`,
		`resp_body =~ "("`, // invalid regex
		`method == GET extra`,
	}
	for _, q := range bad {
		if _, err := ParseHTTPQL(q); err == nil {
			t.Errorf("expected error for %q", q)
		}
	}
}

func TestHTTPQLValidParses(t *testing.T) {
	good := []string{
		`status == 200`,
		`method == GET AND status <= 299`,
		`path ~ /admin OR path ~ /internal`,
		`NOT resp_header:Content-Type ~ json`,
		`(method == GET OR method == POST) AND status >= 400`,
	}
	for _, q := range good {
		if _, err := ParseHTTPQL(q); err != nil {
			t.Errorf("unexpected error for %q: %v", q, err)
		}
	}
}

func ids(txs []Transaction) []string {
	out := make([]string, 0, len(txs))
	for _, tx := range txs {
		out = append(out, tx.RequestID)
	}
	return out
}
