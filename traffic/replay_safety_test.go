package traffic

import (
	"slices"
	"testing"
)

func TestAssessReplaySafety(t *testing.T) {
	jsonCT := []ReplayHeader{{Name: "Content-Type", Value: "application/json"}}
	formCT := []ReplayHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}

	cases := []struct {
		name     string
		req      ReplayRequest
		want     ReplaySafetyVerdict
		wantSoft []string
	}{
		{
			name: "plain GET is safe",
			req:  ReplayRequest{Method: "GET", URL: "https://app.example.com/api/users?limit=20"},
			want: ReplaySafe,
		},
		{
			name: "logout path is blocked",
			req:  ReplayRequest{Method: "POST", URL: "https://app.example.com/auth/logout"},
			want: ReplayBlocked,
		},
		{
			name: "revoke path is blocked",
			req:  ReplayRequest{Method: "POST", URL: "https://idp.example.com/oauth/revoke"},
			want: ReplayBlocked,
		},
		{
			name: "refresh_token in form body is blocked",
			req: ReplayRequest{
				Method:  "POST",
				URL:     "https://idp.example.com/token",
				Headers: formCT,
				Body:    []byte("grant_type=refresh_token&refresh_token=abc.def.ghi"),
			},
			want: ReplayBlocked,
		},
		{
			name: "PKCE code_verifier in JSON body is blocked",
			req: ReplayRequest{
				Method:  "POST",
				URL:     "https://idp.example.com/connect/token",
				Headers: jsonCT,
				Body:    []byte(`{"code":"xyz","code_verifier":"s256-verifier"}`),
			},
			want: ReplayBlocked,
		},
		{
			name: "login with password is blocked",
			req: ReplayRequest{
				Method:  "POST",
				URL:     "https://app.example.com/login",
				Headers: formCT,
				Body:    []byte("username=alice&password=hunter2"),
			},
			want: ReplayBlocked,
		},
		{
			name: "oauth callback carrying code is blocked",
			req:  ReplayRequest{Method: "GET", URL: "https://app.example.com/auth/callback?code=abc123&state=xyz"},
			want: ReplayBlocked,
		},
		{
			name: "auth endpoint without a credential is caution",
			req:  ReplayRequest{Method: "GET", URL: "https://app.example.com/session"},
			want: ReplayCaution,
		},
		{
			name: "non-auth POST with a CSRF token is caution and lists the soft field",
			req: ReplayRequest{
				Method:  "POST",
				URL:     "https://app.example.com/account/profile",
				Headers: formCT,
				Body:    []byte("name=Alice&csrf_token=tok123"),
			},
			want:     ReplayCaution,
			wantSoft: []string{"csrf_token"},
		},
		{
			name: "nested JSON key is detected",
			req: ReplayRequest{
				Method:  "POST",
				URL:     "https://idp.example.com/token",
				Headers: jsonCT,
				Body:    []byte(`{"outer":{"refresh_token":"abc"}}`),
			},
			want: ReplayBlocked,
		},
		{
			name: "multipart field name is detected",
			req: ReplayRequest{
				Method:  "POST",
				URL:     "https://app.example.com/login",
				Headers: []ReplayHeader{{Name: "Content-Type", Value: "multipart/form-data; boundary=X"}},
				Body:    []byte("--X\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--X--\r\n"),
			},
			want: ReplayBlocked,
		},
		{
			name: "code param outside an auth path does not trip",
			req:  ReplayRequest{Method: "GET", URL: "https://app.example.com/products?code=SKU42"},
			want: ReplaySafe,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AssessReplaySafety(tc.req)
			if got.Verdict != tc.want {
				t.Fatalf("verdict = %q, want %q (reasons: %v)", got.Verdict, tc.want, got.Reasons)
			}
			if tc.wantSoft != nil && !slices.Equal(got.SoftFields, tc.wantSoft) {
				t.Fatalf("soft fields = %v, want %v", got.SoftFields, tc.wantSoft)
			}
			if got.Verdict != ReplaySafe && len(got.Reasons) == 0 {
				t.Fatalf("verdict %q should carry at least one reason", got.Verdict)
			}
		})
	}
}

func TestReplaySafetyBlockedHelper(t *testing.T) {
	if !(ReplaySafety{Verdict: ReplayBlocked}).Blocked() {
		t.Fatal("ReplayBlocked should report Blocked()")
	}
	if (ReplaySafety{Verdict: ReplayCaution}).Blocked() {
		t.Fatal("ReplayCaution must not report Blocked()")
	}
}
