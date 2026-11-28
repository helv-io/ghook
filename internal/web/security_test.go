package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/helv-io/ghook/internal/runtime"
	"github.com/helv-io/ghook/internal/store"
)

const pushBody = `{"message":{"data":"eyJlbWFpbEFkZHJlc3MiOiJhZGFAZXhhbXBsZS5jb20iLCJoaXN0b3J5SWQiOjF9"}}`

func push(srv *Server, token string) int {
	req := httptest.NewRequest(http.MethodPost, "/hooks/pubsub", strings.NewReader(pushBody))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec.Code
}

func TestPushRequiresTheExpectedVerifiedSigner(t *testing.T) {
	srv, _ := testServer(t)
	var gotAud string
	caller := PushCaller{}
	srv.Verify = func(_ *http.Request, _ string, aud string) (PushCaller, error) {
		gotAud = aud
		return caller, nil
	}
	caller = PushCaller{Email: "someone@else.iam.gserviceaccount.com", EmailVerified: true}
	if c := push(srv, "tok"); c != http.StatusUnauthorized {
		t.Fatalf("other signer: %d", c)
	}
	caller = PushCaller{Email: srv.RT.Cfg.PushEmail, EmailVerified: false}
	if c := push(srv, "tok"); c != http.StatusUnauthorized {
		t.Fatalf("unverified email: %d", c)
	}
	if c := push(srv, ""); c != http.StatusUnauthorized {
		t.Fatalf("no token: %d", c)
	}
	caller = PushCaller{Email: strings.ToUpper(srv.RT.Cfg.PushEmail), EmailVerified: true}
	if c := push(srv, "tok"); c == http.StatusUnauthorized || c == http.StatusServiceUnavailable {
		t.Fatalf("expected signer rejected: %d", c)
	}
	if gotAud != "https://ghook.example.com/hooks/pubsub" {
		t.Fatalf("audience %q", gotAud)
	}
	srv.RT.Cfg.PushEmail = ""
	if c := push(srv, "tok"); c != http.StatusServiceUnavailable {
		t.Fatalf("no expected signer must fail closed: %d", c)
	}
}

func TestTargetURLMustBePublicHTTPS(t *testing.T) {
	srv, db := testServer(t)
	_, scoped, _ := loginAs(t, srv, db, "u-1", "ada@example.com", "Ada")
	key := mintKey(t, scoped, store.ScopeWrite)
	for _, u := range []string{
		"http://hooks.example.com/x", "https://127.0.0.1/x", "https://169.254.169.254/latest",
		"https://localhost/x", "https://private.example.com/x", "https://grok.lan/x",
	} {
		r := callAPI(t, srv, "POST", "/api/v1/targets", key, `{"name":"x","url":"`+u+`"}`)
		if r.Code != http.StatusBadRequest || r.Field != "url" {
			t.Errorf("%s: %d %s field=%s", u, r.Code, r.Error, r.Field)
		}
	}
	r := callAPI(t, srv, "POST", "/api/v1/import", key, `{"version":1,"targets":[{"name":"in","url":"https://10.0.0.1/x"}]}`)
	if r.Code != http.StatusBadRequest {
		t.Fatalf("import of private target: %d", r.Code)
	}
	if got, _ := scoped.Targets(); len(got) != 0 {
		t.Fatalf("rejected targets were saved: %d", len(got))
	}
	r = callAPI(t, srv, "POST", "/api/v1/targets", key, `{"name":"t","url":"https://hooks.example.com/x","payload_template":"{\"s\":{{.Subject}}}"}`)
	if r.Code != http.StatusBadRequest || r.Field != "template" {
		t.Fatalf("template that is not JSON: %d %s", r.Code, r.Error)
	}
}

func TestAllowedTargetsLetInternalHostsThrough(t *testing.T) {
	srv, db := testServer(t)
	srv.RT.Cfg.AllowedTargets = "grok.lan, 10.42.0.0/16"
	srv.RT = runtime.New(srv.RT.Cfg, db)
	_, scoped, _ := loginAs(t, srv, db, "u-1", "ada@example.com", "Ada")
	key := mintKey(t, scoped, store.ScopeWrite)
	for _, u := range []string{"http://grok.lan:3000/hook", "https://10.42.1.2/hook"} {
		if r := callAPI(t, srv, "POST", "/api/v1/targets", key, `{"name":"`+url.PathEscape(u)+`","url":"`+u+`"}`); r.Code != http.StatusCreated {
			t.Errorf("%s: %d %s", u, r.Code, r.Error)
		}
	}
	if r := callAPI(t, srv, "POST", "/api/v1/targets", key, `{"name":"no","url":"https://10.43.0.1/hook"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("outside the list: %d", r.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	srv, _ := testServer(t)
	res := get(srv, "/login", nil)
	if res.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("framing headers: %v", res.Header)
	}
	if !strings.HasPrefix(res.Header.Get("Strict-Transport-Security"), "max-age=") {
		t.Fatal("HSTS missing on an https instance")
	}
	srv.RT.Cfg.PublicURL = "http://localhost:8080"
	plain, err := New(srv.RT)
	if err != nil {
		t.Fatal(err)
	}
	if h := get(plain, "/login", nil).Header.Get("Strict-Transport-Security"); h != "" {
		t.Fatalf("HSTS on plain http: %q", h)
	}
}

func TestLogoutSurvivesRestart(t *testing.T) {
	srv, db := testServer(t)
	ck, _, _ := loginAs(t, srv, db, "sub-a", "ada@example.com", "Ada")
	csrf, ok := srv.Session(reqWith(ck))
	if !ok {
		t.Fatal("no session")
	}
	form := url.Values{"csrf": {csrf}}
	req := httptest.NewRequest(http.MethodPost, "/admin/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(ck)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("logout: %d", rec.Code)
	}
	// A fresh server on the same database is a restart: the copied cookie stays dead.
	again, err := New(runtime.New(srv.RT.Cfg, db))
	if err != nil {
		t.Fatal(err)
	}
	if res := get(again, "/admin", ck); res.StatusCode != http.StatusFound {
		t.Fatalf("revoked cookie accepted after restart: %d", res.StatusCode)
	}
}
