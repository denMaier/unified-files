package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestAdminOIDCLogout(t *testing.T) {
	const issuer = "https://issuer.example"
	const origin = "https://admin.example"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(claims map[string]any) string {
		base := map[string]any{
			"iss": issuer, "aud": "client", "sub": "admin-sub", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"jti": rand.Text(), "events": map[string]any{backchannelLogoutEvent: map[string]any{}},
		}
		for k, v := range claims {
			if v == nil {
				delete(base, k)
			} else {
				base[k] = v
			}
		}
		raw, _ := json.Marshal(base)
		encode := base64.RawURLEncoding.EncodeToString
		message := encode([]byte(`{"alg":"EdDSA","typ":"logout+jwt"}`)) + "." + encode(raw)
		return message + "." + encode(ed25519.Sign(private, []byte(message)))
	}
	a := &adminServer{
		sessions: make(map[string]adminSession),
		oidc: &adminOIDC{
			host: "admin.example", endSession: issuer + "/end-session",
			verifier: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{public}},
				&oidc.Config{ClientID: "client", SupportedSigningAlgs: []string{oidc.EdDSA}}),
			oauth: oauth2.Config{ClientID: "client"},
		},
	}
	handler := a.handler()
	future := time.Now().Add(time.Hour)
	reset := func() {
		a.sessions = map[string]adminSession{
			"one":      {CSRF: "c1", Expires: future, Subject: "admin-sub", SID: "s1", IDToken: "idt"},
			"other":    {CSRF: "c2", Expires: future, Subject: "admin-sub", SID: "s2"},
			"stranger": {CSRF: "c3", Expires: future, Subject: "someone", SID: "s3"},
		}
	}
	post := func(token string) int {
		r := httptest.NewRequest("POST", origin+"/auth/backchannel-logout", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	left := func() string {
		var keys []string
		for _, k := range []string{"one", "other", "stranger"} {
			if _, ok := a.sessions[k]; ok {
				keys = append(keys, k)
			}
		}
		return strings.Join(keys, ",")
	}

	reset()
	for name, claims := range map[string]map[string]any{
		"ID token":     {"sid": "s1", "events": nil, "nonce": "n"},
		"with nonce":   {"sid": "s1", "nonce": "n"},
		"other client": {"sid": "s1", "aud": "other"},
		"other issuer": {"sid": "s1", "iss": issuer + "/other"},
		"expired":      {"sid": "s1", "exp": time.Now().Add(-time.Minute).Unix()},
		"names no one": {"sub": nil},
	} {
		if code := post(sign(claims)); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if left() != "one,other,stranger" {
		t.Fatalf("a rejected token ended sessions: %s", left())
	}
	if code := post(sign(map[string]any{"sid": "s1"})); code != 200 || left() != "other,stranger" {
		t.Fatalf("sid logout: %d, left %s", code, left())
	}
	reset()
	if code := post(sign(nil)); code != 200 || left() != "stranger" {
		t.Fatalf("subject logout: %d, left %s", code, left())
	}

	// Logout hands the browser to the provider's end-session endpoint with the ID token as a hint
	reset()
	r := httptest.NewRequest("POST", origin+"/api/logout", strings.NewReader("{}"))
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", "c1")
	r.AddCookie(&http.Cookie{Name: a.sessionCookie(), Value: "one"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	var body struct{ Redirect string }
	json.Unmarshal(w.Body.Bytes(), &body)
	target, _ := url.Parse(body.Redirect)
	if w.Code != 200 || !strings.HasPrefix(body.Redirect, issuer+"/end-session?") || target.Query().Get("id_token_hint") != "idt" ||
		target.Query().Get("post_logout_redirect_uri") != origin+"/" || left() != "other,stranger" {
		t.Fatalf("logout: %d %s, left %s", w.Code, w.Body, left())
	}
}
