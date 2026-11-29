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

func TestAdminOIDCLogin(t *testing.T) {
	const issuer = "https://issuer.example"
	const origin = "https://admin.example"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"allowed", "allowed group", "missing group", "wrong group", "malformed group", "wrong subject", "wrong nonce", "wrong audience", "wrong authorized party", "wrong issuer", "bad signature", "wrong state", "missing cookie"} {
		t.Run(scenario, func(t *testing.T) {
			var auth url.Values
			idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				user, secret, basic := r.BasicAuth()
				if !basic || user != "client" || secret != "secret" || r.Form.Get("code") != "test-code" ||
					r.Form.Get("redirect_uri") != origin+"/auth/callback" ||
					r.Form.Get("code_verifier") == "" || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != auth.Get("code_challenge") {
					t.Error("invalid token exchange")
				}
				claims := map[string]any{
					"iss": issuer, "aud": "client", "sub": "admin-sub",
					"nonce": auth.Get("nonce"), "exp": time.Now().Add(time.Minute).Unix(),
				}
				switch scenario {
				case "allowed group":
					claims["sub"] = "another-admin"
					claims["groups"] = []string{"user", "admin"}
				case "missing group":
					claims["sub"] = "another-admin"
				case "wrong group":
					claims["sub"] = "another-admin"
					claims["groups"] = []string{"Admin", "admin-extra"}
				case "malformed group":
					claims["groups"] = "admin"
				case "wrong subject":
					claims["sub"] = "file-user"
				case "wrong nonce":
					claims["nonce"] = "other"
				case "wrong audience":
					claims["aud"] = "other"
				case "wrong authorized party":
					claims["aud"] = []string{"client", "other"}
					claims["azp"] = "other"
				case "wrong issuer":
					claims["iss"] = issuer + "/other"
				}
				raw, _ := json.Marshal(claims)
				encode := base64.RawURLEncoding.EncodeToString
				message := encode([]byte(`{"alg":"EdDSA"}`)) + "." + encode(raw)
				signature := ed25519.Sign(private, []byte(message))
				if scenario == "bad signature" {
					signature[0] ^= 1
				}
				adminJSON(w, 200, map[string]string{"access_token": "unused", "token_type": "Bearer", "id_token": message + "." + encode(signature)})
			}))
			defer idp.Close()

			a := &adminServer{
				sessions: make(map[string]adminSession),
				oidc: &adminOIDC{
					host: "admin.example", client: idp.Client(),
					subjects: []string{"admin-sub"},
					groups:   []string{"admin"},
					pending:  make(map[string]adminOIDCFlow),
					verifier: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{public}},
						&oidc.Config{ClientID: "client", SupportedSigningAlgs: []string{oidc.EdDSA}}),
					oauth: oauth2.Config{
						ClientID: "client", ClientSecret: "secret", RedirectURL: origin + "/auth/callback",
						Endpoint: oauth2.Endpoint{AuthURL: issuer + "/authorize", TokenURL: idp.URL, AuthStyle: oauth2.AuthStyleInHeader},
					},
				},
			}
			handler := a.handler()
			start := httptest.NewRecorder()
			handler.ServeHTTP(start, httptest.NewRequest("GET", origin+"/auth/login", nil))
			location, err := url.Parse(start.Header().Get("Location"))
			if err != nil || start.Code != 302 || len(start.Result().Cookies()) != 1 {
				t.Fatal("login did not redirect with a flow cookie")
			}
			auth = location.Query()
			cookie := start.Result().Cookies()[0]
			if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode ||
				auth.Get("state") == "" || auth.Get("nonce") == "" || auth.Get("code_challenge_method") != "S256" {
				t.Fatal("missing OIDC protections")
			}

			state := auth.Get("state")
			if scenario == "wrong state" {
				state = "wrong"
			}
			callback := httptest.NewRequest("GET", origin+"/auth/callback?code=test-code&state="+url.QueryEscape(state), nil)
			if scenario != "missing cookie" {
				callback.AddCookie(cookie)
			}
			result := httptest.NewRecorder()
			handler.ServeHTTP(result, callback)
			if scenario != "allowed" && scenario != "allowed group" {
				if result.Header().Get("Location") != "/?signin=failed" || len(a.sessions) != 0 {
					t.Fatalf("invalid login was not rejected: %d", result.Code)
				}
				return
			}
			if result.Header().Get("Location") != "/" || len(a.sessions) != 1 {
				t.Fatalf("valid login failed: %d", result.Code)
			}
			replay := httptest.NewRecorder()
			handler.ServeHTTP(replay, callback)
			if replay.Header().Get("Location") != "/?signin=failed" {
				t.Fatal("callback was reusable")
			}
			session := httptest.NewRequest("GET", origin+"/api/session", nil)
			for _, cookie := range result.Result().Cookies() {
				if cookie.Name == a.sessionCookie() && cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteStrictMode {
					session.AddCookie(cookie)
				}
			}
			result = httptest.NewRecorder()
			handler.ServeHTTP(result, session)
			if result.Code != 200 || !strings.Contains(result.Body.String(), "csrf_token") {
				t.Fatal("OIDC session was not accepted")
			}
			result = httptest.NewRecorder()
			handler.ServeHTTP(result, httptest.NewRequest("POST", origin+"/api/login", nil))
			if result.Code != 404 {
				t.Fatal("password login is still registered")
			}
		})
	}
}
