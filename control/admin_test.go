package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testCredentialsOnce sync.Once
var testCredentials adminCredentials

func testAdmin(t *testing.T) (*adminServer, http.Handler) {
	t.Helper()
	testCredentialsOnce.Do(func() {
		salt := "test-only-salt-123456789"
		hash, err := pbkdf2.Key(sha256.New, "test-password", []byte(salt), adminIterations, 32)
		if err != nil {
			panic(err)
		}
		testCredentials = adminCredentials{"admin", salt, hex.EncodeToString(hash), adminIterations}
	})
	dir := t.TempDir()
	config := filepath.Join(dir, "admin.json")
	data, _ := json.Marshal(testCredentials)
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dir, "state.json")
	stateData, _ := json.Marshal(State{Users: map[string]User{"alice": fixtureUser(t, "alice", "never-expose-this"), "bob": fixtureUser(t, "bob", "another-secret")}, Folders: map[string]Folder{"Bilder": {Grants: map[string]string{"alice": "rw", "bob": "ro"}}, "Crypt": {Grants: map[string]string{"alice": "rw"}}, "unassigned": {Grants: map[string]string{}}}})
	if err := os.WriteFile(stateFile, stateData, 0600); err != nil {
		t.Fatal(err)
	}
	a, err := newAdminServer(config, stateFile)
	if err != nil {
		t.Fatal(err)
	}
	return a, a.handler()
}

func adminRequest(handler http.Handler, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "https://admin.example"+path, strings.NewReader(body))
	request.RemoteAddr = "192.0.2.1:1234"
	request.Header.Set("Origin", "https://admin.example")
	if cookie != nil {
		request.AddCookie(cookie)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func loginAdmin(t *testing.T, handler http.Handler) (*http.Cookie, string) {
	t.Helper()
	response := adminRequest(handler, "POST", "/api/login", `{"username":"admin","password":"test-password"}`, nil, "")
	if response.Code != 200 {
		t.Fatalf("login: %d %s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing session cookie")
	}
	var result map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return cookies[0], result["csrf_token"]
}

func TestAdminStateRequiresSessionAndRedactsSecrets(t *testing.T) {
	a, handler := testAdmin(t)
	if response := adminRequest(handler, "GET", "/api/state", "", nil, ""); response.Code != 401 {
		t.Fatal(response.Code)
	}
	cookie, _ := loginAdmin(t, handler)
	response := adminRequest(handler, "GET", "/api/state", "", cookie, "")
	if response.Code != 200 {
		t.Fatalf("state: %d %s", response.Code, response.Body.String())
	}
	for _, secret := range []string{"password", "never-expose-this", "another-secret", "password_hash", testCredentials.PasswordHash} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatalf("response exposes %q", secret)
		}
	}
	var snapshot struct {
		Users    []adminUser   `json:"users"`
		Folders  []adminFolder `json:"folders"`
		ReadOnly bool          `json:"read_only"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Users) != 2 || snapshot.Users[0].Name != "alice" || snapshot.Users[0].ReadWrite != 2 || snapshot.Users[1].ReadOnly != 1 || len(snapshot.Folders) != 3 || !snapshot.ReadOnly {
		t.Fatalf("wrong snapshot: %+v", snapshot)
	}
	// Changes on disk are visible without reloading or applying any protocol state.
	if err := os.WriteFile(a.stateFile, []byte(`{"users":{},"folders":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if response = adminRequest(handler, "GET", "/api/state", "", cookie, ""); !strings.Contains(response.Body.String(), `"users":[]`) {
		t.Fatal(response.Body.String())
	}
}

func TestAdminCookieLogoutAndExpiry(t *testing.T) {
	a, handler := testAdmin(t)
	cookie, csrf := loginAdmin(t, handler)
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("unsafe cookie: %+v", cookie)
	}
	if response := adminRequest(handler, "POST", "/api/logout", "{}", cookie, "wrong"); response.Code != 403 {
		t.Fatal(response.Code)
	}
	if response := adminRequest(handler, "GET", "/api/session", "", cookie, ""); response.Code != 200 {
		t.Fatal(response.Code)
	}
	if response := adminRequest(handler, "POST", "/api/logout", "{}", cookie, csrf); response.Code != 200 {
		t.Fatal(response.Code)
	}
	if response := adminRequest(handler, "GET", "/api/session", "", cookie, ""); response.Code != 401 {
		t.Fatal(response.Code)
	}
	cookie, _ = loginAdmin(t, handler)
	a.mu.Lock()
	a.sessions[cookie.Value] = adminSession{CSRF: "csrf", Expires: time.Now().Add(-time.Second)}
	a.mu.Unlock()
	if response := adminRequest(handler, "GET", "/api/state", "", cookie, ""); response.Code != 401 {
		t.Fatal(response.Code)
	}
}

func TestAdminRejectsCrossOriginAndBruteForce(t *testing.T) {
	_, handler := testAdmin(t)
	request := httptest.NewRequest("POST", "https://admin.example/api/login", strings.NewReader(`{"username":"admin","password":"test-password"}`))
	request.Header.Set("Origin", "https://elsewhere.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatal(response.Code)
	}
	for attempt := 0; attempt < 5; attempt++ {
		response = adminRequest(handler, "POST", "/api/login", `{"username":"admin","password":"incorrect"}`, nil, "")
		if response.Code != 401 {
			t.Fatalf("attempt %d: %d", attempt, response.Code)
		}
	}
	response = adminRequest(handler, "POST", "/api/login", `{"username":"admin","password":"test-password"}`, nil, "")
	if response.Code != 429 || response.Header().Get("Retry-After") == "" {
		t.Fatal("rate limit missing")
	}
}

func TestAdminAssetsHeadersAndNoMutationRoutes(t *testing.T) {
	a, handler := testAdmin(t)
	before, _ := os.ReadFile(a.stateFile)
	cookie, _ := loginAdmin(t, handler)
	for _, path := range []string{"/", "/app.css", "/app.js"} {
		response := adminRequest(handler, "GET", path, "", nil, "")
		if response.Code != 200 {
			t.Fatalf("asset %s: %d", path, response.Code)
		}
		if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(response.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal("security headers missing")
		}
	}
	for _, path := range []string{"/api/state", "/api/users", "/auth", "/reload", "/samba-apply"} {
		response := adminRequest(handler, "POST", path, `{"users":{},"folders":{}}`, cookie, "")
		if response.Code < 400 {
			t.Fatalf("mutation route reachable: %s", path)
		}
	}
	for _, path := range []string{"/admin.json", "/state.json", "/api/missing", "/web/index.html"} {
		if response := adminRequest(handler, "GET", path, "", cookie, ""); response.Code != 404 {
			t.Fatalf("unexpected route %s: %d", path, response.Code)
		}
	}
	after, _ := os.ReadFile(a.stateFile)
	if !bytes.Equal(before, after) {
		t.Fatal("read-only UI changed the state file")
	}
}

func TestAdminBadStateFailsWithoutDisclosingContents(t *testing.T) {
	a, handler := testAdmin(t)
	cookie, _ := loginAdmin(t, handler)
	for _, data := range []string{`{"users":`, `{"users":{"invalid user":{"password":"secret"}}}`} {
		if err := os.WriteFile(a.stateFile, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		response := adminRequest(handler, "GET", "/api/state", "", cookie, "")
		if response.Code != 503 || strings.Contains(response.Body.String(), "secret") || strings.Contains(response.Body.String(), "invalid user") {
			t.Fatal(response.Code, response.Body.String())
		}
	}
}

func TestAdminCredentialBootstrapDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	var output bytes.Buffer
	if err := initAdminCredentials(path, &output); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	var generated map[string]string
	if err := json.Unmarshal(output.Bytes(), &generated); err != nil {
		t.Fatal(err)
	}
	if len(generated["password"]) < 24 || bytes.Contains(before, []byte(generated["password"])) {
		t.Fatal("password generation or hashing failed")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("unsafe file permissions")
	}
	if err := initAdminCredentials(path, &output); err == nil {
		t.Fatal("overwrote existing credentials")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("credentials changed")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := newAdminServer(path, "unused"); err == nil {
		t.Fatal("accepted world-readable credentials")
	}
}

func TestAdminHTTPSOriginUsesTLSNotForwardedHeaders(t *testing.T) {
	request := httptest.NewRequest("POST", "http://admin.example/api/login", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://admin.example")
	if sameAdminOrigin(request) {
		t.Fatal("trusted unvalidated forwarded header")
	}
	request.TLS = &tls.ConnectionState{}
	if !sameAdminOrigin(request) {
		t.Fatal("rejected real TLS origin")
	}
}

func TestAdminHTTPSOriginTrustsOnlyConfiguredProxy(t *testing.T) {
	adminTrustedProxy = net.ParseIP("192.0.2.125")
	defer func() { adminTrustedProxy = nil }()
	request := httptest.NewRequest("POST", "http://admin.example/api/login", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://admin.example")
	request.RemoteAddr = "192.0.2.126:4000"
	if sameAdminOrigin(request) {
		t.Fatal("trusted forwarded header from another peer")
	}
	request.RemoteAddr = "192.0.2.125:4000"
	if !sameAdminOrigin(request) {
		t.Fatal("rejected forwarded HTTPS origin from the trusted proxy")
	}
}
