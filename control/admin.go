package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// The admin is a separate process. Mutations go through the private control
// socket; it never calls the privileged helper or opens the shared data mount.
//
//go:embed web/*
var adminAssets embed.FS

// adminTrustedProxy is the only peer whose X-Forwarded-Proto is believed
// (ADMIN_TRUSTED_PROXY), so a TLS-terminating proxy can sit in front.
var adminTrustedProxy net.IP

const (
	adminCookie     = "unified_admin"
	adminIterations = 600000
	sessionLifetime = 8 * time.Hour
)

type adminCredentials struct {
	Username     string `json:"username"`
	Salt         string `json:"salt"`
	PasswordHash string `json:"password_hash"`
	Iterations   int    `json:"iterations"`
}

type adminSession struct {
	CSRF    string
	Expires time.Time
	// Set for OIDC sign-ins: back-channel logout ends the session by SID or Subject,
	// and logout passes IDToken to the provider as a hint.
	Subject, SID, IDToken string
}

type adminAttempt struct {
	Count   int
	Expires time.Time
}

type adminServer struct {
	oidc             *adminOIDC
	credentials      adminCredentials
	stateFile        string
	managementSocket string
	managementHTTP   *http.Client
	mu               sync.Mutex
	sessions         map[string]adminSession
	attempts         map[string]adminAttempt
}

func initAdminCredentials(path string, output io.Writer) error {
	password := rand.Text()
	salt := rand.Text()
	hash, err := pbkdf2.Key(sha256.New, password, []byte(salt), adminIterations, 32)
	if err != nil {
		return err
	}
	credentials := adminCredentials{"admin", salt, hex.EncodeToString(hash), adminIterations}
	data, err := json.MarshalIndent(credentials, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(data, '\n')); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// Capture this output into a private file; plaintext is never stored in config.
	return json.NewEncoder(output).Encode(map[string]string{"username": "admin", "password": password})
}

func newAdminServer(credentialsFile, stateFile string) (*adminServer, error) {
	info, err := os.Stat(credentialsFile)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0007 != 0 || info.Mode().Perm()&0020 != 0 {
		return nil, errors.New("admin credential file must be regular and private (0600 or 0640)")
	}
	data, err := os.ReadFile(credentialsFile)
	if err != nil {
		return nil, err
	}
	var credentials adminCredentials
	if err := json.Unmarshal(data, &credentials); err != nil {
		return nil, err
	}
	hash, err := hex.DecodeString(credentials.PasswordHash)
	if err != nil || len(hash) != 32 || len(credentials.Salt) < 16 || credentials.Username == "" || credentials.Iterations != adminIterations {
		return nil, errors.New("invalid admin credential configuration")
	}
	return &adminServer{credentials: credentials, stateFile: stateFile, sessions: map[string]adminSession{}, attempts: map[string]adminAttempt{}}, nil
}

func adminJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func adminError(w http.ResponseWriter, status int, message string) {
	adminJSON(w, status, map[string]string{"error": message})
}

func adminHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if adminTrustedProxy == nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	return err == nil && adminTrustedProxy.Equal(net.ParseIP(host)) && r.Header.Get("X-Forwarded-Proto") == "https"
}

func sameAdminOrigin(r *http.Request) bool {
	scheme := "http"
	if adminHTTPS(r) {
		scheme = "https"
	}
	return r.Header.Get("Origin") == scheme+"://"+r.Host
}

func (a *adminServer) sessionCookie() string {
	if a.oidc != nil {
		return "__Host-" + adminCookie
	}
	return adminCookie
}

func (a *adminServer) session(r *http.Request) (string, adminSession, bool) {
	cookie, err := r.Cookie(a.sessionCookie())
	if err != nil {
		return "", adminSession{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	session, ok := a.sessions[cookie.Value]
	if !ok || time.Now().After(session.Expires) {
		delete(a.sessions, cookie.Value)
		return "", adminSession{}, false
	}
	return cookie.Value, session, true
}

func (a *adminServer) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := a.session(r); !ok {
			adminError(w, 401, "Please sign in to continue.")
			return
		}
		next(w, r)
	}
}

func (a *adminServer) login(w http.ResponseWriter, r *http.Request) {
	if !sameAdminOrigin(r) {
		adminError(w, 403, "Invalid request origin.")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	now := time.Now()
	a.mu.Lock()
	for ip, attempt := range a.attempts {
		if now.After(attempt.Expires) {
			delete(a.attempts, ip)
		}
	}
	attempt := a.attempts[host]
	if attempt.Count >= 5 || len(a.attempts) >= 1024 && attempt.Count == 0 {
		a.mu.Unlock()
		w.Header().Set("Retry-After", "300")
		adminError(w, 429, "Too many sign-in attempts. Try again in five minutes.")
		return
	}
	if attempt.Count == 0 {
		attempt.Expires = now.Add(5 * time.Minute)
	}
	attempt.Count++
	a.attempts[host] = attempt
	a.mu.Unlock()
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	if err := decoder.Decode(&request); err != nil {
		adminError(w, 400, "Invalid sign-in request.")
		return
	}
	hash, err := pbkdf2.Key(sha256.New, request.Password, []byte(a.credentials.Salt), a.credentials.Iterations, 32)
	if err != nil {
		adminError(w, 500, "Sign-in unavailable.")
		return
	}
	expected, _ := hex.DecodeString(a.credentials.PasswordHash)
	passwordOK := subtle.ConstantTimeCompare(hash, expected) == 1
	usernameOK := subtle.ConstantTimeCompare([]byte(request.Username), []byte(a.credentials.Username)) == 1
	if !passwordOK || !usernameOK {
		adminError(w, 401, "The username or password is incorrect.")
		return
	}
	session, ok := a.issueSession(w, r, adminSession{})
	if ok {
		a.mu.Lock()
		delete(a.attempts, host)
		a.mu.Unlock()
		adminJSON(w, 200, map[string]string{"username": a.credentials.Username, "csrf_token": session.CSRF})
	}
}

// issueSession starts a session for identity, which carries the OIDC fields if any
func (a *adminServer) issueSession(w http.ResponseWriter, r *http.Request, identity adminSession) (adminSession, bool) {
	now := time.Now()
	token := rand.Text()
	session := identity
	session.CSRF, session.Expires = rand.Text(), now.Add(sessionLifetime)
	a.mu.Lock()
	for token, existing := range a.sessions {
		if now.After(existing.Expires) {
			delete(a.sessions, token)
		}
	}
	if len(a.sessions) >= 128 {
		a.mu.Unlock()
		adminError(w, 503, "Session limit reached. Please try again later.")
		return adminSession{}, false
	}
	// A new login replaces this browser's previous session.
	if cookie, err := r.Cookie(a.sessionCookie()); err == nil {
		delete(a.sessions, cookie.Value)
	}
	a.sessions[token] = session
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: a.sessionCookie(), Value: token, Path: "/", HttpOnly: true, Secure: adminHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: int(sessionLifetime.Seconds())})
	return session, true
}

func (a *adminServer) logout(w http.ResponseWriter, r *http.Request) {
	token, session, ok := a.session(r)
	if !ok {
		adminError(w, 401, "Please sign in to continue.")
		return
	}
	if !sameAdminOrigin(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRF)) != 1 {
		adminError(w, 403, "Invalid request token.")
		return
	}
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: a.sessionCookie(), Value: "", Path: "/", HttpOnly: true, Secure: adminHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	// Ending the provider session too signs the browser out of its other apps
	if redirect := a.oidc.endSessionURL(session); redirect != "" {
		adminJSON(w, 200, map[string]any{"ok": true, "redirect": redirect})
		return
	}
	adminJSON(w, 200, map[string]bool{"ok": true})
}

type adminUser struct {
	Name      string            `json:"name"`
	ReadWrite int               `json:"read_write"`
	ReadOnly  int               `json:"read_only"`
	OIDC      webClientIdentity `json:"oidc,omitzero"`
}

type adminFolder struct {
	Name   string            `json:"name"`
	Path   string            `json:"path"`
	Grants map[string]string `json:"grants"`
}

func (a *adminServer) snapshot(w http.ResponseWriter, r *http.Request) {
	if a.managementSocket != "" {
		a.forwardManagement(w, r, "/snapshot")
		return
	}
	// Read only configuration. Do not stat data paths or traverse vault content.
	file, err := os.Open(a.stateFile)
	if err != nil {
		log.Printf("admin state unavailable: %v", err)
		adminError(w, 503, "Configuration is temporarily unavailable. Try refreshing.")
		return
	}
	defer file.Close()
	var current State
	if err := json.NewDecoder(io.LimitReader(file, 4<<20)).Decode(&current); err != nil {
		log.Printf("admin state decode failed: %v", err)
		adminError(w, 503, "Configuration could not be read. Try refreshing.")
		return
	}
	if err := validateState(current); err != nil {
		log.Printf("admin state validation failed: %v", err)
		adminError(w, 503, "Configuration needs attention. Check the control-plane logs.")
		return
	}
	updated := ""
	if info, err := file.Stat(); err == nil {
		updated = info.ModTime().UTC().Format(time.RFC3339)
	}
	adminJSON(w, 200, redactedSnapshot(current, true, updated))
}

func (a *adminServer) handler() http.Handler {
	mux := http.NewServeMux()
	if a.oidc == nil {
		mux.HandleFunc("POST /api/login", a.login)
	} else {
		mux.HandleFunc("GET /auth/login", a.oidcLogin)
		mux.HandleFunc("GET /auth/callback", a.oidcCallback)
		mux.HandleFunc("POST /auth/backchannel-logout", a.backchannelLogout)
	}
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		_, session, ok := a.session(r)
		if !ok {
			adminJSON(w, 401, map[string]any{"error": "Please sign in to continue.", "oidc": a.oidc != nil})
			return
		}
		adminJSON(w, 200, map[string]any{"username": a.credentials.Username, "csrf_token": session.CSRF, "oidc": a.oidc != nil})
	})
	mux.HandleFunc("GET /api/state", a.requireSession(a.snapshot))
	mux.HandleFunc("POST /api/changes", a.change)
	// No fallback to HTML for unknown API paths, protocol hooks, or mutation verbs.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { adminError(w, 404, "Endpoint not found.") })
	assets, _ := fs.Sub(adminAssets, "web")
	files := http.FileServer(http.FS(assets))
	mux.Handle("GET /{$}", files)
	mux.Handle("GET /app.css", files)
	mux.Handle("GET /app.js", files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if a.oidc != nil && (!adminHTTPS(r) || r.Host != a.oidc.host) {
			adminError(w, 400, "Use the configured HTTPS address.")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func serveAdmin() error {
	stateFile := os.Getenv("ADMIN_STATE_FILE")
	if stateFile == "" {
		stateFile = statePath
	}
	oidc, err := loadAdminOIDC()
	if err != nil {
		return err
	}
	var a *adminServer
	if oidc != nil {
		a = &adminServer{
			oidc: oidc, stateFile: stateFile,
			credentials: adminCredentials{Username: "admin"},
			sessions:    make(map[string]adminSession),
		}
	} else {
		credentialsFile := os.Getenv("ADMIN_CREDENTIALS_FILE")
		if credentialsFile == "" {
			return errors.New("ADMIN_CREDENTIALS_FILE is required; create it with control admin-init <path>")
		}
		a, err = newAdminServer(credentialsFile, stateFile)
		if err != nil {
			return err
		}
	}
	a.managementSocket = os.Getenv("ADMIN_MANAGEMENT_SOCKET")
	if a.managementSocket != "" {
		a.managementHTTP = managementClient(a.managementSocket)
	}
	listen := os.Getenv("ADMIN_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:18082"
	}
	cert, key := os.Getenv("ADMIN_TLS_CERT_FILE"), os.Getenv("ADMIN_TLS_KEY_FILE")
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return err
	}
	if (cert == "") != (key == "") {
		return errors.New("both ADMIN_TLS_CERT_FILE and ADMIN_TLS_KEY_FILE are required")
	}
	if proxy := os.Getenv("ADMIN_TRUSTED_PROXY"); proxy != "" {
		if adminTrustedProxy = net.ParseIP(proxy); adminTrustedProxy == nil {
			return errors.New("ADMIN_TRUSTED_PROXY must be an IP address")
		}
	}
	server := &http.Server{Addr: listen, Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("admin UI listening on %s (management enabled: %t)", listen, a.managementSocket != "")
	if cert != "" {
		return server.ListenAndServeTLS(cert, key)
	}
	return server.ListenAndServe()
}

func adminCommand() bool {
	if len(os.Args) < 2 {
		return false
	}
	switch os.Args[1] {
	case "admin-init":
		if len(os.Args) != 3 {
			log.Fatal("usage: control admin-init <credential-file>")
		}
		if err := initAdminCredentials(os.Args[2], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return true
	case "admin":
		if len(os.Args) != 2 {
			log.Fatal("usage: control admin")
		}
		if err := serveAdmin(); err != nil {
			log.Fatal(err)
		}
		return true
	}
	return false
}
