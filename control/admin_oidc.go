package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	adminOIDCCookie = "__Host-unified_admin_oidc"
	adminOIDCTTL    = 10 * time.Minute
)

type adminOIDCFlow struct {
	state, nonce, verifier string
	expires                time.Time
}

type adminOIDC struct {
	client   *http.Client
	host     string
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	subjects []string
	groups   []string
	// Guarded by adminServer.mu.
	pending map[string]adminOIDCFlow
}

func oidcHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, errors.New("expected an HTTPS URL without credentials, query, or fragment")
	}
	return u, nil
}

func loadAdminOIDC() (*adminOIDC, error) {
	issuer := os.Getenv("ADMIN_OIDC_ISSUER")
	public := os.Getenv("ADMIN_OIDC_PUBLIC_URL")
	clientID := os.Getenv("ADMIN_OIDC_CLIENT_ID")
	secretFile := os.Getenv("ADMIN_OIDC_CLIENT_SECRET_FILE")
	subjectList := os.Getenv("ADMIN_OIDC_ALLOWED_SUBJECTS")
	groupList := os.Getenv("ADMIN_OIDC_ALLOWED_GROUPS")
	if issuer == "" && public == "" && clientID == "" && secretFile == "" && subjectList == "" && groupList == "" {
		return nil, nil
	}
	if _, err := oidcHTTPSURL(issuer); err != nil {
		return nil, errors.New("invalid ADMIN_OIDC_ISSUER")
	}
	publicURL, err := oidcHTTPSURL(public)
	if err != nil || (publicURL.EscapedPath() != "" && publicURL.EscapedPath() != "/") {
		return nil, errors.New("ADMIN_OIDC_PUBLIC_URL must be an HTTPS origin")
	}
	subjects, groups := adminOIDCAllowlist(subjectList), adminOIDCAllowlist(groupList)
	if len(subjects)+len(groups) == 0 || strings.TrimSpace(clientID) == "" || secretFile == "" {
		return nil, errors.New("OIDC requires an allowed subject or group, a client ID, and a client secret file")
	}
	scopes := []string{oidc.ScopeOpenID}
	if len(groups) > 0 {
		scopes = append(scopes, "groups")
	}
	secret, err := os.ReadFile(secretFile)
	if err != nil || strings.TrimSpace(string(secret)) == "" {
		return nil, errors.New("could not read a nonempty admin OIDC client secret")
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx := oidc.ClientContext(context.Background(), client)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, errors.New("admin OIDC discovery failed")
	}
	var metadata struct {
		JWKSURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, errors.New("invalid admin OIDC metadata")
	}
	endpoint := provider.Endpoint()
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKSURL} {
		if _, err := oidcHTTPSURL(raw); err != nil {
			return nil, errors.New("admin OIDC discovery returned an invalid endpoint")
		}
	}
	return &adminOIDC{
		host:   publicURL.Host,
		client: client,
		oauth: oauth2.Config{
			ClientID: clientID, ClientSecret: strings.TrimSpace(string(secret)),
			Endpoint: endpoint, RedirectURL: "https://" + publicURL.Host + "/auth/callback",
			Scopes: scopes,
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
		subjects: subjects,
		groups:   groups,
		pending:  make(map[string]adminOIDCFlow),
	}, nil
}

func adminOIDCAllowlist(raw string) []string {
	var values []string
	for value := range strings.SplitSeq(raw, ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func setAdminOIDCCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: adminOIDCCookie, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (a *adminServer) oidcLogin(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	key := rand.Text()
	flow := adminOIDCFlow{
		state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(),
		expires: now.Add(adminOIDCTTL),
	}
	a.mu.Lock()
	for token, pending := range a.oidc.pending {
		if !now.Before(pending.expires) {
			delete(a.oidc.pending, token)
		}
	}
	if cookie, err := r.Cookie(adminOIDCCookie); err == nil {
		delete(a.oidc.pending, cookie.Value)
	}
	if len(a.oidc.pending) >= 128 {
		a.mu.Unlock()
		adminError(w, 503, "Too many pending sign-ins. Please try again later.")
		return
	}
	a.oidc.pending[key] = flow
	a.mu.Unlock()
	setAdminOIDCCookie(w, key, int(adminOIDCTTL.Seconds()))
	target := a.oidc.oauth.AuthCodeURL(flow.state, oidc.Nonce(flow.nonce), oauth2.S256ChallengeOption(flow.verifier))
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *adminServer) oidcCallback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(adminOIDCCookie)
	if err != nil {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	query := r.URL.Query()
	a.mu.Lock()
	flow, ok := a.oidc.pending[cookie.Value]
	matched := ok && flow.state == query.Get("state")
	if matched {
		delete(a.oidc.pending, cookie.Value)
	}
	a.mu.Unlock()
	if !matched {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	setAdminOIDCCookie(w, "", -1)
	if !time.Now().Before(flow.expires) || query.Get("error") != "" || query.Get("code") == "" {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ctx = oidc.ClientContext(ctx, a.oidc.client)
	token, err := a.oidc.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(flow.verifier))
	if err != nil {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := a.oidc.verifier.Verify(ctx, raw)
	if err != nil || id.Nonce != flow.nonce || id.Subject == "" {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	var claims struct {
		AuthorizedParty string   `json:"azp"`
		Groups          []string `json:"groups"`
	}
	if err := id.Claims(&claims); err != nil ||
		((len(id.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != a.oidc.oauth.ClientID) {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	if !slices.Contains(a.oidc.subjects, id.Subject) && !slices.ContainsFunc(claims.Groups, func(group string) bool {
		return slices.Contains(a.oidc.groups, group)
	}) {
		http.Redirect(w, r, "/?signin=failed", http.StatusSeeOther)
		return
	}
	if _, ok := a.issueSession(w, r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}
