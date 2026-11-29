package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"unicode"
)

type webClientIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

func (identity webClientIdentity) validate() error {
	if identity == (webClientIdentity{}) {
		return nil
	}
	if _, err := oidcHTTPSURL(identity.Issuer); err != nil || len(identity.Issuer) > 2048 {
		return errors.New("Enter the exact HTTPS issuer from the Pocket ID token.")
	}
	if len(identity.Subject) == 0 || len(identity.Subject) > 255 {
		return errors.New("Enter a Pocket ID subject of 1 to 255 ASCII characters.")
	}
	for _, character := range identity.Subject {
		if character > unicode.MaxASCII || !unicode.IsGraphic(character) || unicode.IsSpace(character) {
			return errors.New("Enter a Pocket ID subject without whitespace or control characters.")
		}
	}
	return nil
}

func handleWebClientOIDC(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	query := r.URL.Query()
	if err != nil || !net.ParseIP(host).IsLoopback() || query.Get("protocol") != "OIDC" || query.Get("login_method") != "IDP" {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	var user struct {
		authCachedUser
		Claims struct {
			Issuer  string `json:"iss"`
			Subject string `json:"sub"`
		} `json:"oidc_custom_fields"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := decoder.Decode(&user); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	mu.RLock()
	s, busy := state, managementBusy
	mu.RUnlock()
	if busy {
		http.Error(w, "configuration changing; retry shortly", http.StatusServiceUnavailable)
		return
	}
	identity := s.Users[user.Username].OIDC
	if identity.Subject == "" || identity.Issuer != user.Claims.Issuer || identity.Subject != user.Claims.Subject {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	resolved := sftpgoUser(s, user.Username)
	if user.ID > 0 && user.AdditionalInfo == resolved["additional_info"] {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resolved)
}
