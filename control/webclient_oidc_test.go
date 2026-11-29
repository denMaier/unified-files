package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebClientOIDCPreLogin(t *testing.T) {
	saved, savedBusy := state, managementBusy
	t.Cleanup(func() { state, managementBusy = saved, savedBusy })
	const issuer = "https://issuer.example"
	state = State{
		Users: map[string]User{
			"Bob":  {OIDC: webClientIdentity{Issuer: issuer, Subject: "bob-sub"}},
			"alice":    {OIDC: webClientIdentity{Issuer: issuer, Subject: "alice-sub"}},
			"unlinked": {},
		},
		Folders: map[string]Folder{"Vault": {Grants: map[string]string{"Bob": "ro"}}},
	}
	for _, tc := range []struct {
		name, subject, issuer string
		cached, remote, busy  bool
		want                  int
	}{
		{"Bob", "bob-sub", issuer, false, false, false, 200},
		{"Bob", "bob-sub", issuer, true, false, false, 204},
		{"Bob", "bob-sub", issuer, true, false, true, 503},
		{"Bob", "alice-sub", issuer, true, false, false, 403},
		{"Bob", "bob-sub", "https://other.example", false, false, false, 403},
		{"Bob", "", issuer, false, false, false, 403},
		{"Bob", "bob-sub", issuer, false, true, false, 403},
		{"removed", "removed-sub", issuer, false, false, false, 403},
		{"unlinked", "bob-sub", issuer, true, false, false, 403},
	} {
		managementBusy = tc.busy
		body := map[string]any{"username": tc.name, "oidc_custom_fields": map[string]string{"iss": tc.issuer, "sub": tc.subject}}
		if tc.cached {
			body["id"] = 1
			body["additional_info"] = sftpgoUser(state, tc.name)["additional_info"]
		}
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "/oidc/pre-login?login_method=IDP&protocol=OIDC", strings.NewReader(string(raw)))
		if !tc.remote {
			req.RemoteAddr = "127.0.0.1:12345"
		}
		res := httptest.NewRecorder()
		handleWebClientOIDC(res, req)
		if res.Code != tc.want {
			t.Fatalf("user %s expected %d, got %d", tc.name, tc.want, res.Code)
		}
		if tc.want == 200 && !strings.Contains(res.Body.String(), `"/Vault":["list","download"]`) {
			t.Fatal("missing existing read-only grant")
		}
	}
}

func TestManageWebClientIdentity(t *testing.T) {
	m, _ := managerFixture(t)
	identity := webClientIdentity{Issuer: "https://issuer.example", Subject: "stable-sub"}
	change := changeRequest{Revision: m.current.Revision, Action: "update_user", Name: "alice", OIDC: &identity}
	payload, err := json.Marshal(change)
	if err != nil {
		t.Fatal(err)
	}
	handler := m.handler()
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, httptest.NewRequest("POST", "/changes", strings.NewReader(string(payload))))
	if result.Code != 200 {
		t.Fatalf("could not link via management: %d %s", result.Code, result.Body)
	}
	loaded, err := loadStateFile(m.file, false)
	if err != nil || loaded.Users["alice"].OIDC != identity || loaded.Folders["team"].Grants["alice"] != "rw" ||
		!verifyFilePassword(loaded.Users["alice"].Credential, "existing-secret") {
		t.Fatal("link was not persisted with existing credentials and grants", err)
	}
	snapshot := httptest.NewRecorder()
	handler.ServeHTTP(snapshot, httptest.NewRequest("GET", "/snapshot", nil))
	var view struct {
		Users []adminUser `json:"users"`
	}
	if err := json.Unmarshal(snapshot.Body.Bytes(), &view); err != nil || len(view.Users) != 2 || view.Users[0].OIDC != identity {
		t.Fatal("link was not returned in the admin snapshot", err)
	}

	for _, request := range []changeRequest{
		{Action: "update_user", Name: "bob", OIDC: &identity},
		{Action: "update_user", Name: "alice", OIDC: &webClientIdentity{Subject: "missing-issuer"}},
		{Action: "update_user", Name: "alice", OIDC: &webClientIdentity{Issuer: "http://issuer.example", Subject: "subject"}},
	} {
		if _, err := candidateState(m.current, request); err == nil {
			t.Fatal("accepted duplicate or invalid link")
		}
	}
	next, err := candidateState(m.current, changeRequest{Action: "update_user", Name: "alice"})
	if err != nil || next.Users["alice"].OIDC != identity {
		t.Fatal("an unrelated edit dropped the existing link", err)
	}
	_, err = m.change(changeRequest{Revision: m.current.Revision, Action: "update_user", Name: "alice", OIDC: &webClientIdentity{}})
	if err != nil || m.current.Users["alice"].OIDC != (webClientIdentity{}) {
		t.Fatal("unlink failed", err)
	}
}
