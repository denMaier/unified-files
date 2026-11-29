package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "unified-credentials-tests-*")
	if err != nil {
		panic(err)
	}
	credentialKeyFile = filepath.Join(dir, "credential.key")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

var fixtureCredentials sync.Map

func fixtureUser(t *testing.T, name, password string) User {
	t.Helper()
	id := name + "\x00" + password
	if c, ok := fixtureCredentials.Load(id); ok {
		copied := *c.(*fileCredential)
		return User{Credential: &copied}
	}
	c, err := newFileCredential(name, password)
	if err != nil {
		t.Fatal(err)
	}
	fixtureCredentials.Store(id, c)
	return User{Credential: c}
}

func testPublicKey(t *testing.T) string {
	t.Helper()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
}

func TestFileCredentialKnownHashSealingAndVerifier(t *testing.T) {
	// MS-NLMP's familiar NT hash vector. No fast NT hashes are accepted for web/SFTP login.
	if got := hex.EncodeToString(ntPasswordHash("password")); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatal(got)
	}
	user := fixtureUser(t, "Private", "a-long-test-password")
	c := user.Credential
	hash, err := openNTHash("Private", c)
	if err != nil || !strings.EqualFold(hash, hex.EncodeToString(ntPasswordHash("a-long-test-password"))) {
		t.Fatal(err)
	}
	if !verifyFilePassword(c, "a-long-test-password") || verifyFilePassword(c, "wrong") {
		t.Fatal("password verification")
	}
	if _, err := openNTHash("private", c); err == nil {
		t.Fatal("credential moved between users")
	}
	changed := *c
	changed.Hash = strings.Repeat("0", 64)
	if _, err := openNTHash("Private", &changed); err == nil {
		t.Fatal("verifier tampering not detected")
	}
	encoded, _ := json.Marshal(user)
	for _, secret := range []string{"a-long-test-password", hash, strings.ToLower(hash), `"password"`} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatal("credential leaks secret")
		}
	}
}

func TestProtectLegacyStateAndRecoveryJournal(t *testing.T) {
	original := State{Users: map[string]User{"alice": {Password: "legacy-password"}}, Folders: map[string]Folder{}}
	protected, changed, err := protectState(original)
	if err != nil || !changed || protected.Users["alice"].Password != "" || !verifyFilePassword(protected.Users["alice"].Credential, "legacy-password") {
		t.Fatal(err)
	}
	again, changed, err := protectState(protected)
	if err != nil || changed || !reflect.DeepEqual(protected, again) {
		t.Fatal("migration not idempotent", err)
	}
	if original.Users["alice"].Password != "legacy-password" {
		t.Fatal("source mutated")
	}
	manager, _ := managerFixture(t)
	if err := writePrivateJSON(manager.journal, pendingChange{Before: original, Services: serviceState{true, false}}); err != nil {
		t.Fatal(err)
	}
	if err := manager.recover(); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(manager.file)
	if bytes.Contains(saved, []byte("legacy-password")) || bytes.Contains(saved, []byte(`"password"`)) {
		t.Fatal("recovery persisted plaintext")
	}
}

func TestAuthKeyPasswordCaseAndHomeRevocation(t *testing.T) {
	key := testPublicKey(t)
	user := fixtureUser(t, "Private", "long-test-password")
	user.HomeFolder = "Private"
	user.PublicKeys = []string{key}
	current := State{Users: map[string]User{"Private": user}, Folders: map[string]Folder{"Private": {Path: "users/private", Grants: map[string]string{"Private": "rw"}}}}
	if err := validateState(current); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	previous, wasBusy := state, managementBusy
	state = current
	managementBusy = false
	mu.Unlock()
	defer func() { mu.Lock(); state = previous; managementBusy = wasBusy; mu.Unlock() }()
	for _, tc := range []struct {
		req    authRequest
		status int
	}{
		{authRequest{Username: "Private", Password: "long-test-password", Protocol: "HTTP"}, 200},
		{authRequest{Username: "Private", PublicKey: key, Protocol: "SSH"}, 200},
		{authRequest{Username: "private", PublicKey: key, Protocol: "SSH"}, 403},
		{authRequest{Username: "Private", PublicKey: testPublicKey(t), Protocol: "SSH"}, 403},
		{authRequest{Username: "Private", PublicKey: key, Protocol: "HTTP"}, 403},
		{authRequest{Username: "Private", PublicKey: key, Password: "long-test-password", Protocol: "SSH"}, 403},
		{authRequest{Username: "Private", Password: "wrong", Protocol: "HTTP"}, 403},
		{authRequest{Username: "Private", TLSCert: "unsupported", Password: "long-test-password", Protocol: "HTTP"}, 403},
	} {
		data, _ := json.Marshal(tc.req)
		response := httptest.NewRecorder()
		handleAuth(response, httptest.NewRequest("POST", "/auth", bytes.NewReader(data)))
		if response.Code != tc.status {
			t.Fatalf("%s/%s got %d", tc.req.Username, tc.req.Protocol, response.Code)
		}
	}
	rendered := sftpgoUser(current, "Private")
	if rendered["home_dir"] != "/srv/files/users/private" || len(rendered["virtual_folders"].([]map[string]any)) != 0 {
		t.Fatal("home layout changed")
	}
	delete(current.Folders["Private"].Grants, "Private")
	rendered = sftpgoUser(current, "Private")
	if rendered["home_dir"] == "/srv/files/users/private" {
		t.Fatal("revoked home still exposed")
	}
}

func TestRejectUnsafePathsAndRestrictedSSHKeys(t *testing.T) {
	key := testPublicKey(t)
	for _, text := range []string{`from="10.0.0.0/8" ` + key, key + "\n" + key, "not a key"} {
		if _, err := parseFilePublicKey(text); err == nil {
			t.Fatal("accepted ambiguous/restricted key")
		}
	}
	for _, path := range []string{"../private", "/private", "users/../private", "users//private", "users/./private", "users/private\nvalid users = other"} {
		current := State{Users: map[string]User{}, Folders: map[string]Folder{"Private": {Path: path}}}
		if err := validateState(current); err == nil {
			t.Fatalf("accepted path %q", path)
		}
	}
}

func TestStateLoadProtectsDiskButPreservesFixtureInput(t *testing.T) {
	for _, persist := range []bool{false, true} {
		file := filepath.Join(t.TempDir(), "state.json")
		raw := []byte(`{"users":{"legacy":{"password":"public-fixture-password"}},"folders":{}}`)
		if err := os.WriteFile(file, raw, 0644); err != nil {
			t.Fatal(err)
		}
		loaded, err := loadStateFile(file, persist)
		if err != nil || !verifyFilePassword(loaded.Users["legacy"].Credential, "public-fixture-password") {
			t.Fatal(err)
		}
		disk, _ := os.ReadFile(file)
		if !persist && !bytes.Equal(raw, disk) {
			t.Fatal("fixture source changed")
		}
		if persist {
			info, _ := os.Stat(file)
			if bytes.Contains(disk, []byte("public-fixture-password")) || info.Mode().Perm() != 0600 {
				t.Fatal("persisted credential not protected")
			}
		}
	}
}

func TestMissingKeyNeverReplacedForProtectedState(t *testing.T) {
	user := fixtureUser(t, "sealed", "long-protected-password")
	original := credentialKeyFile
	credentialKeyFile = filepath.Join(t.TempDir(), "missing.key")
	defer func() { credentialKeyFile = original }()
	mixed := State{Users: map[string]User{"sealed": user, "legacy": {Password: "legacy-password"}}, Folders: map[string]Folder{}}
	if _, _, err := protectState(mixed); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := os.Stat(credentialKeyFile); !os.IsNotExist(err) {
		t.Fatal("missing key replaced")
	}
}

func TestFailedRecoveryAlsoRemovesPlaintextFromJournal(t *testing.T) {
	manager, _ := managerFixture(t)
	before := State{Users: map[string]User{"alice": {Password: "recover-me-privately"}}, Folders: map[string]Folder{}}
	if err := writePrivateJSON(manager.journal, pendingChange{Before: before}); err != nil {
		t.Fatal(err)
	}
	manager.apply = func(State) error { return os.ErrPermission }
	if err := manager.recover(); err == nil {
		t.Fatal("expected recovery failure")
	}
	disk, _ := os.ReadFile(manager.journal)
	if bytes.Contains(disk, []byte("recover-me-privately")) || bytes.Contains(disk, []byte(`"password"`)) {
		t.Fatal("failed recovery retained plaintext journal")
	}
}

func TestVerifiedCachedAuthKeepsBrowserSignatureWithoutSkippingRevocation(t *testing.T) {
	user := fixtureUser(t, "Private", "long-test-password")
	current := State{Users: map[string]User{"Private": user}, Folders: map[string]Folder{"Bilder": {Grants: map[string]string{"Private": "rw"}}}}
	marker := sftpgoUser(current, "Private")["additional_info"].(string)
	cached := &authCachedUser{ID: 7, Username: "Private", AdditionalInfo: marker}
	mu.Lock()
	previous, busy := state, managementBusy
	state = current
	managementBusy = false
	mu.Unlock()
	defer func() { mu.Lock(); state = previous; managementBusy = busy; mu.Unlock() }()
	call := func(password string, record *authCachedUser) *httptest.ResponseRecorder {
		data, _ := json.Marshal(authRequest{Username: "Private", Password: password, Protocol: "SSH", User: record})
		response := httptest.NewRecorder()
		handleAuth(response, httptest.NewRequest("POST", "/auth", bytes.NewReader(data)))
		return response
	}
	response := call("long-test-password", cached)
	if response.Code != 200 || response.Body.Len() != 0 {
		t.Fatal("matching record was unnecessarily rewritten")
	}
	if response = call("wrong-password", cached); response.Code != 403 {
		t.Fatal("cache marker bypassed credential verification")
	}
	current.Folders["Bilder"].Grants["Private"] = "ro"
	response = call("long-test-password", cached)
	if response.Code != 200 || response.Body.Len() == 0 {
		t.Fatal("stale grants reused from cache")
	}
	var updated map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &updated); err != nil || updated["additional_info"] == marker {
		t.Fatal("policy marker not refreshed", err)
	}
	wrongIdentity := *cached
	wrongIdentity.Username = "other"
	if response = call("long-test-password", &wrongIdentity); response.Code != 200 || response.Body.Len() == 0 {
		t.Fatal("different cached username reused")
	}
}
