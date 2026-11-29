package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func grants(values map[string]string) *map[string]string { return &values }

func managerFixture(t *testing.T) (*stateManager, *[]string) {
	t.Helper()
	initial := State{Revision: "initial-revision", Users: map[string]User{"alice": fixtureUser(t, "alice", "existing-secret"), "bob": fixtureUser(t, "bob", "second-secret")}, Folders: map[string]Folder{"team": {Grants: map[string]string{"alice": "rw", "bob": "ro"}}, "private": {Grants: map[string]string{"alice": "rw"}}}}
	dir := t.TempDir()
	events := []string{}
	m := &stateManager{current: initial, file: filepath.Join(dir, "state.json"), journal: filepath.Join(dir, "pending.json")}
	m.apply = func(s State) error { events = append(events, "apply"); return validateState(s) }
	m.services = func(action string, s serviceState) (serviceState, error) {
		events = append(events, action)
		if action == "status" {
			return serviceState{true, false}, nil
		}
		return s, nil
	}
	m.publish = func(s State, busy bool) {
		if busy {
			events = append(events, "busy")
		} else {
			events = append(events, "ready")
		}
	}
	if err := writePrivateJSON(m.file, initial); err != nil {
		t.Fatal(err)
	}
	return m, &events
}

func TestCandidateCRUDPreservesPasswordsAndRemovesGrants(t *testing.T) {
	m, _ := managerFixture(t)
	old := cloneState(m.current)
	next, err := candidateState(m.current, changeRequest{Action: "update_user", Name: "alice", Grants: grants(map[string]string{"team": "ro"})})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(next.Users["alice"].Credential, old.Users["alice"].Credential) || next.Folders["private"].Grants["alice"] != "" || next.Folders["team"].Grants["alice"] != "ro" {
		t.Fatal("user grant update failed")
	}
	if !reflect.DeepEqual(old, m.current) {
		t.Fatal("candidate mutated active state")
	}
	next, err = candidateState(next, changeRequest{Action: "create_user", Name: "Private", Password: "long-new-password", Grants: grants(map[string]string{"team": "rw"})})
	if err != nil {
		t.Fatal(err)
	}
	if !verifyFilePassword(next.Users["Private"].Credential, "long-new-password") || next.Folders["team"].Grants["Private"] != "rw" {
		t.Fatal("create user failed")
	}
	next, err = candidateState(next, changeRequest{Action: "delete_user", Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := next.Users["alice"]; exists {
		t.Fatal("user remains")
	}
	for _, folder := range next.Folders {
		if _, exists := folder.Grants["alice"]; exists {
			t.Fatal("orphan grant")
		}
	}
	next, err = candidateState(next, changeRequest{Action: "create_folder", Name: "new-folder", Grants: grants(map[string]string{"bob": "rw"})})
	if err != nil || next.Folders["new-folder"].Grants["bob"] != "rw" {
		t.Fatal(err)
	}
	next, err = candidateState(next, changeRequest{Action: "update_folder", Name: "new-folder", Grants: grants(map[string]string{})})
	if err != nil || len(next.Folders["new-folder"].Grants) != 0 {
		t.Fatal(err)
	}
	next, err = candidateState(next, changeRequest{Action: "delete_folder", Name: "new-folder"})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := next.Folders["new-folder"]; exists {
		t.Fatal("folder remains")
	}
}

func TestCandidateRejectsInvalidNamesCredentialsAndReferences(t *testing.T) {
	m, _ := managerFixture(t)
	for _, request := range []changeRequest{
		{Action: "create_user", Name: "root", Password: "short"},
		{Action: "create_user", Name: "files", Password: "long-new-password"},
		{Action: "create_user", Name: "ALICE", Password: "long-new-password"},
		{Action: "create_user", Name: "newuser", Password: "password\nwith-newline"},
		{Action: "update_user", Name: "alice", Grants: grants(map[string]string{"missing": "rw"})},
		{Action: "update_user", Name: "alice", Grants: grants(map[string]string{"team": "invalid"})},
		{Action: "create_folder", Name: "TEAM"},
		{Action: "create_folder", Name: "../escape"},
		{Action: "create_folder", Name: "global"},
		{Action: "create_folder", Name: "ok", Grants: grants(map[string]string{"missing": "rw"})},
		{Action: "update_folder", Name: "team", Password: "not-allowed-password"},
		{Action: "delete_user", Name: "missing"},
		{Action: "delete_folder", Name: "missing"},
		{Action: "rename_folder", Name: "team"},
	} {
		if _, err := candidateState(m.current, request); err == nil {
			t.Fatalf("accepted invalid request: %s %s", request.Action, request.Name)
		}
	}
}

func TestManagedChangeIsDurableAndPreservesStoppedServices(t *testing.T) {
	m, events := managerFixture(t)
	var restored serviceState
	service := m.services
	m.services = func(action string, s serviceState) (serviceState, error) {
		if action == "restore" {
			restored = s
		}
		return service(action, s)
	}
	revision, err := m.change(changeRequest{Revision: m.current.Revision, Action: "update_user", Name: "alice", Password: "changed-new-password"})
	if err != nil {
		t.Fatal(err)
	}
	if revision == "initial-revision" || len(revision) < 20 || restored != (serviceState{true, false}) {
		t.Fatal("wrong revision or service restore")
	}
	expected := []string{"status", "busy", "stop", "apply", "busy", "restore", "ready"}
	if !reflect.DeepEqual(*events, expected) {
		t.Fatal(*events)
	}
	data, _ := os.ReadFile(m.file)
	var saved State
	if err := json.Unmarshal(data, &saved); err != nil || !reflect.DeepEqual(saved, m.current) {
		t.Fatal("state not persisted", err)
	}
	info, _ := os.Stat(m.file)
	if info.Mode().Perm() != 0600 {
		t.Fatal("state not private")
	}
	if _, err := os.Stat(m.journal); !os.IsNotExist(err) {
		t.Fatal("journal remains")
	}
	_, err = m.change(changeRequest{Revision: "initial-revision", Action: "delete_user", Name: "bob"})
	var conflict *changeError
	if !errors.As(err, &conflict) || conflict.Status != 409 {
		t.Fatal("stale update accepted", err)
	}
}

func TestManagedChangeRollsBackApplyAndRestartFailures(t *testing.T) {
	for _, failure := range []string{"apply", "restore"} {
		t.Run(failure, func(t *testing.T) {
			m, _ := managerFixture(t)
			before := cloneState(m.current)
			failed := false
			apply := m.apply
			services := m.services
			m.apply = func(s State) error {
				if failure == "apply" && !failed {
					failed = true
					return errors.New("injected apply failure")
				}
				return apply(s)
			}
			m.services = func(action string, s serviceState) (serviceState, error) {
				if failure == "restore" && action == "restore" && !failed {
					failed = true
					return s, errors.New("injected restart failure")
				}
				return services(action, s)
			}
			_, err := m.change(changeRequest{Revision: m.current.Revision, Action: "delete_user", Name: "bob"})
			if err == nil || m.blocked || !reflect.DeepEqual(m.current, before) {
				t.Fatal("rollback failed", err)
			}
			var disk State
			data, _ := os.ReadFile(m.file)
			json.Unmarshal(data, &disk)
			if !reflect.DeepEqual(disk, before) {
				t.Fatal("disk was not rolled back")
			}
			if _, err := os.Stat(m.journal); !os.IsNotExist(err) {
				t.Fatal("recovered journal remains")
			}
		})
	}
}

func TestRecoveryFailureBlocksWritesAndKeepsJournal(t *testing.T) {
	m, _ := managerFixture(t)
	m.apply = func(State) error { return errors.New("injected persistent failure") }
	_, err := m.change(changeRequest{Revision: m.current.Revision, Action: "delete_user", Name: "bob"})
	if err == nil || !m.blocked {
		t.Fatal("recovery failure did not block writes")
	}
	if _, err := os.Stat(m.journal); err != nil {
		t.Fatal("recovery journal missing")
	}
	if _, err := m.change(changeRequest{Revision: m.current.Revision, Action: "delete_user", Name: "bob"}); err == nil {
		t.Fatal("allowed writes while blocked")
	}
	m.apply = func(State) error { return nil }
	if err := m.recover(); err != nil || m.blocked {
		t.Fatal("restart recovery failed", err)
	}
	if _, exists := m.current.Users["bob"]; !exists {
		t.Fatal("recovery lost original user")
	}
}

func TestInterruptedCommittedStateRollsBackOnRecovery(t *testing.T) {
	m, _ := managerFixture(t)
	before := cloneState(m.current)
	if err := writePrivateJSON(m.journal, pendingChange{Before: before, Services: serviceState{true, true}}); err != nil {
		t.Fatal(err)
	}
	delete(m.current.Users, "bob")
	delete(m.current.Folders["team"].Grants, "bob")
	if err := writePrivateJSON(m.file, m.current); err != nil {
		t.Fatal(err)
	}
	if err := m.recover(); err != nil || !reflect.DeepEqual(m.current, before) {
		t.Fatal("interrupted transaction not restored", err)
	}
}

func TestConcurrentChangesHaveOneWinner(t *testing.T) {
	m, _ := managerFixture(t)
	initial := m.current.Revision
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, name := range []string{"alice", "bob"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			_, err := m.change(changeRequest{Revision: initial, Action: "delete_user", Name: name})
			results <- err
		}(name)
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 || len(m.current.Users) != 1 {
		t.Fatal("concurrent writes did not conflict")
	}
}

func TestAdminChangesRequireSessionCSRFAndOrigin(t *testing.T) {
	a, handler := testAdmin(t)
	if response := adminRequest(handler, "POST", "/api/changes", `{}`, nil, ""); response.Code != 401 {
		t.Fatal(response.Code)
	}
	cookie, token := loginAdmin(t, handler)
	if response := adminRequest(handler, "POST", "/api/changes", `{}`, cookie, "wrong"); response.Code != 403 {
		t.Fatal(response.Code)
	}
	request := httptest.NewRequest("POST", "https://admin.example/api/changes", strings.NewReader(`{}`))
	request.AddCookie(cookie)
	request.Header.Set("X-CSRF-Token", token)
	request.Header.Set("Origin", "https://untrusted.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatal(response.Code)
	}
	if response := adminRequest(handler, "POST", "/api/changes", `{}`, cookie, token); response.Code != 403 {
		t.Fatal("readonly mode allowed change")
	}
	// Exercise the actual Unix transport, not an HTTP-only mock of the proxy.
	m, _ := managerFixture(t)
	socket := filepath.Join(t.TempDir(), "control.sock")
	// macOS Unix socket paths are short; t.TempDir may exceed the OS limit.
	if len(socket) > 95 {
		socket = filepath.Join(os.TempDir(), "control-test-"+m.current.Revision+"-"+filepath.Base(t.TempDir())+".sock")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(socket)
	server := &http.Server{Handler: m.handler()}
	go server.Serve(listener)
	defer server.Close()
	a.managementSocket = socket
	a.managementHTTP = managementClient(socket)
	response = adminRequest(handler, "POST", "/api/changes", `{"revision":"initial-revision","action":"update_user","name":"alice","password":"changed-new-password"}`, cookie, token)
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	response = adminRequest(handler, "GET", "/api/state", "", cookie, "")
	if response.Code != 200 || strings.Contains(response.Body.String(), "changed-new-password") || !strings.Contains(response.Body.String(), `"read_only":false`) {
		t.Fatal(response.Code, response.Body.String())
	}
}

func TestListenerReadinessWaitsForAllEndpoints(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := waitForListeners("test", []string{first.Addr().String(), second.Addr().String()}, time.Second); err != nil {
		t.Fatal(err)
	}
	address := second.Addr().String()
	second.Close()
	if err := waitForListeners("test", []string{first.Addr().String(), address}, 20*time.Millisecond); err == nil {
		t.Fatal("reported readiness while one listener was unavailable")
	}
}
