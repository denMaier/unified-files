package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
)

// All configuration writes are serialized here, in the protocol control process.
// The HTTPS admin can reach this API only through an explicitly enabled Unix socket.
var management *stateManager

type serviceState struct {
	Samba  bool `json:"samba"`
	SFTPGo bool `json:"sftpgo"`
}

type changeRequest struct {
	Revision string             `json:"revision"`
	Action   string             `json:"action"`
	Name     string             `json:"name"`
	Password string             `json:"password,omitempty"`
	Grants   *map[string]string `json:"grants,omitempty"`
	OIDC     *webClientIdentity `json:"oidc,omitempty"`
}

type changeError struct {
	Status  int
	Message string
}

func (e *changeError) Error() string                 { return e.Message }
func invalidChange(status int, message string) error { return &changeError{status, message} }

type pendingChange struct {
	Before   State        `json:"before"`
	Services serviceState `json:"services"`
}

type stateManager struct {
	mu       sync.Mutex
	current  State
	file     string
	journal  string
	blocked  bool
	apply    func(State) error
	services func(string, serviceState) (serviceState, error)
	publish  func(State, bool)
}

func cloneState(current State) State {
	next := State{Revision: current.Revision, Users: map[string]User{}, Folders: map[string]Folder{}}
	for name, user := range current.Users {
		user.PublicKeys = append([]string(nil), user.PublicKeys...)
		if user.Credential != nil {
			copied := *user.Credential
			user.Credential = &copied
		}
		next.Users[name] = user
	}
	for name, folder := range current.Folders {
		grants := map[string]string{}
		for user, grant := range folder.Grants {
			grants[user] = grant
		}
		next.Folders[name] = Folder{Path: folder.Path, Grants: grants}
	}
	return next
}

func candidateState(current State, request changeRequest) (State, error) {
	next := cloneState(current)
	if request.Name == "" {
		return next, invalidChange(400, "A name is required.")
	}
	if request.OIDC != nil && request.Action != "update_user" {
		return next, invalidChange(400, "Link a Pocket ID identity by editing an existing file account.")
	}
	user, userExists := next.Users[request.Name]
	folder, folderExists := next.Folders[request.Name]
	switch request.Action {
	case "create_user", "update_user":
		if !userNamePattern.MatchString(request.Name) || strings.EqualFold(request.Name, serviceUID) {
			return next, invalidChange(400, "Use a letter followed by letters, digits, underscores, or hyphens (up to 32 characters).")
		}
		if request.Action == "create_user" {
			if userExists {
				return next, invalidChange(409, "That user already exists.")
			}
			for name := range next.Users {
				if strings.EqualFold(name, request.Name) {
					return next, invalidChange(409, "A user with that spelling already exists (ignoring case).")
				}
			}
			if len(next.Users) >= 1024 {
				return next, invalidChange(400, "The validation limit is 1,024 users.")
			}
		} else if !userExists {
			return next, invalidChange(404, "That user no longer exists. Refresh the page.")
		}
		if request.Password != "" || request.Action == "create_user" {
			if len(request.Password) < 12 || len(request.Password) > 1024 || strings.ContainsAny(request.Password, "\r\n\x00") {
				return next, invalidChange(400, "Use a password of 12 to 1,024 bytes without line breaks.")
			}
			credential, err := newFileCredential(request.Name, request.Password)
			if err != nil {
				return next, invalidChange(503, "Could not protect the new credential. No changes were made.")
			}
			user.Password = ""
			user.Credential = credential
		}
		if request.OIDC != nil {
			user.OIDC = *request.OIDC
		}
		next.Users[request.Name] = user
		if request.Grants != nil {
			for name, grant := range *request.Grants {
				if _, ok := next.Folders[name]; !ok {
					return next, invalidChange(400, "A selected folder no longer exists. Refresh the page.")
				}
				if grant != "ro" && grant != "rw" {
					return next, invalidChange(400, "Choose read only or read and write access.")
				}
			}
			for name, entry := range next.Folders {
				delete(entry.Grants, request.Name)
				if grant, ok := (*request.Grants)[name]; ok {
					entry.Grants[request.Name] = grant
				}
				next.Folders[name] = entry
			}
		}
	case "delete_user":
		if !userExists {
			return next, invalidChange(404, "That user no longer exists. Refresh the page.")
		}
		delete(next.Users, request.Name)
		for _, entry := range next.Folders {
			delete(entry.Grants, request.Name)
		}
	case "create_folder", "update_folder":
		if request.Action == "create_folder" {
			if folderExists {
				return next, invalidChange(409, "That folder is already registered.")
			}
			for name := range next.Folders {
				if strings.EqualFold(name, request.Name) {
					return next, invalidChange(409, "A folder with that spelling is already registered (ignoring case).")
				}
			}
			if len(next.Folders) >= 1024 {
				return next, invalidChange(400, "The validation limit is 1,024 folders.")
			}
			folder = Folder{Grants: map[string]string{}}
		} else if !folderExists {
			return next, invalidChange(404, "That folder no longer exists. Refresh the page.")
		}
		if request.Password != "" {
			return next, invalidChange(400, "Folders do not have passwords.")
		}
		if request.Grants != nil {
			folder.Grants = *request.Grants
		}
		next.Folders[request.Name] = folder
	case "delete_folder":
		if !folderExists {
			return next, invalidChange(404, "That folder no longer exists. Refresh the page.")
		}
		delete(next.Folders, request.Name)
		for name, u := range next.Users {
			if u.HomeFolder == request.Name {
				u.HomeFolder = ""
				next.Users[name] = u
			}
		}
	default:
		return next, invalidChange(400, "Unknown configuration action.")
	}
	if err := validateState(next); err != nil {
		return next, invalidChange(400, err.Error())
	}
	return next, nil
}

// Random temporary files, restrictive permissions, file sync, rename, directory
// sync. A successful return means the state/journal is durable on the guest disk.
func writePrivateJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".control-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(append(data, '\n')); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (m *stateManager) finishJournal() error {
	if err := os.Remove(m.journal); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncDirectory(filepath.Dir(m.journal))
}

func (m *stateManager) rollback(pending pendingChange) error {
	if _, err := m.services("stop", serviceState{}); err != nil {
		return err
	}
	if err := m.apply(pending.Before); err != nil {
		return err
	}
	if err := writePrivateJSON(m.file, pending.Before); err != nil {
		return err
	}
	m.current = cloneState(pending.Before)
	m.publish(m.current, true)
	if _, err := m.services("restore", pending.Services); err != nil {
		return err
	}
	if err := m.finishJournal(); err != nil {
		return err
	}
	m.blocked = false
	m.publish(m.current, false)
	return nil
}

func (m *stateManager) recover() error {
	data, err := os.ReadFile(m.journal)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var pending pendingChange
	if err := json.Unmarshal(data, &pending); err != nil {
		return fmt.Errorf("invalid recovery journal: %w", err)
	}
	protected, changed, err := protectState(pending.Before)
	if err != nil {
		return err
	}
	pending.Before = protected
	if changed {
		if err := writePrivateJSON(m.journal, pending); err != nil {
			return err
		}
	}
	if err := validateState(pending.Before); err != nil {
		return err
	}
	log.Print("recovering interrupted configuration change")
	return m.rollback(pending)
}

func (m *stateManager) change(request changeRequest) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blocked {
		return "", invalidChange(503, "Configuration recovery is required. File services remain stopped; check the control-plane logs.")
	}
	if request.Revision == "" || request.Revision != m.current.Revision {
		return "", invalidChange(409, "The configuration changed since you opened this form. Refresh and review your changes.")
	}
	next, err := candidateState(m.current, request)
	if err != nil {
		return "", err
	}
	if reflect.DeepEqual(next, m.current) {
		return m.current.Revision, nil
	}
	originalServices, err := m.services("status", serviceState{})
	if err != nil {
		log.Printf("service status failed: %v", err)
		return "", invalidChange(503, "Could not check file-service status. No changes were made.")
	}
	pending := pendingChange{cloneState(m.current), originalServices}
	if err := writePrivateJSON(m.journal, pending); err != nil {
		log.Printf("journal failed: %v", err)
		return "", invalidChange(503, "Could not prepare the change. No changes were made.")
	}
	m.publish(m.current, true)
	next.Revision = rand.Text()
	commit := func() error {
		if _, err := m.services("stop", serviceState{}); err != nil {
			return err
		}
		if err := m.apply(next); err != nil {
			return err
		}
		if err := writePrivateJSON(m.file, next); err != nil {
			return err
		}
		m.current = cloneState(next)
		m.publish(m.current, true)
		if _, err := m.services("restore", originalServices); err != nil {
			return err
		}
		return m.finishJournal()
	}
	if err := commit(); err != nil {
		log.Printf("configuration apply failed action=%s: %v", request.Action, err)
		if recoveryErr := m.rollback(pending); recoveryErr != nil {
			m.blocked = true
			// Keep both protocols closed if any recovery step is uncertain.
			_, stopErr := m.services("stop", serviceState{})
			log.Printf("configuration recovery failed: %v; stop: %v", recoveryErr, stopErr)
			if stopErr != nil {
				return "", invalidChange(503, "Automatic recovery and service shutdown could not finish. Check the control-plane logs before using file services.")
			}
			return "", invalidChange(503, "The change failed and recovery could not finish. File services were stopped; check the control-plane logs.")
		}
		return "", invalidChange(503, "The change could not be applied. The previous configuration and service state were restored.")
	}
	m.publish(m.current, false)
	log.Printf("configuration applied action=%s", request.Action)
	return next.Revision, nil
}

func publishManagedState(current State, busy bool) {
	mu.Lock()
	state = cloneState(current)
	managementBusy = busy
	mu.Unlock()
}

func (m *stateManager) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /snapshot", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.blocked {
			adminError(w, 503, "Configuration recovery is required. Check the control-plane logs.")
			return
		}
		adminJSON(w, 200, redactedSnapshot(m.current, false, time.Now().UTC().Format(time.RFC3339)))
	})
	mux.HandleFunc("POST /changes", func(w http.ResponseWriter, r *http.Request) {
		var request changeRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			adminError(w, 400, "Invalid change request.")
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			adminError(w, 400, "Expected one change request.")
			return
		}
		revision, err := m.change(request)
		if err != nil {
			var changeErr *changeError
			if errors.As(err, &changeErr) {
				adminError(w, changeErr.Status, changeErr.Message)
			} else {
				adminError(w, 500, "Configuration change failed.")
			}
			return
		}
		adminJSON(w, 200, map[string]string{"revision": revision, "message": "Configuration applied. Reconnect any disconnected file clients."})
	})
	return mux
}

func startManagement(socket string) error {
	current, err := loadState()
	if err != nil {
		return err
	}
	if err := validateState(current); err != nil {
		return err
	}
	if current.Revision == "" {
		current.Revision = rand.Text()
	}
	m := &stateManager{current: current, file: statePath, journal: filepath.Join(filepath.Dir(statePath), "pending.json"), apply: apply, services: controlServices, publish: publishManagedState}
	if err := m.recover(); err != nil {
		_, _ = m.services("stop", serviceState{})
		return fmt.Errorf("configuration recovery failed: %w", err)
	}
	publishManagedState(m.current, false)
	if err := os.MkdirAll(filepath.Dir(socket), 0700); err != nil {
		return err
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("management socket path is not a socket")
		}
		// Never remove a socket belonging to a live control process.
		connection, dialErr := net.DialTimeout("unix", socket, time.Second)
		if dialErr == nil {
			connection.Close()
			return errors.New("management socket is already in use")
		}
		if err := os.Remove(socket); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0600); err != nil {
		listener.Close()
		return err
	}
	management = m
	server := &http.Server{Handler: m.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil {
			log.Fatalf("management socket failed: %v", err)
		}
	}()
	return nil
}

func managementClient(socket string) *http.Client {
	return &http.Client{Timeout: 80 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
}

func (a *adminServer) forwardManagement(w http.ResponseWriter, r *http.Request, path string) {
	if a.managementSocket == "" {
		adminError(w, 403, "This console is configured for read-only access.")
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), r.Method, "http://control"+path, http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		adminError(w, 400, "Invalid request.")
		return
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := a.managementHTTP.Do(request)
	if err != nil {
		log.Printf("management request failed: %v", err)
		adminError(w, 503, "The control plane did not respond. Refresh to check whether the change completed before trying again.")
		return
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || !json.Valid(data) {
		adminError(w, 503, "The control-plane response was incomplete. Refresh before trying again.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.StatusCode)
	io.Copy(w, bytes.NewReader(data))
}

func (a *adminServer) change(w http.ResponseWriter, r *http.Request) {
	_, session, ok := a.session(r)
	if !ok {
		adminError(w, 401, "Please sign in to continue.")
		return
	}
	if !sameAdminOrigin(r) || r.Header.Get("X-CSRF-Token") == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRF)) != 1 {
		adminError(w, 403, "Invalid request token.")
		return
	}
	a.forwardManagement(w, r, "/changes")
}

func redactedSnapshot(current State, readOnly bool, updated string) map[string]any {
	users := []adminUser{}
	folders := []adminFolder{}
	for _, name := range sortedKeys(current.Users) {
		user := adminUser{Name: name, OIDC: current.Users[name].OIDC}
		for _, folder := range current.Folders {
			switch folder.Grants[name] {
			case "rw":
				user.ReadWrite++
			case "ro":
				user.ReadOnly++
			}
		}
		users = append(users, user)
	}
	for _, name := range sortedKeys(current.Folders) {
		grants := map[string]string{}
		for user, grant := range current.Folders[name].Grants {
			grants[user] = grant
		}
		folders = append(folders, adminFolder{name, filepath.Join(dataRoot, folderPath(name, current.Folders[name])), grants})
	}
	return map[string]any{"users": users, "folders": folders, "revision": current.Revision, "updated_at": updated, "read_at": time.Now().UTC().Format(time.RFC3339), "read_only": readOnly}
}
