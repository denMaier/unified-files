package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"regexp"
	"strings"
	"time"
)

const helperUsersPath = "/var/lib/unified-files-helper/users.json"

var (
	userNamePattern   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	folderNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// validateState is also called in the privileged helper. Never render unvalidated
// names into Samba configuration or pass them to account-management commands.
func validateState(s State) error {
	userNames := map[string]bool{}
	folderNames := map[string]bool{}
	linkedIdentities := map[webClientIdentity]bool{}
	for name, u := range s.Users {
		folded := strings.ToLower(name)
		if userNames[folded] {
			return fmt.Errorf("duplicate username ignoring case: %q", name)
		}
		userNames[folded] = true
		if !userNamePattern.MatchString(name) || strings.EqualFold(name, serviceUID) {
			return fmt.Errorf("invalid username %q", name)
		}
		if u.Password != "" || validateCredential(u.Credential) != nil {
			return fmt.Errorf("protected credentials required for %q", name)
		}
		if err := u.OIDC.validate(); err != nil {
			return err
		}
		if u.OIDC != (webClientIdentity{}) {
			if linkedIdentities[u.OIDC] {
				return fmt.Errorf("That Pocket ID identity is already linked to another file account.")
			}
			linkedIdentities[u.OIDC] = true
		}
		if u.HomeFolder != "" {
			if _, ok := s.Folders[u.HomeFolder]; !ok {
				return fmt.Errorf("unknown home folder for %q", name)
			}
		}
		if len(u.PublicKeys) > 32 {
			return fmt.Errorf("too many SSH keys for %q", name)
		}
		seen := map[string]bool{}
		for _, text := range u.PublicKeys {
			key, err := parseFilePublicKey(text)
			if err != nil {
				return fmt.Errorf("invalid SSH key for %q", name)
			}
			encoded := string(key.Marshal())
			if seen[encoded] {
				return fmt.Errorf("duplicate SSH key for %q", name)
			}
			seen[encoded] = true
		}
	}
	for name, folder := range s.Folders {
		reserved := strings.ToLower(name)
		if folderNames[reserved] {
			return fmt.Errorf("duplicate folder name ignoring case: %q", name)
		}
		folderNames[reserved] = true
		if !folderNamePattern.MatchString(name) || reserved == "global" || reserved == "homes" || reserved == "printers" || reserved == "ipc$" {
			return fmt.Errorf("invalid folder name %q", name)
		}
		relative := folderPath(name, folder)
		if len(relative) > 512 {
			return fmt.Errorf("folder path too long")
		}
		for _, part := range strings.Split(relative, "/") {
			if part == "." || part == ".." || !folderNamePattern.MatchString(part) {
				return fmt.Errorf("invalid relative path for %q", name)
			}
		}
		for name, grant := range folder.Grants {
			if _, exists := s.Users[name]; !exists {
				return fmt.Errorf("grant references unknown user %q", name)
			}
			if grant != "ro" && grant != "rw" {
				return fmt.Errorf("invalid grant %q for %q", grant, name)
			}
		}
	}
	return nil
}

func saveManagedUsers(users map[string]string) error {
	b, err := json.Marshal(users)
	if err != nil {
		return err
	}
	if err := os.WriteFile(helperUsersPath+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(helperUsersPath+".tmp", helperUsersPath)
}

// Passdb storage is service-owned. Drop privileges before opening it so no
// privileged operation follows paths controlled by the file-service account.
func runPassdb(stdin string, args ...string) error {
	command := []string{"--reuid=1000", "--regid=1000", "--clear-groups", "pdbedit"}
	return run(stdin, "setpriv", append(command, args...)...)
}

// applySamba only touches root-owned account/passdb/configuration state. It must
// never stat, mkdir, chown or open any path below dataRoot.
type sambaApplyRequest struct {
	State    State             `json:"state"`
	NTHashes map[string]string `json:"nt_hashes"`
}

func validateSambaRequest(request sambaApplyRequest) error {
	if err := validateState(request.State); err != nil {
		return err
	}
	if len(request.NTHashes) != len(request.State.Users) {
		return fmt.Errorf("incorrect Samba credential count")
	}
	for name := range request.State.Users {
		raw, err := hex.DecodeString(request.NTHashes[name])
		if err != nil || len(raw) != 16 {
			return fmt.Errorf("invalid Samba credential for %q", name)
		}
	}
	return nil
}

func applySamba(request sambaApplyRequest) error {
	s := request.State
	if os.Geteuid() != 0 {
		return fmt.Errorf("samba-apply requires root")
	}
	if err := validateSambaRequest(request); err != nil {
		return fmt.Errorf("invalid state: %w", err)
	}
	if err := os.MkdirAll("/var/lib/unified-files-helper", 0o700); err != nil {
		return err
	}
	managed := map[string]string{}
	b, err := os.ReadFile(helperUsersPath)
	if err == nil {
		if err := json.Unmarshal(b, &managed); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	var passdb bytes.Buffer
	for _, name := range sortedKeys(s.Users) {
		u, err := user.Lookup(name)
		if err != nil {
			if _, missing := err.(user.UnknownUserError); !missing {
				return err
			}
			if err := run("", "useradd", "-M", "-g", serviceUID, "-s", "/usr/sbin/nologin", name); err != nil {
				return err
			}
			u, err = user.Lookup(name)
			if err != nil {
				return err
			}
			managed[name] = u.Uid
			if err := saveManagedUsers(managed); err != nil {
				return err
			}
		} else if managed[name] != u.Uid || u.Uid == "0" || u.Uid == "1000" {
			return fmt.Errorf("refusing unmanaged or reserved Unix account %q", name)
		}
		if u.Gid != "1000" {
			if err := run("", "usermod", "-g", serviceUID, name); err != nil {
				return err
			}
		}
		fmt.Fprintf(&passdb, "%s:%s:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:%s:[U          ]:LCT-%08X:\n", name, u.Uid, strings.ToUpper(request.NTHashes[name]), uint32(time.Now().Unix()))
	}
	if passdb.Len() > 0 {
		if err := importPassdb(passdb.Bytes()); err != nil {
			return err
		}
	}
	// Only delete Unix accounts created and recorded by this helper. Shared
	// files belong to files (1000), never to these authentication-only accounts.
	for _, name := range sortedKeys(managed) {
		if _, exists := s.Users[name]; exists {
			continue
		}
		u, err := user.Lookup(name)
		if err == nil {
			if !userNamePattern.MatchString(name) || managed[name] != u.Uid || u.Uid == "0" || u.Uid == "1000" {
				return fmt.Errorf("refusing changed or reserved Unix account %q", name)
			}
			if err := runPassdb("", "-x", "-u", name); err != nil {
				return err
			}
			if err := run("", "userdel", name); err != nil {
				return err
			}
		} else if _, missing := err.(user.UnknownUserError); !missing {
			return err
		}
		delete(managed, name)
		if err := saveManagedUsers(managed); err != nil {
			return err
		}
	}
	if err := writeAtomic(sambaInc, []byte(renderSamba(s))); err != nil {
		return err
	}
	if err := run("", "testparm", "-s", "--suppress-prompt"); err != nil {
		return err
	}
	// smbd is deliberately started after the initial apply in the test stack.
	_ = run("", "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "smbcontrol", "smbd", "reload-config")
	return nil
}

func runSambaHelper() error {
	var request sambaApplyRequest
	d := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&request); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return fmt.Errorf("expected one state object")
	}
	return applySamba(request)
}
