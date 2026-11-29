package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"crypto/rand"
	"golang.org/x/crypto/ssh"
)

// A deliberately narrow, password-free export. Original filesystem secrets and
// old password hashes stay in the private backup. Filters may contain MFA secrets
// and must still be treated as private input; reports contain reasons only.
type legacyAccount struct {
	Username   string   `json:"username"`
	Status     int      `json:"status"`
	Home       string   `json:"home_dir"`
	PublicKeys []string `json:"public_keys"`
	Filesystem struct {
		Provider int `json:"provider"`
	} `json:"filesystem"`
	Permissions       map[string][]string `json:"permissions"`
	Filters           map[string]any      `json:"filters"`
	Expiration        int64               `json:"expiration_date"`
	MaxSessions       int                 `json:"max_sessions"`
	QuotaSize         int64               `json:"quota_size"`
	QuotaFiles        int                 `json:"quota_files"`
	UploadBandwidth   int64               `json:"upload_bandwidth"`
	DownloadBandwidth int64               `json:"download_bandwidth"`
	UploadTransfer    int64               `json:"upload_data_transfer"`
	DownloadTransfer  int64               `json:"download_data_transfer"`
	TotalTransfer     int64               `json:"total_data_transfer"`
	VirtualFolders    int                 `json:"virtual_folder_count"`
	Groups            int                 `json:"group_count"`
}
type legacyExport struct {
	Users []legacyAccount `json:"users"`
}
type legacyMapping struct {
	Users map[string]legacyHome `json:"users"`
}
type legacyHome struct {
	SourceHome string `json:"source_home"`
	Folder     string `json:"folder"`
	Path       string `json:"path"`
}
type legacyImportUser struct {
	Username        string   `json:"username"`
	SourceHome      string   `json:"source_home"`
	Folder          string   `json:"folder"`
	TargetPath      string   `json:"target_path"`
	Provider        int      `json:"source_provider"`
	KeyFingerprints []string `json:"ssh_key_fingerprints"`
	PasswordAction  string   `json:"password_action"`
	Blockers        []string `json:"blockers"`
}
type legacyImportPlan struct {
	Ready   bool               `json:"ready"`
	Applied bool               `json:"applied"`
	Users   []legacyImportUser `json:"users"`
	Notes   []string           `json:"notes"`
}

func policyNonzero(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case []any:
		for _, item := range v {
			if policyNonzero(item) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, item := range v {
			if policyNonzero(item) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func planLegacyImport(source legacyExport, mapping legacyMapping) (legacyImportPlan, error) {
	plan := legacyImportPlan{Ready: true, Users: []legacyImportUser{}, Notes: []string{
		"Offline preparation only: no services, source data, or active state are changed.",
		"Passwords must be reset; existing bcrypt hashes cannot provide Samba NT credentials.",
		"Unassigned legacy folders are not imported or exposed.",
		"A candidate requires a separate, verified data copy owned by guest UID/GID 1000.",
	}}
	if len(source.Users) == 0 || len(source.Users) > 1024 || len(mapping.Users) != len(source.Users) {
		return plan, fmt.Errorf("provide exactly one reviewed mapping for every exported user")
	}
	users, folders, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, u := range source.Users {
		home, exists := mapping.Users[u.Username]
		if !exists || home.SourceHome != u.Home || home.Path == "" {
			return plan, fmt.Errorf("missing or mismatched source-home mapping for %q", u.Username)
		}
		if users[strings.ToLower(u.Username)] || folders[strings.ToLower(home.Folder)] || paths[strings.ToLower(home.Path)] {
			return plan, fmt.Errorf("duplicate or ambiguous legacy mapping")
		}
		for existing := range paths {
			lower := strings.ToLower(home.Path)
			if strings.HasPrefix(lower, existing+"/") || strings.HasPrefix(existing, lower+"/") {
				return plan, fmt.Errorf("overlapping legacy home paths would expose another user's files")
			}
		}
		users[strings.ToLower(u.Username)] = true
		folders[strings.ToLower(home.Folder)] = true
		paths[strings.ToLower(home.Path)] = true
		if !userNamePattern.MatchString(u.Username) || strings.EqualFold(u.Username, serviceUID) || !folderNamePattern.MatchString(home.Folder) {
			return plan, fmt.Errorf("invalid legacy name or target folder")
		}
		// Reuse the path/config validator without making credentials or reading data.
		shape := State{Users: map[string]User{}, Folders: map[string]Folder{home.Folder: {Path: home.Path}}}
		if err := validateState(shape); err != nil {
			return plan, err
		}
		entry := legacyImportUser{Username: u.Username, SourceHome: u.Home, Folder: home.Folder, TargetPath: filepath.Join(dataRoot, home.Path), Provider: u.Filesystem.Provider, PasswordAction: "reset for unified protocol credentials", KeyFingerprints: []string{}, Blockers: []string{}}
		if u.Filesystem.Provider != 0 {
			entry.Blockers = append(entry.Blockers, "Non-local or encrypted legacy filesystem requires a separate preservation/conversion decision.")
		}
		if u.Status != 1 || u.Expiration != 0 {
			entry.Blockers = append(entry.Blockers, "Disabled or expiring account policy needs explicit support.")
		}
		if !reflect.DeepEqual(u.Permissions, map[string][]string{"/": {"*"}}) {
			entry.Blockers = append(entry.Blockers, "Legacy path permissions need explicit mapping; they will not be widened automatically.")
		}
		if u.MaxSessions != 0 || u.QuotaSize != 0 || u.QuotaFiles != 0 || u.UploadBandwidth != 0 || u.DownloadBandwidth != 0 || u.UploadTransfer != 0 || u.DownloadTransfer != 0 || u.TotalTransfer != 0 || u.VirtualFolders != 0 || u.Groups != 0 {
			entry.Blockers = append(entry.Blockers, "Legacy limits, groups, or virtual folders need explicit support.")
		}
		for _, name := range sortedKeys(u.Filters) {
			if policyNonzero(u.Filters[name]) {
				// Never include a filter value: TOTP and recovery-code structures carry secrets.
				entry.Blockers = append(entry.Blockers, "Legacy account filter requires preservation: "+name)
			}
		}
		if len(u.PublicKeys) > 32 {
			return plan, fmt.Errorf("too many legacy SSH keys")
		}
		seen := map[string]bool{}
		for _, text := range u.PublicKeys {
			key, err := parseFilePublicKey(text)
			if err != nil {
				return plan, fmt.Errorf("unsupported SSH key for %q; restrictions must be preserved", u.Username)
			}
			fingerprint := ssh.FingerprintSHA256(key)
			if seen[fingerprint] {
				return plan, fmt.Errorf("duplicate legacy SSH key")
			}
			seen[fingerprint] = true
			entry.KeyFingerprints = append(entry.KeyFingerprints, fingerprint)
		}
		if len(entry.Blockers) > 0 {
			plan.Ready = false
		}
		plan.Users = append(plan.Users, entry)
	}
	return plan, nil
}

func prepareLegacyCandidate(source legacyExport, mapping legacyMapping) (State, map[string]string, error) {
	plan, err := planLegacyImport(source, mapping)
	if err != nil {
		return State{}, nil, err
	}
	if !plan.Ready {
		return State{}, nil, fmt.Errorf("legacy import blocked; review plan.json")
	}
	candidate := State{Revision: rand.Text(), Users: map[string]User{}, Folders: map[string]Folder{}}
	passwords := map[string]string{}
	for _, u := range source.Users {
		home := mapping.Users[u.Username]
		password := rand.Text()
		credential, err := newFileCredential(u.Username, password)
		if err != nil {
			return State{}, nil, err
		}
		candidate.Users[u.Username] = User{Credential: credential, HomeFolder: home.Folder, PublicKeys: append([]string(nil), u.PublicKeys...)}
		candidate.Folders[home.Folder] = Folder{Path: home.Path, Grants: map[string]string{u.Username: "rw"}}
		passwords[u.Username] = password
	}
	if err := validateState(candidate); err != nil {
		return State{}, nil, err
	}
	return candidate, passwords, nil
}

func readImportJSON(path string, target any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 1<<20 {
		return fmt.Errorf("import JSON exceeds 1 MiB")
	}
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid import JSON (details suppressed to protect source secrets)")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("expected one bounded import JSON object")
	}
	return nil
}

func legacyImportCommand() bool {
	if len(os.Args) < 2 || os.Args[1] != "import-legacy" {
		return false
	}
	flags := flag.NewFlagSet("import-legacy", flag.ContinueOnError)
	sourcePath := flags.String("source", "", "private password-free identity export")
	mappingPath := flags.String("mapping", "", "explicit reviewed home mappings")
	output := flags.String("output-dir", "", "new private directory for offline artifacts")
	execute := func() error {
		if err := flags.Parse(os.Args[2:]); err != nil {
			return err
		}
		if *sourcePath == "" || *mappingPath == "" || *output == "" || flags.NArg() != 0 {
			return fmt.Errorf("require --source, --mapping, and a new --output-dir")
		}
		var source legacyExport
		var mapping legacyMapping
		if err := readImportJSON(*sourcePath, &source); err != nil {
			return err
		}
		if err := readImportJSON(*mappingPath, &mapping); err != nil {
			return err
		}
		plan, err := planLegacyImport(source, mapping)
		if err != nil {
			return err
		}
		if err := os.Mkdir(*output, 0700); err != nil {
			return err
		}
		if err := writeNewPrivateJSON(filepath.Join(*output, "plan.json"), plan); err != nil {
			return err
		}
		if !plan.Ready {
			return fmt.Errorf("legacy import blocked; review plan.json in the output directory")
		}
		// A standalone candidate gets its own key. It is never merged into running
		// state and never replaces the live credential key.
		credentialKeyFile = filepath.Join(*output, "credential.key")
		candidate, passwords, err := prepareLegacyCandidate(source, mapping)
		if err != nil {
			return err
		}
		if err := writeNewPrivateJSON(filepath.Join(*output, "candidate-state.json"), candidate); err != nil {
			return err
		}
		if err := writeNewPrivateJSON(filepath.Join(*output, "reset-passwords.json"), passwords); err != nil {
			return err
		}
		return syncDirectory(*output)
	}
	if err := execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "Offline candidate prepared. Review plan.json; services and source data are unchanged.")
	return true
}
