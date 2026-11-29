package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func legacyFixture(t *testing.T) (legacyExport, legacyMapping) {
	t.Helper()
	source := legacyExport{Users: []legacyAccount{{Username: "Private", Status: 1, Home: "/Data/users/private", PublicKeys: []string{testPublicKey(t)}, Permissions: map[string][]string{"/": {"*"}}, Filters: map[string]any{"hooks": map[string]any{"external_auth_disabled": false}}}}}
	mapping := legacyMapping{Users: map[string]legacyHome{"Private": {SourceHome: "/Data/users/private", Folder: "Private", Path: "users/private"}}}
	return source, mapping
}

func TestLegacyImportPreservesKeyCaseHomeAndIsolation(t *testing.T) {
	source, mapping := legacyFixture(t)
	plan, err := planLegacyImport(source, mapping)
	if err != nil || !plan.Ready || plan.Applied || len(plan.Users[0].KeyFingerprints) != 1 {
		t.Fatal(plan, err)
	}
	candidate, passwords, err := prepareLegacyCandidate(source, mapping)
	if err != nil {
		t.Fatal(err)
	}
	user, exists := candidate.Users["Private"]
	if !exists || !reflect.DeepEqual(user.PublicKeys, source.Users[0].PublicKeys) || user.HomeFolder != "Private" || !verifyFilePassword(user.Credential, passwords["Private"]) {
		t.Fatal("identity changed")
	}
	if len(candidate.Users) != 1 || len(candidate.Folders) != 1 || candidate.Folders["Private"].Path != "users/private" || candidate.Folders["Private"].Grants["Private"] != "rw" {
		t.Fatal("unexpected access")
	}
	if home := sftpgoUser(candidate, "Private")["home_dir"]; home != "/srv/files/users/private" {
		t.Fatal(home)
	}
	data, _ := json.Marshal(candidate)
	if strings.Contains(string(data), passwords["Private"]) {
		t.Fatal("candidate contains reset password")
	}
}

func TestLegacyImportBlocksUnsupportedSecurityAndStorage(t *testing.T) {
	for _, kind := range []string{"mfa", "encrypted-provider", "permissions", "quota", "disabled", "groups", "virtual-folders"} {
		t.Run(kind, func(t *testing.T) {
			source, mapping := legacyFixture(t)
			switch kind {
			case "mfa":
				source.Users[0].Filters = map[string]any{"totp_config": map[string]any{"enabled": true, "secret": map[string]any{"payload": "must-not-appear", "key": "also-secret"}}}
			case "encrypted-provider":
				source.Users[0].Filesystem.Provider = 4
			case "permissions":
				source.Users[0].Permissions = map[string][]string{"/": {"list", "download"}}
			case "quota":
				source.Users[0].QuotaSize = 123
			case "disabled":
				source.Users[0].Status = 0
			case "groups":
				source.Users[0].Groups = 1
			case "virtual-folders":
				source.Users[0].VirtualFolders = 1
			}
			plan, err := planLegacyImport(source, mapping)
			if err != nil || plan.Ready || len(plan.Users[0].Blockers) == 0 {
				t.Fatal("unsafe import accepted", err)
			}
			if _, _, err := prepareLegacyCandidate(source, mapping); err == nil {
				t.Fatal("blocked candidate generated")
			}
			report, _ := json.Marshal(plan)
			for _, secret := range []string{"must-not-appear", "also-secret", source.Users[0].PublicKeys[0]} {
				if strings.Contains(string(report), secret) {
					t.Fatal("plan exposes source material")
				}
			}
		})
	}
}

func TestLegacyImportRejectsWrongMappingsAndKeyRestrictions(t *testing.T) {
	source, mapping := legacyFixture(t)
	mapping.Users["Private"] = legacyHome{SourceHome: "/Data/users/other", Folder: "Private", Path: "users/private"}
	if _, err := planLegacyImport(source, mapping); err == nil {
		t.Fatal("unreviewed source mapping")
	}
	source, mapping = legacyFixture(t)
	source.Users[0].PublicKeys[0] = `from="10.0.0.0/8" ` + source.Users[0].PublicKeys[0]
	if _, err := planLegacyImport(source, mapping); err == nil {
		t.Fatal("key restrictions discarded")
	}
	source, mapping = legacyFixture(t)
	source.Users = append(source.Users, source.Users[0])
	source.Users[1].Username = "private"
	mapping.Users["private"] = legacyHome{SourceHome: "/Data/users/private", Folder: "other", Path: "users/other"}
	if _, err := planLegacyImport(source, mapping); err == nil {
		t.Fatal("case collision")
	}
}
