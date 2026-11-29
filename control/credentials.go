package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ssh"
)

const filePasswordIterations = 600000

var credentialKeyFile = "/etc/control/credential.key"

// Samba needs an NT hash, which is password-equivalent. Seal it separately from
// the slow password verifier; never put an NT hash in argv, logs, or snapshots.
// The key is kept on the guest root disk, outside state/journal exports.
type fileCredential struct {
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
	SealedNT   string `json:"sealed_nt"`
}

func credentialKey(create bool) ([]byte, error) {
	key, err := os.ReadFile(credentialKeyFile)
	if os.IsNotExist(err) && create {
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		// Publish only a complete, synced key, without ever replacing another key.
		file, e := os.CreateTemp(filepath.Dir(credentialKeyFile), ".credential-key-*")
		if e != nil {
			return nil, e
		}
		defer os.Remove(file.Name())
		if _, e = file.Write(key); e == nil {
			e = file.Sync()
		}
		closeErr := file.Close()
		if e != nil {
			return nil, e
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if e = os.Link(file.Name(), credentialKeyFile); e != nil && !os.IsExist(e) {
			return nil, e
		}
		if e = syncDirectory(filepath.Dir(credentialKeyFile)); e != nil {
			return nil, e
		}
		key, err = os.ReadFile(credentialKeyFile)
	}
	if err != nil {
		return nil, fmt.Errorf("credential key unavailable: %w", err)
	}
	info, err := os.Stat(credentialKeyFile)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || len(key) != 32 {
		return nil, fmt.Errorf("credential key must be a 32-byte private regular file (0600)")
	}
	return key, nil
}

func ntPasswordHash(password string) []byte {
	units := utf16.Encode([]rune(password))
	encoded := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(encoded[i*2:], unit)
	}
	// MD4 is required by the Samba NT password format, never a login verifier.
	digest := md4.New()
	digest.Write(encoded)
	return digest.Sum(nil)
}

func credentialAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func credentialAAD(name string, c fileCredential) []byte {
	return []byte("unified-files/nt/v1\x00" + name + "\x00" + c.Salt + "\x00" + c.Hash)
}

func newFileCredential(name, password string) (*fileCredential, error) {
	if password == "" || len(password) > 1024 || !utf8.ValidString(password) || strings.ContainsAny(password, "\r\n\x00") {
		return nil, fmt.Errorf("invalid password format")
	}
	key, err := credentialKey(true)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 32)
	if _, err = rand.Read(salt); err != nil {
		return nil, err
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt, filePasswordIterations, 32)
	if err != nil {
		return nil, err
	}
	c := &fileCredential{Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(hash), Iterations: filePasswordIterations}
	aead, err := credentialAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	c.SealedNT = base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, ntPasswordHash(password), credentialAAD(name, *c)))
	return c, nil
}

func validateCredential(c *fileCredential) error {
	if c == nil || c.Iterations != filePasswordIterations {
		return fmt.Errorf("invalid file credential")
	}
	for _, text := range []string{c.Salt, c.Hash} {
		b, err := hex.DecodeString(text)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("invalid file credential")
		}
	}
	sealed, err := base64.StdEncoding.DecodeString(c.SealedNT)
	if err != nil || len(sealed) != 12+16+16 {
		return fmt.Errorf("invalid sealed Samba credential")
	}
	return nil
}

func openNTHash(name string, c *fileCredential) (string, error) {
	if err := validateCredential(c); err != nil {
		return "", err
	}
	key, err := credentialKey(false)
	if err != nil {
		return "", err
	}
	aead, err := credentialAEAD(key)
	if err != nil {
		return "", err
	}
	sealed, _ := base64.StdEncoding.DecodeString(c.SealedNT)
	raw, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], credentialAAD(name, *c))
	if err != nil || len(raw) != 16 {
		return "", fmt.Errorf("cannot unlock Samba credential for %q", name)
	}
	return strings.ToUpper(hex.EncodeToString(raw)), nil
}

func verifyFilePassword(c *fileCredential, password string) bool {
	if password == "" || len(password) > 1024 || validateCredential(c) != nil {
		return false
	}
	salt, _ := hex.DecodeString(c.Salt)
	expected, _ := hex.DecodeString(c.Hash)
	actual, err := pbkdf2.Key(sha256.New, password, salt, c.Iterations, 32)
	return err == nil && subtle.ConstantTimeCompare(actual, expected) == 1
}

// Accept a single unrestricted key. Silently stripping authorized_keys options
// would discard restrictions from a legacy account. SSH certificates need their
// own trust model and are deliberately rejected here.
func parseFilePublicKey(text string) (ssh.PublicKey, error) {
	if len(text) > 16384 {
		return nil, fmt.Errorf("SSH key too long")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(options) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, fmt.Errorf("expected one unrestricted SSH public key")
	}
	if _, cert := key.(*ssh.Certificate); cert || key.Type() == ssh.InsecureKeyAlgoDSA {
		return nil, fmt.Errorf("unsupported SSH public key")
	}
	return key, nil
}

func verifyFilePublicKey(user User, presented string) bool {
	key, err := parseFilePublicKey(presented)
	if err != nil {
		return false
	}
	for _, text := range user.PublicKeys {
		allowed, err := parseFilePublicKey(text)
		if err == nil && subtle.ConstantTimeCompare(key.Marshal(), allowed.Marshal()) == 1 {
			return true
		}
	}
	return false
}

func protectState(s State) (State, bool, error) {
	next := cloneState(s)
	changed := false
	// Never generate a replacement key when any existing sealed credential needs
	// the original key. A missing key must be restored from backup.
	for _, u := range next.Users {
		if u.Credential != nil {
			if _, err := credentialKey(false); err != nil {
				return State{}, false, err
			}
			break
		}
	}
	for name, u := range next.Users {
		if u.Password != "" {
			if u.Credential != nil {
				return State{}, false, fmt.Errorf("mixed credentials for %q", name)
			}
			c, err := newFileCredential(name, u.Password)
			if err != nil {
				return State{}, false, err
			}
			u.Credential = c
			u.Password = ""
			next.Users[name] = u
			changed = true
		}
		if _, err := openNTHash(name, u.Credential); err != nil {
			return State{}, false, err
		}
	}
	return next, changed, nil
}

// Offline import/output paths must never overwrite an existing artifact.
func writeNewPrivateJSON(path string, value any) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if _, err = io.Copy(file, strings.NewReader(string(data))); err != nil {
		return err
	}
	return file.Sync()
}
