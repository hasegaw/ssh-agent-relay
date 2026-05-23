package relay

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// AllowedKeys holds the set of allowed public keys.
type AllowedKeys struct {
	// byKeyID maps base64(pub.Marshal()) → true
	byKeyID map[string]bool
	// byFingerprint maps normalized fingerprint → true
	byFingerprint map[string]bool
}

// NewAllowedKeys creates a new AllowedKeys instance.
func NewAllowedKeys() *AllowedKeys {
	return &AllowedKeys{
		byKeyID:       make(map[string]bool),
		byFingerprint: make(map[string]bool),
	}
}

// keyID returns the base64-encoded key blob for a public key.
func keyID(pub ssh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub.Marshal())
}

// normalizeFingerprint normalizes a fingerprint string for comparison.
func normalizeFingerprint(s string) string {
	return strings.TrimSpace(s)
}

// loadPubkeyFile loads a public key from a .pub file and adds it to the allowed set.
func (a *AllowedKeys) loadPubkeyFile(path string) error {
	path = os.ExpandEnv(path)
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("resolve home dir: %w", err)
		}
		path = filepath.Join(home, path[2:])
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read pubkey file %s: %w", path, err)
	}

	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return fmt.Errorf("parse pubkey file %s: %w", path, err)
	}

	a.byKeyID[keyID(pub)] = true
	return nil
}

// LoadKeys loads public keys from a space-separated list of file paths.
func (a *AllowedKeys) LoadKeys(text string) error {
	for _, path := range strings.Fields(text) {
		if err := a.loadPubkeyFile(path); err != nil {
			return err
		}
	}
	return nil
}

// LoadFingerprints loads fingerprints from a space-separated list.
func (a *AllowedKeys) LoadFingerprints(text string) {
	for _, fp := range strings.Fields(text) {
		a.byFingerprint[normalizeFingerprint(fp)] = true
	}
}

// IsAllowed checks if a public key is allowed.
func (a *AllowedKeys) IsAllowed(pub ssh.PublicKey) bool {
	if a.byKeyID[keyID(pub)] {
		return true
	}

	fp := ssh.FingerprintSHA256(pub)
	if a.byFingerprint[normalizeFingerprint(fp)] {
		return true
	}

	return false
}

// IsEmpty returns true if no keys or fingerprints are configured.
func (a *AllowedKeys) IsEmpty() bool {
	return len(a.byKeyID) == 0 && len(a.byFingerprint) == 0
}

// AllowedPubkeys returns the count of allowed public keys.
func (a *AllowedKeys) AllowedPubkeys() int {
	return len(a.byKeyID)
}

// AllowedFingerprints returns the count of allowed fingerprints.
func (a *AllowedKeys) AllowedFingerprints() int {
	return len(a.byFingerprint)
}
