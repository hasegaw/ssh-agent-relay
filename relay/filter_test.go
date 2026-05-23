package relay

import (
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestLoadKeys(t *testing.T) {
	t.Run("load single pubkey file", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		if got := allowed.AllowedPubkeys(); got != 1 {
			t.Fatalf("expected 1 allowed pubkey, got %d", got)
		}
	})

	t.Run("load multiple pubkey files", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub testdata/test_rsa.pub testdata/test_ecdsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		if got := allowed.AllowedPubkeys(); got != 3 {
			t.Fatalf("expected 3 allowed pubkeys, got %d", got)
		}
	})

	t.Run("load with newlines and tabs", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub\ttestdata/test_rsa.pub\ntestdata/test_ecdsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		if got := allowed.AllowedPubkeys(); got != 3 {
			t.Fatalf("expected 3 allowed pubkeys, got %d", got)
		}
	})

	t.Run("load non-existent file fails", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/nonexistent.pub"); err == nil {
			t.Fatal("expected error for non-existent file")
		}
	})
}

func TestLoadFingerprints(t *testing.T) {
	t.Run("load single fingerprint", func(t *testing.T) {
		allowed := NewAllowedKeys()
		allowed.LoadFingerprints("SHA256:aaa")
		if got := allowed.AllowedFingerprints(); got != 1 {
			t.Fatalf("expected 1 allowed fingerprint, got %d", got)
		}
	})

	t.Run("load multiple fingerprints", func(t *testing.T) {
		allowed := NewAllowedKeys()
		allowed.LoadFingerprints("SHA256:aaa SHA256:bbb SHA256:ccc")
		if got := allowed.AllowedFingerprints(); got != 3 {
			t.Fatalf("expected 3 allowed fingerprints, got %d", got)
		}
	})

	t.Run("load with newlines", func(t *testing.T) {
		allowed := NewAllowedKeys()
		allowed.LoadFingerprints("SHA256:aaa\nSHA256:bbb\tSHA256:ccc")
		if got := allowed.AllowedFingerprints(); got != 3 {
			t.Fatalf("expected 3 allowed fingerprints, got %d", got)
		}
	})
}

func TestIsAllowed(t *testing.T) {
	ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	rsaPub := loadTestPubKey(t, "testdata/test_rsa.pub")
	ecdsaPub := loadTestPubKey(t, "testdata/test_ecdsa.pub")

	t.Run("allowed by pubkey", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		if !allowed.IsAllowed(ed25519Pub) {
			t.Fatal("expected key to be allowed by pubkey")
		}
	})

	t.Run("allowed by fingerprint", func(t *testing.T) {
		allowed := NewAllowedKeys()
		allowed.LoadFingerprints("SHA256:g4FKyTrdUUXm0kiobIK+g9ymELU/JvbfboJWxen0qjM")
		if !allowed.IsAllowed(ed25519Pub) {
			t.Fatal("expected key to be allowed by fingerprint")
		}
	})

	t.Run("denied key", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_rsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		if allowed.IsAllowed(ed25519Pub) {
			t.Fatal("expected key to be denied")
		}
	})

	t.Run("mixed pubkey and fingerprint", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_rsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		allowed.LoadFingerprints("SHA256:g4FKyTrdUUXm0kiobIK+g9ymELU/JvbfboJWxen0qjM")

		if !allowed.IsAllowed(rsaPub) {
			t.Fatal("expected RSA key to be allowed by pubkey")
		}
		if !allowed.IsAllowed(ed25519Pub) {
			t.Fatal("expected ED25519 key to be allowed by fingerprint")
		}
		if allowed.IsAllowed(ecdsaPub) {
			t.Fatal("expected ECDSA key to be denied")
		}
	})

	t.Run("multiple fingerprints with IsAllowed", func(t *testing.T) {
		allowed := NewAllowedKeys()
		// Load fingerprints for all 3 test keys
		allowed.LoadFingerprints(
			"SHA256:g4FKyTrdUUXm0kiobIK+g9ymELU/JvbfboJWxen0qjM " + // ed25519
				"SHA256:FT39RryE+U0beiTvpip1lwdNBAuona5++yrcJ94pRWs " + // rsa
				"SHA256:1Jya4HbJPOrMjkqoKy8dVAn2GL2C3NLXRulVQ1HfMv0", // ecdsa
		)

		if !allowed.IsAllowed(ed25519Pub) {
			t.Fatal("expected ED25519 key to be allowed")
		}
		if !allowed.IsAllowed(rsaPub) {
			t.Fatal("expected RSA key to be allowed")
		}
		if !allowed.IsAllowed(ecdsaPub) {
			t.Fatal("expected ECDSA key to be allowed")
		}

		// Verify counts
		if allowed.AllowedPubkeys() != 0 {
			t.Fatalf("expected 0 allowed pubkeys, got %d", allowed.AllowedPubkeys())
		}
		if allowed.AllowedFingerprints() != 3 {
			t.Fatalf("expected 3 allowed fingerprints, got %d", allowed.AllowedFingerprints())
		}
	})

	t.Run("multiple pubkeys and fingerprints combined", func(t *testing.T) {
		allowed := NewAllowedKeys()
		// Load 2 pubkeys
		if err := allowed.LoadKeys("testdata/test_ed25519.pub testdata/test_rsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		// Load 2 fingerprints
		allowed.LoadFingerprints(
			"SHA256:1Jya4HbJPOrMjkqoKy8dVAn2GL2C3NLXRulVQ1HfMv0 " + // ecdsa
				"SHA256:dummy_not_in_test_keys", // extra fingerprint
		)

		// All 3 test keys should be allowed (ed25519+rsa by pubkey, ecdsa by fingerprint)
		if !allowed.IsAllowed(ed25519Pub) {
			t.Fatal("expected ED25519 key to be allowed by pubkey")
		}
		if !allowed.IsAllowed(rsaPub) {
			t.Fatal("expected RSA key to be allowed by pubkey")
		}
		if !allowed.IsAllowed(ecdsaPub) {
			t.Fatal("expected ECDSA key to be allowed by fingerprint")
		}

		// Verify counts
		if allowed.AllowedPubkeys() != 2 {
			t.Fatalf("expected 2 allowed pubkeys, got %d", allowed.AllowedPubkeys())
		}
		if allowed.AllowedFingerprints() != 2 {
			t.Fatalf("expected 2 allowed fingerprints, got %d", allowed.AllowedFingerprints())
		}
	})

	t.Run("filter with multiple pubkeys and fingerprints combined", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub testdata/test_rsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}
		allowed.LoadFingerprints("SHA256:1Jya4HbJPOrMjkqoKy8dVAn2GL2C3NLXRulVQ1HfMv0") // ecdsa

		ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
		rsaPub := loadTestPubKey(t, "testdata/test_rsa.pub")
		ecdsaPub := loadTestPubKey(t, "testdata/test_ecdsa.pub")

		resp := buildMockIdentitiesResponse(
			[]ssh.PublicKey{ed25519Pub, rsaPub, ecdsaPub},
			[]string{"test-ed25519", "test-rsa", "test-ecdsa"})

		filtered, _, passCount, _, err := filterIdentities(resp, allowed)
		if err != nil {
			t.Fatalf("filterIdentities failed: %v", err)
		}

		if passCount != 3 {
			t.Fatalf("expected 3 keys to pass filter, got %d", passCount)
		}

		count := readUint32BE(filtered, 1)
		if count != 3 {
			t.Fatalf("expected 3 keys in filtered response, got %d", count)
		}
	})
}

func TestFilterIdentities(t *testing.T) {
	ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	rsaPub := loadTestPubKey(t, "testdata/test_rsa.pub")
	ecdsaPub := loadTestPubKey(t, "testdata/test_ecdsa.pub")

	resp := buildMockIdentitiesResponse([]ssh.PublicKey{ed25519Pub, rsaPub, ecdsaPub},
		[]string{"test-ed25519", "test-rsa", "test-ecdsa"})

	t.Run("filter to one key", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}

		filtered, _, _, _, err := filterIdentities(resp, allowed)
		if err != nil {
			t.Fatalf("filterIdentities failed: %v", err)
		}

		if filtered[0] != SSH_AGENT_IDENTITIES_ANSWER {
			t.Fatalf("expected type %d, got %d", SSH_AGENT_IDENTITIES_ANSWER, filtered[0])
		}
		count := readUint32BE(filtered, 1)
		if count != 1 {
			t.Fatalf("expected 1 key in filtered response, got %d", count)
		}
	})

	t.Run("filter to two keys", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if err := allowed.LoadKeys("testdata/test_ed25519.pub testdata/test_rsa.pub"); err != nil {
			t.Fatalf("LoadKeys failed: %v", err)
		}

		filtered, _, _, _, err := filterIdentities(resp, allowed)
		if err != nil {
			t.Fatalf("filterIdentities failed: %v", err)
		}

		count := readUint32BE(filtered, 1)
		if count != 2 {
			t.Fatalf("expected 2 keys in filtered response, got %d", count)
		}
	})

	t.Run("filter to zero keys", func(t *testing.T) {
		allowed := NewAllowedKeys()

		filtered, _, _, _, err := filterIdentities(resp, allowed)
		if err != nil {
			t.Fatalf("filterIdentities failed: %v", err)
		}

		count := readUint32BE(filtered, 1)
		if count != 0 {
			t.Fatalf("expected 0 keys in filtered response, got %d", count)
		}
	})
}

func TestExtractKeyBlob(t *testing.T) {
	pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	blob := pub.Marshal()

	msg := make([]byte, 1+4+len(blob)+4+4+32)
	msg[0] = SSH_AGENTC_SIGN_REQUEST
	writeUint32BE(msg, 1, uint32(len(blob)))
	copy(msg[5:], blob)

	got, err := extractKeyBlob(msg)
	if err != nil {
		t.Fatalf("extractKeyBlob failed: %v", err)
	}
	if string(got) != string(blob) {
		t.Fatal("extracted blob does not match")
	}
}

func TestIsEmpty(t *testing.T) {
	t.Run("empty by default", func(t *testing.T) {
		allowed := NewAllowedKeys()
		if !allowed.IsEmpty() {
			t.Fatal("expected AllowedKeys to be empty")
		}
	})

	t.Run("not empty after loading keys", func(t *testing.T) {
		allowed := NewAllowedKeys()
		allowed.LoadFingerprints("SHA256:aaa")
		if allowed.IsEmpty() {
			t.Fatal("expected AllowedKeys to not be empty")
		}
	})
}

// Helpers

func loadTestPubKey(t *testing.T, path string) ssh.PublicKey {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file %s: %v", path, err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatalf("parse pubkey %s: %v", path, err)
	}
	return pub
}

func buildMockIdentitiesResponse(keys []ssh.PublicKey, comments []string) []byte {
	resp := make([]byte, 1+4)
	resp[0] = SSH_AGENT_IDENTITIES_ANSWER
	writeUint32BE(resp, 1, uint32(len(keys)))
	for i, key := range keys {
		blob := key.Marshal()
		comment := []byte(comments[i])
		entry := make([]byte, 4+len(blob)+4+len(comment))
		writeUint32BE(entry, 0, uint32(len(blob)))
		copy(entry[4:], blob)
		writeUint32BE(entry, 4+len(blob), uint32(len(comment)))
		copy(entry[4+len(blob)+4:], comment)
		resp = append(resp, entry...)
	}
	return resp
}

func readUint32BE(b []byte, offset int) uint32 {
	return uint32(b[offset])<<24 | uint32(b[offset+1])<<16 | uint32(b[offset+2])<<8 | uint32(b[offset+3])
}

func writeUint32BE(b []byte, offset int, v uint32) {
	b[offset] = byte(v >> 24)
	b[offset+1] = byte(v >> 16)
	b[offset+2] = byte(v >> 8)
	b[offset+3] = byte(v)
}
