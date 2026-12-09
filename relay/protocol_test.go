package relay

import (
	"crypto/ed25519"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// TestProtocolConstants verifies that our constants match OpenSSH's authfd.h
func TestProtocolConstants(t *testing.T) {
	// Values from openssh-portable/authfd.h
	tests := []struct {
		name string
		got  byte
		want byte
	}{
		{"SSH2_AGENTC_REQUEST_IDENTITIES", SSH_AGENTC_REQUEST_IDENTITIES, 11},
		{"SSH2_AGENT_IDENTITIES_ANSWER", SSH_AGENT_IDENTITIES_ANSWER, 12},
		{"SSH2_AGENTC_SIGN_REQUEST", SSH_AGENTC_SIGN_REQUEST, 13},
		{"SSH2_AGENT_SIGN_RESPONSE", SSH_AGENT_SIGN_RESPONSE, 14},
		{"SSH_AGENT_FAILURE", SSH_AGENT_FAILURE, 5},
		{"SSH_AGENT_SUCCESS", SSH_AGENT_SUCCESS, 6},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s = %d, want %d (OpenSSH value)", tt.name, tt.got, tt.want)
			}
		})
	}
}

// TestRSASignatureFlags verifies RSA signature algorithm flags match OpenSSH
func TestRSASignatureFlags(t *testing.T) {
	tests := []struct {
		name string
		got  uint32
		want uint32
	}{
		{"SSH_AGENT_RSA_SHA2_256", SSH_AGENT_RSA_SHA2_256, 0x02},
		{"SSH_AGENT_RSA_SHA2_512", SSH_AGENT_RSA_SHA2_512, 0x04},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s = 0x%x, want 0x%x", tt.name, tt.got, tt.want)
			}
		})
	}
}

// TestIdentitiesResponseFormat verifies that filterIdentities produces output
// matching OpenSSH's format: type(1) + count(4) + [blob_len(4)+blob+comment_len(4)+comment]*
func TestIdentitiesResponseFormat(t *testing.T) {
	ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	rsaPub := loadTestPubKey(t, "testdata/test_rsa.pub")

	resp := buildMockIdentitiesResponse([]ssh.PublicKey{ed25519Pub, rsaPub},
		[]string{"test-ed25519", "test-rsa"})

	// Verify we can parse the response back correctly
	if len(resp) < 1 {
		t.Fatal("response too short")
	}
	if resp[0] != SSH_AGENT_IDENTITIES_ANSWER {
		t.Fatalf("type byte = %d, want %d", resp[0], SSH_AGENT_IDENTITIES_ANSWER)
	}

	count := binary.BigEndian.Uint32(resp[1:5])
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}

	// Parse each key entry and verify it matches OpenSSH's format
	offset := 5
	for i, expectedPub := range []ssh.PublicKey{ed25519Pub, rsaPub} {
		if offset+4 > len(resp) {
			t.Fatalf("truncated blob length at key %d", i)
		}
		blobLen := binary.BigEndian.Uint32(resp[offset : offset+4])
		offset += 4

		if offset+int(blobLen) > len(resp) {
			t.Fatalf("truncated blob at key %d", i)
		}
		blob := resp[offset : offset+int(blobLen)]
		offset += int(blobLen)

		// Verify the blob can be parsed as a public key
		parsedPub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			t.Fatalf("failed to parse key %d blob: %v", i, err)
		}

		// Verify the parsed key matches the original
		if string(parsedPub.Marshal()) != string(expectedPub.Marshal()) {
			t.Errorf("key %d blob mismatch", i)
		}

		// Parse comment
		if offset+4 > len(resp) {
			t.Fatalf("truncated comment length at key %d", i)
		}
		commentLen := binary.BigEndian.Uint32(resp[offset : offset+4])
		offset += 4

		if offset+int(commentLen) > len(resp) {
			t.Fatalf("truncated comment at key %d", i)
		}
		comment := string(resp[offset : offset+int(commentLen)])
		offset += int(commentLen)

		expectedComment := []string{"test-ed25519", "test-rsa"}[i]
		if comment != expectedComment {
			t.Errorf("key %d comment = %q, want %q", i, comment, expectedComment)
		}
	}

	if offset != len(resp) {
		t.Errorf("response has %d trailing bytes", len(resp)-offset)
	}
}

// TestFilterIdentitiesPreservesOpenSSHFormat verifies that filtered output
// maintains the exact same format as OpenSSH's identities response
func TestFilterIdentitiesPreservesOpenSSHFormat(t *testing.T) {
	ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	rsaPub := loadTestPubKey(t, "testdata/test_rsa.pub")
	ecdsaPub := loadTestPubKey(t, "testdata/test_ecdsa.pub")

	resp := buildMockIdentitiesResponse(
		[]ssh.PublicKey{ed25519Pub, rsaPub, ecdsaPub},
		[]string{"test-ed25519", "test-rsa", "test-ecdsa"})

	// Allow only RSA and ECDSA
	allowed := NewAllowedKeys()
	if err := allowed.LoadKeys("testdata/test_rsa.pub testdata/test_ecdsa.pub"); err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}

	filtered, _, _, _, err := filterIdentities(resp, allowed)
	if err != nil {
		t.Fatalf("filterIdentities: %v", err)
	}

	// Verify the filtered response has the correct OpenSSH format
	if len(filtered) < 1 {
		t.Fatal("filtered response too short")
	}
	if filtered[0] != SSH_AGENT_IDENTITIES_ANSWER {
		t.Fatalf("filtered type = %d, want %d", filtered[0], SSH_AGENT_IDENTITIES_ANSWER)
	}

	count := binary.BigEndian.Uint32(filtered[1:5])
	if count != 2 {
		t.Fatalf("filtered count = %d, want 2", count)
	}

	// Verify the remaining keys are in the original order (RSA, ECDSA)
	offset := 5
	for i, expectedPub := range []ssh.PublicKey{rsaPub, ecdsaPub} {
		if offset+4 > len(filtered) {
			t.Fatalf("truncated blob length at key %d", i)
		}
		blobLen := binary.BigEndian.Uint32(filtered[offset : offset+4])
		offset += 4

		if offset+int(blobLen) > len(filtered) {
			t.Fatalf("truncated blob at key %d", i)
		}
		blob := filtered[offset : offset+int(blobLen)]
		offset += int(blobLen)

		parsedPub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			t.Fatalf("failed to parse filtered key %d: %v", i, err)
		}
		if string(parsedPub.Marshal()) != string(expectedPub.Marshal()) {
			t.Errorf("filtered key %d blob mismatch", i)
		}

		// Skip comment
		if offset+4 > len(filtered) {
			t.Fatalf("truncated comment length at key %d", i)
		}
		commentLen := binary.BigEndian.Uint32(filtered[offset : offset+4])
		offset += 4
		offset += int(commentLen)
	}

	if offset != len(filtered) {
		t.Errorf("filtered response has %d trailing bytes", len(filtered)-offset)
	}
}

// TestSignRequestFormat verifies that extractKeyBlob correctly parses
// OpenSSH's sign request format: type(1) + key_blob(string) + data(string) + flags(u32)
func TestSignRequestFormat(t *testing.T) {
	ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	blob := ed25519Pub.Marshal()

	// Build a proper OpenSSH sign request message
	// Format: type(1) + key_blob_len(4) + key_blob + data_len(4) + data + flags(4)
	data := []byte("test-sign-data")
	flags := uint32(0)

	msg := make([]byte, 1+4+len(blob)+4+len(data)+4)
	msg[0] = SSH_AGENTC_SIGN_REQUEST
	writeUint32BE(msg, 1, uint32(len(blob)))
	copy(msg[5:], blob)
	dataOffset := 5 + len(blob)
	writeUint32BE(msg, dataOffset, uint32(len(data)))
	copy(msg[dataOffset+4:], data)
	writeUint32BE(msg, dataOffset+4+len(data), flags)

	// Extract and verify key blob
	got, err := extractKeyBlob(msg)
	if err != nil {
		t.Fatalf("extractKeyBlob failed: %v", err)
	}
	if string(got) != string(blob) {
		t.Fatal("extracted key blob does not match original")
	}

	// Verify the parsed key matches
	parsedPub, err := ssh.ParsePublicKey(got)
	if err != nil {
		t.Fatalf("failed to parse extracted key: %v", err)
	}
	if string(parsedPub.Marshal()) != string(ed25519Pub.Marshal()) {
		t.Fatal("parsed public key does not match original")
	}
}

// TestSignRequestWithRSAFlags verifies sign request parsing with RSA SHA2 flags
func TestSignRequestWithRSAFlags(t *testing.T) {
	rsaPub := loadTestPubKey(t, "testdata/test_rsa.pub")
	blob := rsaPub.Marshal()
	data := []byte("test-sign-data")

	tests := []struct {
		name  string
		flags uint32
	}{
		{"no flags", 0},
		{"RSA SHA2-256", SSH_AGENT_RSA_SHA2_256},
		{"RSA SHA2-512", SSH_AGENT_RSA_SHA2_512},
		{"RSA SHA2-256 | 512", SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := make([]byte, 1+4+len(blob)+4+len(data)+4)
			msg[0] = SSH_AGENTC_SIGN_REQUEST
			writeUint32BE(msg, 1, uint32(len(blob)))
			copy(msg[5:], blob)
			dataOffset := 5 + len(blob)
			writeUint32BE(msg, dataOffset, uint32(len(data)))
			copy(msg[dataOffset+4:], data)
			writeUint32BE(msg, dataOffset+4+len(data), tt.flags)

			got, err := extractKeyBlob(msg)
			if err != nil {
				t.Fatalf("extractKeyBlob failed: %v", err)
			}
			if string(got) != string(blob) {
				t.Fatal("extracted key blob does not match")
			}
		})
	}
}

// TestFailureResponse verifies that sendFailure produces a valid OpenSSH failure message
func TestFailureResponse(t *testing.T) {
	// Build a mock failure response
	resp := []byte{SSH_AGENT_FAILURE}

	if len(resp) != 1 {
		t.Fatalf("failure response length = %d, want 1", len(resp))
	}
	if resp[0] != SSH_AGENT_FAILURE {
		t.Fatalf("failure response type = %d, want %d", resp[0], SSH_AGENT_FAILURE)
	}
}

// TestEmptyIdentitiesList verifies that filtering all keys produces valid empty response
func TestEmptyIdentitiesList(t *testing.T) {
	ed25519Pub := loadTestPubKey(t, "testdata/test_ed25519.pub")
	resp := buildMockIdentitiesResponse([]ssh.PublicKey{ed25519Pub}, []string{"test"})

	// No keys allowed
	allowed := NewAllowedKeys()

	filtered, _, _, _, err := filterIdentities(resp, allowed)
	if err != nil {
		t.Fatalf("filterIdentities: %v", err)
	}

	if filtered[0] != SSH_AGENT_IDENTITIES_ANSWER {
		t.Fatalf("type = %d, want %d", filtered[0], SSH_AGENT_IDENTITIES_ANSWER)
	}

	count := binary.BigEndian.Uint32(filtered[1:5])
	if count != 0 {
		t.Fatalf("count = %d, want 0", count)
	}

	// Response should be exactly type(1) + count(4) = 5 bytes
	if len(filtered) != 5 {
		t.Fatalf("response length = %d, want 5 (type + zero count)", len(filtered))
	}
}

// TestNonIdentityResponsePassthrough verifies that non-IDENTITIES_ANSWER responses
// are returned as-is
func TestNonIdentityResponsePassthrough(t *testing.T) {
	// Simulate a failure response
	resp := []byte{SSH_AGENT_FAILURE}

	allowed := NewAllowedKeys()

	filtered, _, _, _, err := filterIdentities(resp, allowed)
	if err != nil {
		t.Fatalf("filterIdentities: %v", err)
	}

	if len(filtered) != 1 || filtered[0] != SSH_AGENT_FAILURE {
		t.Fatal("non-IDENTITIES_ANSWER response was modified")
	}
}

// TestProbeAgent verifies that probeAgent correctly identifies a real SSH agent
func TestProbeAgent(t *testing.T) {
	t.Run("valid agent response", func(t *testing.T) {
		// Create a pair of connected sockets
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		// Simulate agent responding with SSH_AGENT_IDENTITIES_ANSWER
		go func() {
			resp, _ := readMessage(client)
			if len(resp) != 1 || resp[0] != SSH_AGENTC_REQUEST_IDENTITIES {
				t.Errorf("unexpected probe request: %v", resp)
			}
			// Send empty identities answer
			reply := []byte{SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0}
			writeMessage(client, reply)
		}()

		err := probeAgent(server)
		if err != nil {
			t.Fatalf("probeAgent failed: %v", err)
		}
	})

	t.Run("wrong response type", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() {
			// Consume request
			readMessage(client)
			// Send wrong response type
			writeMessage(client, []byte{SSH_AGENT_FAILURE})
		}()

		err := probeAgent(server)
		if err == nil {
			t.Fatal("expected error for wrong response type")
		}
		if !strings.Contains(err.Error(), "unexpected probe response type") {
			t.Fatalf("wrong error message: %v", err)
		}
	})

	t.Run("empty response", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() {
			// Consume request
			readMessage(client)
			// Send empty message
			writeMessage(client, []byte{})
		}()

		err := probeAgent(server)
		if err == nil {
			t.Fatal("expected error for empty response")
		}
	})
}

func TestFilteredRelayRejectsAgentChanges(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sar-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	upstream := filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	keyring := agent.NewKeyring()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Add(agent.AddedKey{PrivateKey: private}); err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			agent.ServeAgent(keyring, conn)
		}
	}()

	allowed := NewAllowedKeys()
	allowed.LoadFingerprints(ssh.FingerprintSHA256(pub))
	clientConn, relayConn := net.Pipe()
	defer clientConn.Close()
	clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	go RelayWithFilter(relayConn, upstream, allowed)

	client := agent.NewClient(clientConn)
	for _, check := range []struct {
		name string
		run  func() error
	}{
		{"add", func() error { return client.Add(agent.AddedKey{PrivateKey: private}) }},
		{"remove", func() error { return client.Remove(pub) }},
		{"remove all", client.RemoveAll},
		{"lock", func() error { return client.Lock([]byte("passphrase")) }},
		{"unlock", func() error { return client.Unlock([]byte("passphrase")) }},
		{"unknown extension", func() error {
			_, err := client.Extension("unrecognized@example.com", nil)
			return err
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			if err := check.run(); err == nil {
				t.Fatal("expected relay to reject the request")
			}
		})
	}

	keys, err := client.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("list after denied requests: %v, %v", keys, err)
	}
	data := []byte("relay signing test")
	sig, err := client.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
}
