package relay

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// SSH agent protocol message types (OpenSSH values from authfd.h)
const (
	SSH_AGENTC_REQUEST_IDENTITIES = 11 // SSH2_AGENTC_REQUEST_IDENTITIES
	SSH_AGENT_IDENTITIES_ANSWER   = 12 // SSH2_AGENT_IDENTITIES_ANSWER
	SSH_AGENTC_SIGN_REQUEST       = 13 // SSH2_AGENTC_SIGN_REQUEST
	SSH_AGENT_SIGN_RESPONSE       = 14 // SSH2_AGENT_SIGN_RESPONSE
	SSH_AGENT_FAILURE             = 5
	SSH_AGENT_SUCCESS             = 6 // SSH_AGENT_SUCCESS
	sshAgentExtension             = 27
	maxAgentMessage               = 256 << 10 // OpenSSH agent message limit
)

// RSA signature algorithm flags (from authfd.h)
const (
	SSH_AGENT_RSA_SHA2_256 = 0x02
	SSH_AGENT_RSA_SHA2_512 = 0x04
)

var debugFilter = os.Getenv("DEBUG_FILTER") != ""

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// RelayWithFilter connects a client to the upstream SSH agent and filters keys
// based on the allowed keys configuration.
func RelayWithFilter(clientConn net.Conn, upstreamAddr string, allowed *AllowedKeys) {
	relayFiltered(clientConn, upstreamAddr, allowed, nil)
}

func relayFiltered(clientConn net.Conn, upstreamAddr string, allowed *AllowedKeys, hook *SignHook) {
	defer clientConn.Close()
	audit := newSignAudit(clientConn, hook)
	defer audit.hook.close()

	agentConn, err := net.Dial("unix", upstreamAddr)
	if err != nil {
		log.Printf("connect to upstream agent: %v", err)
		return
	}
	defer agentConn.Close()

	// Verify socket path after connection to prevent TOCTOU attacks
	if err := verifySocketPath(upstreamAddr); err != nil {
		log.Printf("upstream socket verification failed: %v", err)
		return
	}

	// Probe agent to confirm it's a real SSH agent
	if err := probeAgent(agentConn); err != nil {
		log.Printf("upstream agent probe failed: %v", err)
		return
	}

	log.Printf("filter relay started: client <-> agent")
	defer log.Printf("filter relay closed")

	for {
		msgData, err := readMessage(clientConn)
		if err != nil {
			if err != io.EOF {
				log.Printf("read client message: %v", err)
			}
			return
		}

		msgType := msgData[0]

		if debugFilter {
			log.Printf("filter C->A: type=%d len=%d", msgType, len(msgData))
		}

		if msgType != SSH_AGENTC_REQUEST_IDENTITIES && msgType != SSH_AGENTC_SIGN_REQUEST && !isSessionBind(msgData) {
			if err := sendFailure(clientConn); err != nil {
				return
			}
			continue
		}

		switch msgType {
		case SSH_AGENTC_REQUEST_IDENTITIES:
			// Forward to upstream, then filter the response
			if err := writeMessage(agentConn, msgData); err != nil {
				log.Printf("forward request to upstream: %v", err)
				return
			}

			resp, err := readMessage(agentConn)
			if err != nil {
				log.Printf("read upstream response: %v", err)
				return
			}

			if debugFilter {
				log.Printf("filter A->C: identities response len=%d", len(resp))
			}

			// Filter the identities response
			filtered, beforeCount, passCount, passedFPs, err := filterIdentities(resp, allowed)
			if err != nil {
				log.Printf("filter identities: %v", err)
				return
			}

			filteredOut := beforeCount - passCount
			if debugFilter {
				log.Printf("filter identities: %d keys, %d passed, %d filtered out", beforeCount, passCount, filteredOut)
				for _, fp := range passedFPs {
					log.Printf("filter pass: %s", fp)
				}
				// Show first 128 bytes of filtered response for debugging
				n := minInt(len(filtered), 128)
				log.Printf("filter sending identities: len=%d hex=%x", len(filtered), filtered[:n])
			}

			if err := writeMessage(clientConn, filtered); err != nil {
				log.Printf("write filtered response: %v", err)
				return
			}

		case SSH_AGENTC_SIGN_REQUEST:
			resp, err := forwardFilteredSign(agentConn, msgData, allowed, audit)
			if err != nil {
				log.Printf("forward sign request: %v", err)
				return
			}
			if err := writeMessage(clientConn, resp); err != nil {
				log.Printf("write sign response: %v", err)
				return
			}

		case sshAgentExtension:
			// Preserve OpenSSH's per-connection binding for destination-constrained keys.
			if err := writeMessage(agentConn, msgData); err != nil {
				log.Printf("forward message: %v", err)
				return
			}

			resp, err := readMessage(agentConn)
			if err != nil {
				log.Printf("read response: %v", err)
				return
			}

			if debugFilter {
				log.Printf("filter A->C: response type=%d len=%d", resp[0], len(resp))
			}

			if err := writeMessage(clientConn, resp); err != nil {
				log.Printf("write response: %v", err)
				return
			}
		}
	}
}

func forwardFilteredSign(agentConn net.Conn, message []byte, allowed *AllowedKeys, audit *signAudit) ([]byte, error) {
	key, err := parseSigningKey(message)
	event := audit.request(key)
	if err != nil {
		log.Printf("parse signing key: %v", err)
		audit.hook.notify(event, "failure", "invalid_key")
		return []byte{SSH_AGENT_FAILURE}, nil
	}
	if !allowed.IsAllowed(key) {
		if debugFilter {
			log.Printf("filter sign DENIED: %s", ssh.FingerprintSHA256(key))
		}
		audit.hook.notify(event, "denied", "key_not_allowed")
		return []byte{SSH_AGENT_FAILURE}, nil
	}
	if debugFilter {
		log.Printf("filter sign ALLOWED: %s", ssh.FingerprintSHA256(key))
	}
	if err := writeMessage(agentConn, message); err != nil {
		audit.hook.notify(event, "unknown", "upstream_write_failed")
		return nil, err
	}
	wait := audit.hook.watch(event)
	response, err := readMessage(agentConn)
	wait.finish()
	if err != nil {
		audit.hook.notify(event, "unknown", "upstream_read_failed")
		return nil, err
	}
	result, reason := signResponseStatus(response[0])
	audit.hook.notify(event, result, reason)
	return response, nil
}

func isSessionBind(message []byte) bool {
	const name = "session-bind@openssh.com"
	return len(message) >= 5+len(name) &&
		message[0] == sshAgentExtension &&
		binary.BigEndian.Uint32(message[1:5]) == uint32(len(name)) &&
		string(message[5:5+len(name)]) == name
}

// writeMessage writes a message with length prefix to the connection.
func writeMessage(conn net.Conn, data []byte) error {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint32(len(data)))
	buf.Write(data)
	_, err := conn.Write(buf.Bytes())
	return err
}

// readMessage reads a message with length prefix from the connection.
func readMessage(conn net.Conn) ([]byte, error) {
	var msgLen uint32
	if err := binary.Read(conn, binary.BigEndian, &msgLen); err != nil {
		return nil, err
	}
	if msgLen == 0 || msgLen > maxAgentMessage {
		return nil, fmt.Errorf("invalid agent message length: %d", msgLen)
	}

	msgData := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, msgData); err != nil {
		return nil, err
	}

	return msgData, nil
}

// filterIdentities filters the SSH_AGENT_IDENTITIES_ANSWER response
// to only include allowed keys. Returns the filtered response, the original key count,
// the number of keys that passed the filter, and the list of passed fingerprints.
func filterIdentities(resp []byte, allowed *AllowedKeys) ([]byte, int, int, []string, error) {
	if len(resp) < 1 || resp[0] != SSH_AGENT_IDENTITIES_ANSWER {
		return resp, 0, 0, nil, nil
	}

	// Parse: 1 byte type + 4 byte count + N keys
	if len(resp) < 5 {
		return nil, 0, 0, nil, fmt.Errorf("invalid identities response")
	}

	count := binary.BigEndian.Uint32(resp[1:5])
	offset := 5

	var filteredKeys [][]byte
	var passedFPs []string
	for i := uint32(0); i < count; i++ {
		if offset+4 > len(resp) {
			return nil, int(count), 0, nil, fmt.Errorf("truncated key blob length")
		}
		blobLen := binary.BigEndian.Uint32(resp[offset : offset+4])
		offset += 4

		if offset+int(blobLen) > len(resp) {
			return nil, int(count), 0, nil, fmt.Errorf("truncated key blob")
		}
		blob := resp[offset : offset+int(blobLen)]
		offset += int(blobLen)

		// Parse public key
		pub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			log.Printf("skip unparseable key: %v", err)
			// Still need to skip the comment
			if offset+4 > len(resp) {
				return nil, int(count), 0, nil, fmt.Errorf("truncated comment length")
			}
			commentLen := binary.BigEndian.Uint32(resp[offset : offset+4])
			offset += 4
			offset += int(commentLen)
			continue
		}

		// Read comment
		if offset+4 > len(resp) {
			return nil, int(count), 0, nil, fmt.Errorf("truncated comment length")
		}
		commentLen := binary.BigEndian.Uint32(resp[offset : offset+4])
		offset += 4

		if offset+int(commentLen) > len(resp) {
			return nil, int(count), 0, nil, fmt.Errorf("truncated comment")
		}
		comment := resp[offset : offset+int(commentLen)]
		offset += int(commentLen)

		if !allowed.IsAllowed(pub) {
			continue
		}

		fp := ssh.FingerprintSHA256(pub)
		passedFPs = append(passedFPs, fp)

		// Store the key + comment
		keyData := make([]byte, 4+len(blob)+4+len(comment))
		binary.BigEndian.PutUint32(keyData, uint32(len(blob)))
		copy(keyData[4:], blob)
		binary.BigEndian.PutUint32(keyData[4+len(blob):], uint32(len(comment)))
		copy(keyData[4+len(blob)+4:], comment)

		filteredKeys = append(filteredKeys, keyData)
	}

	// Build filtered response
	var buf bytes.Buffer
	buf.WriteByte(SSH_AGENT_IDENTITIES_ANSWER)
	binary.Write(&buf, binary.BigEndian, uint32(len(filteredKeys)))
	for _, key := range filteredKeys {
		buf.Write(key)
	}

	return buf.Bytes(), int(count), len(passedFPs), passedFPs, nil
}

// countIdentities returns the number of keys in an SSH_AGENT_IDENTITIES_ANSWER response.
func countIdentities(resp []byte) int {
	if len(resp) < 5 || resp[0] != SSH_AGENT_IDENTITIES_ANSWER {
		return 0
	}
	return int(binary.BigEndian.Uint32(resp[1:5]))
}

// extractKeyBlob extracts the key blob from a SSH_AGENTC_SIGN_REQUEST message.
func extractKeyBlob(msgData []byte) ([]byte, error) {
	if len(msgData) < 5 {
		return nil, fmt.Errorf("sign request too short")
	}
	// msgType(1) + blobLen(4) + blob
	blobLen := binary.BigEndian.Uint32(msgData[1:5])
	if uint64(blobLen) > uint64(len(msgData)-5) {
		return nil, fmt.Errorf("sign request truncated")
	}
	return msgData[5 : 5+int(blobLen)], nil
}

// sendFailure sends an SSH_AGENT_FAILURE response to the client.
func sendFailure(conn net.Conn) error {
	return writeMessage(conn, []byte{SSH_AGENT_FAILURE})
}

// probeAgent sends a request-identities message and verifies the response type.
// This confirms the connected peer is a real SSH agent.
func probeAgent(conn net.Conn) error {
	// Send SSH_AGENTC_REQUEST_IDENTITIES
	req := []byte{SSH_AGENTC_REQUEST_IDENTITIES}
	if err := writeMessage(conn, req); err != nil {
		return fmt.Errorf("send probe request: %w", err)
	}

	// Read response
	resp, err := readMessage(conn)
	if err != nil {
		return fmt.Errorf("read probe response: %w", err)
	}

	// Verify response type is SSH_AGENT_IDENTITIES_ANSWER
	if len(resp) < 1 {
		return fmt.Errorf("empty probe response")
	}
	if resp[0] != SSH_AGENT_IDENTITIES_ANSWER {
		return fmt.Errorf("unexpected probe response type: %d (want %d)", resp[0], SSH_AGENT_IDENTITIES_ANSWER)
	}

	return nil
}

// FilteringAgent wraps an upstream SSH agent and filters keys.
type FilteringAgent struct {
	upstream agent.ExtendedAgent
	allowed  *AllowedKeys
}

// NewFilteringAgent creates a new FilteringAgent.
func NewFilteringAgent(upstream agent.ExtendedAgent, allowed *AllowedKeys) *FilteringAgent {
	return &FilteringAgent{
		upstream: upstream,
		allowed:  allowed,
	}
}

// List returns only the allowed keys from the upstream agent.
func (f *FilteringAgent) List() ([]*agent.Key, error) {
	keys, err := f.upstream.List()
	if err != nil {
		return nil, err
	}

	out := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		if f.allowed.IsAllowed(pub) {
			out = append(out, k)
		}
	}
	return out, nil
}

// Sign signs data only if the key is allowed.
func (f *FilteringAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if !f.allowed.IsAllowed(key) {
		return nil, fmt.Errorf("key denied by filter")
	}
	return f.upstream.Sign(key, data)
}

// Add refuses to modify the upstream agent.
func (f *FilteringAgent) Add(agent.AddedKey) error {
	return fmt.Errorf("add denied by filter")
}

// Remove refuses to modify the upstream agent.
func (f *FilteringAgent) Remove(ssh.PublicKey) error {
	return fmt.Errorf("remove denied by filter")
}

// RemoveAll refuses to modify the upstream agent.
func (f *FilteringAgent) RemoveAll() error {
	return fmt.Errorf("remove all denied by filter")
}

// Lock refuses to modify the upstream agent.
func (f *FilteringAgent) Lock([]byte) error {
	return fmt.Errorf("lock denied by filter")
}

// Unlock refuses to modify the upstream agent.
func (f *FilteringAgent) Unlock([]byte) error {
	return fmt.Errorf("unlock denied by filter")
}

// Signers returns signers for only the allowed keys.
func (f *FilteringAgent) Signers() ([]ssh.Signer, error) {
	allSigners, err := f.upstream.Signers()
	if err != nil {
		return nil, err
	}

	out := make([]ssh.Signer, 0, len(allSigners))
	for _, s := range allSigners {
		if f.allowed.IsAllowed(s.PublicKey()) {
			out = append(out, s)
		}
	}
	return out, nil
}
