package relay

import (
	"bytes"
	"testing"
)

func TestSignRequestObserver(t *testing.T) {
	list := []byte{0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES}
	sign := []byte{0, 0, 0, 3, SSH_AGENTC_SIGN_REQUEST, 1, 2}
	extension := []byte{0, 0, 0, 2, sshAgentExtension, SSH_AGENTC_SIGN_REQUEST}
	calls := 0
	observer := frameObserver{onFrame: func(message []byte) {
		if len(message) > 0 && message[0] == SSH_AGENTC_SIGN_REQUEST {
			calls++
		}
	}}

	// Split the header, type, and payload across separate reads.
	for _, b := range sign[:len(sign)-1] {
		if n, err := observer.Write([]byte{b}); err != nil || n != 1 {
			t.Fatalf("observer write: n=%d, err=%v", n, err)
		}
	}
	if calls != 0 {
		t.Fatalf("observed %d incomplete requests", calls)
	}

	rest := bytes.Join([][]byte{sign[len(sign)-1:], list, extension, {0, 0, 0, 0}, sign, sign}, nil)
	if n, err := observer.Write(rest); err != nil || n != len(rest) {
		t.Fatalf("observer write: n=%d, err=%v", n, err)
	}
	if calls != 3 {
		t.Fatalf("observed %d signing requests, want 3", calls)
	}
}
