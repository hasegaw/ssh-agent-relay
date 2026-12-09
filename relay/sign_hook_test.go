package relay

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hasegaw/ssh-agent-relay/internal/peerprocess"
)

func TestSignHookWaitsForLastConnection(t *testing.T) {
	worker := &SignHook{processes: make(map[hookProcess]*signBatch)}
	uid := uint32(501)
	peer := peerprocess.Snapshot{
		PID: 42, UID: &uid, User: "requester",
		Ancestry: []peerprocess.Process{{PID: 42, UID: uid, Name: "ssh", StartedAt: time.Unix(10, 0)}},
	}
	first := worker.open(peer, "", 1)
	second := worker.open(peer, "", 2)
	first.notify(signEvent{requestedAt: time.Now(), fingerprint: "SHA256:first", keyType: "ssh-ed25519"}, "success", "")
	if ready := worker.takeReady(time.Now().Add(10 * time.Second)); len(ready) != 0 {
		t.Fatal("hook became ready while connections were open")
	}
	first.close()
	if ready := worker.takeReady(time.Now().Add(10 * time.Second)); len(ready) != 0 {
		t.Fatal("hook became ready while the second connection was open")
	}
	second.close()
	oldDeadline := first.batch.due
	if ready := worker.takeReady(oldDeadline.Add(-time.Nanosecond)); len(ready) != 0 {
		t.Fatal("hook became ready before the quiet period elapsed")
	}
	third := worker.open(peer, "", 3)
	if ready := worker.takeReady(oldDeadline); len(ready) != 0 {
		t.Fatal("hook became ready while a new connection was open")
	}
	third.notify(signEvent{requestedAt: time.Now(), fingerprint: "SHA256:second", keyType: "ssh-ed25519"}, "denied", "key_not_allowed")
	third.close()

	ready := worker.takeReady(third.batch.due)
	if len(ready) != 1 {
		t.Fatalf("ready batches = %d, want 1", len(ready))
	}
	env := make(map[string]string)
	for _, entry := range ready[0].environment("/home/test") {
		key, value, _ := strings.Cut(entry, "=")
		env[key] = value
	}
	for key, want := range map[string]string{
		"SSH_AGENT_RELAY_SIGN_EVENT":       "completed",
		"SSH_AGENT_RELAY_SIGN_PEER_UID":    "501",
		"SSH_AGENT_RELAY_SIGN_PEER_USER":   "requester",
		"SSH_AGENT_RELAY_SIGN_RESULT":      "mixed",
		"SSH_AGENT_RELAY_SIGN_FINGERPRINT": "",
	} {
		if got, exists := env[key]; !exists || got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	var attempts []signAttempt
	err := json.Unmarshal([]byte(env["SSH_AGENT_RELAY_SIGN_EVENTS"]), &attempts)
	if err != nil || len(attempts) != 2 || attempts[0].Fingerprint != "SHA256:first" ||
		attempts[1].Fingerprint != "SHA256:second" || attempts[1].Result != "denied" {
		t.Fatalf("unexpected attempts: %+v, %v", attempts, err)
	}
}

func TestPendingHookWaitsForOutstandingForwardedRequest(t *testing.T) {
	queue := make(chan *pendingSign, 2)
	worker := &SignHook{
		processes:    make(map[hookProcess]*signBatch),
		pending:      make(map[*pendingSign]struct{}),
		pendingQueue: queue,
	}
	conn := worker.open(peerprocess.Snapshot{PID: 42}, "", 1)
	defer conn.close()
	tracker := &signTracker{hook: conn}
	defer tracker.close()

	quick := signEvent{requestedAt: time.Now(), fingerprint: "SHA256:quick"}
	tracker.request(&quick, true)
	tracker.response([]byte{SSH_AGENT_SIGN_RESPONSE}) // response can race the writer callback
	tracker.forwarded()
	if len(worker.pending) != 0 {
		t.Fatal("response before the writer callback started a timer")
	}
	tracker.request(&quick, true)
	tracker.forwarded()
	tracker.response([]byte{SSH_AGENT_SIGN_RESPONSE})

	slow := signEvent{requestedAt: time.Now(), fingerprint: "SHA256:slow", keyType: "ssh-ed25519"}
	tracker.request(&slow, true)
	if len(worker.pending) != 0 {
		t.Fatal("timer started before writing to the upstream socket")
	}
	forwardedAt := time.Now()
	tracker.forwarded()
	var notification *pendingSign
	select {
	case notification = <-queue:
	case <-time.After(3 * signPendingDelay):
		t.Fatal("no notification for the pending signature")
	}
	if time.Since(forwardedAt) < signPendingDelay {
		t.Fatal("pending notification arrived before one second")
	}
	if !worker.isPending(notification) {
		t.Fatal("request no longer tracked while waiting")
	}
	env := strings.Join(notification.batch.environment("/home/test"), "\n")
	for _, want := range []string{
		"SSH_AGENT_RELAY_SIGN_EVENT=pending\n",
		"SSH_AGENT_RELAY_SIGN_COMPLETED_AT=\n",
		"SSH_AGENT_RELAY_SIGN_RESULT=pending\n",
		"SSH_AGENT_RELAY_SIGN_FINGERPRINT=SHA256:slow\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(env, `"completed_at"`) {
		t.Fatal("pending attempt contains a completion time")
	}

	tracker.response([]byte{SSH_AGENT_SIGN_RESPONSE})
	if worker.isPending(notification) {
		t.Fatal("completed request could still dispatch a pending notification")
	}
	if len(queue) != 0 {
		t.Fatal("unexpected pending notification for another request")
	}
}
