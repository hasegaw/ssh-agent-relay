package relay

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hasegaw/ssh-agent-relay/internal/peerprocess"
)

type signAudit struct {
	hook    *signHookConnection
	logLine string
}

var nextAuditConnection atomic.Uint64

// Capture the peer when the relay starts handling the connection. The
// connecting process may exit before all buffered requests are processed.
func newSignAudit(conn net.Conn, hook *SignHook) *signAudit {
	peer, err := peerprocess.Inspect(conn)
	var line strings.Builder
	fmt.Fprintf(&line, "agent sign request peer_pid=%d peer_user=%q", peer.PID, peer.User)
	if peer.UID != nil {
		fmt.Fprintf(&line, " peer_uid=%d", *peer.UID)
	}
	line.WriteString(" ancestry=[")
	for i, process := range peer.Ancestry {
		if i > 0 {
			line.WriteByte(' ')
		}
		fmt.Fprintf(&line, "{pid=%d ppid=%d uid=%d name=%q}", process.PID, process.PPID, process.UID, process.Name)
	}
	line.WriteByte(']')
	var lookupError string
	if err != nil {
		lookupError = err.Error()
		fmt.Fprintf(&line, " lookup_error=%q", lookupError)
	}
	return &signAudit{
		hook:    hook.open(peer, lookupError, nextAuditConnection.Add(1)),
		logLine: line.String(),
	}
}

func (a *signAudit) request(key ssh.PublicKey) signEvent {
	log.Print(a.logLine)
	event := signEvent{requestedAt: time.Now().UTC()}
	if key != nil && a.hook != nil {
		event.fingerprint = ssh.FingerprintSHA256(key)
		event.keyType = key.Type()
	}
	return event
}

func parseSigningKey(message []byte) (ssh.PublicKey, error) {
	blob, err := extractKeyBlob(message)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePublicKey(blob)
}

func signResponseStatus(typ byte) (result, reason string) {
	switch typ {
	case SSH_AGENT_SIGN_RESPONSE:
		return "success", ""
	case SSH_AGENT_FAILURE, 30: // OpenSSH also accepts the legacy SSH2 failure code
		return "failure", "agent_rejected"
	default:
		return "failure", "unexpected_response"
	}
}

// frameObserver scans message boundaries while passing bytes through unchanged.
// It retains only the message type and, when requested, the signing public key.
type frameObserver struct {
	onFrame     func([]byte)
	keepSignKey bool
	header      [4]byte
	headerBytes int
	remaining   int64
	prefix      []byte
}

func (o *frameObserver) Write(data []byte) (int, error) {
	size := len(data)
	for len(data) > 0 {
		if o.headerBytes < len(o.header) {
			n := copy(o.header[o.headerBytes:], data)
			o.headerBytes += n
			data = data[n:]
			if o.headerBytes == len(o.header) {
				o.remaining = int64(binary.BigEndian.Uint32(o.header[:]))
				if o.remaining == 0 {
					o.onFrame(nil)
					o.headerBytes = 0
				}
			}
			continue
		}
		n := min(int64(len(data)), o.remaining)
		o.capture(data[:n])
		o.remaining -= n
		data = data[n:]
		if o.remaining == 0 {
			o.onFrame(o.prefix)
			o.headerBytes = 0
			o.prefix = o.prefix[:0]
		}
	}
	return size, nil
}

func (o *frameObserver) capture(data []byte) {
	if len(o.prefix) == 0 {
		o.prefix = append(o.prefix, data[0])
		data = data[1:]
	}
	if !o.keepSignKey || o.prefix[0] != SSH_AGENTC_SIGN_REQUEST {
		return
	}
	if missing := 5 - len(o.prefix); missing > 0 {
		n := min(missing, len(data))
		o.prefix = append(o.prefix, data[:n]...)
		data = data[n:]
		if len(o.prefix) < 5 {
			return
		}
	}
	size := binary.BigEndian.Uint32(o.prefix[1:5])
	if size > maxAgentMessage-5 {
		return
	}
	n := min(5+int(size)-len(o.prefix), len(data))
	o.prefix = append(o.prefix, data[:n]...)
}

// The transparent relay pairs requests and responses in FIFO order. Only
// signing requests carry metadata in the queue.
type signTracker struct {
	mu            sync.Mutex
	hook          *signHookConnection
	pending       [128]*trackedSign
	awaitingWrite []*trackedSign
	next          int
	count         int
	disabled      bool
}

type trackedSign struct {
	event    signEvent
	watch    *pendingSign
	finished bool
}

func (t *signTracker) request(event *signEvent, frameValid bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.disabled {
		if event != nil {
			t.hook.notify(*event, "unknown", "tracking_unavailable")
		}
		return
	}
	if !frameValid || t.count == len(t.pending) {
		if event != nil {
			t.hook.notify(*event, "unknown", "request_tracking_lost")
		}
		t.finishPending("request_tracking_lost")
		t.disabled = true
		return
	}
	var signing *trackedSign
	if event != nil {
		signing = &trackedSign{event: *event}
		t.awaitingWrite = append(t.awaitingWrite, signing)
	}
	t.pending[(t.next+t.count)%len(t.pending)] = signing
	t.count++
}

// Requests are registered before writing for FIFO matching, but the approval
// timer starts only after those bytes have been forwarded successfully.
func (t *signTracker) forwarded() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, signing := range t.awaitingWrite {
		if !signing.finished {
			signing.watch = t.hook.watch(signing.event)
		}
	}
	clear(t.awaitingWrite)
	t.awaitingWrite = t.awaitingWrite[:0]
}

func (t *signTracker) response(message []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.disabled {
		return
	}
	if len(message) == 0 || t.count == 0 {
		t.finishPending("response_tracking_lost")
		t.disabled = true
		return
	}
	if signing := t.pop(); signing != nil {
		result, reason := signResponseStatus(message[0])
		t.finish(signing, result, reason)
	}
}

func (t *signTracker) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.finishPending("connection_closed_before_response")
}

func (t *signTracker) finishPending(reason string) {
	for t.count > 0 {
		if signing := t.pop(); signing != nil {
			t.finish(signing, "unknown", reason)
		}
	}
}

func (t *signTracker) finish(signing *trackedSign, result, reason string) {
	signing.finished = true
	signing.watch.finish()
	t.hook.notify(signing.event, result, reason)
}

func (t *signTracker) pop() *trackedSign {
	event := t.pending[t.next]
	t.pending[t.next] = nil
	t.next = (t.next + 1) % len(t.pending)
	t.count--
	return event
}
