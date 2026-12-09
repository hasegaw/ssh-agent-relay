package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/hasegaw/ssh-agent-relay/internal/peerprocess"
)

const (
	hookQueueSize    = 64
	maxHookProcesses = 128
	maxHookAttempts  = 32
	hookTimeout      = 5 * time.Second
	hookQuietPeriod  = 2 * time.Second
	signPendingDelay = time.Second
)

type signEvent struct {
	requestedAt time.Time
	fingerprint string
	keyType     string
}

type hookProcess struct {
	pid        int
	uid        uint32
	uidKnown   bool
	startedAt  time.Time
	connection uint64 // used only when the peer process could not be identified
}

type signAttempt struct {
	RequestedAt time.Time `json:"requested_at"`
	CompletedAt time.Time `json:"completed_at,omitzero"`
	Fingerprint string    `json:"fingerprint"`
	KeyType     string    `json:"key_type"`
	Result      string    `json:"result"`
	Reason      string    `json:"reason"`
}

type signBatch struct {
	isPending   bool
	peer        peerprocess.Snapshot
	lookupError string
	active      int
	due         time.Time
	attempts    []signAttempt
	omitted     int
}

type SignHook struct {
	mu           sync.Mutex
	processes    map[hookProcess]*signBatch
	pending      map[*pendingSign]struct{}
	pendingQueue chan *pendingSign
}

type signHookConnection struct {
	worker *SignHook
	batch  *signBatch
}

type pendingSign struct {
	hook  *SignHook
	batch *signBatch
	timer *time.Timer
}

// StartSignHook starts bounded notification workers as the current user.
// The returned stop function cancels any running invocation.
func StartSignHook(path, home string) (*SignHook, func(), error) {
	return StartSignHookWithTimeout(path, home, 0)
}

// StartSignHookWithTimeout uses the default timeout when timeout is zero.
func StartSignHookWithTimeout(path, home string, timeout time.Duration) (*SignHook, func(), error) {
	if timeout < 0 {
		return nil, nil, fmt.Errorf("sign hook timeout must be positive")
	}
	if timeout == 0 {
		timeout = hookTimeout
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return nil, nil, fmt.Errorf("sign hook requires running as the non-root agent owner")
	}
	if err := validateHookScript(path); err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	pendingQueue := make(chan *pendingSign, hookQueueSize)
	hook := &SignHook{
		processes:    make(map[hookProcess]*signBatch),
		pending:      make(map[*pendingSign]struct{}),
		pendingQueue: pendingQueue,
	}
	var workers sync.WaitGroup
	// A slow completed notification must not delay an approval prompt.
	workers.Go(func() {
		for ctx.Err() == nil {
			select {
			case request := <-pendingQueue:
				if hook.isPending(request) {
					runSignHook(ctx, path, home, request.batch, timeout)
				}
			case <-ctx.Done():
				return
			}
		}
	})
	queue := make(chan *signBatch, hookQueueSize)
	workers.Go(func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				for _, batch := range hook.takeReady(now) {
					select {
					case queue <- batch:
					default:
						log.Printf("sign hook queue full; notification skipped")
					}
				}
			}
		}
	})
	workers.Go(func() {
		for ctx.Err() == nil {
			select {
			case batch := <-queue:
				runSignHook(ctx, path, home, batch, timeout)
			case <-ctx.Done():
				return
			}
		}
	})
	return hook, func() {
		cancel()
		hook.mu.Lock()
		hook.pendingQueue = nil
		for request := range hook.pending {
			request.timer.Stop()
			delete(hook.pending, request)
		}
		hook.mu.Unlock()
		workers.Wait()
	}, nil
}

func validateHookScript(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("sign hook path must be absolute")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat sign hook: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("sign hook must be a regular shell script")
	}
	return nil
}

func (h *SignHook) isPending(request *pendingSign) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.pending[request]
	return ok
}

func (c *signHookConnection) watch(event signEvent) *pendingSign {
	if c == nil {
		return nil
	}
	h := c.worker
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pendingQueue == nil {
		return nil
	}
	if len(h.pending) >= hookQueueSize {
		log.Printf("sign pending hook request limit reached; notification skipped")
		return nil
	}
	request := &pendingSign{
		hook: h,
		batch: &signBatch{
			isPending:   true,
			peer:        c.batch.peer,
			lookupError: c.batch.lookupError,
			attempts: []signAttempt{{
				RequestedAt: event.requestedAt,
				Fingerprint: event.fingerprint,
				KeyType:     event.keyType,
				Result:      "pending",
				Reason:      "awaiting_agent_response",
			}},
		},
	}
	h.pending[request] = struct{}{}
	request.timer = time.AfterFunc(signPendingDelay, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, active := h.pending[request]; !active {
			return
		}
		select {
		case h.pendingQueue <- request:
		default:
			log.Printf("sign pending hook queue full; notification skipped")
		}
	})
	return request
}

func (request *pendingSign) finish() {
	if request == nil {
		return
	}
	request.hook.mu.Lock()
	defer request.hook.mu.Unlock()
	request.timer.Stop()
	delete(request.hook.pending, request)
}

func (h *SignHook) open(peer peerprocess.Snapshot, lookupError string, connection uint64) *signHookConnection {
	if h == nil {
		return nil
	}
	key := hookProcess{pid: peer.PID, connection: connection}
	if len(peer.Ancestry) > 0 && !peer.Ancestry[0].StartedAt.IsZero() {
		key = hookProcess{pid: peer.PID, startedAt: peer.Ancestry[0].StartedAt}
	}
	if peer.UID != nil {
		key.uid, key.uidKnown = *peer.UID, true
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	batch := h.processes[key]
	if batch == nil {
		if len(h.processes) >= maxHookProcesses {
			log.Printf("sign hook process limit reached; connection will not be reported")
			return nil
		}
		batch = &signBatch{peer: peer, lookupError: lookupError}
		h.processes[key] = batch
	}
	batch.active++
	return &signHookConnection{worker: h, batch: batch}
}

func (c *signHookConnection) notify(event signEvent, result, reason string) {
	if c == nil {
		return
	}
	attempt := signAttempt{
		RequestedAt: event.requestedAt,
		CompletedAt: time.Now().UTC(),
		Fingerprint: event.fingerprint,
		KeyType:     event.keyType,
		Result:      result,
		Reason:      reason,
	}
	c.worker.mu.Lock()
	defer c.worker.mu.Unlock()
	if len(c.batch.attempts) >= maxHookAttempts {
		c.batch.omitted++
		return
	}
	c.batch.attempts = append(c.batch.attempts, attempt)
}

func (c *signHookConnection) close() {
	if c == nil {
		return
	}
	c.worker.mu.Lock()
	defer c.worker.mu.Unlock()
	c.batch.active--
	if c.batch.active == 0 {
		c.batch.due = time.Now().Add(hookQuietPeriod)
	}
}

func (h *SignHook) takeReady(now time.Time) []*signBatch {
	h.mu.Lock()
	defer h.mu.Unlock()
	var ready []*signBatch
	for key, batch := range h.processes {
		if batch.active != 0 {
			continue
		}
		if len(batch.attempts) == 0 {
			delete(h.processes, key)
		} else if !now.Before(batch.due) {
			ready = append(ready, batch)
			delete(h.processes, key)
		}
	}
	return ready
}

func runSignHook(parent context.Context, path, home string, batch *signBatch, timeout time.Duration) {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		log.Printf("sign hook refused while running as root")
		return
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	// Pass the script as input to a trusted shell so the configured path
	// cannot itself be executed as a set-ID binary.
	cmd := exec.CommandContext(ctx, "/bin/sh", path)
	cmd.Dir = home
	cmd.Env = batch.environment(home)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	if err := cmd.Run(); err != nil && parent.Err() == nil {
		if ctx.Err() == context.DeadlineExceeded {
			log.Printf("sign hook timed out")
		} else {
			log.Printf("sign hook failed: %v", err)
		}
	}
}

func (b *signBatch) environment(home string) []string {
	ancestry := b.peer.Ancestry
	if ancestry == nil {
		ancestry = []peerprocess.Process{}
	}
	processes, _ := json.Marshal(ancestry)
	attempts, _ := json.Marshal(b.attempts)
	first := b.attempts[0]
	requestedAt, completedAt := first.RequestedAt, first.CompletedAt
	fingerprint, keyType, result, reason := first.Fingerprint, first.KeyType, first.Result, first.Reason
	for _, attempt := range b.attempts[1:] {
		if attempt.RequestedAt.Before(requestedAt) {
			requestedAt = attempt.RequestedAt
		}
		if attempt.CompletedAt.After(completedAt) {
			completedAt = attempt.CompletedAt
		}
		if fingerprint != attempt.Fingerprint {
			fingerprint = ""
		}
		if keyType != attempt.KeyType {
			keyType = ""
		}
		if result != attempt.Result {
			result = "mixed"
		}
		if reason != attempt.Reason {
			reason = ""
		}
	}
	if b.omitted > 0 {
		fingerprint, keyType, result, reason = "", "", "incomplete", ""
	}
	uid := ""
	if b.peer.UID != nil {
		uid = strconv.FormatUint(uint64(*b.peer.UID), 10)
	}
	kind, completed := "completed", ""
	if b.isPending {
		kind = "pending"
	} else {
		completed = completedAt.Format(time.RFC3339Nano)
	}
	return []string{
		"HOME=" + home,
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"SSH_AGENT_RELAY_SIGN_EVENT=" + kind,
		"SSH_AGENT_RELAY_SIGN_REQUESTED_AT=" + requestedAt.Format(time.RFC3339Nano),
		"SSH_AGENT_RELAY_SIGN_COMPLETED_AT=" + completed,
		"SSH_AGENT_RELAY_SIGN_FINGERPRINT=" + fingerprint,
		"SSH_AGENT_RELAY_SIGN_KEY_TYPE=" + keyType,
		"SSH_AGENT_RELAY_SIGN_RESULT=" + result,
		"SSH_AGENT_RELAY_SIGN_REASON=" + reason,
		"SSH_AGENT_RELAY_SIGN_PEER_PID=" + strconv.Itoa(b.peer.PID),
		"SSH_AGENT_RELAY_SIGN_PEER_UID=" + uid,
		"SSH_AGENT_RELAY_SIGN_PEER_USER=" + b.peer.User,
		"SSH_AGENT_RELAY_SIGN_ANCESTRY=" + string(processes),
		"SSH_AGENT_RELAY_SIGN_PEER_ERROR=" + b.lookupError,
		"SSH_AGENT_RELAY_SIGN_EVENTS=" + string(attempts),
		"SSH_AGENT_RELAY_SIGN_OMITTED=" + strconv.Itoa(b.omitted),
	}
}
