package relay

import (
	"io"
	"log"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

var debugRelay = os.Getenv("DEBUG_RELAY") != ""

func logMessage(direction string, n int, data []byte) {
	if !debugRelay || n == 0 {
		return
	}
	msgLen := n
	if n >= 4 {
		msgLen = int(uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3]))
	}
	log.Printf("%s: %d bytes (msgLen=%d) %q", direction, n, msgLen, data[:min(n, 128)])
}

const bufSize = 32 * 1024

func copyWithLog(dst io.Writer, src io.Reader, direction string, onWrite func()) (int64, error) {
	buf := make([]byte, bufSize)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			logMessage(direction, n, buf[:n])
			written, werr := dst.Write(buf[:n])
			total += int64(written)
			if werr != nil {
				return total, werr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
			if onWrite != nil {
				onWrite()
			}
		}
		if err != nil {
			return total, err
		}
	}
}

// Relay connects a client connection to the upstream agent socket
// and performs bidirectional byte relay using io.Copy.
func Relay(clientConn net.Conn, upstreamAddr string) {
	relayBytes(clientConn, upstreamAddr, nil)
}

// RelayWithHook enables optional signing result notifications in either relay mode.
func RelayWithHook(clientConn net.Conn, upstreamAddr string, allowed *AllowedKeys, hook *SignHook) {
	if allowed != nil && !allowed.IsEmpty() {
		relayFiltered(clientConn, upstreamAddr, allowed, hook)
	} else {
		relayBytes(clientConn, upstreamAddr, hook)
	}
}

func relayBytes(clientConn net.Conn, upstreamAddr string, hook *SignHook) {
	defer clientConn.Close()
	audit := newSignAudit(clientConn, hook)
	defer audit.hook.close()
	tracker := &signTracker{hook: audit.hook}
	observer := frameObserver{keepSignKey: audit.hook != nil, onFrame: func(message []byte) {
		var event *signEvent
		if len(message) > 0 && message[0] == SSH_AGENTC_SIGN_REQUEST {
			var key ssh.PublicKey
			if audit.hook != nil {
				key, _ = parseSigningKey(message)
			}
			request := audit.request(key)
			event = &request
		}
		if audit.hook != nil {
			tracker.request(event, len(message) > 0)
		}
	}}

	agentConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: upstreamAddr, Net: "unix"})
	if err != nil {
		log.Printf("connect to agent: %v", err)
		return
	}

	// Verify socket path after connection to prevent TOCTOU attacks
	if err := verifySocketPath(upstreamAddr); err != nil {
		agentConn.Close()
		log.Printf("upstream socket verification failed: %v", err)
		return
	}

	// Probe agent to confirm it's a real SSH agent
	if err := probeAgent(agentConn); err != nil {
		agentConn.Close()
		log.Printf("upstream agent probe failed: %v", err)
		return
	}
	defer agentConn.Close()

	log.Printf("relay started: client <-> agent")
	requestsDone := make(chan struct{})
	go func() {
		defer close(requestsDone)
		var onWrite func()
		if audit.hook != nil {
			onWrite = tracker.forwarded
		}
		n, err := copyWithLog(agentConn, io.TeeReader(clientConn, &observer), "C->A", onWrite)
		if err != nil && err != io.EOF {
			log.Printf("client->agent: %v (transferred %d bytes)", err, n)
			agentConn.Close()
			return
		}
		agentConn.CloseWrite()
	}()

	var replies io.Reader = agentConn
	if audit.hook != nil {
		replies = io.TeeReader(agentConn, &frameObserver{onFrame: tracker.response})
	}
	n, err := copyWithLog(clientConn, replies, "A->C", nil)
	clientConn.Close()
	agentConn.Close()
	<-requestsDone
	tracker.close()
	if err != nil {
		log.Printf("agent->client: %v (transferred %d bytes)", err, n)
	}
	log.Printf("relay closed")
}
