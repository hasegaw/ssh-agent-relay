package relay

import (
	"io"
	"log"
	"net"
	"os"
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

func copyWithLog(dst io.Writer, src io.Reader, direction string) (int64, error) {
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
		}
		if err != nil {
			return total, err
		}
	}
}

// Relay connects a client connection to the upstream agent socket
// and performs bidirectional byte relay using io.Copy.
func Relay(clientConn net.Conn, upstreamAddr string) {
	defer clientConn.Close()
	logSignRequest := signRequestLog(clientConn)
	observer := &frameObserver{onFrame: func(message []byte) {
		if len(message) > 0 && message[0] == SSH_AGENTC_SIGN_REQUEST {
			logSignRequest()
		}
	}}

	agentConn, err := net.Dial("unix", upstreamAddr)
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
	go func() {
		n, err := copyWithLog(agentConn, io.TeeReader(clientConn, observer), "C->A")
		if err != nil {
			log.Printf("client->agent: %v (transferred %d bytes)", err, n)
		}
	}()

	n, err := copyWithLog(clientConn, agentConn, "A->C")
	if err != nil {
		log.Printf("agent->client: %v (transferred %d bytes)", err, n)
	}
	log.Printf("relay closed")
}
