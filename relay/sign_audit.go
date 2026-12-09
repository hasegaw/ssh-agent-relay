package relay

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"

	"github.com/hasegaw/ssh-agent-relay/internal/peerprocess"
)

// Capture the peer at connection time in case it exits before buffered
// signing requests are processed.
func signRequestLog(conn net.Conn) func() {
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
	if err != nil {
		fmt.Fprintf(&line, " lookup_error=%q", err.Error())
	}
	message := line.String()
	return func() { log.Print(message) }
}

// frameObserver tracks message boundaries without storing message bodies
// or modifying data being relayed.
type frameObserver struct {
	onFrame     func([]byte)
	header      [4]byte
	headerBytes int
	remaining   int64
	prefix      [1]byte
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
		if o.remaining == int64(binary.BigEndian.Uint32(o.header[:])) {
			o.prefix[0] = data[0]
		}
		n := min(int64(len(data)), o.remaining)
		o.remaining -= n
		data = data[n:]
		if o.remaining == 0 {
			o.onFrame(o.prefix[:])
			o.headerBytes = 0
		}
	}
	return size, nil
}
