//go:build !darwin

package peerprocess

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("process inspection is unavailable on this platform")

func socketPeer(net.Conn) (Snapshot, error) {
	return Snapshot{}, errUnsupported
}

func lookupProcess(int) (Process, error) {
	return Process{}, errUnsupported
}
