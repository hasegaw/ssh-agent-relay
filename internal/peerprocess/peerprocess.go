// Package peerprocess inspects the process that established a local socket connection.
package peerprocess

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"strconv"
	"time"
)

type Process struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	UID  uint32 `json:"uid"`
	Name string `json:"name"`

	StartedAt time.Time `json:"-"`
}

type Snapshot struct {
	PID      int
	UID      *uint32 // effective UID reported by the peer socket
	User     string
	Ancestry []Process // the peer first, followed by its parents
}

// Inspect takes a best-effort snapshot. If a lookup fails, it returns any
// information already collected along with the error.
func Inspect(conn net.Conn) (Snapshot, error) {
	snapshot, peerErr := socketPeer(conn)
	if snapshot.UID != nil {
		account, err := user.LookupId(strconv.FormatUint(uint64(*snapshot.UID), 10))
		if err != nil {
			peerErr = errors.Join(peerErr, fmt.Errorf("look up socket peer user: %w", err))
		} else {
			snapshot.User = account.Username
		}
	}
	pid := snapshot.PID
	seen := make(map[int]bool)
	var childStartedAt time.Time
	for pid > 0 {
		if seen[pid] {
			return snapshot, errors.Join(peerErr, fmt.Errorf("cycle in process ancestry at PID %d", pid))
		}
		process, err := lookupProcess(pid)
		if err != nil {
			return snapshot, errors.Join(peerErr, fmt.Errorf("look up PID %d: %w", pid, err))
		}
		if !childStartedAt.IsZero() && process.StartedAt.After(childStartedAt) {
			return snapshot, errors.Join(peerErr, fmt.Errorf("PID %d started after its child; parent may have changed", pid))
		}
		snapshot.Ancestry = append(snapshot.Ancestry, process)
		if pid == 1 {
			break
		}
		seen[pid] = true
		childStartedAt = process.StartedAt
		pid = process.PPID
	}
	return snapshot, peerErr
}
