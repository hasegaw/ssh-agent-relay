//go:build darwin

package peerprocess

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func socketPeer(conn net.Conn) (Snapshot, error) {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return Snapshot{}, fmt.Errorf("connection does not expose a socket descriptor")
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return Snapshot{}, fmt.Errorf("access socket descriptor: %w", err)
	}
	var peer Snapshot
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err != nil {
			peerErr = fmt.Errorf("read socket peer PID: %w", err)
		} else if pid <= 0 {
			peerErr = fmt.Errorf("socket peer PID is unavailable")
		} else {
			peer.PID = pid
		}
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			peerErr = errors.Join(peerErr, fmt.Errorf("read socket peer credentials: %w", err))
		} else {
			peer.UID = &cred.Uid
		}
	}); err != nil {
		return peer, errors.Join(peerErr, fmt.Errorf("access socket descriptor: %w", err))
	}
	return peer, peerErr
}

func lookupProcess(pid int) (Process, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return Process{}, err
	}
	if int(info.Proc.P_pid) != pid {
		return Process{}, fmt.Errorf("unexpected PID %d", info.Proc.P_pid)
	}
	seconds, nanoseconds := info.Proc.P_starttime.Unix()
	return Process{
		PID:       pid,
		PPID:      int(info.Eproc.Ppid),
		UID:       info.Eproc.Ucred.Uid,
		Name:      unix.ByteSliceToString(info.Proc.P_comm[:]),
		StartedAt: time.Unix(seconds, nanoseconds),
	}, nil
}
