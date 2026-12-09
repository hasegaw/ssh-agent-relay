package relay

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// verifySocketPath verifies that a socket path is still a valid Unix socket (not a symlink).
// It checks the path type, not the identity of a connected peer.
func verifySocketPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket %s was replaced by a symlink", path)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket (mode=%o)", path, info.Mode())
	}
	return nil
}

// CreateListenSocket creates a client-owned socket under a root-controlled directory.
func CreateListenSocket(socketPath string, clientUID int) (*net.UnixListener, error) {
	if err := ValidateListenPath(socketPath, 0); err != nil {
		return nil, fmt.Errorf("validate socket directory: %w", err)
	}
	return createListenSocket(socketPath, clientUID, 0, 0600)
}

// CreateGroupListenSocket creates a socket owned by the running user and shared with a group.
func CreateGroupListenSocket(socketPath string, groupID int) (*net.UnixListener, error) {
	uid := os.Geteuid()
	if uid == 0 {
		return nil, fmt.Errorf("group socket must run as the non-root agent owner")
	}
	if err := ValidateListenPath(socketPath, uid); err != nil {
		return nil, fmt.Errorf("validate socket directory: %w", err)
	}
	return createListenSocket(socketPath, uid, groupID, 0660)
}

// ValidateListenPath checks directories where a relay will create its socket.
func ValidateListenPath(socketPath string, uid int) error {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || socketPath == "/" {
		return fmt.Errorf("listen socket must be a clean absolute path")
	}
	for dir := filepath.Dir(socketPath); ; dir = filepath.Dir(dir) {
		if err := validateSocketDir(dir, uid); err != nil {
			return err
		}
		if uid != 0 || dir == "/" {
			return nil
		}
	}
}

func createListenSocket(socketPath string, owner, group int, mode os.FileMode) (*net.UnixListener, error) {
	// Serialize the stale-socket check and bind across relay starts.
	fd, err := unix.Open(socketPath+".lock", unix.O_CREAT|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("open socket lock: %w", err)
	}
	defer unix.Close(fd)
	var lock unix.Stat_t
	if err := unix.Fstat(fd, &lock); err != nil {
		return nil, fmt.Errorf("stat socket lock: %w", err)
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || int(lock.Uid) != os.Geteuid() || lock.Mode&0022 != 0 {
		return nil, fmt.Errorf("invalid socket lock file: %s.lock", socketPath)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("lock socket path: %w", err)
	}

	if err := removeStaleSocket(socketPath, owner); err != nil {
		return nil, err
	}
	// Keep new sockets private until their final ownership and mode are set.
	mask := unix.Umask(0077)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	unix.Umask(mask)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	if err := verifySocket(socketPath, os.Geteuid()); err != nil {
		l.Close()
		return nil, fmt.Errorf("verify socket: %w", err)
	}
	if err := os.Lchown(socketPath, owner, group); err != nil {
		l.Close()
		return nil, fmt.Errorf("chown socket: %w", err)
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		l.Close()
		return nil, fmt.Errorf("chmod socket: %w", err)
	}

	return l, nil
}

func removeStaleSocket(socketPath string, owner int) error {
	info, err := os.Lstat(socketPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect existing socket: %w", err)
	}
	uid := int(info.Sys().(*syscall.Stat_t).Uid)
	if info.Mode()&os.ModeSocket == 0 || (uid != owner && uid != os.Geteuid()) {
		return fmt.Errorf("refusing to replace existing path: %s", socketPath)
	}

	conn, err := net.DialTimeout("unix", socketPath, time.Second)
	if err == nil {
		conn.Close()
		return fmt.Errorf("socket is already listening: %s", socketPath)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("check existing socket: %w", err)
	}
	if err := os.Remove(socketPath); err != nil {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	return nil
}

func validateSocketDir(dir string, expectedOwner int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat directory %s: %w", dir, err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("directory %s is a symlink", dir)
	}

	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}

	if info.Mode()&0022 != 0 {
		return fmt.Errorf("directory %s is writable by its group or others", dir)
	}

	dirOwner := int(info.Sys().(*syscall.Stat_t).Uid)
	if dirOwner != expectedOwner {
		return fmt.Errorf("directory %s owned by uid=%d, expected uid=%d", dir, dirOwner, expectedOwner)
	}

	return nil
}

// verifySocket checks the created socket file immediately after creation.
// Ensures it is not a symlink, is a socket, and is owned by the expected UID.
func verifySocket(socketPath string, expectedOwner int) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("stat socket %s: %w", socketPath, err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket path %s is a symlink", socketPath)
	}

	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket", socketPath)
	}

	st := info.Sys().(*syscall.Stat_t)
	if int(st.Uid) != expectedOwner {
		return fmt.Errorf("socket %s owned by uid=%d, expected uid=%d", socketPath, st.Uid, expectedOwner)
	}

	return nil
}
