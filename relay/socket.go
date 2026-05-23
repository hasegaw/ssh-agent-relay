package relay

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// verifySocketPath verifies that a socket path is still a valid Unix socket (not a symlink).
// Call this immediately before connecting to prevent TOCTOU symlink attacks.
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

// CreateListenSocket creates a Unix socket with proper security checks.
// It validates the parent directory, removes any stale socket, creates the listener,
// verifies the created socket, and sets the correct ownership and permissions.
func CreateListenSocket(socketPath string, clientUID int) (*net.UnixListener, error) {
	// Option B: validate parent directory before socket creation
	if err := validateSocketDir(socketPath, clientUID); err != nil {
		return nil, fmt.Errorf("validate socket directory: %w", err)
	}

	// Remove stale socket
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}

	// Create listener
	l, err := net.ListenUnix("unix", &net.UnixAddr{
		Name: socketPath,
		Net:  "unix",
	})
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	// Option A: verify the created socket file
	if err := verifySocket(socketPath, 0); err != nil {
		l.Close()
		os.Remove(socketPath)
		return nil, fmt.Errorf("verify socket: %w", err)
	}

	// Set ownership and permissions
	if err := os.Chown(socketPath, clientUID, 0); err != nil {
		l.Close()
		os.Remove(socketPath)
		return nil, fmt.Errorf("chown socket: %w", err)
	}

	if err := os.Chmod(socketPath, 0600); err != nil {
		l.Close()
		os.Remove(socketPath)
		return nil, fmt.Errorf("chmod socket: %w", err)
	}

	return l, nil
}

// validateSocketDir checks the parent directory of the socket path before creation.
// Ensures the directory is not a symlink, not world-writable, and owned by root or the expected client.
func validateSocketDir(socketPath string, expectedOwner int) error {
	dir := filepath.Dir(socketPath)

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

	// Check world-writable
	if info.Mode()&0002 != 0 {
		return fmt.Errorf("directory %s is world-writable", dir)
	}

	// Check ownership: must be root (0) or the expected client
	st := info.Sys().(*syscall.Stat_t)
	dirOwner := int(st.Uid)
	if dirOwner != 0 && dirOwner != expectedOwner {
		return fmt.Errorf("directory %s owned by uid=%d, expected root or uid=%d", dir, dirOwner, expectedOwner)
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
