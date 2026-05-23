package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// Config holds the proxy configuration.
type Config struct {
	ClientID       int
	ClientHome     string
	OwnerID        int
	OwnerHome      string
	SocketPath     string
	UpstreamSocket string
}

// Load reads configuration from environment variables.
func Load(clientName, ownerName, upstreamSocket, listenSocket string) (*Config, error) {
	if clientName == "" {
		clientName = os.Getenv("SSH_PROXY_CLIENT")
	}
	if ownerName == "" {
		ownerName = os.Getenv("SSH_PROXY_OWNER")
	}

	_, clientHome, err := resolveUser(clientName)
	if err != nil {
		return nil, fmt.Errorf("resolve CLIENT: %w", err)
	}

	_, ownerHome, err := resolveUser(ownerName)
	if err != nil {
		return nil, fmt.Errorf("resolve OWNER: %w", err)
	}

	// resolve listen socket path (default: client's home)
	if listenSocket == "" {
		listenSocket = filepath.Join(clientHome, ".ssh", "ssh-agent-relay.sock")
	}

	// resolve upstream socket path
	if upstreamSocket == "" {
		upstreamSocket = os.Getenv("SSH_PROXY_SOCKET")
	}
	if upstreamSocket == "" {
		upstreamSocket = findUpstreamSocket(ownerHome, listenSocket)
		if upstreamSocket == "" {
			return nil, fmt.Errorf("no upstream agent socket found; set SSH_PROXY_SOCKET explicitly")
		}
	}

	clientUID, _, err := resolveUser(clientName)
	if err != nil {
		return nil, fmt.Errorf("resolve CLIENT: %w", err)
	}

	ownerUID, _, err := resolveUser(ownerName)
	if err != nil {
		return nil, fmt.Errorf("resolve OWNER: %w", err)
	}

	if clientUID == ownerUID {
		fmt.Printf("warn: CLIENT and OWNER are the same (uid=%d), privilege separation is disabled\n", clientUID)
	}

	return &Config{
		ClientID:       clientUID,
		ClientHome:     clientHome,
		OwnerID:        ownerUID,
		OwnerHome:      ownerHome,
		SocketPath:     listenSocket,
		UpstreamSocket: upstreamSocket,
	}, nil
}

// resolveUser returns UID and home directory for the given user name or ID.
func resolveUser(name string) (int, string, error) {
	if name == "" {
		return 0, "", fmt.Errorf("user name is empty")
	}

	if uid, err := strconv.Atoi(name); err == nil {
		u, err := user.LookupId(strconv.Itoa(uid))
		if err != nil {
			return 0, "", fmt.Errorf("lookup uid %d: %w", uid, err)
		}
		uidInt, _ := strconv.Atoi(u.Uid)
		return uidInt, u.HomeDir, nil
	}

	u, err := user.Lookup(name)
	if err != nil {
		return 0, "", fmt.Errorf("lookup user %s: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, "", fmt.Errorf("parse uid %s: %w", u.Uid, err)
	}
	return uid, u.HomeDir, nil
}

// findUpstreamSocket searches for an available upstream SSH agent socket.
// It checks common locations and returns the first one found.
// The listenSocket path is excluded to prevent connecting to ourselves.
func findUpstreamSocket(ownerHome string, listenSocket string) string {
	candidates := []string{}

	// 1. 1Password SSH agent (owner's agent - highest priority for this proxy)
	if ownerHome != "" {
		candidates = append(candidates,
			filepath.Join(ownerHome, "Library", "Group Containers", "2BUA8C4S2C.com.1password", "t", "agent.sock"),
		)
	}

	// 2. macOS system ssh-agent (launchd listeners)
	matches, _ := filepath.Glob("/var/run/com.apple.launchd.*/Listeners")
	candidates = append(candidates, matches...)

	// 3. SSH_AUTH_SOCK environment variable (may be our own socket, check last)
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		candidates = append(candidates, sock)
	}

	for _, path := range candidates {
		if path == listenSocket {
			continue
		}
		if isSocket(path) {
			return path
		}
	}

	return ""
}

// isSocket checks if the given path exists and is a Unix socket (not a symlink).
func isSocket(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}

// VerifySocketPath verifies that the upstream socket path is still a valid Unix socket.
// Call this immediately before connecting to prevent TOCTOU symlink attacks.
func VerifySocketPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("upstream socket %s was replaced by a symlink", path)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("upstream socket %s is not a socket (mode=%o)", path, info.Mode())
	}
	return nil
}
