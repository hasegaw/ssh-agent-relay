package config

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifySocketPath(t *testing.T) {
	// macOS has a ~104 char limit on Unix socket paths.
	// Use a short temp dir to avoid hitting it.
	shortDir, err := os.MkdirTemp("/tmp", "cfg-test-")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(shortDir)

	t.Run("valid socket", func(t *testing.T) {
		sockPath := filepath.Join(shortDir, "agent.sock")

		l, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("failed to create socket: %v", err)
		}
		defer l.Close()

		if err := VerifySocketPath(sockPath); err != nil {
			t.Fatalf("VerifySocketPath failed for valid socket: %v", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		sockPath := filepath.Join(shortDir, "nonexistent.sock")

		err := VerifySocketPath(sockPath)
		if err == nil {
			t.Fatal("expected error for missing socket, got nil")
		}
	})

	t.Run("not a socket", func(t *testing.T) {
		filePath := filepath.Join(shortDir, "not-a-sock")

		f, err := os.Create(filePath)
		if err != nil {
			t.Fatalf("failed to create file: %v", err)
		}
		f.Close()

		err = VerifySocketPath(filePath)
		if err == nil {
			t.Fatal("expected error for non-socket file, got nil")
		}
	})

	t.Run("symlink rejected", func(t *testing.T) {
		targetPath := filepath.Join(shortDir, "real.sock")
		symlinkPath := filepath.Join(shortDir, "agent.sock")

		l, err := net.Listen("unix", targetPath)
		if err != nil {
			t.Fatalf("failed to create socket: %v", err)
		}
		defer l.Close()

		if err := os.Symlink(targetPath, symlinkPath); err != nil {
			t.Fatalf("failed to create symlink: %v", err)
		}

		err = VerifySocketPath(symlinkPath)
		if err == nil {
			t.Fatal("expected error for symlink socket, got nil")
		}
	})
}
