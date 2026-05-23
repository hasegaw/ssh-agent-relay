package relay

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateSocketDir(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}

	t.Run("valid directory owned by root", func(t *testing.T) {
		dir := t.TempDir()
		socketPath := filepath.Join(dir, "test.sock")
		if err := validateSocketDir(socketPath, 1000); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("directory owned by expected client", func(t *testing.T) {
		dir := t.TempDir()
		socketPath := filepath.Join(dir, "test.sock")
		uid := os.Getuid()
		if err := os.Chown(dir, uid, 0); err != nil {
			t.Fatalf("chown: %v", err)
		}
		if err := validateSocketDir(socketPath, uid); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("world-writable directory fails", func(t *testing.T) {
		dir := t.TempDir()
		socketPath := filepath.Join(dir, "test.sock")
		if err := os.Chmod(dir, 0777); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if err := validateSocketDir(socketPath, 1000); err == nil {
			t.Fatal("expected error for world-writable directory")
		}
	})

	t.Run("non-directory fails", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		os.WriteFile(file, []byte("test"), 0644)
		socketPath := file + "/sock"
		if err := validateSocketDir(socketPath, 1000); err == nil {
			t.Fatal("expected error for non-directory")
		}
	})
}

func TestVerifySocket(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}

	t.Run("valid socket owned by root", func(t *testing.T) {
		dir := t.TempDir()
		socketPath := filepath.Join(dir, "test.sock")
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer l.Close()

		if err := verifySocket(socketPath, 0); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("wrong owner fails", func(t *testing.T) {
		dir := t.TempDir()
		socketPath := filepath.Join(dir, "test.sock")
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer l.Close()

		if err := verifySocket(socketPath, 99999); err == nil {
			t.Fatal("expected error for wrong owner")
		}
	})

	t.Run("symlink fails", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "real.sock")
		socketPath := filepath.Join(dir, "link.sock")

		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: targetPath, Net: "unix"})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer l.Close()

		if err := os.Symlink(targetPath, socketPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		if err := verifySocket(socketPath, 0); err == nil {
			t.Fatal("expected error for symlink")
		}
	})

	t.Run("non-socket fails", func(t *testing.T) {
		dir := t.TempDir()
		filePath := filepath.Join(dir, "file.txt")
		os.WriteFile(filePath, []byte("test"), 0644)

		if err := verifySocket(filePath, 0); err == nil {
			t.Fatal("expected error for non-socket")
		}
	})
}
