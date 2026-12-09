package relay

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestValidateSocketDir(t *testing.T) {
	dir := t.TempDir()
	uid := os.Geteuid()
	if err := validateSocketDir(dir, uid); err != nil {
		t.Fatal(err)
	}
	if err := validateSocketDir(dir, uid+1); err == nil {
		t.Fatal("accepted a directory owned by another user")
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if err := validateSocketDir(dir, uid); err == nil {
		t.Fatal("accepted a group-writable directory")
	}
	if err := validateSocketDir(filepath.Join(dir, "missing"), uid); err == nil {
		t.Fatal("accepted a missing directory")
	}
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

func TestGroupListenSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root user")
	}
	dir, err := os.MkdirTemp("/tmp", "sar-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "agent.sock")
	group := os.Getegid()

	if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := CreateGroupListenSocket(path, group); err == nil {
		l.Close()
		t.Fatal("replaced regular file")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "preserve" {
		t.Fatalf("regular file changed: %q, %v", got, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	l, err := CreateGroupListenSocket(path, group)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0660 || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != group {
		t.Fatalf("unexpected socket mode or ownership: %v, %d:%d", info.Mode(), stat.Uid, stat.Gid)
	}
	if second, err := CreateGroupListenSocket(path, group); err == nil {
		second.Close()
		t.Fatal("replaced an active socket")
	}

	l.SetUnlinkOnClose(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := CreateGroupListenSocket(path, group)
	if err != nil {
		t.Fatalf("restart with a stale socket: %v", err)
	}
	restarted.Close()
}
