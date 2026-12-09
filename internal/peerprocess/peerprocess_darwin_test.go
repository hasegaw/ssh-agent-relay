package peerprocess

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestInspectUnixPeer(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sar-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	listener, err := net.Listen("unix", filepath.Join(dir, "peer.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	snapshot, lookupErr := Inspect(server)
	if snapshot.PID != os.Getpid() || len(snapshot.Ancestry) == 0 {
		t.Fatalf("missing process for peer PID %d: %+v, %v", os.Getpid(), snapshot, lookupErr)
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.UID == nil || *snapshot.UID != uint32(os.Geteuid()) || snapshot.User != account.Username {
		t.Fatalf("unexpected socket credentials: %+v, %v", snapshot, lookupErr)
	}
	peer := snapshot.Ancestry[0]
	if peer.PID != os.Getpid() || peer.PPID != os.Getppid() || peer.UID != uint32(os.Geteuid()) || peer.Name == "" {
		t.Fatalf("unexpected peer process: %+v", peer)
	}
	for i := 1; i < len(snapshot.Ancestry); i++ {
		if snapshot.Ancestry[i-1].PPID != snapshot.Ancestry[i].PID {
			t.Fatalf("ancestry missing parent before %+v", snapshot.Ancestry[i])
		}
	}
	if lookupErr == nil && snapshot.Ancestry[len(snapshot.Ancestry)-1].PID != 1 {
		t.Fatalf("ancestry did not reach PID 1: %+v", snapshot.Ancestry)
	}
}
