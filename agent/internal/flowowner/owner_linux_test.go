package flowowner

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestOnlyRequestedSocket(t *testing.T) {
	sock, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	f, err := sock.File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/test.sock"
	server, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := server.Accept()
		if err == nil {
			err = Serve(conn)
			conn.Close()
		}
		done <- err
	}()
	got, err := request(path, []uint64{0, st.Ino}, time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !valid(got[st.Ino]) {
		t.Fatal("missing owner or extra records")
	}
	if len(scan([]uint64{st.Ino}, time.Now().Add(-time.Minute))) > 0 {
		t.Fatal("expired")
	}
	if valid("a b") || valid("../path") || valid("") {
		t.Fatal("not a short name")
	}
}
func TestRejectInvalidInput(t *testing.T) {
	for _, x := range []string{`["/proc/self/environ"]`, `[-1]`, `[{}]`} {
		client, srv := net.Pipe()
		go func() { fmt.Fprintln(client, x); client.Close() }()
		if Serve(srv) == nil {
			t.Fatal("invalid request accepted")
		}
		srv.Close()
	}
	if got := Lookup(make([]uint64, maxSockets+1), time.Now().Add(time.Second)); got != nil {
		t.Fatal("too many sockets")
	}
	if _, err := request(t.TempDir()+"/missing", []uint64{1}, time.Now().Add(time.Second)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected error", err)
	}
}
