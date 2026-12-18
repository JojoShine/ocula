package main

import (
	"net"
	"testing"
)

func TestVerifyCaller(t *testing.T) {
	p := t.TempDir() + "/test.sock"
	a := &net.UnixAddr{Name: p, Net: "unix"}
	listener, err := net.ListenUnix("unix", a)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	c, err := net.DialUnix("unix", nil, a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if !allowed(peer, "/proc/self/exe") || allowed(peer, "/bin/sh") {
		t.Fatal("executable check failed")
	}
}
