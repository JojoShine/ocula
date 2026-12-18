// Optional socket-activated resolver. Runs separately from the packet collector.
package main

import (
	"net"
	"os"
	"strconv"
	"syscall"

	"ocula/agent/internal/flowowner"
)

func allowed(conn *net.UnixConn, program string) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *syscall.Ucred
	if err = raw.Control(func(fd uintptr) {
		peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || peer == nil || peer.Pid <= 0 || peer.Uid != uint32(os.Getuid()) {
		return false
	}
	want, err := os.Stat(program)
	if err != nil || !want.Mode().IsRegular() || want.Mode().Perm()&0022 != 0 {
		return false
	}
	actual, err := os.Stat("/proc/" + strconv.Itoa(int(peer.Pid)) + "/exe")
	return err == nil && os.SameFile(want, actual)
}

func main() {
	if os.Getuid() == 0 || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" || len(os.Args) != 2 {
		os.Exit(2)
	}
	fd := os.NewFile(3, "listener")
	if fd == nil {
		os.Exit(2)
	}
	listener, err := net.FileListener(fd)
	fd.Close()
	if err != nil {
		os.Exit(2)
	}
	socket, ok := listener.(*net.UnixListener)
	if !ok || socket.Addr().String() != flowowner.Socket {
		os.Exit(2)
	}
	for {
		conn, err := socket.AcceptUnix()
		if err != nil {
			os.Exit(1)
		}
		if allowed(conn, os.Args[1]) {
			// A peer may hit its deadline and disconnect before the reply.
			_ = flowowner.Serve(conn)
		}
		conn.Close()
	}
}
