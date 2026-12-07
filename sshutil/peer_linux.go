//go:build linux

package sshutil

import (
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// peerIsDescendant reports whether the process at the other end of conn is
// root or one of its descendants, and runs as this user (H-3). Other
// processes of the same user, which could otherwise use the socket while it
// exists, are refused.
func peerIsDescendant(conn net.Conn, root int) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok || root <= 0 {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil || cred == nil {
		return false
	}
	if int(cred.Uid) != os.Getuid() {
		return false
	}
	pid := int(cred.Pid)
	for range 64 {
		if pid == root {
			return true
		}
		if pid <= 1 {
			return false
		}
		if pid = parentPID(pid); pid < 0 {
			return false
		}
	}
	return false
}

// parentPID reads the parent of pid from /proc/<pid>/stat, or -1.
func parentPID(pid int) int {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return -1
	}
	// "pid (comm) state ppid ...": comm may contain spaces and ')'.
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return -1
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return -1
	}
	p, err := strconv.Atoi(f[1])
	if err != nil {
		return -1
	}
	return p
}
