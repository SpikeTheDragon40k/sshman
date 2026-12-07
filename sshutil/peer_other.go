//go:build !linux

package sshutil

import "net"

// peerIsDescendant cannot identify the peer process on this platform; the
// endpoint's permissions (0600 socket in a 0700 directory, or an
// owner-only named pipe), the single-login limit and the signing filter
// still apply.
func peerIsDescendant(net.Conn, int) bool { return true }
