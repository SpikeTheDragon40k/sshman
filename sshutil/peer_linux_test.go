//go:build linux

package sshutil

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/sshman-org/sshman/model"
	"golang.org/x/crypto/ssh/agent"
)

// H-3: on Linux the agent only serves the ssh process (and its children).
// Another process of the same user, which can open the 0600 socket, gets
// nothing.
func TestAgentRefusesOtherProcesses(t *testing.T) {
	defer watchdog(t, 30*time.Second)()
	old := peerWait
	peerWait = 300 * time.Millisecond
	defer func() { peerWait = old }()
	priv, _ := genEd25519(t, "")
	s, err := startSession(&model.Entry{Name: "peer", Key: string(priv)}, "u")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()

	listFails := func() bool {
		conn, err := dialAgent(s.sock)
		if err != nil {
			return true
		}
		defer conn.Close()
		keys, err := agent.NewClient(conn).List()
		return err != nil || len(keys) == 0
	}
	// Before ssh's PID is known: refused after peerWait.
	if !listFails() {
		t.Fatal("served a client before the ssh PID was known")
	}
	// The PID is some other process (a sleeping child of this test, not an
	// ancestor of it): this process is refused.
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Skip("cannot start a helper process:", err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	s.setPeer(other.Process.Pid)
	if !listFails() {
		t.Fatal("served a process that is not ssh or its descendant")
	}
}

// The ancestry walk accepts the process itself and its descendants only.
func TestParentPID(t *testing.T) {
	if p := parentPID(os.Getpid()); p != os.Getppid() {
		t.Fatalf("parentPID = %d, want %d", p, os.Getppid())
	}
	if parentPID(-5) != -1 {
		t.Fatal("bad pid accepted")
	}
}
