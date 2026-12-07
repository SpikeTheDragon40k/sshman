package cmd

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sshman-org/sshman/app"
)

// recordSSH installs an "ssh" that records its arguments, one per line, and
// returns a function reading them (nil when ssh did not run).
func recordSSH(t *testing.T, h *harness) func() []string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake ssh is a shell script")
	}
	log := filepath.Join(h.dir, "ssh-args")
	script := filepath.Join(h.dir, "fake-ssh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+log+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.configure = func(a *app.App) { a.SSH.SSHPath = script }
	return func() []string {
		b, err := os.ReadFile(log)
		if err != nil {
			return nil
		}
		_ = os.Remove(log)
		return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// forwardArgs returns the -L values of an ssh argument list.
func forwardArgs(args []string) []string {
	var out []string
	for i, a := range args {
		if a == "-L" && i+1 < len(args) {
			out = append(out, args[i+1])
		}
	}
	return out
}

func newForwardHarness(t *testing.T) (*harness, func() []string) {
	h := newHarness(t)
	h.init()
	h.pw(goodPW)
	if code := h.run("genkey", "--name", "htpc", "--user", "spike", "--host", "192.168.1.152"); code != 0 {
		t.Fatalf("genkey: %s", h.errb.String())
	}
	return h, recordSSH(t, h)
}

func TestConnectLocalForwardFlags(t *testing.T) {
	h, sshArgs := newForwardHarness(t)
	p1, p2 := freePort(t), freePort(t)
	f1 := strconv.Itoa(p1) + ":localhost:3000"
	f2 := "127.0.0.1:" + strconv.Itoa(p2) + ":[::1]:80"

	h.pw(goodPW)
	if code := h.run("connect", "--name", "htpc", "-L", f1, "-L", f2); code != 0 {
		t.Fatalf("connect: %d %s", code, h.errb.String())
	}
	args := sshArgs()
	want := []string{"127.0.0.1:" + f1, f2}
	if got := forwardArgs(args); !slices.Equal(got, want) {
		t.Fatalf("-L args = %v, want %v (all: %v)", got, want, args)
	}
	if !slices.Contains(args, "ExitOnForwardFailure=yes") || !slices.Contains(args, "ForwardAgent=no") || slices.Contains(args, "-N") {
		t.Fatalf("args: %v", args)
	}
	if !strings.Contains(h.errb.String(), "Forwarding 127.0.0.1:"+strconv.Itoa(p1)+" -> localhost:3000") {
		t.Fatalf("no forwarding note: %s", h.errb.String())
	}

	// Tunnel mode, short alias.
	h.pw(goodPW)
	if code := h.run("connect", "--name", "htpc", "-L", f1, "-N"); code != 0 {
		t.Fatalf("tunnel: %d %s", code, h.errb.String())
	}
	if args := sshArgs(); !slices.Contains(args, "-N") || args[len(args)-1] != "spike@192.168.1.152" {
		t.Fatalf("tunnel args: %v", args)
	}
}

func TestConnectForwardErrors(t *testing.T) {
	h, sshArgs := newForwardHarness(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyPort := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)
	p := strconv.Itoa(freePort(t))

	cases := []struct {
		name string
		args []string
		msg  string
	}{
		{"syntax", []string{"-L", "3000:localhost"}, "expected [bind_address:]port:host:hostport"},
		{"option injection", []string{"-L", p + ":-oProxyCommand=x:22"}, "must not start with '-'"},
		{"comma is not a separator", []string{"-L", p + ":a:1," + p + ":b:1"}, "invalid forward"},
		{"remote bind", []string{"-L", "0.0.0.0:" + p + ":localhost:3000"}, "--allow-remote-bind"},
		{"busy port", []string{"-L", busyPort + ":localhost:3000"}, "already in use"},
		{"clash", []string{"-L", p + ":a:1", "-L", p + ":b:2"}, "both use local port"},
		{"tunnel without forward", []string{"--tunnel"}, "--tunnel needs a forward"},
		{"tunnel with command", []string{"-L", p + ":a:1", "--tunnel", "--", "uptime"}, "runs no remote command"},
	}
	for _, c := range cases {
		h.pw(goodPW)
		code := h.run(append([]string{"connect", "--name", "htpc"}, c.args...)...)
		if code != app.ExitUsage || !strings.Contains(h.errb.String(), c.msg) {
			t.Errorf("%s: code %d, stderr %q", c.name, code, h.errb.String())
		}
		if args := sshArgs(); args != nil {
			t.Errorf("%s: ssh ran: %v", c.name, args)
		}
		h.prompt.passwords = nil
	}

	// A non-loopback bind works when explicitly allowed, with a warning.
	h.pw(goodPW)
	if code := h.run("connect", "--name", "htpc", "--allow-remote-bind", "-L", "0.0.0.0:"+p+":localhost:3000"); code != 0 {
		t.Fatalf("allowed remote bind: %d %s", code, h.errb.String())
	}
	if got := forwardArgs(sshArgs()); !slices.Equal(got, []string{"0.0.0.0:" + p + ":localhost:3000"}) || !strings.Contains(h.errb.String(), "reachable from other machines") {
		t.Fatalf("remote bind: %v %s", got, h.errb.String())
	}
}

func TestSavedForwards(t *testing.T) {
	h, sshArgs := newForwardHarness(t)
	p1, p2 := strconv.Itoa(freePort(t)), strconv.Itoa(freePort(t))

	h.pw(goodPW)
	if code := h.run("update", "--name", "htpc", "--forward", p1+":localhost:3000", "--forward", "127.0.0.1:"+p2+":localhost:8096"); code != 0 {
		t.Fatalf("update: %d %s", code, h.errb.String())
	}
	h.pw(goodPW)
	h.run("show", "--name", "htpc", "--json")
	var v app.EntryView
	if err := json.Unmarshal(h.out.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	// Stored canonically: the default bind address is omitted.
	if !slices.Equal(v.Forwards, []string{p1 + ":localhost:3000", p2 + ":localhost:8096"}) {
		t.Fatalf("saved forwards = %v", v.Forwards)
	}
	h.pw(goodPW)
	h.run("show", "--name", "htpc")
	if !strings.Contains(h.out.String(), "Forwards:     127.0.0.1:"+p1+" -> localhost:3000") {
		t.Fatalf("show: %s", h.out.String())
	}

	// connect applies saved forwards plus -L ones; --no-forward skips saved.
	p3 := strconv.Itoa(freePort(t))
	h.pw(goodPW)
	if code := h.run("connect", "--name", "htpc", "-L", p3+":localhost:9000"); code != 0 {
		t.Fatalf("connect: %s", h.errb.String())
	}
	if got := forwardArgs(sshArgs()); len(got) != 3 || got[0] != "127.0.0.1:"+p1+":localhost:3000" || got[2] != "127.0.0.1:"+p3+":localhost:9000" {
		t.Fatalf("merged forwards = %v", got)
	}
	h.pw(goodPW)
	if code := h.run("connect", "--name", "htpc", "--no-forward"); code != 0 {
		t.Fatalf("connect --no-forward: %s", h.errb.String())
	}
	if args := sshArgs(); slices.Contains(args, "-L") || slices.Contains(args, "ExitOnForwardFailure=yes") {
		t.Fatalf("--no-forward: %v", args)
	}
	// A saved forward's port given again with -L is merged, not a clash.
	h.pw(goodPW)
	if code := h.run("connect", "--name", "htpc", "-L", p1+":localhost:3000", "-N"); code != 0 {
		t.Fatalf("duplicate -L: %s", h.errb.String())
	}
	if got := forwardArgs(sshArgs()); len(got) != 2 {
		t.Fatalf("duplicate not merged: %v", got)
	}

	// copy includes the saved forwards.
	var copied string
	h.configure = func(a *app.App) { a.Clipboard = func(s string) error { copied = s; return nil } }
	h.pw(goodPW)
	h.run("copy", "--name", "htpc")
	if copied != "ssh -L 127.0.0.1:"+p1+":localhost:3000 -L 127.0.0.1:"+p2+":localhost:8096 spike@192.168.1.152" {
		t.Fatalf("copy = %q", copied)
	}

	// Saved forwards must listen on loopback, whatever the flags.
	h.pw(goodPW)
	if code := h.run("update", "--name", "htpc", "--forward", "0.0.0.0:"+p1+":localhost:3000"); code != app.ExitUsage {
		t.Fatalf("non-loopback saved forward: code %d", code)
	}
	h.prompt.passwords = nil
	if code := h.run("update", "--name", "htpc", "--forward", p1+":a:1", "--clear-forwards"); code != app.ExitUsage {
		t.Fatalf("--forward with --clear-forwards: code %d", code)
	}
	h.pw(goodPW)
	if code := h.run("update", "--name", "htpc", "--clear-forwards"); code != 0 {
		t.Fatalf("clear: %s", h.errb.String())
	}
	h.pw(goodPW)
	h.run("show", "--name", "htpc", "--json")
	if strings.Contains(h.out.String(), "forwards") {
		t.Fatalf("forwards not cleared: %s", h.out.String())
	}
}

func TestGenKeyAndAddWithForward(t *testing.T) {
	h := newHarness(t)
	h.init()
	h.pw(goodPW)
	if code := h.run("genkey", "--name", "web", "--user", "u", "--host", "h", "--forward", "3000:localhost:3000"); code != 0 {
		t.Fatalf("genkey --forward: %s", h.errb.String())
	}
	h.pw(goodPW)
	h.run("show", "--name", "web", "--json")
	if !strings.Contains(h.out.String(), `"3000:localhost:3000"`) {
		t.Fatalf("genkey forward not saved: %s", h.out.String())
	}
	keyFile, _ := writeKey(t, h.dir, "k", "")
	if code := h.run("add", "--name", "db", "--user", "u", "--host", "h", "--key", keyFile, "--forward", "192.168.1.5:5432:localhost:5432"); code != app.ExitUsage {
		t.Fatalf("add with non-loopback forward: code %d", code)
	}
}

// Repeatable flags are no longer split by urfave/cli; --tag "a,b" must still
// yield two tags.
func TestTagsCommaStillSplits(t *testing.T) {
	h := newHarness(t)
	h.init()
	h.pw(goodPW)
	if code := h.run("genkey", "--name", "t", "--user", "u", "--host", "h", "--tag", "web,prod", "--tag", "db"); code != 0 {
		t.Fatalf("genkey: %s", h.errb.String())
	}
	h.pw(goodPW)
	h.run("show", "--name", "t", "--json")
	var v app.EntryView
	if err := json.Unmarshal(h.out.Bytes(), &v); err != nil || !slices.Equal(v.Tags, []string{"web", "prod", "db"}) {
		t.Fatalf("tags = %v %v", v.Tags, err)
	}
	h.pw(goodPW)
	if code := h.run("update", "--name", "t", "--tag", ""); code != 0 {
		t.Fatalf("clear tags: %s", h.errb.String())
	}
	h.pw(goodPW)
	h.run("show", "--name", "t", "--json")
	if strings.Contains(h.out.String(), `"tags"`) {
		t.Fatalf("tags not cleared: %s", h.out.String())
	}
}
