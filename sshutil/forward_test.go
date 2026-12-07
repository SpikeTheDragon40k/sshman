package sshutil

import (
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sshman-org/sshman/model"
)

func TestParseForward(t *testing.T) {
	cases := []struct {
		in, canon, sshArg string
		loopback          bool
	}{
		{"3000:localhost:3000", "3000:localhost:3000", "127.0.0.1:3000:localhost:3000", true},
		{"127.0.0.1:3000:localhost:3000", "3000:localhost:3000", "127.0.0.1:3000:localhost:3000", true},
		{"localhost:8080:10.0.0.5:80", "localhost:8080:10.0.0.5:80", "localhost:8080:10.0.0.5:80", true},
		{"127.0.0.2:8080:db.internal:5432", "127.0.0.2:8080:db.internal:5432", "127.0.0.2:8080:db.internal:5432", true},
		{"[::1]:8080:[::1]:80", "[::1]:8080:[::1]:80", "[::1]:8080:[::1]:80", true},
		{"8080:[fe80::1%eth0]:80", "8080:[fe80::1%eth0]:80", "127.0.0.1:8080:[fe80::1%eth0]:80", true},
		{"0.0.0.0:3000:localhost:3000", "0.0.0.0:3000:localhost:3000", "0.0.0.0:3000:localhost:3000", false},
		{"192.168.1.10:3000:localhost:3000", "192.168.1.10:3000:localhost:3000", "192.168.1.10:3000:localhost:3000", false},
		{"1:h:65535", "1:h:65535", "127.0.0.1:1:h:65535", true},
	}
	for _, c := range cases {
		f, err := ParseForward(c.in)
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if f.String() != c.canon || f.SSHArg() != c.sshArg || f.IsLoopback() != c.loopback {
			t.Errorf("%q: canon %q sshArg %q loopback %v", c.in, f.String(), f.SSHArg(), f.IsLoopback())
		}
		if g, err := ParseForward(f.String()); err != nil || g != f {
			t.Errorf("%q: canonical form does not round-trip: %v %+v", c.in, err, g)
		}
	}
}

func TestParseForwardRejects(t *testing.T) {
	for _, in := range []string{
		"", "3000", "3000:localhost", "a:b:c:d:e",
		"0:localhost:3000", "3000:localhost:0", "65536:h:1", "3000:h:99999", "-1:h:1", "03000:h:3000", "+3000:h:3000",
		":3000:localhost:3000", "*:3000:localhost:3000", // wildcard binds must be explicit
		"evil.example:3000:h:1", // bind must be an IP or localhost
		"3000:-oProxyCommand=x:22", "3000:h -oX:22", "3000:h\n:22", "3000:h\t:22",
		"3000:/tmp/sock", "/tmp/a.sock:/tmp/b.sock", "3000:h\\x:22", // unix sockets are not supported
		"[::1:3000:h:1", "3000:h]:1", "3000:h[x]:1", "3000:[]:1",
		"3000:" + strings.Repeat("a", 300) + ":1",
		strings.Repeat("1", 600),
	} {
		if f, err := ParseForward(in); err == nil {
			t.Errorf("%q accepted as %+v", in, f)
		}
	}
}

func TestBindPolicy(t *testing.T) {
	if _, err := ParseForwards([]string{"0.0.0.0:3000:localhost:3000"}, false); err == nil || !strings.Contains(err.Error(), "--allow-remote-bind") {
		t.Fatalf("wildcard bind without permission: %v", err)
	}
	if _, err := ParseForwards([]string{"[::]:3000:localhost:3000"}, false); err == nil {
		t.Fatal("IPv6 wildcard bind without permission")
	}
	if _, err := ParseForwards([]string{"0.0.0.0:3000:localhost:3000"}, true); err != nil {
		t.Fatalf("allowed remote bind: %v", err)
	}
}

func TestParseForwardsDuplicatesAndClashes(t *testing.T) {
	got, err := ParseForwards([]string{"3000:localhost:3000", "127.0.0.1:3000:localhost:3000", "3001:localhost:3001"}, false)
	if err != nil || len(got) != 2 {
		t.Fatalf("exact duplicates must collapse: %v %v", got, err)
	}
	if _, err := ParseForwards([]string{"3000:localhost:3000", "3000:localhost:4000"}, false); err == nil {
		t.Fatal("two forwards on one local port accepted")
	}
	if _, err := ParseForwards([]string{"3000:a:1", "0.0.0.0:3000:b:1"}, true); err == nil {
		t.Fatal("wildcard clash on one port accepted")
	}
	if _, err := ParseForwards([]string{"127.0.0.1:3000:a:1", "127.0.0.2:3000:b:1"}, false); err != nil {
		t.Fatalf("same port on different loopback addresses: %v", err)
	}
	var many []string
	for i := range MaxForwards + 1 {
		many = append(many, strconv.Itoa(10000+i)+":h:1")
	}
	if _, err := ParseForwards(many, false); err == nil {
		t.Fatal("forward limit not enforced")
	}
}

func TestCheckLocalPortsBusy(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	f, _ := ParseForward(strconv.Itoa(port) + ":localhost:3000")
	err = CheckLocalPorts([]Forward{f})
	if !errors.Is(err, ErrPortInUse) || !strings.Contains(err.Error(), strconv.Itoa(port)) {
		t.Fatalf("busy port: %v", err)
	}
	l.Close()
	if err := CheckLocalPorts([]Forward{f}); err != nil {
		t.Fatalf("free port: %v", err)
	}
}

func TestConnectArgsForwards(t *testing.T) {
	e := &model.Entry{Name: "htpc", User: "spike", Host: "192.168.1.152"}
	f1, _ := ParseForward("3000:localhost:3000")
	f2, _ := ParseForward("[::1]:8080:[::1]:80")
	args := connectArgs(e, "/s", "/p", &Options{LocalForwards: []Forward{f1, f2}, RemoteCommand: []string{"uptime"}})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-L 127.0.0.1:3000:localhost:3000",
		"-L [::1]:8080:[::1]:80",
		"ExitOnForwardFailure=yes",
		"GatewayPorts=no",
		"IdentityAgent=/s", "ForwardAgent=no", "IdentitiesOnly=yes",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q: %v", want, args)
		}
	}
	i := slices.Index(args, "--")
	if i < 0 || args[i+1] != "spike@192.168.1.152" || args[i+2] != "uptime" || slices.Contains(args, "-N") {
		t.Fatalf("destination/command: %v", args)
	}
	// Every -L value comes before "--" and is a single argument.
	for j, a := range args {
		if a == "-L" && (j > i || strings.ContainsAny(args[j+1], " \t\n")) {
			t.Fatalf("bad -L placement: %v", args)
		}
	}

	args = connectArgs(e, "/s", "/p", &Options{LocalForwards: []Forward{f1}, TunnelOnly: true, RemoteCommand: []string{"ignored"}})
	i = slices.Index(args, "--")
	if !slices.Contains(args[:i], "-N") || len(args) != i+2 {
		t.Fatalf("tunnel args: %v", args)
	}

	args = connectArgs(e, "/s", "/p", &Options{})
	if slices.Contains(args, "-L") || slices.Contains(args, "ExitOnForwardFailure=yes") {
		t.Fatalf("forward options without forwards: %v", args)
	}
}

func TestConnectRejectsBadTunnelBeforeLoadingKey(t *testing.T) {
	e := &model.Entry{Name: "n", User: "u", Host: "h", Key: "not a key"}
	if err := Connect(e, Options{TunnelOnly: true}); err == nil || !strings.Contains(err.Error(), "needs at least one forward") {
		t.Fatalf("tunnel without forwards: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, _ := ParseForward(strconv.Itoa(l.Addr().(*net.TCPAddr).Port) + ":h:1")
	// The busy port is reported before the (invalid) key is parsed.
	if err := Connect(e, Options{LocalForwards: []Forward{f}, SSHPath: "/nonexistent"}); !errors.Is(err, ErrPortInUse) {
		t.Fatalf("busy port: %v", err)
	}
}

// FuzzParseForward: an accepted forward round-trips through its canonical
// form, and its ssh argument is one token that cannot be read as an option.
func FuzzParseForward(f *testing.F) {
	for _, s := range []string{"3000:localhost:3000", "[::1]:1:[::1]:2", "0.0.0.0:1:h:1", "1:-x:1", "a:b:c:d"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		fw, err := ParseForward(s)
		if err != nil {
			return
		}
		g, err := ParseForward(fw.String())
		if err != nil || g != fw {
			t.Fatalf("%q: canonical %q does not round-trip: %v", s, fw.String(), err)
		}
		a := fw.SSHArg()
		if strings.HasPrefix(a, "-") || strings.ContainsAny(a, " \t\r\n\x00/\\,") {
			t.Fatalf("%q: unsafe ssh argument %q", s, a)
		}
		if fw.LocalPort < 1 || fw.LocalPort > 65535 || fw.HostPort < 1 || fw.HostPort > 65535 {
			t.Fatalf("%q: port out of range: %+v", s, fw)
		}
	})
}
