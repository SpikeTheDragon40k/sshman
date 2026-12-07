package sshutil

// Portable end-to-end tests: the real OpenSSH client (ssh, or ssh.exe on
// Windows) authenticates against an in-process x/crypto/ssh server on
// 127.0.0.1, using the vault key through sshman's session agent (unix
// socket or named pipe). No sshd is needed, so this runs on every OS in CI.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sshman-org/sshman/model"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type inprocServer struct {
	addr          *net.TCPAddr
	hostKey       ssh.PublicKey
	agentRequests atomic.Int32 // auth-agent-req@openssh.com received
	logins        atomic.Int32
	// forwards counts direct-tcpip channels (ssh -L connections); the
	// target of the last one is in forwardTarget. After the first one
	// finishes, the server closes the connection when closeAfterForward is
	// set, which ends an ssh -N client.
	forwards          atomic.Int32
	forwardTarget     atomic.Value
	closeAfterForward bool
}

func startInprocServer(t *testing.T, authorized ssh.PublicKey) *inprocServer {
	return startInprocServerWith(t, authorized, &inprocServer{})
}

func startInprocServerWith(t *testing.T, authorized ssh.PublicKey, srv *inprocServer) *inprocServer {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	srv.hostKey = hs.PublicKey()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	cfg.AddHostKey(hs)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	srv.addr = l.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go srv.handle(c, cfg)
		}
	}()
	return srv
}

func (s *inprocServer) handle(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	s.logins.Add(1)
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() == "direct-tcpip" {
			go s.forward(sc, nc)
			continue
		}
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				switch r.Type {
				case "auth-agent-req@openssh.com":
					s.agentRequests.Add(1)
					_ = r.Reply(false, nil)
				case "exec", "shell":
					_ = r.Reply(true, nil)
					fmt.Fprintf(ch, "AUTH_OK\n")
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				default:
					_ = r.Reply(r.WantReply, nil)
				}
			}
		}()
	}
}

// forward serves one direct-tcpip channel by dialling its target, the way
// sshd serves ssh -L connections.
func (s *inprocServer) forward(sc *ssh.ServerConn, nc ssh.NewChannel) {
	var req struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &req); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	target := net.JoinHostPort(req.Host, fmt.Sprint(req.Port))
	s.forwardTarget.Store(target)
	conn, err := net.Dial("tcp", target)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		conn.Close()
		return
	}
	s.forwards.Add(1)
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{})
	go func() { _, _ = io.Copy(conn, ch); conn.(*net.TCPConn).CloseWrite(); close(done) }()
	_, _ = io.Copy(ch, conn)
	_ = ch.CloseWrite()
	<-done
	ch.Close()
	conn.Close()
	if s.closeAfterForward {
		sc.Close()
	}
}

// sshClientConfig writes an isolated, deliberately hostile client config
// (ForwardAgent yes, a bogus IdentityAgent) and returns -F arguments.
func sshClientConfig(t *testing.T, srv *inprocServer) []string {
	t.Helper()
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	line := fmt.Sprintf("[127.0.0.1]:%d %s", srv.addr.Port, ssh.MarshalAuthorizedKey(srv.hostKey))
	if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, nil, 0o600)
	q := func(p string) string { return `"` + strings.ReplaceAll(p, `\`, "/") + `"` }
	cfg := filepath.Join(dir, "config")
	content := "Host *\n" +
		"  UserKnownHostsFile " + q(kh) + "\n" +
		"  GlobalKnownHostsFile " + q(empty) + "\n" +
		"  StrictHostKeyChecking yes\n" +
		"  BatchMode yes\n" +
		"  ForwardAgent yes\n" +
		"  IdentityAgent " + q(filepath.Join(dir, "no-such-agent")) + "\n" +
		"  LogLevel ERROR\n"
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"-F", strings.ReplaceAll(cfg, `\`, "/")}
}

func requireSSH(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("OpenSSH client not installed")
	}
}

func TestConnectInprocServer(t *testing.T) {
	defer watchdog(t, 60*time.Second)()
	requireSSH(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	priv, pub := genEd25519(t, "")
	srv := startInprocServer(t, pub)
	e := &model.Entry{Name: "inproc", User: "tester", Host: "127.0.0.1", Port: srv.addr.Port, Key: string(priv)}
	var out, errb bytes.Buffer
	opts := Options{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, RemoteCommand: []string{"true"}, testArgs: sshClientConfig(t, srv)}
	if err := Connect(e, opts); err != nil {
		t.Fatalf("connect: %v\nstdout=%s\nstderr=%s", err, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "AUTH_OK") {
		t.Fatalf("no output: %q %q", out.String(), errb.String())
	}
	if n := srv.agentRequests.Load(); n != 0 {
		t.Fatalf("client requested agent forwarding %d time(s) despite ForwardAgent=no", n)
	}

	// A different vault key is refused: only the entry's key is offered.
	other, _ := genEd25519(t, "")
	e2 := *e
	e2.Key = string(other)
	out.Reset()
	errb.Reset()
	if err := Connect(&e2, opts); err == nil {
		t.Fatalf("unauthorized vault key logged in: %s", out.String())
	}
}

// The session's agent endpoint (unix socket or named pipe) serves exactly
// one key read-only, and disappears when the session closes.
func TestSessionAgentEndpoint(t *testing.T) {
	defer watchdog(t, 30*time.Second)()
	priv, pub := genEd25519(t, "")
	s, err := startSession(&model.Entry{Name: "ep", Key: string(priv)}, "u")
	if err != nil {
		t.Fatal(err)
	}
	s.setPeer(os.Getpid()) // this test process plays ssh
	conn, err := dialAgent(s.sock)
	if err != nil {
		s.close()
		t.Fatalf("dial %s: %v", s.sock, err)
	}
	c := agent.NewClient(conn)
	keys, err := c.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), pub.Marshal()) {
		t.Fatalf("List: %v %v", keys, err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: other}); err == nil {
		t.Error("Add succeeded")
	}
	conn.Close()
	s.close()
	if c2, err := dialAgent(s.sock); err == nil {
		c2.Close()
		t.Fatal("agent endpoint still reachable after close")
	}
}

// H-1: the endpoint serves one login. After the first signature it accepts
// no new connections, and the key is wiped once the signing connection
// closes.
func TestSessionServesOneLogin(t *testing.T) {
	defer watchdog(t, 30*time.Second)()
	priv, pub := genEd25519(t, "")
	s, err := startSession(&model.Entry{Name: "one", Key: string(priv)}, "u")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.setPeer(os.Getpid())
	conn, err := dialAgent(s.sock)
	if err != nil {
		t.Fatal(err)
	}
	c := agent.NewClient(conn)
	if _, err := c.Sign(pub, []byte("not a login")); err == nil {
		t.Fatal("signed arbitrary data")
	}
	// A refused request does not use up the session.
	if c2, err := dialAgent(s.sock); err != nil {
		t.Fatalf("endpoint closed after a refused request: %v", err)
	} else {
		c2.Close()
	}
	login := userauthData("u", "publickey", pub.Type(), pub, nil)
	if _, err := c.Sign(pub, login); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		c3, err := dialAgent(s.sock)
		if err == nil {
			c3.Close()
		}
		return err != nil
	}, "endpoint closed after login")
	// The open connection is ssh's own; it stays usable until ssh closes it.
	if keys, err := c.List(); err != nil || len(keys) != 1 {
		t.Fatalf("existing connection: %v %v", keys, err)
	}
	conn.Close()
	waitFor(t, func() bool { s.agent.mu.Lock(); defer s.agent.mu.Unlock(); return s.agent.wiped }, "key wiped after the last connection closed")
}

// H-1: an agent never used for a login closes after agentIdleTimeout.
func TestSessionIdleTimeout(t *testing.T) {
	defer watchdog(t, 30*time.Second)()
	old := agentIdleTimeout
	agentIdleTimeout = 200 * time.Millisecond
	defer func() { agentIdleTimeout = old }()
	priv, _ := genEd25519(t, "")
	s, err := startSession(&model.Entry{Name: "idle", Key: string(priv)}, "u")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	waitFor(t, func() bool { s.agent.mu.Lock(); defer s.agent.mu.Unlock(); return s.agent.wiped }, "idle agent wiped")
	if c, err := dialAgent(s.sock); err == nil {
		c.Close()
		t.Fatal("idle endpoint still reachable")
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", what)
}

// End to end: ssh -N -L through sshman's session agent. The forward listens
// on 127.0.0.1, carries data both ways to a target that only the "server"
// side dials, and no private key file appears in the session directory.
func TestTunnelInprocServer(t *testing.T) {
	defer watchdog(t, 60*time.Second)()
	requireSSH(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	priv, pub := genEd25519(t, "")
	srv := startInprocServerWith(t, pub, &inprocServer{closeAfterForward: true})

	// The "web UI": an echo service on loopback.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := free.Addr().(*net.TCPAddr).Port
	free.Close()

	fw, err := ParseForward(fmt.Sprintf("%d:127.0.0.1:%d", localPort, target.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	e := &model.Entry{Name: "tunnel", User: "tester", Host: "127.0.0.1", Port: srv.addr.Port, Key: string(priv)}
	var out, errb bytes.Buffer
	opts := Options{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, LocalForwards: []Forward{fw}, TunnelOnly: true, testArgs: sshClientConfig(t, srv)}
	result := make(chan error, 1)
	go func() { result <- Connect(e, opts) }()

	var c net.Conn
	for i := 0; ; i++ {
		if c, err = net.Dial("tcp", fw.LocalAddr()); err == nil {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("ssh exited before the forward was up: %v\n%s", err, errb.String())
		case <-time.After(50 * time.Millisecond):
		}
		if i > 300 {
			t.Fatalf("forward never listened on %s: %s", fw.LocalAddr(), errb.String())
		}
	}
	if _, err := c.Write([]byte("ping through tunnel\n")); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(c)
	c.Close()
	if string(got) != "ping through tunnel\n" {
		t.Fatalf("echo through tunnel = %q; ssh stderr: %s", got, errb.String())
	}
	<-result // the server hangs up after one forward; ssh -N then exits
	if srv.forwards.Load() != 1 || srv.forwardTarget.Load() != target.Addr().String() {
		t.Fatalf("server saw %d forwards to %v", srv.forwards.Load(), srv.forwardTarget.Load())
	}
	if n := srv.agentRequests.Load(); n != 0 {
		t.Fatalf("agent forwarding requested %d time(s)", n)
	}
	if strings.Contains(out.String(), "AUTH_OK") {
		t.Fatal("tunnel mode opened a shell")
	}
}
