package sshutil

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sshman-org/sshman/model"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func genEd25519(t *testing.T, passphrase string) (pemData []byte, pub ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blk *pem.Block
	if passphrase == "" {
		blk, err = ssh.MarshalPrivateKey(priv, "test")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	return pem.EncodeToMemory(blk), signer.PublicKey()
}

func TestValidateUserAndHostRejectOptionInjection(t *testing.T) {
	for _, u := range []string{"-Fevil", "-Jattacker", "-v", "-oProxyCommand=x", ".hidden", "a b", "a@b", ""} {
		if ValidateUser(u) == nil {
			t.Errorf("user %q accepted", u)
		}
	}
	for _, u := range []string{"root", "ubuntu", "deploy-bot", "svc_1", "a.b"} {
		if err := ValidateUser(u); err != nil {
			t.Errorf("user %q rejected: %v", u, err)
		}
	}
	for _, h := range []string{"-oProxyCommand=x", "-Fevil", "host name", "a..b", "-host", "ex ample.com", "bad/host", "[1.2.3.4]", "[::1", "fe80::1%bad zone", strings.Repeat("a", 64) + ".com", ""} {
		if ValidateHost(h) == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	for _, h := range []string{"example.com", "example.com.", "10.0.0.1", "::1", "[::1]", "fe80::1%eth0", "[2001:db8::1]", "my_alias", "db-01.internal"} {
		if err := ValidateHost(h); err != nil {
			t.Errorf("host %q rejected: %v", h, err)
		}
	}
	for _, p := range []int{-1, 65536, 1 << 20} {
		if ValidatePort(p) == nil {
			t.Errorf("port %d accepted", p)
		}
	}
	for _, n := range []string{"", "-x", " lead", "trail ", "a\x00b", "a\nb", strings.Repeat("n", 129)} {
		if ValidateName(n) == nil {
			t.Errorf("name %q accepted", n)
		}
	}
}

func TestConnectArgs(t *testing.T) {
	e := &model.Entry{Name: "n", User: "alice", Host: "example.com", Port: 2222}
	args := connectArgs(e, "/tmp/s/agent.sock", "/tmp/s/id.pub", &Options{RemoteCommand: []string{"uptime"}})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"IdentityAgent=/tmp/s/agent.sock",
		"IdentityFile=/tmp/s/id.pub",
		"IdentitiesOnly=yes",
		"ForwardAgent=no",
		"-p 2222",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q: %v", want, args)
		}
	}
	if strings.Contains(joined, "StrictHostKeyChecking") {
		t.Error("StrictHostKeyChecking must not be overridden by default (S-05)")
	}
	i := slices.Index(args, "--")
	if i < 0 || args[i+1] != "alice@example.com" || args[i+2] != "uptime" {
		t.Fatalf("'--' must directly precede the destination: %v", args)
	}
	args = connectArgs(e, "/s", "/p", &Options{AcceptNewHostKey: true})
	if !slices.Contains(args, "StrictHostKeyChecking=accept-new") {
		t.Error("AcceptNewHostKey not honoured")
	}
	e.Port = 22
	if slices.Contains(connectArgs(e, "/s", "/p", &Options{}), "-p") {
		t.Error("port 22 should be left to ssh_config")
	}
}

func TestParsePrivateKey(t *testing.T) {
	plain, pub := genEd25519(t, "")
	km, err := ParsePrivateKey(plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if km.Fingerprint != ssh.FingerprintSHA256(pub) || km.Decrypted {
		t.Fatalf("unexpected key material %+v", km)
	}

	// S-14: passphrase-protected keys are decrypted and stored decrypted.
	prot, ppub := genEd25519(t, "correct horse")
	if _, err := ParsePrivateKey(prot, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("want ErrPassphraseRequired, got %v", err)
	}
	if _, err := ParsePrivateKey(prot, func() ([]byte, error) { return []byte("wrong"), nil }); err == nil || !strings.Contains(err.Error(), "incorrect passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	km, err = ParsePrivateKey(prot, func() ([]byte, error) { return []byte("correct horse"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if !km.Decrypted || km.Fingerprint != ssh.FingerprintSHA256(ppub) {
		t.Fatalf("decrypt: %+v", km)
	}
	if _, _, err := ParseStoredKey(km.PrivatePEM); err != nil {
		t.Fatalf("stored decrypted key not usable: %v", err)
	}

	// Q-06 / P7: paths, garbage and trailing data are rejected.
	for _, bad := range [][]byte{
		[]byte("~/.ssh/id_ed25519_typo"),
		[]byte("-----BEGIN NOTHING-----\nAAAA\n-----END NOTHING-----\n"),
		append(append([]byte{}, plain...), []byte("extra trailing data")...),
		append(append([]byte{}, plain...), plain...),
		make([]byte, MaxKeyFileSize+1),
	} {
		if _, err := ParsePrivateKey(bad, nil); err == nil {
			t.Errorf("accepted bad key input %.40q", bad)
		}
	}
}

func TestParsePrivateKeyRejectsWeakRSA(t *testing.T) {
	if testing.Short() {
		t.Skip("RSA generation")
	}
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := ssh.MarshalPrivateKey(k, "")
	if _, err := ParsePrivateKey(pem.EncodeToMemory(blk), nil); err == nil || !strings.Contains(err.Error(), "too weak") {
		t.Fatalf("1024-bit RSA: %v", err)
	}
}

func TestCanonicalAuthorizedKey(t *testing.T) {
	_, pub := genEd25519(t, "")
	base := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	got, _, err := CanonicalAuthorizedKey(base + " user@host")
	if err != nil || got != base+" user@host" {
		t.Fatalf("got %q %v", got, err)
	}
	got, _, _ = CanonicalAuthorizedKey(base + " evil\"$(rm -rf ~)`x`'")
	if strings.ContainsAny(got, "\"$`'()") {
		t.Fatalf("comment not sanitised: %q", got)
	}
	for _, bad := range []string{
		base + "\n" + base,                 // second line (S-13)
		base + " c\nssh-ed25519 AAAA evil", // trailing line
		`command="/bin/sh" ` + base,        // options
		`from="10.0.0.0/8",no-pty ` + base, // options
		"not a key",
		"",
	} {
		if _, _, err := CanonicalAuthorizedKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEntryPublicKeyMismatch(t *testing.T) {
	privA, _ := genEd25519(t, "")
	_, pubB := genEd25519(t, "")
	lineB := string(ssh.MarshalAuthorizedKey(pubB))
	if _, err := EntryPublicKey(string(privA), lineB); err == nil {
		t.Fatal("mismatched stored public key accepted")
	}
	if got, err := EntryPublicKey(string(privA), ""); err != nil || !strings.HasPrefix(got, "ssh-ed25519 ") {
		t.Fatalf("derive: %q %v", got, err)
	}
	if got, err := EntryPublicKey("", lineB); err != nil || !strings.HasPrefix(got, "ssh-ed25519 ") {
		t.Fatalf("pub only: %q %v", got, err)
	}
}

// userauthData builds what an SSH client signs for public key login.
func userauthData(user, method, alg string, pub ssh.PublicKey, hostKey []byte) []byte {
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	str := func(b []byte) []byte { return append(ssh.Marshal(struct{ N uint32 }{uint32(len(b))}), b...) }
	var d []byte
	d = append(d, str(sid)...)
	d = append(d, 50)
	d = append(d, str([]byte(user))...)
	d = append(d, str([]byte("ssh-connection"))...)
	d = append(d, str([]byte(method))...)
	d = append(d, 1)
	d = append(d, str([]byte(alg))...)
	d = append(d, str(pub.Marshal())...)
	if hostKey != nil {
		d = append(d, str(hostKey)...)
	}
	return d
}

// S-07: a client of the session socket can list and sign with the one key,
// and nothing else.
func TestReadOnlyAgent(t *testing.T) {
	plain, pub := genEd25519(t, "")
	raw, _, err := ParseStoredKey(string(plain))
	if err != nil {
		t.Fatal(err)
	}
	ag, err := newReadOnlyAgent(raw, "c", "alice")
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	go func() { _ = agent.ServeAgent(ag, c2) }()
	defer c1.Close()
	client := agent.NewClient(c1)

	keys, err := client.List()
	if err != nil || len(keys) != 1 || string(keys[0].Marshal()) != string(pub.Marshal()) {
		t.Fatalf("List: %v %v", keys, err)
	}
	login := userauthData("alice", "publickey", pub.Type(), pub, nil)
	sig, err := client.Sign(pub, login)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(login, sig); err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(agent.AddedKey{PrivateKey: other}); err == nil {
		t.Error("Add succeeded")
	}
	if err := client.Remove(pub); err == nil {
		t.Error("Remove succeeded")
	}
	if err := client.RemoveAll(); err == nil {
		t.Error("RemoveAll succeeded")
	}
	if err := client.Lock([]byte("x")); err == nil {
		t.Error("Lock succeeded")
	}
	if _, err := client.Extension("session-bind@openssh.com", nil); err == nil {
		t.Error("Extension succeeded")
	}
	if keys, _ := client.List(); len(keys) != 1 {
		t.Fatal("key set changed")
	}
}

// H-2: the agent signs SSH public key logins for its user and key only.
func TestAgentSignsOnlyLogins(t *testing.T) {
	plain, pub := genEd25519(t, "")
	raw, _, _ := ParseStoredKey(string(plain))
	ag, err := newReadOnlyAgent(raw, "c", "alice")
	if err != nil {
		t.Fatal(err)
	}
	_, otherPub := genEd25519(t, "")
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewPublicKey(hk.Public())
	valid := userauthData("alice", "publickey", pub.Type(), pub, nil)

	refused := map[string][]byte{
		"arbitrary data":    []byte("data"),
		"empty":             nil,
		"SSHSIG (git sign)": append([]byte("SSHSIG"), valid...),
		"other user":        userauthData("root", "publickey", pub.Type(), pub, nil),
		"other key blob":    userauthData("alice", "publickey", otherPub.Type(), otherPub, nil),
		"other method":      userauthData("alice", "hostbased", pub.Type(), pub, nil),
		"wrong algorithm":   userauthData("alice", "publickey", "ssh-rsa", pub, nil),
		"trailing bytes":    append(slices.Clone(valid), 0),
		"truncated":         valid[:len(valid)-1],
		"hostbound no key":  userauthData("alice", "publickey-hostbound-v00@openssh.com", pub.Type(), pub, nil),
		"hostbound bad key": userauthData("alice", "publickey-hostbound-v00@openssh.com", pub.Type(), pub, []byte("junk")),
	}
	for name, data := range refused {
		if _, err := ag.Sign(pub, data); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, err := ag.Sign(otherPub, valid); err == nil {
		t.Error("signed with a key it does not hold")
	}
	hb := userauthData("alice", "publickey-hostbound-v00@openssh.com", pub.Type(), pub, hostKey.Marshal())
	for _, data := range [][]byte{valid, hb} {
		sig, err := ag.Sign(pub, data)
		if err != nil || pub.Verify(data, sig) != nil {
			t.Fatalf("valid login refused: %v", err)
		}
	}
}

// H-2 with RSA: rsa-sha2-* algorithm names are accepted for an ssh-rsa key
// and the requested hash is used.
func TestAgentRSASignatureFlags(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	ag, err := newReadOnlyAgent(k, "c", "bob")
	if err != nil {
		t.Fatal(err)
	}
	pub := ag.pub
	for _, c := range []struct {
		alg   string
		flags agent.SignatureFlags
	}{{ssh.KeyAlgoRSASHA512, agent.SignatureFlagRsaSha512}, {ssh.KeyAlgoRSASHA256, agent.SignatureFlagRsaSha256}} {
		data := userauthData("bob", "publickey", c.alg, pub, nil)
		sig, err := ag.SignWithFlags(pub, data, c.flags)
		if err != nil || sig.Format != c.alg || pub.Verify(data, sig) != nil {
			t.Fatalf("%s: %v %v", c.alg, err, sig)
		}
	}
	ag.wipe()
	if k.D.Sign() != 0 || k.Primes[0].Sign() != 0 {
		t.Fatal("RSA key not wiped")
	}
}

// H-1: wipe zeroes the key and the agent refuses to sign afterwards.
func TestAgentWipe(t *testing.T) {
	plain, pub := genEd25519(t, "")
	raw, _, _ := ParseStoredKey(string(plain))
	ag, err := newReadOnlyAgent(raw, "c", "alice")
	if err != nil {
		t.Fatal(err)
	}
	ag.wipe()
	var priv []byte
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		priv = *k
	case ed25519.PrivateKey:
		priv = k
	}
	if len(priv) == 0 || slices.ContainsFunc(priv, func(b byte) bool { return b != 0 }) {
		t.Fatalf("key not zeroed (%T)", raw)
	}
	if _, err := ag.Sign(pub, userauthData("alice", "publickey", pub.Type(), pub, nil)); err == nil {
		t.Fatal("signed after wipe")
	}
	if keys, _ := ag.List(); len(keys) != 0 {
		t.Fatal("listed a key after wipe")
	}
}

// S-13: run the remote install script with a local POSIX sh against a fake
// HOME. It must append exactly one line, be idempotent, and repair a missing
// trailing newline.
func TestInstallKeyScriptLocally(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX sh")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	_, pub := genEd25519(t, "")
	line, _, err := CanonicalAuthorizedKey(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " sshman-test")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	ak := filepath.Join(home, ".ssh", "authorized_keys")
	run := func() {
		// Execute exactly what the remote login shell would: `sh -c '<script>'`.
		cmd := exec.Command(shPath, "-c", remoteInstallCommand(line))
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("script failed: %v\n%s", err, out)
		}
	}
	run()
	run()
	b, _ := os.ReadFile(ak)
	if strings.Count(string(b), "ssh-ed25519 ") != 1 {
		t.Fatalf("expected one key line, got:\n%s", b)
	}
	// Existing file without trailing newline must not be corrupted.
	if err := os.WriteFile(ak, []byte("ssh-rsa AAAAexisting other"), 0o600); err != nil {
		t.Fatal(err)
	}
	run()
	b, _ = os.ReadFile(ak)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "ssh-rsa AAAAexisting other" || lines[1] != line {
		t.Fatalf("authorized_keys corrupted:\n%q", b)
	}
	fi, _ := os.Stat(ak)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

// Rotation: the old key's lines go, every other line stays, and nothing is
// touched unless the key used to log in is present.
func TestRemoveKeyScriptLocally(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX sh")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	canon := func() string {
		_, pub := genEd25519(t, "")
		line, _, err := CanonicalAuthorizedKey(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " c")
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	oldL, newL, other := canon(), canon(), canon()
	home := t.TempDir()
	ak := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(ak), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		cmd := exec.Command(shPath, "-c", "sh -c '"+removeKeyScript(oldL, newL)+"'")
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		return cmd.Run()
	}
	// New key missing: refuse and leave the file alone.
	before := oldL + "\n" + other + "\n"
	if err := os.WriteFile(ak, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Fatal("removed the old key although the new one is not installed")
	}
	if b, _ := os.ReadFile(ak); string(b) != before {
		t.Fatalf("file changed:\n%s", b)
	}
	// Normal case: old key (with options and another comment) removed.
	opts := "from=\"10.0.0.1\" " + typeAndBlob(oldL) + " laptop"
	if err := os.WriteFile(ak, []byte(oldL+"\n"+other+"\n"+opts+"\n"+newL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 { // second run: old key already gone, still succeeds
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(ak); string(b) != other+"\n"+newL+"\n" {
		t.Fatalf("unexpected result:\n%s", b)
	}
	if fi, _ := os.Stat(ak); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if m, _ := filepath.Glob(ak + ".sshman.*"); len(m) != 0 {
		t.Fatalf("temp file left: %v", m)
	}
}

// F-09: pinned keys are written to a private file that ssh must use for both
// known_hosts files, with strict checking placed before any accept-new
// (ssh keeps the first value of an option).
func TestSSHArgsPinnedHostKeys(t *testing.T) {
	e := &model.Entry{Name: "n", User: "bob", Host: "h.example"}
	args, done, err := sshArgs(e, &Options{}, []string{"-o", "StrictHostKeyChecking=accept-new", "--", "bob@h.example"})
	if err != nil {
		t.Fatal(err)
	}
	done()
	if slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "KnownHostsFile") }) {
		t.Fatalf("no pins, but known_hosts options set: %v", args)
	}

	_, pub := genEd25519(t, "")
	e.HostKeys = []string{"h.example " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}
	args, done, err = sshArgs(e, &Options{}, []string{"-o", "StrictHostKeyChecking=accept-new", "--", "bob@h.example"})
	if err != nil {
		t.Fatal(err)
	}
	var file string
	for _, a := range args {
		if f, ok := strings.CutPrefix(a, "UserKnownHostsFile="); ok {
			file = f
		}
	}
	if file == "" || !slices.Contains(args, "GlobalKnownHostsFile="+file) {
		t.Fatalf("pin file not used for both known_hosts options: %v", args)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != e.HostKeys[0]+"\n" {
		t.Fatalf("pin file %q: %v", b, err)
	}
	if strict, accept := slices.Index(args, "StrictHostKeyChecking=yes"), slices.Index(args, "StrictHostKeyChecking=accept-new"); strict < 0 || strict > accept {
		t.Fatalf("StrictHostKeyChecking=yes must come first: %v", args)
	}
	done()
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("pin file not cleaned up: %v", err)
	}

	e.HostKeys = []string{"h.example not-a-key"}
	if _, _, err := sshArgs(e, &Options{}, nil); err == nil {
		t.Fatal("invalid pinned line accepted")
	}
}

func TestSendKeyArgs(t *testing.T) {
	e := &model.Entry{Name: "n", User: "bob", Host: "h.example", Port: 2200}
	args := sendKeyArgs(e, "ssh-ed25519 AAAA c", &Options{})
	if slices.Contains(args, "PasswordAuthentication=no") {
		t.Error("sendkey must allow password bootstrap (Q-04)")
	}
	if !slices.Contains(args, "ForwardAgent=no") {
		t.Error("ForwardAgent=no missing")
	}
	i := slices.Index(args, "--")
	if i < 0 || args[i+1] != "bob@h.example" || len(args) != i+3 {
		t.Fatalf("bad arg layout: %v", args)
	}
}

func TestValidateMalformedHostsAndUsers(t *testing.T) {
	for _, h := range []string{
		"exаmple.com",            // Cyrillic 'а' homoglyph
		"еxample.com",            // Cyrillic 'е'
		"example.com\u200b",      // zero-width space
		strings.Repeat("a", 300), // over length
		strings.Repeat("a.", 128) + "com",
		"host\x00evil",
		"host\nProxyCommand=x",
		"[fe80::1%eth0;rm]",
		"%eth0",
		"..",
		".",
	} {
		if ValidateHost(h) == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	for _, u := range []string{"rооt" /* Cyrillic o */, "user\x00", strings.Repeat("u", 65), "u\tv"} {
		if ValidateUser(u) == nil {
			t.Errorf("user %q accepted", u)
		}
	}
	for _, p := range []int{-1, 65536, -65535} {
		if ValidatePort(p) == nil {
			t.Errorf("port %d accepted", p)
		}
	}
	if ValidatePort(0) != nil || ValidatePort(65535) != nil {
		t.Error("boundary ports rejected")
	}
}
