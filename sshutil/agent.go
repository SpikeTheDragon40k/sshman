package sshutil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// errAgentReadOnly is returned for every agent operation except List and
// Sign.
var errAgentReadOnly = errors.New("sshman agent: operation not permitted")

// errNotUserauth is returned when asked to sign anything but an SSH public
// key login request for the expected user with this key (H-2).
var errNotUserauth = errors.New("sshman agent: refusing to sign data that is not an SSH login request for this entry")

// errAgentSpent is returned once the key has been used for a login and
// wiped (H-1).
var errAgentSpent = errors.New("sshman agent: key already used for this session's login")

// readOnlyAgent exposes exactly one key for listing and signing (S-07). It
// refuses to add, remove, lock or unlock keys and supports no extensions, so
// a client of the socket cannot load other keys into it or tamper with the
// session's key.
//
// It also limits what it signs and for how long:
//   - only SSH_MSG_USERAUTH_REQUEST "publickey" data for user and this key
//     (H-2), so it cannot be used to sign git commits, SSHSIG files or any
//     other protocol's data;
//   - after the first such signature, onSigned is called (the session then
//     stops accepting agent connections, H-1), and wipe() zeroes the key
//     once the last connection is closed.
type readOnlyAgent struct {
	mu       sync.Mutex
	raw      any // the parsed private key, for wiping
	signer   ssh.Signer
	pub      ssh.PublicKey
	comment  string
	user     string
	signed   bool
	wiped    bool
	onSigned func()
}

var _ agent.ExtendedAgent = (*readOnlyAgent)(nil)

// newReadOnlyAgent returns an agent holding only rawKey that signs logins
// as user.
func newReadOnlyAgent(rawKey any, comment, user string) (*readOnlyAgent, error) {
	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return nil, err
	}
	return &readOnlyAgent{raw: rawKey, signer: signer, pub: signer.PublicKey(), comment: comment, user: user}, nil
}

func (a *readOnlyAgent) List() ([]*agent.Key, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wiped {
		return nil, nil
	}
	return []*agent.Key{{Format: a.pub.Type(), Blob: a.pub.Marshal(), Comment: a.comment}}, nil
}

func (a *readOnlyAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *readOnlyAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wiped {
		return nil, errAgentSpent
	}
	if !bytes.Equal(key.Marshal(), a.pub.Marshal()) {
		return nil, errors.New("sshman agent: unknown key")
	}
	if !isUserauthRequest(data, a.user, a.pub) {
		return nil, errNotUserauth
	}
	var sig *ssh.Signature
	var err error
	switch {
	case flags&agent.SignatureFlagRsaSha512 != 0:
		sig, err = signWithAlgorithm(a.signer, data, ssh.KeyAlgoRSASHA512)
	case flags&agent.SignatureFlagRsaSha256 != 0:
		sig, err = signWithAlgorithm(a.signer, data, ssh.KeyAlgoRSASHA256)
	default:
		sig, err = a.signer.Sign(rand.Reader, data)
	}
	if err == nil && !a.signed {
		a.signed = true
		if a.onSigned != nil {
			go a.onSigned()
		}
	}
	return sig, err
}

func signWithAlgorithm(s ssh.Signer, data []byte, alg string) (*ssh.Signature, error) {
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("sshman agent: key does not support " + alg)
	}
	return as.SignWithAlgorithm(rand.Reader, data, alg)
}

// wipe zeroes the private key and makes the agent refuse further use. It is
// best effort. Ed25519 keys are fully zeroed. For RSA, the exported fields
// are zeroed, but crypto/rsa keeps its own internal copy; ECDSA keys live
// only in such an internal copy since Go 1.26. In every case the agent
// drops its references, so the garbage collector can reclaim them.
func (a *readOnlyAgent) wipe() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wiped {
		return
	}
	a.wiped = true
	wipeKey(a.raw)
	a.raw, a.signer = nil, nil
}

func wipeKey(k any) {
	zeroInt := func(n *big.Int) {
		if n != nil {
			clear(n.Bits())
			n.SetInt64(0)
		}
	}
	switch k := k.(type) {
	case *ed25519.PrivateKey:
		clear(*k)
	case ed25519.PrivateKey:
		clear(k)
	case *rsa.PrivateKey:
		zeroInt(k.D)
		for _, p := range k.Primes {
			zeroInt(p)
		}
		zeroInt(k.Precomputed.Dp)
		zeroInt(k.Precomputed.Dq)
		zeroInt(k.Precomputed.Qinv)
	}
}

// isUserauthRequest reports whether data is exactly what an SSH client
// signs for public key authentication (RFC 4252 section 7, plus OpenSSH's
// publickey-hostbound-v00@openssh.com) as user with key pub:
//
//	string    session identifier
//	byte      SSH_MSG_USERAUTH_REQUEST (50)
//	string    user name
//	string    service name ("ssh-connection")
//	string    "publickey" | "publickey-hostbound-v00@openssh.com"
//	boolean   TRUE
//	string    public key algorithm name
//	string    public key blob
//	[string   server host key]   (hostbound only)
func isUserauthRequest(data []byte, user string, pub ssh.PublicKey) bool {
	r := wireReader{b: data}
	sid, ok := r.str()
	if !ok || len(sid) < 16 || len(sid) > 64 { // a hash: SHA-1 to SHA-512
		return false
	}
	if b, ok := r.byte(); !ok || b != 50 {
		return false
	}
	if u, ok := r.str(); !ok || string(u) != user {
		return false
	}
	if s, ok := r.str(); !ok || string(s) != "ssh-connection" {
		return false
	}
	method, ok := r.str()
	hostbound := string(method) == "publickey-hostbound-v00@openssh.com"
	if !ok || string(method) != "publickey" && !hostbound {
		return false
	}
	if b, ok := r.byte(); !ok || b != 1 {
		return false
	}
	alg, ok := r.str()
	if !ok || !algorithmMatchesKey(string(alg), pub.Type()) {
		return false
	}
	if blob, ok := r.str(); !ok || !bytes.Equal(blob, pub.Marshal()) {
		return false
	}
	if hostbound {
		hk, ok := r.str()
		if !ok {
			return false
		}
		if _, err := ssh.ParsePublicKey(hk); err != nil {
			return false
		}
	}
	return len(r.b) == 0
}

func algorithmMatchesKey(alg, keyType string) bool {
	if alg == keyType {
		return true
	}
	return keyType == ssh.KeyAlgoRSA && (alg == ssh.KeyAlgoRSASHA256 || alg == ssh.KeyAlgoRSASHA512)
}

type wireReader struct{ b []byte }

func (r *wireReader) byte() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c, true
}

func (r *wireReader) str() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := uint32(r.b[0])<<24 | uint32(r.b[1])<<16 | uint32(r.b[2])<<8 | uint32(r.b[3])
	if uint64(n) > uint64(len(r.b)-4) {
		return nil, false
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s, true
}

func (a *readOnlyAgent) Add(agent.AddedKey) error   { return errAgentReadOnly }
func (a *readOnlyAgent) Remove(ssh.PublicKey) error { return errAgentReadOnly }
func (a *readOnlyAgent) RemoveAll() error           { return errAgentReadOnly }
func (a *readOnlyAgent) Lock([]byte) error          { return errAgentReadOnly }
func (a *readOnlyAgent) Unlock([]byte) error        { return errAgentReadOnly }

// Signers is not reachable through the agent protocol; it is refused so the
// wrapper never hands out key material in-process either.
func (a *readOnlyAgent) Signers() ([]ssh.Signer, error) { return nil, errAgentReadOnly }

func (a *readOnlyAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
