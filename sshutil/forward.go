package sshutil

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// DefaultBindAddress is the local address a forward listens on when none is
// given. It is always passed to ssh explicitly, so a GatewayPorts setting in
// ssh_config cannot widen it to all interfaces.
const DefaultBindAddress = "127.0.0.1"

// MaxForwards bounds the number of forwards per connection or entry.
const MaxForwards = 32

// Forward is one local port forward, as in ssh -L
// [bind_address:]port:host:hostport. Only TCP forwards are supported.
type Forward struct {
	// BindAddress is the local listening address; empty means
	// DefaultBindAddress.
	BindAddress string
	LocalPort   int
	// Host and HostPort are resolved and dialled by the remote server.
	Host     string
	HostPort int
}

// ParseForward parses ssh's -L syntax, [bind_address:]port:host:hostport.
// IPv6 addresses go in brackets, e.g. [::1]:8080:[::1]:80. It checks the
// syntax only; see CheckBind for the bind address policy.
func ParseForward(s string) (Forward, error) {
	parts, err := splitForward(s)
	if err != nil {
		return Forward{}, fmt.Errorf("invalid forward %q: %v", s, err)
	}
	var f Forward
	switch len(parts) {
	case 3:
	case 4:
		f.BindAddress, parts = parts[0], parts[1:]
		if f.BindAddress == "" || f.BindAddress == "*" {
			return Forward{}, fmt.Errorf("invalid forward %q: give an explicit bind address (e.g. 127.0.0.1), not an empty one or '*'", s)
		}
		if err := validateBindAddress(f.BindAddress); err != nil {
			return Forward{}, fmt.Errorf("invalid forward %q: %v", s, err)
		}
	default:
		return Forward{}, fmt.Errorf("invalid forward %q: expected [bind_address:]port:host:hostport", s)
	}
	if f.LocalPort, err = parseForwardPort(parts[0]); err != nil {
		return Forward{}, fmt.Errorf("invalid forward %q: local port: %v", s, err)
	}
	f.Host = parts[1]
	if err := ValidateHost(f.Host); err != nil {
		return Forward{}, fmt.Errorf("invalid forward %q: remote host: %v", s, err)
	}
	if f.HostPort, err = parseForwardPort(parts[2]); err != nil {
		return Forward{}, fmt.Errorf("invalid forward %q: remote port: %v", s, err)
	}
	if f.BindAddress == DefaultBindAddress {
		f.BindAddress = ""
	}
	return f, nil
}

// splitForward splits on ':' outside brackets and strips the brackets of
// bracketed fields.
func splitForward(s string) ([]string, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	if len(s) > 512 {
		return nil, errors.New("too long")
	}
	var parts []string
	var cur strings.Builder
	inBracket := false
	for _, r := range s {
		switch {
		case r == '[' && !inBracket && cur.Len() == 0:
			inBracket = true
		case r == ']' && inBracket:
			inBracket = false
		case r == ':' && !inBracket:
			parts = append(parts, cur.String())
			cur.Reset()
		case r == '[' || r == ']':
			return nil, errors.New("misplaced bracket")
		case r <= ' ' || r == 0x7f || r == '/' || r == '\\':
			return nil, fmt.Errorf("character %q not allowed", r)
		default:
			cur.WriteRune(r)
		}
	}
	if inBracket {
		return nil, errors.New("unclosed bracket")
	}
	return append(parts, cur.String()), nil
}

func parseForwardPort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != s {
		return 0, fmt.Errorf("%q is not a port number from 1 to 65535", s)
	}
	return n, nil
}

func validateBindAddress(a string) error {
	if a == "localhost" || net.ParseIP(a) != nil {
		return nil
	}
	return fmt.Errorf("bind address %q must be an IP address or localhost", a)
}

// Bind returns the local listening address.
func (f Forward) Bind() string {
	if f.BindAddress == "" {
		return DefaultBindAddress
	}
	return f.BindAddress
}

// IsLoopback reports whether the forward listens only on this machine.
func (f Forward) IsLoopback() bool {
	b := f.Bind()
	if b == "localhost" {
		return true
	}
	ip := net.ParseIP(b)
	return ip != nil && ip.IsLoopback()
}

// CheckBind enforces the bind policy: loopback only, unless allowRemote.
func (f Forward) CheckBind(allowRemote bool) error {
	if f.IsLoopback() || allowRemote {
		return nil
	}
	return fmt.Errorf("forward %s listens on %s, which other machines can reach; use a loopback address such as 127.0.0.1, or pass --allow-remote-bind", f, f.Bind())
}

// String is the canonical form, as stored in the vault: the bind address is
// omitted when it is the default.
func (f Forward) String() string {
	s := fmt.Sprintf("%d:%s:%d", f.LocalPort, bracket(f.Host), f.HostPort)
	if f.BindAddress != "" {
		s = bracket(f.BindAddress) + ":" + s
	}
	return s
}

// SSHArg is the value passed to ssh -L, always with an explicit bind address.
func (f Forward) SSHArg() string {
	return fmt.Sprintf("%s:%d:%s:%d", bracket(f.Bind()), f.LocalPort, bracket(f.Host), f.HostPort)
}

// LocalAddr is the address users connect to, e.g. 127.0.0.1:3000.
func (f Forward) LocalAddr() string {
	return net.JoinHostPort(f.Bind(), strconv.Itoa(f.LocalPort))
}

func bracket(h string) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

// ParseForwards parses and checks a list of forwards: syntax, bind policy,
// count, and that no two forwards claim the same local address. Exact
// duplicates are dropped.
func ParseForwards(specs []string, allowRemote bool) ([]Forward, error) {
	var out []Forward
	for _, s := range specs {
		f, err := ParseForward(s)
		if err != nil {
			return nil, err
		}
		if err := f.CheckBind(allowRemote); err != nil {
			return nil, err
		}
		dup := false
		for _, o := range out {
			if o == f {
				dup = true
				break
			}
			if o.LocalPort == f.LocalPort && (o.Bind() == f.Bind() || isWildcard(o.Bind()) || isWildcard(f.Bind())) {
				return nil, fmt.Errorf("forwards %s and %s both use local port %d", o, f, f.LocalPort)
			}
		}
		if !dup {
			out = append(out, f)
		}
	}
	if len(out) > MaxForwards {
		return nil, fmt.Errorf("too many forwards (%d); the limit is %d", len(out), MaxForwards)
	}
	return out, nil
}

func isWildcard(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsUnspecified()
}

// ErrPortInUse reports a local forward port that is already taken.
var ErrPortInUse = errors.New("already in use")

// CheckLocalPorts tries to listen on each forward's local address and
// releases it at once, so that a busy port gives a clear error before ssh
// starts. ssh runs with ExitOnForwardFailure=yes as well, which covers a
// port taken in between.
func CheckLocalPorts(fwds []Forward) error {
	for _, f := range fwds {
		l, err := net.Listen("tcp", f.LocalAddr())
		if err != nil {
			if isAddrInUse(err) {
				return fmt.Errorf("local port %d on %s is %w (another tunnel, or a local service?); choose another local port, e.g. -L %d:%s:%d",
					f.LocalPort, f.Bind(), ErrPortInUse, f.LocalPort+1, bracket(f.Host), f.HostPort)
			}
			return fmt.Errorf("cannot listen on %s for forward %s: %v", f.LocalAddr(), f, err)
		}
		_ = l.Close()
	}
	return nil
}
