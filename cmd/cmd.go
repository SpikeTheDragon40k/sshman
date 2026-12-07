// Package cmd maps the command-line interface onto package app.
package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/atotto/clipboard"
	"github.com/sshman-org/sshman/app"
	"github.com/sshman-org/sshman/keygen"
	"github.com/sshman-org/sshman/sshutil"
	"github.com/sshman-org/sshman/vault"
	"github.com/urfave/cli/v2"
)

// Env is the process environment injected into commands (tests replace it).
type Env struct {
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	Prompt    app.Prompter
	Getenv    func(string) string
	Configure func(*app.App) // optional hook for tests
}

// DefaultEnv uses the real terminal and process streams.
func DefaultEnv() *Env {
	return &Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Prompt: app.TTYPrompter{}, Getenv: os.Getenv}
}

const banner = `
  ______    ______   __    __  __       __   ______   __    __
 /      \  /      \ /  |  /  |/  \     /  | /      \ /  \  /  |
/$$$$$$  |/$$$$$$  |$$ |  $$ |$$  \   /$$ |/$$$$$$  |$$  \ $$ |
$$ \__$$/ $$ \__$$/ $$ |__$$ |$$$  \ /$$$ |$$ |__$$ |$$$  \$$ |
$$      \ $$      \ $$    $$ |$$$$  /$$$$ |$$    $$ |$$$$  $$ |
 $$$$$$  | $$$$$$  |$$$$$$$$ |$$ $$ $$/$$ |$$$$$$$$ |$$ $$ $$ |
/  \__$$ |/  \__$$ |$$ |  $$ |$$ |$$$/ $$ |$$ |  $$ |$$ |$$$$ |
$$    $$/ $$    $$/ $$ |  $$ |$$ | $/  $$ |$$ |  $$ |$$ | $$$ |
 $$$$$$/   $$$$$$/  $$/   $$/ $$/      $$/ $$/   $$/ $$/   $$/

 Secure SSH Key Manager
`

func vaultFlag() cli.Flag {
	return &cli.StringFlag{Name: "vault", Usage: "path to the vault file (default: $SSHMAN_VAULT, else sshman/vault.vssh in the user config directory)"}
}

// NewApp builds the CLI application.
func NewApp(env *Env, version string) *cli.App {
	return &cli.App{
		Name:  "sshman",
		Usage: "manage SSH keys and connections in an encrypted vault",
		Description: "sshman keeps SSH connection profiles and their private keys in one password-encrypted vault " +
			"(AES-256-GCM, Argon2id) and connects with OpenSSH without writing a private key to disk.\n\n" +
			"The vault is --vault PATH, else $SSHMAN_VAULT, else $XDG_CONFIG_HOME/sshman/vault.vssh " +
			"(~/.config/sshman/vault.vssh on Linux); never a file in the current directory. " +
			"An encrypted backup (vault.vssh.bak) and a lock file are kept next to it.\n\n" +
			"Exit codes: 0 ok, 1 error, 2 invalid usage, 3 wrong password or corrupted vault, 4 not found, " +
			"5 unsafe vault file or directory, 6 already exists; connect returns ssh's own exit status.",
		Version:              version,
		EnableBashCompletion: true,
		// Repeatable flags are never split on commas: a forward never
		// contains one, so a typo fails parsing instead of becoming two
		// forwards. --tag still accepts "a,b" (normalizeTags splits it).
		DisableSliceFlagSeparator: true,
		Reader:                    env.Stdin,
		Writer:                    env.Stdout,
		ErrWriter:                 env.Stderr,
		Flags:                     []cli.Flag{vaultFlag()},
		Commands:                  Commands(env),
		ExitErrHandler:            func(*cli.Context, error) {}, // main reports errors
		// Without an Action, urfave/cli treats an unknown command as a help
		// topic and exits 0; scripts need a usage error instead.
		Action: func(c *cli.Context) error {
			if c.NArg() > 0 {
				return &app.UsageError{Err: fmt.Errorf("unknown command %q; run 'sshman help'", c.Args().First())}
			}
			return cli.ShowAppHelp(c)
		},
		CommandNotFound: func(c *cli.Context, name string) {
			fmt.Fprintf(env.Stderr, "sshman: unknown command %q; run 'sshman help'\n", name)
		},
	}
}

// newApp builds an app.App for a command invocation, resolving the vault
// path from the command flag, the global flag or $SSHMAN_VAULT.
func newApp(c *cli.Context, env *Env) (*app.App, error) {
	flag := c.String("vault")
	if flag == "" {
		for _, p := range c.Lineage() {
			if p.IsSet("vault") {
				flag = p.String("vault")
				break
			}
		}
	}
	path, err := app.ResolveVaultPath(flag, env.Getenv, env.Stderr)
	if err != nil {
		return nil, err
	}
	a := &app.App{
		Stdin: env.Stdin, Stdout: env.Stdout, Stderr: env.Stderr,
		Prompt: env.Prompt, VaultPath: path,
		Clipboard: clipboard.WriteAll,
	}
	vault.Warnf = func(format string, args ...any) { fmt.Fprintf(env.Stderr, format+"\n", args...) }
	if env.Configure != nil {
		env.Configure(a)
	}
	return a, nil
}

func action(env *Env, fn func(c *cli.Context, a *app.App) error) cli.ActionFunc {
	return func(c *cli.Context) error {
		a, err := newApp(c, env)
		if err != nil {
			return err
		}
		return fn(c, a)
	}
}

func entryFlags(withPortDefault bool) []cli.Flag {
	port := &cli.IntFlag{Name: "port", Usage: "SSH port"}
	if withPortDefault {
		port.Value = 22
	}
	return []cli.Flag{
		&cli.StringFlag{Name: "name", Usage: "unique entry name", Required: true},
		&cli.StringFlag{Name: "user", Usage: "remote user name", Required: withPortDefault},
		&cli.StringFlag{Name: "host", Usage: "host name or IP address", Required: withPortDefault},
		port,
		&cli.StringSliceFlag{Name: "tag", Usage: "tag (repeatable or comma-separated)"},
		&cli.StringFlag{Name: "notes", Usage: "free-text notes (stored encrypted; do not put secrets here)"},
		&cli.BoolFlag{Name: "favorite", Usage: "mark as favorite"},
		forwardFlag("forward", "", "save a local forward applied on every connect: PORT:HOST:HOSTPORT (repeatable; loopback only)"),
		vaultFlag(),
	}
}

// forwardFlag is a repeatable forward option (see DisableSliceFlagSeparator).
func forwardFlag(name, alias, usage string) cli.Flag {
	f := &cli.StringSliceFlag{Name: name, Usage: usage, KeepSpace: true}
	if alias != "" {
		f.Aliases = []string{alias}
	}
	return f
}

func entryInput(c *cli.Context) app.EntryInput {
	return app.EntryInput{
		Name: c.String("name"), User: c.String("user"), Host: c.String("host"), Port: c.Int("port"),
		Tags: c.StringSlice("tag"), Notes: c.String("notes"), Favorite: c.Bool("favorite"),
		Forwards: c.StringSlice("forward"),
	}
}

func nameFlag() cli.Flag {
	return &cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "entry name (or give it as the first argument)"}
}

// entryName returns the entry named by --name or, failing that, by the first
// argument ("sshman connect web"), plus the remaining arguments.
func entryName(c *cli.Context) (string, []string, error) {
	name, args := c.String("name"), c.Args().Slice()
	if name == "" {
		if len(args) == 0 || args[0] == "--" {
			return "", nil, &app.UsageError{Err: fmt.Errorf("entry name required: sshman %s NAME (or --name NAME)", c.Command.Name)}
		}
		name, args = args[0], args[1:]
		// "sshman connect web -- cmd": flag parsing stopped at "web", so
		// the "--" separator is still here.
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		} else if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return "", nil, &app.UsageError{Err: fmt.Errorf("flag %s after the entry name: put flags before NAME (a remote command goes after --)", args[0])}
		}
	}
	return name, args, nil
}

// oneName is entryName for commands that take no other arguments.
func oneName(c *cli.Context) (string, error) {
	name, rest, err := entryName(c)
	if err == nil && len(rest) > 0 {
		err = &app.UsageError{Err: fmt.Errorf("unexpected arguments: %s", strings.Join(rest, " "))}
	}
	return name, err
}

// Commands returns the subcommands.
func Commands(env *Env) []*cli.Command {
	return []*cli.Command{
		{
			Name:  "init",
			Usage: "create a new, empty vault",
			Flags: []cli.Flag{vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				fmt.Fprint(env.Stderr, banner)
				return a.Init()
			}),
		},
		{
			Name:      "add",
			Usage:     "add an entry with an existing private key",
			UsageText: "sshman add --name NAME --user USER --host HOST [--port N] --key FILE|- [--pubkey LINE]",
			Flags: append(entryFlags(true),
				&cli.StringFlag{Name: "key", Usage: "private key file, or - to read it from stdin (raw key text is not accepted)", Required: true},
				&cli.StringFlag{Name: "pubkey", Usage: "public key line to verify against the private key (optional; derived if omitted)"},
			),
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.Add(entryInput(c), c.String("key"), c.String("pubkey"))
			}),
		},
		{
			Name:  "genkey",
			Usage: "generate a key pair and store it in a new entry (prints the public key)",
			Flags: append(entryFlags(true),
				&cli.StringFlag{Name: "type", Value: "ed25519", Usage: "key type: ed25519 (recommended) or rsa"},
				&cli.IntFlag{Name: "bits", Value: keygen.DefaultRSABits, Usage: "RSA key size: 3072 or 4096"},
			),
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.GenKey(entryInput(c), c.String("type"), c.Int("bits"))
			}),
		},
		{
			Name:  "list",
			Usage: "list entries",
			Flags: []cli.Flag{
				&cli.StringFlag{Name: "tag", Usage: "only entries with this tag"},
				&cli.BoolFlag{Name: "favorites", Usage: "only favorites"},
				&cli.IntFlag{Name: "key-older-than", Usage: "only entries whose key is older than `DAYS` (or of unknown age), for rotation reviews"},
				&cli.BoolFlag{Name: "json", Usage: "machine-readable JSON output"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.List(app.ListInput{Tag: c.String("tag"), Favorites: c.Bool("favorites"), JSON: c.Bool("json"), KeyOlderThan: c.Int("key-older-than")})
			}),
		},
		{
			Name:  "search",
			Usage: "search entries by name, user, host or tag",
			Flags: []cli.Flag{
				&cli.StringFlag{Name: "query", Aliases: []string{"q"}, Required: true},
				&cli.StringFlag{Name: "tag", Usage: "only entries with this tag"},
				&cli.BoolFlag{Name: "json", Usage: "machine-readable JSON output"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.List(app.ListInput{Query: c.String("query"), Tag: c.String("tag"), JSON: c.Bool("json")})
			}),
		},
		{
			Name:  "show",
			Usage: "show an entry's details and public key (never the private key)",
			Flags: []cli.Flag{nameFlag(), &cli.BoolFlag{Name: "json", Usage: "JSON output"}, vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Show(name, c.Bool("json"))
			}),
		},
		{
			Name:  "pubkey",
			Usage: "print an entry's public key in authorized_keys format",
			Flags: []cli.Flag{nameFlag(), vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.PubKey(name)
			}),
		},
		{
			Name:  "copy",
			Usage: "copy the ssh command for an entry to the clipboard",
			Flags: []cli.Flag{nameFlag(), vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Copy(name)
			}),
		},
		{
			Name:  "update",
			Usage: "change fields of an entry",
			Flags: []cli.Flag{
				nameFlag(),
				&cli.StringFlag{Name: "user"},
				&cli.StringFlag{Name: "host"},
				&cli.IntFlag{Name: "port"},
				&cli.StringFlag{Name: "key", Usage: "replace the private key: file path or - for stdin"},
				&cli.StringFlag{Name: "pubkey", Usage: "public key line (must match the private key)"},
				&cli.StringSliceFlag{Name: "tag", Usage: "replace tags (repeatable or comma-separated; empty string clears)"},
				&cli.StringFlag{Name: "notes"},
				&cli.BoolFlag{Name: "favorite", Usage: "set or clear (--favorite=false) the favorite mark"},
				forwardFlag("forward", "", "replace the saved local forwards: PORT:HOST:HOSTPORT (repeatable; loopback only)"),
				&cli.BoolFlag{Name: "clear-forwards", Usage: "remove all saved forwards"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				var in app.UpdateInput
				str := func(n string) *string {
					if !c.IsSet(n) {
						return nil
					}
					v := c.String(n)
					return &v
				}
				in.User, in.Host, in.Notes, in.KeySrc, in.PubKey = str("user"), str("host"), str("notes"), str("key"), str("pubkey")
				if c.IsSet("port") {
					v := c.Int("port")
					in.Port = &v
				}
				if c.IsSet("tag") {
					v := c.StringSlice("tag")
					in.Tags = &v
				}
				if c.IsSet("favorite") {
					v := c.Bool("favorite")
					in.Favorite = &v
				}
				if c.IsSet("forward") && c.Bool("clear-forwards") {
					return &app.UsageError{Err: errors.New("use either --forward or --clear-forwards")}
				}
				if c.IsSet("forward") {
					v := c.StringSlice("forward")
					in.Forwards = &v
				} else if c.Bool("clear-forwards") {
					in.Forwards = &[]string{}
				}
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Update(name, in)
			}),
		},
		{
			Name:  "rename",
			Usage: "rename an entry",
			Flags: []cli.Flag{nameFlag(), &cli.StringFlag{Name: "to", Usage: "new name", Required: true}, vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Rename(name, c.String("to"))
			}),
		},
		{
			Name:  "delete",
			Usage: "delete an entry",
			Flags: []cli.Flag{nameFlag(), &cli.BoolFlag{Name: "yes", Aliases: []string{"y"}, Usage: "do not ask for confirmation"}, vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Delete(name, c.Bool("yes"))
			}),
		},
		{
			Name:      "connect",
			Usage:     "open an SSH session using the entry's vault key",
			UsageText: "sshman connect --name NAME [--accept-new-host-key] [-L [BIND:]PORT:HOST:HOSTPORT]... [--tunnel] [-- REMOTE COMMAND...]",
			Description: "Local port forwards (-L, plus the entry's saved forwards) listen on 127.0.0.1 unless a\n" +
				"bind address is given; non-loopback addresses need --allow-remote-bind. A busy local port\n" +
				"is reported before connecting. --tunnel keeps only the forwards open (like ssh -N).",
			Flags: []cli.Flag{
				nameFlag(),
				&cli.BoolFlag{Name: "accept-new-host-key", Usage: "trust and record an unknown host key without asking (changed keys are still refused)"},
				forwardFlag("local-forward", "L", "forward a local port for this connection: [BIND:]PORT:HOST:HOSTPORT (repeatable)"),
				&cli.BoolFlag{Name: "no-forward", Usage: "do not apply the entry's saved forwards"},
				&cli.BoolFlag{Name: "tunnel", Aliases: []string{"N"}, Usage: "open the forwards only, without a shell (like ssh -N); Ctrl-C closes them"},
				&cli.BoolFlag{Name: "allow-remote-bind", Usage: "allow -L to listen on a non-loopback address, reachable from other machines"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, remote, err := entryName(c)
				if err != nil {
					return err
				}
				return a.Connect(name, app.ConnectInput{
					AcceptNewHostKey: c.Bool("accept-new-host-key"),
					RemoteCommand:    remote,
					Forwards:         c.StringSlice("local-forward"),
					NoSavedForwards:  c.Bool("no-forward"),
					AllowRemoteBind:  c.Bool("allow-remote-bind"),
					Tunnel:           c.Bool("tunnel"),
				})
			}),
		},
		{
			Name:  "sendkey",
			Usage: "install an entry's public key in the remote authorized_keys",
			Description: "Logs in with your normal ssh setup (ssh may ask for the account password),\n" +
				"or with another entry's vault key via --via. The key is added only if not already present.",
			Flags: []cli.Flag{
				nameFlag(),
				&cli.StringFlag{Name: "via", Usage: "log in with this entry's vault key (e.g. the key being rotated out)"},
				&cli.BoolFlag{Name: "accept-new-host-key", Usage: "trust and record an unknown host key without asking"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.SendKey(name, c.String("via"), c.Bool("accept-new-host-key"))
			}),
		},
		{
			Name:  "rotate",
			Usage: "replace an entry's key on its host and in the vault",
			Description: "Generates a new key, installs it by logging in with the current key, saves it,\n" +
				"then logs in with the new key and removes the old one from authorized_keys.\n" +
				"The old key is only removed after the new one is saved and has logged in.",
			Flags: []cli.Flag{
				nameFlag(),
				&cli.StringFlag{Name: "type", Value: "ed25519", Usage: "new key type: ed25519 (recommended) or rsa"},
				&cli.IntFlag{Name: "bits", Value: keygen.DefaultRSABits, Usage: "RSA key size: 3072 or 4096"},
				&cli.BoolFlag{Name: "accept-new-host-key", Usage: "trust and record an unknown host key without asking"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Rotate(name, c.String("type"), c.Int("bits"), c.Bool("accept-new-host-key"))
			}),
		},
		{
			Name:  "pin",
			Usage: "pin the host key of an entry's server in the vault",
			Description: "Logs in with the entry's vault key using an empty known_hosts, so ssh shows the\n" +
				"server's fingerprint to confirm. From then on connect, sendkey and rotate trust only\n" +
				"the pinned key for this entry, whatever ~/.ssh/known_hosts says. Run it again to\n" +
				"replace the pin, or with --clear to remove it.",
			Flags: []cli.Flag{
				nameFlag(),
				&cli.BoolFlag{Name: "accept-new-host-key", Usage: "pin the key ssh receives without asking (check the fingerprint printed afterwards)"},
				&cli.BoolFlag{Name: "clear", Usage: "remove the pin"},
				vaultFlag(),
			},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				name, err := oneName(c)
				if err != nil {
					return err
				}
				return a.Pin(name, c.Bool("accept-new-host-key"), c.Bool("clear"))
			}),
		},
		{
			Name:  "passwd",
			Usage: "change the vault password (re-encrypts with current parameters)",
			Flags: []cli.Flag{vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.Passwd()
			}),
		},
		{
			Name:      "completion",
			Usage:     "print a shell completion script (bash, zsh or fish)",
			UsageText: "sshman completion bash|zsh|fish   (see the README for installing the script)",
			ArgsUsage: "bash|zsh|fish",
			BashComplete: func(c *cli.Context) {
				if c.NArg() == 0 {
					fmt.Fprintln(env.Stdout, "bash\nzsh\nfish")
				}
			},
			Action: func(c *cli.Context) error {
				script, ok := completionScripts[c.Args().First()]
				if !ok || c.NArg() != 1 {
					return &app.UsageError{Err: errors.New("usage: sshman completion bash|zsh|fish")}
				}
				fmt.Fprint(env.Stdout, script)
				return nil
			},
		},
		{
			Name:      "man",
			Usage:     "print the manual page (roff), e.g. sshman man > sshman.1",
			UsageText: "sshman man | man -l -",
			Action: func(c *cli.Context) error {
				page, err := c.App.ToManWithSection(1)
				if err != nil {
					return err
				}
				fmt.Fprint(env.Stdout, page)
				return nil
			},
		},
		{
			Name:  "doctor",
			Usage: "check the vault location, permissions, format and ssh client (no password needed)",
			Flags: []cli.Flag{vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.Doctor()
			}),
		},
		{
			Name:  "restore",
			Usage: "replace a damaged vault with its automatic backup",
			Flags: []cli.Flag{&cli.BoolFlag{Name: "yes", Aliases: []string{"y"}, Usage: "do not ask for confirmation"}, vaultFlag()},
			Action: action(env, func(c *cli.Context, a *app.App) error {
				return a.Restore(c.Bool("yes"))
			}),
		},
	}
}

// Run executes the CLI and returns the process exit code. Errors go to
// stderr; stdout carries only command output.
func Run(env *Env, args []string, version string) int {
	err := NewApp(env, version).Run(args)
	switch {
	case err == nil:
		return app.ExitOK
	case errors.Is(err, app.ErrAborted):
		fmt.Fprintln(env.Stderr, "Aborted.")
		return app.ExitError
	case sshutil.ExitCode(err) >= 0:
		// ssh already reported the failure on stderr; pass its status on.
		return sshutil.ExitCode(err)
	}
	fmt.Fprintln(env.Stderr, "Error:", err)
	return app.ExitCode(err)
}

// The completion scripts complete commands and flags via urfave/cli's
// --generate-bash-completion. They never list entry names, which would
// require the vault password. After a flag they fall back to file names,
// since the next word is that flag's value (e.g. --vault PATH).
var completionScripts = map[string]string{
	"bash": bashCompletion,
	"zsh":  zshCompletion,
	"fish": fishCompletion,
}

const bashCompletion = `# bash completion for sshman
_sshman_complete() {
  local cur="${COMP_WORDS[COMP_CWORD]}" prev="${COMP_WORDS[COMP_CWORD-1]}"
  if [[ $COMP_CWORD -gt 1 && "$cur" != -* && "$prev" == -* ]]; then
    COMPREPLY=()
    return
  fi
  local args=("${COMP_WORDS[@]:1:COMP_CWORD-1}")
  [[ "$cur" == -* ]] && args+=(-)
  local words
  words=$("${COMP_WORDS[0]}" "${args[@]}" --generate-bash-completion 2>/dev/null)
  COMPREPLY=($(compgen -W "$words" -- "$cur"))
}
complete -o default -F _sshman_complete sshman
`

const zshCompletion = `#compdef sshman
# zsh completion for sshman. Install as _sshman in a directory of $fpath,
# or load it in the current shell with: source <(sshman completion zsh)
_sshman() {
  local cur=${words[CURRENT]} prev=${words[CURRENT-1]}
  if (( CURRENT > 2 )) && [[ $cur != -* && $prev == -* ]]; then
    _files
    return
  fi
  local -a args opts
  args=("${(@)words[2,CURRENT-1]}")
  [[ $cur == -* ]] && args+=(-)
  opts=("${(@f)$("${words[1]}" "${args[@]}" --generate-bash-completion 2>/dev/null)}")
  opts=(${opts:#})
  if (( ${#opts} )); then
    compadd -a opts
  else
    _files
  fi
}
if [[ $funcstack[1] == _sshman ]]; then
  _sshman "$@"
else
  compdef _sshman sshman
fi
`

const fishCompletion = `# fish completion for sshman. Install as sshman.fish in a completions
# directory, or load it in the current shell with: sshman completion fish | source
function __sshman_complete
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    set -l cmd $tokens[1]
    set -e tokens[1]
    if test (count $tokens) -gt 0; and string match -q -- '-*' $tokens[-1]; and not string match -q -- '-*' $cur
        __fish_complete_path $cur
        return
    end
    if string match -q -- '-*' $cur
        set -a tokens -
    end
    $cmd $tokens --generate-bash-completion 2>/dev/null
end
complete -c sshman -f -a '(__sshman_complete)'
`
