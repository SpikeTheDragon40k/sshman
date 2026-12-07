<img src="https://raw.githubusercontent.com/sshman-org/sshman/refs/heads/main/Sshmanlogo.png" alt="sshmanlogo" width="200"/>
<br>

# sshman
[![Go Reference](https://pkg.go.dev/badge/github.com/sshman-org/sshman.svg)](https://pkg.go.dev/github.com/sshman-org/sshman) [![Website](https://img.shields.io/badge/website-sshman--org.github.io-blue)](https://sshman-org.github.io/sshman/)

`sshman` is a small command-line SSH key and connection manager. It keeps your SSH connection profiles **and their private keys** in a single password-encrypted vault file, and connects with OpenSSH without ever writing a private key to disk.

🌐 **Website:** <https://sshman-org.github.io/sshman/>

* Vault encrypted with **AES-256-GCM**, key derived with **Argon2id** (t=3, 64 MiB, p=4), with an authenticated, versioned header
* `connect` loads the key into a **private, read-only, per-session agent** that only your `ssh` child process uses; **agent forwarding is always disabled** for it
* Safe vault writes: locked, atomic, fsynced, with an automatic encrypted backup and `restore`
* Generate ed25519 (default) or RSA 3072/4096 keys, or import existing keys (passphrase-protected keys are supported)
* Install a public key on a server (`sendkey`), including password-only servers, and rotate keys in one step (`rotate`)
* Tags, favorites, notes, search, JSON output, explicit exit codes, shell completion
* No daemon, no network service, no telemetry, no cloud sync

---

## Installation

### Arch Linux

Three packages are maintained in [`packaging/arch/`](packaging/arch/). Each installs the binary, bash/zsh/fish completion, the man page and the docs:

| Package | Builds |
|---|---|
| `sshman` | the latest release, from source (PIE, Arch's hardening flags; runs the tests) |
| `sshman-bin` | the latest release's prebuilt, checksummed binary |
| `sshman-git` | the latest commit of `main` |

Once they are on the AUR, install with an AUR helper (`yay -S sshman`) or by hand:

```bash
git clone https://aur.archlinux.org/sshman.git && cd sshman && makepkg -si
```

Until then, build from this repository:

```bash
git clone https://github.com/sshman-org/sshman.git
cd sshman/packaging/arch/sshman      # or sshman-git
makepkg -si
```

`pacman -R sshman` removes it. Maintainers: see [packaging/arch/README.md](packaging/arch/README.md).

### Prebuilt binaries

Every [release](https://github.com/sshman-org/sshman/releases) has static binaries for Linux, macOS, Windows and FreeBSD, a `SHA256SUMS` file and a GitHub build-provenance attestation:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify sshman_v*_linux_amd64 --repo sshman-org/sshman
install -Dm755 sshman_v*_linux_amd64 ~/.local/bin/sshman
```

### From source

Requires **Go 1.26+** (the pinned toolchain is fetched automatically) and the OpenSSH client (`ssh`) in `PATH` for `connect` and `sendkey`.

```bash
go install github.com/sshman-org/sshman@latest
# or
git clone https://github.com/sshman-org/sshman.git && cd sshman
go build -trimpath -o sshman .
```

### Shell completion and man page

Packages install these. Otherwise:

```bash
sshman completion bash > ~/.local/share/bash-completion/completions/sshman
sshman completion zsh  > "${fpath[1]}/_sshman"        # any directory in $fpath
sshman completion fish > ~/.config/fish/completions/sshman.fish
sshman man > ~/.local/share/man/man1/sshman.1
```

Completion covers commands and flags; it never lists entry names, since that would need the vault password.

### Releases

Releases are made on demand from **this repository (`sshman-org/sshman`)**, never from a fork: Actions → Release → Run workflow, enter a new version (e.g. `v1.2.3`). The workflow tests and builds the selected branch, creates the tag and opens a draft release with binaries, `SHA256SUMS`, provenance attestations and the AUR files for that version. A maintainer reviews and publishes the draft.

### Platform support

| | Linux | macOS | Windows |
|---|---|---|---|
| Vault management, `genkey`, `sendkey` | ✅ tested | ✅ tested in CI | ✅ tested in CI |
| `connect` / `sendkey --via` (vault key via agent) | ✅ tested against sshd and in CI | ✅ tested in CI (in-process SSH server) | ✅ tested in CI with the built-in `ssh.exe` (named-pipe agent) |
| Vault permission checks | ✅ mode / owner / symlink | ✅ mode / owner / symlink | ✅ owner and ACL (new files get an owner-only ACL) |

---

## Quick start

```bash
sshman init                                   # create the vault (password ≥ 12 characters)
sshman genkey --name web --user deploy --host web.example.com
sshman sendkey --name web                     # ssh asks for the account password once
sshman connect --name web                     # log in with the vault key
```

Use an existing key instead of generating one:

```bash
sshman add --name db --user admin --host 10.0.0.5 --port 2222 --key ~/.ssh/id_ed25519
cat id_ed25519 | sshman add --name db2 --user admin --host 10.0.0.6 --key -   # from stdin
```

`--key` takes a **file path or `-`** (stdin). Raw key text on the command line is refused, because it would leak through `ps` and shell history. Passphrase-protected keys are decrypted on import (you are prompted) and then protected by the vault. Once the entry works, you can delete the original key file.

---

## Commands

| Command | Purpose |
|---|---|
| `init` | Create an empty vault |
| `add` | Add an entry with an existing private key (`--key FILE\|-`, optional `--pubkey` to verify) |
| `genkey` | Generate a key pair into a new entry; prints the public key (`--type ed25519\|rsa`, `--bits 3072\|4096`) |
| `list` | List entries (`--tag`, `--favorites`, `--key-older-than DAYS`, `--json`) |
| `search -q TEXT` | Search name, user, host and tags (`--json`) |
| `show --name N` | Details, fingerprint and public key; never the private key (`--json`) |
| `pubkey --name N` | Print the public key in `authorized_keys` format |
| `copy --name N` | Copy `ssh [-L …] user@host [-p port]` to the clipboard |
| `update --name N` | Change `--user --host --port --key --pubkey --tag --notes --favorite --forward`, or `--clear-forwards` |
| `rename --name N --to M` | Rename an entry |
| `delete --name N` | Delete an entry (asks; `--yes` to skip) |
| `connect --name N [-L SPEC]… [--tunnel] [-- CMD…]` | SSH session (or remote command, or tunnel only) with the vault key |
| `sendkey --name N [--via M]` | Append the public key to the remote `authorized_keys`, unless already present |
| `rotate --name N [--type T] [--bits B]` | Replace the entry's key on its host and in the vault, then remove the old key from `authorized_keys` |
| `pin --name N [--clear]` | Pin the server's host key in the vault; ssh then trusts only that key for the entry |
| `passwd` | Change the vault password; re-encrypts with current parameters |
| `restore` | Replace a damaged vault with its automatic backup |
| `doctor` | Check vault location, permissions, format and ssh, without the password |
| `completion bash\|zsh\|fish` | Print a shell completion script |
| `man` | Print the manual page (roff) |

Every command accepts `--vault PATH`; `sshman --vault PATH <command>` also works.

Commands that act on one existing entry also take the name as an argument: `sshman connect web` is `sshman connect --name web`. Flags go before the name, and a remote command goes after `--`: `sshman connect --accept-new-host-key web -- uptime`.

### Tunnels (port forwarding)

Reach a web UI that a headless server only serves on its own `127.0.0.1`, the equivalent of `ssh -L 3000:localhost:3000 spike@192.168.1.152`:

```bash
sshman connect --name htpc -L 3000:localhost:3000     # shell + tunnel; open http://127.0.0.1:3000
sshman connect --name htpc -L 3000:localhost:3000 -L 8096:localhost:8096 --tunnel   # tunnels only, Ctrl-C closes
```

`-L` takes ssh's syntax, `[BIND:]PORT:HOST:HOSTPORT`; `HOST` is resolved on the server, so `localhost` means the server itself. IPv6 addresses go in brackets: `-L 8080:[::1]:80`.

Save forwards you always want, and they apply on every `connect`:

```bash
sshman update --name htpc --forward 3000:localhost:3000 --forward 8096:localhost:8096
sshman connect --name htpc --tunnel          # saved forwards only, no shell
sshman connect --name htpc --no-forward      # a plain session, without the saved forwards
sshman update --name htpc --clear-forwards
```

`--forward` replaces the saved list; `add` and `genkey` accept it too.

**Safety.** Tunnels use the same session agent as any `connect`: the key is never written to disk.

* **Loopback only by default.** Forwards listen on `127.0.0.1`. The address is passed to ssh explicitly, together with `GatewayPorts=no`, so a `GatewayPorts yes` in `~/.ssh/config` can't expose the port to your network.
* **Other addresses are opt-in.** Listening on another address (e.g. `0.0.0.0`, reachable from your LAN) needs `--allow-remote-bind` on that `connect`, and prints a warning. Saved forwards are always loopback-only.
* **Busy ports are caught first.** A busy local port is reported before sshman connects (exit code 2). ssh also runs with `ExitOnForwardFailure=yes`, so it never opens a session without a forward you asked for.
* **Not supported:** remote (`-R`) and dynamic (`-D`) forwards, and unix socket forwards.

Keep in mind that a tunnel, like `ssh -L`:

* **Opens the service to every local process.** Any program or local user on your machine can connect to `127.0.0.1:PORT` while the tunnel is open, and reaches the remote service as if it ran on the server. A web page in your browser can also send requests to it, so keep the remote web UI's own login enabled.
* **Does not keep your key usable.** The session agent serves the login and then closes, so a long-running tunnel does not leave the key usable by other programs (see [Security model](#security-model)).

### Host keys

`connect` and `sendkey` follow **your** OpenSSH host-key policy: by default OpenSSH asks you to confirm an unknown host's fingerprint. Pass `--accept-new-host-key` to record an unknown key without asking. A changed key is always refused.

To make the vault the source of truth for a server's identity, pin its host key:

```bash
sshman pin web            # connects with an empty known_hosts: check the fingerprint ssh shows, then accept
sshman show web           # Host key:     pinned ssh-ed25519 SHA256:…
```

From then on `connect`, `sendkey` and `rotate` for that entry trust **only** the pinned key: `~/.ssh/known_hosts` and the system file are ignored, and a different key is refused even with `--accept-new-host-key`. The pin travels with the encrypted vault. Run `pin` again to replace it (after a legitimate server key change), or `pin --clear` to go back to known_hosts. Changing the entry's host or port with `update` removes the pin.

### Key rotation

```bash
sshman list --key-older-than 365                       # find old keys
sshman rotate --name web                               # new key in, old key out
```

`rotate` asks for the vault password once, then:

1. generates a new key and installs it on the host, logging in with the current key;
2. saves the new key in the vault (the previous vault stays in the backup);
3. logs in with the new key, which proves it works, and removes the old key from `authorized_keys`.

The old key is only removed once the new one is saved and has logged in, so a failure at any step leaves you a working way in. If the last step fails, `rotate` prints the old key line to remove by hand. Other lines in `authorized_keys` are left untouched.

To rotate by hand instead (for example to keep both keys for a while), use `genkey` for a new entry, then `sendkey --via` with the old one.

### Scripting

* Prompts and messages go to the terminal or stderr; **stdout carries only data**.
* Passwords are read only from the terminal, never from arguments, environment variables or pipes.
* `--json` gives machine-readable output with no private key material.
* Exit codes: `0` ok, `1` error, `2` invalid usage or input (including an unknown command), `3` wrong password or corrupted vault, `4` not found, `5` unsafe vault file or directory, `6` already exists. `connect` returns ssh's own exit status.

---

## Vault file

**Location.** The vault lives at `--vault`, else `$SSHMAN_VAULT`, else the per-user config directory. It never depends on the directory you run sshman from:

* Linux: `$XDG_CONFIG_HOME/sshman/vault.vssh`, i.e. `~/.config/sshman/vault.vssh` by default
* macOS: `~/Library/Application Support/sshman/vault.vssh`
* Windows: `%AppData%\sshman\vault.vssh`

To keep the vault somewhere else permanently, set the variable in your shell profile, e.g. `export SSHMAN_VAULT="$HOME/secure/sshman.vssh"` in `~/.bashrc`.

**Files kept next to the vault:** `vault.vssh.lock` (an advisory lock) and `vault.vssh.bak` (the previous version, encrypted).

**File safety.** sshman refuses to use a vault that:

* is a symlink,
* is owned by another user,
* is readable or writable by others (fix with `chmod 600`; on Windows, an ACL granting access to another account), or
* sits in a world-writable directory without the sticky bit.

A group-writable directory gets a warning.

**Format (v2):**

```
"SSHMAN" | version | kdf | argon2 time | memory KiB | threads | salt length | salt | nonce(12) | AES-256-GCM(JSON)
```

The whole header is authenticated as GCM additional data. Vaults written by older versions (`salt(16) | nonce(12) | ciphertext`) are read and upgraded to v2 on the next change; the old file is kept as `.bak`.

> **Never lose your vault password.** There is no recovery without it.

---

## Security model

**sshman protects** the private keys and host list **at rest**. A stolen vault file costs an attacker one Argon2id evaluation (64 MiB) per password guess, so a long passphrase matters. The vault's integrity is protected (tampering is detected) and it is protected from unsafe filesystem locations.

**While `connect` runs:**

* the decrypted key lives only in sshman's memory and in a read-only agent reachable through a 0600 socket in a 0700 temporary directory;
* only the public key is written to that directory, and the directory is removed when ssh exits;
* the agent answers only "list" and "sign": keys can't be added, removed or locked through it;
* it signs **only SSH login requests** for the entry's user and key, so it can't be used to sign git commits, `ssh-keygen -Y` signatures or other data;
* it serves **one login**. After the first signature it stops accepting connections and removes its socket; once ssh's connection closes, the key is wiped from memory. An agent never used for a login closes after 5 minutes;
* **on Linux** it only serves the `ssh` process sshman started (or that process's children), checked with the socket's peer credentials. Another program running as you can't use it, even during the moment before login;
* only the selected entry stays in memory during a session; the other decrypted entries are released straight after the vault is read;
* agent forwarding is off even if `~/.ssh/config` says `ForwardAgent yes`;
* port forwards listen on loopback unless you pass `--allow-remote-bind`, whatever `~/.ssh/config` says (see [Tunnels](#tunnels-port-forwarding));
* your own `SSH_AUTH_SOCK` agent is left untouched.

**sshman does not protect against** malware running as your user or as root: it could keylog the vault password, replace the `sshman` or `ssh` binaries, or read memory. On Linux, sshman marks itself non-dumpable (blocking same-user ptrace) and disables core dumps on all Unix systems, but Go cannot guarantee that every copy of a secret is erased from memory: wiping is best effort, and decrypted keys can reach swap or a hibernation image unless those are encrypted. The process check on the agent is Linux-only; on macOS and Windows the endpoint's owner-only permissions, the one-login limit and the signing filter apply. Backups or sync tools may keep older copies of the vault, possibly encrypted under an old password.

See [SECURITY.md](SECURITY.md) and the remediation reports in [`docs/remediation/`](docs/remediation/).

---

## Upgrading from earlier versions

* **Vault location:** the default moved from `./vault.vssh` to the config directory. A `./vault.vssh` in the current directory is no longer used: sshman prints the `mv` command that moves it to the new location. Alternatively, select it with `--vault` or `$SSHMAN_VAULT`.
* **Passwords:** new and changed passwords need at least 12 characters, and whitespace is kept as typed. Existing vaults keep opening, including ones created with leading or trailing spaces (old versions trimmed them). Run `sshman passwd` to set a stronger password and upgrade the vault format.
* **`--key`** no longer accepts raw key text; use a file or `-`.
* **`connect`** no longer auto-accepts unknown host keys (use `--accept-new-host-key`) and no longer forwards the agent.
* **RSA:** `genkey --type rsa` creates 3072 (default) or 4096-bit keys. Existing 2048-bit keys can still be imported.
* **Saved forwards** (`update --forward`) are a new, optional field in the vault; vaults without it load unchanged. An **older** sshman can still open a vault that has saved forwards, but it drops them the next time it saves the vault. Upgrade every machine that shares the vault before saving forwards.
* **Behaviour:** `delete` asks for confirmation; `list` is sorted; messages go to stderr; duplicate names are rejected.
* **Generated keys** are now in OpenSSH format; existing entries are unaffected.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `unsafe vault location: … permissions 0644` | `chmod 600 <vault>` |
| `… is a symlink` | Pass the real path with `--vault` |
| `incorrect password or corrupted vault` | Check the password; if the file is damaged, run `sshman restore` |
| `Host key verification failed` | Unknown host: connect once interactively and confirm the fingerprint, or use `--accept-new-host-key`. Changed host key: investigate before touching `known_hosts` |
| `a terminal is required to enter the password` | Run from an interactive terminal; sshman never reads passwords from pipes |
| Windows: `… grants access to BUILTIN\Users` (or another account) | Run the `icacls` command shown in the error, or move the vault into your user profile |
| `sshman agent: refusing to sign …` or `Permission denied (publickey)` after a long pause | The session agent serves one login and closes after 5 minutes unused (for example if a host key prompt was left waiting). Run `connect` again. On Linux it only answers the `ssh` that sshman started, so an `ssh` wrapper must run ssh as its child, or `exec` it |
| Anything else | `sshman doctor` |

---

## Dependencies

* [urfave/cli/v2](https://github.com/urfave/cli): CLI framework
* [atotto/clipboard](https://github.com/atotto/clipboard): clipboard support
* [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto): Argon2id, SSH key handling and agent protocol
* [golang.org/x/term](https://pkg.go.dev/golang.org/x/term), [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys): terminal input, file locking, process hardening
* System: the OpenSSH `ssh` client

## Development

```bash
go test ./...                                   # unit and CLI tests
go test -race ./...
go test -tags integration ./sshutil/            # needs sshd and ssh; starts a throwaway localhost server
go vet ./... && staticcheck ./... && govulncheck ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Roadmap

Implemented: tags and favorites, rotation helpers, JSON output, `passwd`, `restore`, `doctor`, shell completion, local port forwarding (tunnels).
Next: import hosts from `~/.ssh/config`, per-entry host-key pinning, encrypted export.
Evaluated and deferred: TUI, GUI, FIDO2 keys, OS keychain. See [docs/remediation/phase-4-development.md](docs/remediation/phase-4-development.md).

## Contribution

Check [CONTRIBUTING.md](CONTRIBUTING.md).
