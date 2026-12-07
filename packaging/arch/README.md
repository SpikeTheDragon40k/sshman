# Arch Linux packages

| Directory | AUR package | Source |
|---|---|---|
| `sshman/` | `sshman` | a release tag of `sshman-org/sshman`, pinned by commit, built from source |
| `sshman-bin/` | `sshman-bin` | the release's prebuilt `linux_amd64` / `linux_arm64` binaries, pinned by SHA-256 |
| `sshman-git/` | `sshman-git` | the `main` branch |

All three point at the upstream repository, `sshman-org/sshman`, never at a fork.
`sshman-bin/PKGBUILD` is a template (its checksums are `SKIP`); only publish the rendered copy from a release.

`render.sh` generates the release files and `.SRCINFO` without `makepkg`, so it also runs in CI:

```bash
packaging/arch/render.sh srcinfo packaging/arch/sshman packaging/arch/sshman-git   # after editing a PKGBUILD
packaging/arch/render.sh release v1.5.0 <commit> SHA256SUMS out/                  # after a release (step 3 below)
```

CI fails if a committed `.SRCINFO` is out of date.

## Build locally

```bash
cd packaging/arch/sshman-git      # or sshman
makepkg -si                       # build, run the tests, install
namcap PKGBUILD *.pkg.tar.zst     # optional lint
```

Requires `base-devel`, `git` and `go` 1.26 or newer from the Arch repositories. The build sets `GOTOOLCHAIN=local`, so it never downloads a Go toolchain.

## Release a new version

1. In `sshman-org/sshman`, run Actions → Release with the new version. The release workflow does not build the AUR packages.
2. Review and **publish** the draft. `sshman-bin` downloads the release assets, which only works once the release is published.
3. Render the AUR packages for that version from a checkout of this repository, then push each one (one-time setup: an AUR account with your SSH key):

   ```bash
   git fetch --tags origin
   gh release download v1.5.0 --repo sshman-org/sshman --pattern SHA256SUMS --dir /tmp/sums
   packaging/arch/render.sh release v1.5.0 "$(git rev-list -n1 v1.5.0)" /tmp/sums/SHA256SUMS aur sshman-org/sshman
   for p in sshman sshman-bin; do
     git clone "ssh://aur@aur.archlinux.org/$p.git" "aur-$p"
     cp "aur/$p/PKGBUILD" "aur/$p/.SRCINFO" "aur-$p/"
     (cd "aur-$p" && makepkg -f && git add PKGBUILD .SRCINFO && git commit -m "Update to v1.5.0" && git push)
   done
   ```

   `makepkg -f` builds the package once as a final check before pushing.
4. Copy the rendered `aur/sshman/PKGBUILD` and `.SRCINFO` back into this directory, so the repository matches the AUR.

`sshman-git` only needs pushing to the AUR when its PKGBUILD changes; its version is computed at build time.
