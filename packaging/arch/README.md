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
packaging/arch/render.sh release v1.5.0 <commit> SHA256SUMS out/                  # what the release workflow runs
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

1. In `sshman-org/sshman`, run Actions → Release with the new version. The draft release gets `aur_<version>.tar.gz`, with `sshman/` and `sshman-bin/` rendered for that version (commit pin and binary checksums filled in).
2. Review and **publish** the draft. `sshman-bin` downloads the release assets, which only works once the release is published.
3. Push each package to the AUR (one-time setup: an AUR account with your SSH key):

   ```bash
   gh release download v1.5.0 --repo sshman-org/sshman --pattern 'aur_*.tar.gz'
   tar xzf aur_v1.5.0.tar.gz
   for p in sshman sshman-bin; do
     git clone "ssh://aur@aur.archlinux.org/$p.git" "aur-$p"
     cp "$p/PKGBUILD" "$p/.SRCINFO" "aur-$p/"
     (cd "aur-$p" && makepkg -f && git add PKGBUILD .SRCINFO && git commit -m "Update to v1.5.0" && git push)
   done
   ```

   `makepkg -f` builds the package once as a final check before pushing.
4. Copy the rendered `sshman/PKGBUILD` and `.SRCINFO` back into this directory, so the repository matches the AUR.

`sshman-git` only needs pushing to the AUR when its PKGBUILD changes; its version is computed at build time.
