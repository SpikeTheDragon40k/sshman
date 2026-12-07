#!/usr/bin/env bash
# Generates the AUR packages for a release, or refreshes .SRCINFO files.
#
#   render.sh release TAG COMMIT SHA256SUMS OUTDIR [OWNER/REPO]
#       Writes OUTDIR/sshman and OUTDIR/sshman-bin (PKGBUILD + .SRCINFO) for
#       release TAG at COMMIT, with the binary checksums from SHA256SUMS.
#   render.sh srcinfo DIR...
#       Rewrites DIR/.SRCINFO from DIR/PKGBUILD (like makepkg --printsrcinfo,
#       for the fields these PKGBUILDs use), so it also runs off Arch.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

srcinfo() { # PKGBUILD -> .SRCINFO on stdout
  (
    set +u
    # shellcheck disable=SC1090
    source "$1"
    CARCH=x86_64
    pr() { local k=$1; shift; local v; for v in "$@"; do printf '\t%s = %s\n' "$k" "$v"; done; }
    echo "pkgbase = $pkgname"
    pr pkgdesc "$pkgdesc"; pr pkgver "$pkgver"; pr pkgrel "$pkgrel"; pr url "$url"
    pr arch "${arch[@]}"; pr license "${license[@]}"
    pr makedepends "${makedepends[@]}"; pr depends "${depends[@]}"; pr optdepends "${optdepends[@]}"
    pr provides "${provides[@]}"; pr conflicts "${conflicts[@]}"; pr options "${options[@]}"
    pr source "${source[@]}"; pr sha256sums "${sha256sums[@]}"
    local a
    for a in "${arch[@]}"; do
      eval "pr source_$a \"\${source_$a[@]}\"; pr sha256sums_$a \"\${sha256sums_$a[@]}\""
    done
    printf '\npkgname = %s\n' "$pkgname"
  )
}

case "${1:-}" in
srcinfo)
  shift
  for d in "$@"; do srcinfo "$d/PKGBUILD" > "$d/.SRCINFO"; done
  ;;
release)
  [[ $# -ge 5 ]] || { echo "usage: $0 release TAG COMMIT SHA256SUMS OUTDIR [OWNER/REPO]" >&2; exit 2; }
  tag=$2 commit=$3 sums=$4 out=$5 repo=${6:-sshman-org/sshman}
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "bad tag $tag" >&2; exit 2; }
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "bad commit $commit" >&2; exit 2; }
  ver=${tag#v}; ver=${ver//-/}   # 1.2.3-rc.1 -> 1.2.3rc.1, which pacman sorts before 1.2.3
  sum() { # checksum of a release asset from SHA256SUMS
    local s; s=$(awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }' "$sums")
    [[ $s =~ ^[0-9a-f]{64}$ ]] || { echo "no checksum for $1 in $sums" >&2; exit 1; }
    echo "$s"
  }
  amd64=$(sum "sshman_${tag}_linux_amd64"); arm64=$(sum "sshman_${tag}_linux_arm64")
  for p in sshman sshman-bin; do
    mkdir -p "$out/$p"
    sed -e "s|^pkgver=.*|pkgver=$ver|" -e "s|^_tag=.*|_tag=$tag|" -e "s|^_commit=.*|_commit=$commit|" \
        -e "s|^pkgrel=.*|pkgrel=1|" -e "s|^url=.*|url='https://github.com/$repo'|" \
        -e "s|^sha256sums_x86_64=.*|sha256sums_x86_64=('$amd64')|" \
        -e "s|^sha256sums_aarch64=.*|sha256sums_aarch64=('$arm64')|" \
        -e '/^# TEMPLATE:/d' \
        "$here/$p/PKGBUILD" > "$out/$p/PKGBUILD"
    srcinfo "$out/$p/PKGBUILD" > "$out/$p/.SRCINFO"
  done
  if grep -n "SKIP" "$out/sshman-bin/PKGBUILD"; then echo "unfilled checksum" >&2; exit 1; fi
  echo "wrote $out/sshman and $out/sshman-bin for $tag"
  ;;
*)
  sed -n '2,9p' "$0" >&2; exit 2
  ;;
esac
