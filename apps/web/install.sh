#!/bin/sh
# Install the `scratee` and `scratee-mcp` binaries from GitHub Releases.
#
#   curl -fsSL https://scratee.scrapydev20.com/install.sh | sh
#
# Environment variables:
#   SCRATEE_VERSION      Release tag to install, e.g. v0.1.0 (default: latest).
#   SCRATEE_INSTALL_DIR  Where to put the binaries (default: $HOME/.local/bin).
#
# The script downloads one archive and SHA256SUMS.txt from
# https://github.com/scrapydev20/scratee/releases, refuses to install if the
# checksum does not match, and never asks for sudo. It sends no data other
# than the HTTPS requests for those two files.
#
# Everything runs inside main(), so a truncated download executes nothing.

set -eu

REPO="scrapydev20/scratee"
RELEASES="https://github.com/$REPO/releases"
BINARIES="scratee scratee-mcp"

say() { printf 'scratee-install: %s\n' "$*" >&2; }
fail() { say "error: $*"; exit 1; }
has() { command -v "$1" > /dev/null 2>&1; }

# fetch URL FILE: download URL to FILE, failing on HTTP errors.
fetch() {
  if has curl; then
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1"
  elif has wget; then
    wget --https-only -q -O "$2" "$1"
  else
    fail "need curl or wget to download files"
  fi
}

# Prints the newest release tag by following the /releases/latest redirect,
# which needs no GitHub API call and no JSON parsing.
latest_tag() {
  if has curl; then
    url=$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "$RELEASES/latest") || return 1
  else
    url=$(wget --https-only -S --spider "$RELEASES/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')
  fi
  case "$url" in
    */releases/tag/*) printf '%s\n' "${url##*/}" ;;
    *) return 1 ;;
  esac
}

# Prints the SHA-256 of FILE in lowercase hex.
sha256_of() {
  if has sha256sum; then
    sha256sum "$1" | awk '{print $1}'
  elif has shasum; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif has openssl; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    fail "need sha256sum, shasum or openssl to verify the download"
  fi
}

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Linux)
      case "$arch" in
        x86_64 | amd64) ;;
        *) fail "no prebuilt binary for Linux $arch yet; run: cargo install scratee scratee-mcp" ;;
      esac
      if has ldd && ldd --version 2>&1 | grep -qi musl; then
        fail "the Linux binary needs glibc and this system uses musl; run: cargo install scratee scratee-mcp"
      fi
      echo "x86_64-unknown-linux-gnu"
      ;;
    Darwin)
      # A shell running under Rosetta reports x86_64 on Apple Silicon.
      if [ "$arch" = "x86_64" ] && [ "$(sysctl -n sysctl.proc_translated 2> /dev/null || echo 0)" = "1" ]; then
        arch="arm64"
      fi
      case "$arch" in
        arm64 | aarch64) echo "aarch64-apple-darwin" ;;
        x86_64) echo "x86_64-apple-darwin" ;;
        *) fail "no prebuilt binary for macOS $arch; run: cargo install scratee scratee-mcp" ;;
      esac
      ;;
    MINGW* | MSYS* | CYGWIN* | Windows_NT)
      fail "on Windows, run in PowerShell: irm https://scratee.scrapydev20.com/install.ps1 | iex"
      ;;
    *)
      fail "no prebuilt binary for $os; run: cargo install scratee scratee-mcp"
      ;;
  esac
}

main() {
  for tool in uname tar awk mktemp; do
    has "$tool" || fail "need '$tool' to install"
  done

  target=$(detect_target)

  tag="${SCRATEE_VERSION:-}"
  if [ -z "$tag" ]; then
    tag=$(latest_tag) || fail "could not find a published release at $RELEASES"
  fi
  case "$tag" in
    v*) ;;
    *) tag="v$tag" ;;
  esac

  install_dir="${SCRATEE_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}"
  archive="scratee-$target.tar.gz"
  base="$RELEASES/download/$tag"

  tmp=$(mktemp -d 2> /dev/null || mktemp -d -t scratee)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  say "downloading scratee $tag for $target"
  fetch "$base/$archive" "$tmp/$archive" || fail "download failed: $base/$archive"
  fetch "$base/SHA256SUMS.txt" "$tmp/SHA256SUMS.txt" || fail "download failed: $base/SHA256SUMS.txt"

  expected=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print tolower($1) }' "$tmp/SHA256SUMS.txt")
  [ -n "$expected" ] || fail "$archive is not listed in SHA256SUMS.txt for $tag"
  actual=$(sha256_of "$tmp/$archive")
  if [ "$actual" != "$expected" ]; then
    fail "checksum mismatch for $archive (expected $expected, got $actual); nothing was installed"
  fi
  say "checksum verified (sha256 $actual)"

  tar -xzf "$tmp/$archive" -C "$tmp"
  mkdir -p "$install_dir"
  for bin in $BINARIES; do
    src="$tmp/scratee-$target/$bin"
    [ -f "$src" ] || fail "$bin is missing from $archive"
    # Copy then rename, so a running scratee is replaced atomically.
    cp "$src" "$install_dir/.$bin.tmp.$$"
    chmod 755 "$install_dir/.$bin.tmp.$$"
    mv -f "$install_dir/.$bin.tmp.$$" "$install_dir/$bin"
    say "installed $install_dir/$bin"
  done

  case ":${PATH:-}:" in
    *":$install_dir:"*) ;;
    *)
      say "$install_dir is not on your PATH. Add it with:"
      say "  export PATH=\"$install_dir:\$PATH\""
      ;;
  esac
  say "done. Try: scratee extract build.log --focus-failures --top-k 20 --pretty"
}

main "$@"
