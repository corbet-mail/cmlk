#!/usr/bin/env bash
# The files of a release, made by the release run (`ccid release build`; the checks ran on the commit): one
# static executable per program, named <program>-v<version>-<target>. Promotion adds SHA256SUMS.
#
# Static against glibc, not musl: the TLS library (aws-lc) is C and does not link against musl when the host
# compiler builds it. A system aws-lc is never linked: the release must run anywhere.
set -euo pipefail
: "${CCID_RELEASE_DIR:?run by ccid release build}"
: "${CCID_RELEASE_VERSION:?run by ccid release build}"
programs=(cmlk-certs-apply)
target=x86_64-unknown-linux-gnu
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD | tar -x -C "$work"
cd "$work"
export CARGO_TARGET_DIR="$work/target"

sysroot=$(rustc --print sysroot)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages and C objects: map every local prefix to a neutral one.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="${CC:-cc}"
export RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static -C strip=symbols ${remap[*]}"
# The runners' check-shell has no static C library: take it from the nixpkgs revision that shell is pinned to
# (a substitute, nothing is compiled). A host compiler that has libc.a needs nothing.
if [ "$("${CC:-cc}" -print-file-name=libc.a)" = libc.a ]; then
  pin=$(sed -n 's|.*url = "\(https://github.com/NixOS/nixpkgs/archive/.*\)";|\1|p' .ci/check-shell.nix)
  [ -n "$pin" ] || { echo "no nixpkgs pin in .ci/check-shell.nix" >&2; exit 1; }
  glibc=$(nix-build --no-out-link -E "(import (builtins.fetchTarball \"$pin\") {}).glibc.static")
  RUSTFLAGS="$RUSTFLAGS -L native=$glibc/lib -C link-arg=-L$glibc/lib"
fi
export CFLAGS="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"
export AWS_LC_SYS_USE_SYSTEM=0
cargo --config 'env.AWS_LC_SYS_USE_SYSTEM="0"' build --locked --release --target "$target" --bins

for program in "${programs[@]}"; do
  out="$CCID_RELEASE_DIR/$program-v${CCID_RELEASE_VERSION}-$target"
  install -m 0755 "$CARGO_TARGET_DIR/$target/release/$program" "$out"
  file -b "$out" | grep -q 'static' || { echo "$program is not statically linked: $(file -b "$out")" >&2; exit 1; }
  if grep -a -q -E "$work|$cargo_home|$sysroot" "$out"; then echo "a build path is left in $program" >&2; exit 1; fi
done
