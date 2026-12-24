#!/usr/bin/env bash
# The files of a release, made by the release run (`ccid release build`): one static x86_64 Linux binary per program
# (musl, linked by the toolchain's own rust-lld), named <program>-v<version>-x86_64-unknown-linux-musl.
set -euo pipefail
: "${CCID_RELEASE_DIR:?run by ccid release build}"
: "${CCID_RELEASE_VERSION:?run by ccid release build}"
target=x86_64-unknown-linux-musl
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD | tar -x -C "$work"
cd "$work"
export CARGO_TARGET_DIR="$work/target"

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages and C objects: map every local prefix to a neutral one, so the binary names no machine.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols ${remap[*]}"
# The TLS library compiles C and assembly, for which the build uses the machine's C compiler.
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-cc}"
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"
cargo build --locked --release --target "$target" --bins

programs=(cmlk-certs-apply)
for program in "${programs[@]}"; do
  out="$CCID_RELEASE_DIR/$program-v${CCID_RELEASE_VERSION}-$target"
  install -m 0755 "$CARGO_TARGET_DIR/$target/release/$program" "$out"
  kind=$(file -b "$out")
  grep -q 'static' <<< "$kind" || { echo "$program is not statically linked: $kind" >&2; exit 1; }
  if grep -a -q -E "$work|$cargo_home|$sysroot" "$out"; then echo "a build path is left in $program" >&2; exit 1; fi
done
