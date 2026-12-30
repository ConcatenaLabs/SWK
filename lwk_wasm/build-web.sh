#!/usr/bin/env bash
# Builds the browser package with wasm-pack build --target web --release.
# Remaps source paths in panic locations and fails if the .wasm still
# contains the home, checkout or Cargo home path.
#
# Builds of the same commit can have different hashes. wasm-bindgen 0.2.104
# can reorder __wbindgen_cast_* imports and generated functions and change
# __wbg_adapter_N closure adapter numbers without changing behavior.
# Compare the public JavaScript exports and run the same tests on both
# packages. The printed hash identifies an individual .wasm artifact.
#
#   lwk_wasm/build-web.sh [out-dir] [extra wasm-pack args...]
#
# out-dir defaults to pkg. Set CARGO_PROFILE_RELEASE_OPT_LEVEL=z for the
# smaller build the browser extension ships. Needs clang with a wasm32
# backend (set CC_wasm32_unknown_unknown and AR_wasm32_unknown_unknown when
# it is not /usr/bin/clang).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
out="${1:-pkg}"
shift || true
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
flags=(
  "--remap-path-prefix=$repo=/swk"
  "--remap-path-prefix=$cargo_home/registry/src=/cargo/registry"
  "--remap-path-prefix=$cargo_home/git/checkouts=/cargo/git"
  "--remap-path-prefix=$rustup_home=/rustup"
)
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  flags+=("--remap-path-prefix=$CARGO_TARGET_DIR=/target")
fi
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }${flags[*]}"
cd "$here"
wasm-pack build --target web --release --out-dir "$out" "$@"
# Fail rather than ship a package that still names this machine.
for p in "$HOME" "$repo" "$cargo_home"; do
  if grep -a -q -F "$p" "$out/lwk_wasm_bg.wasm"; then
    echo "error: $out/lwk_wasm_bg.wasm still contains $p" >&2
    exit 1
  fi
done
echo "built $out/lwk_wasm_bg.wasm ($(wc -c < "$out/lwk_wasm_bg.wasm") bytes, sha256 $(sha256sum "$out/lwk_wasm_bg.wasm" | cut -c1-16)…), no build-machine path"
