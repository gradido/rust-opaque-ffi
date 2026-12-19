#!/bin/sh
# Builds the client half for the browser:
#
#   scripts/wasm.sh
#       -> dist/wasm32-client/{opaque_client.wasm, opaque_client.js, opaque_client.d.ts,
#          package.json, LICENSE, THIRD_PARTY_LICENSES.txt, SHA256SUMS}
#
# The directory is an npm package, with the version of Cargo.toml.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/dist/wasm32-client"

# --locked: exactly the versions in Cargo.lock, or no build.
cargo rustc --locked --profile wasm --lib --crate-type cdylib --target wasm32-unknown-unknown \
    --manifest-path "$root/Cargo.toml"

rm -rf "$out"
mkdir -p "$out"
cp "${CARGO_TARGET_DIR:-$root/target}/wasm32-unknown-unknown/wasm/rust_opaque_ffi.wasm" "$out/opaque_client.wasm"
cp "$root/js/opaque_client.js" "$root/js/opaque_client.d.ts" "$root/LICENSE" \
    "$root/THIRD_PARTY_LICENSES.txt" "$out/"
version=$("$root/scripts/release-version.sh" version)
sed "s/0\.0\.0-set-by-scripts-wasm-sh/$version/" "$root/js/package.json" > "$out/package.json"
grep -q "\"version\": \"$version\"" "$out/package.json" || { echo "version not set" >&2; exit 1; }

(
    cd "$out"
    set -- *
    if command -v sha256sum > /dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi > SHA256SUMS
)
echo "$out: $(wc -c < "$out/opaque_client.wasm") bytes, $(gzip -9c "$out/opaque_client.wasm" | wc -c) compressed"
