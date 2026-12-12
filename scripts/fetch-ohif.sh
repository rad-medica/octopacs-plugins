#!/bin/sh
# Download the official OHIF viewer build (@ohif/app on npm, MIT) into plugins/ohif/dist. The build is not versioned.
# The version is pinned and the tarball is checked against the registry's SHA-512 before anything is unpacked.
#   scripts/fetch-ohif.sh [out-dir]
set -eu
VERSION=3.13.18
SHA512='jk3QWZeYnwuv38wXZfjhJ2NZrhNU23ESZ3TeBvCWRwGmsEkt6VUTHG6Nz8ELS+910Ls2RbaPCfWq2vUmHLO5EQ=='
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/plugins/ohif/dist}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/ohif.tgz" "https://registry.npmjs.org/@ohif/app/-/app-$VERSION.tgz"
GOT="$(openssl dgst -sha512 -binary "$TMP/ohif.tgz" | openssl base64 -A)"
[ "$GOT" = "$SHA512" ] || { echo "checksum mismatch for @ohif/app $VERSION: refusing to unpack" >&2; exit 1; }
tar -xzf "$TMP/ohif.tgz" -C "$TMP" package/dist
[ -f "$TMP/package/dist/index.html" ] || { echo "the package has no dist/index.html" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$(dirname "$OUT")"
mv "$TMP/package/dist" "$OUT"
echo "OHIF $VERSION in $OUT"
