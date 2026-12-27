#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

NO_BUILD=0
for arg in "$@"; do
  case "$arg" in
    -NoBuild|--no-build) NO_BUILD=1 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [ "$NO_BUILD" -eq 0 ]; then
  cargo build --release -p hunter-cli -p hunter-desktop
fi

VERSION="$(awk '
  /^\[workspace\.package\]/ { inside=1; next }
  /^\[/ { inside=0 }
  inside && $1 == "version" {
    gsub(/[" ]/, "", $0)
    split($0, value, "=")
    print value[2]
    exit
  }
' Cargo.toml)"

if [ -z "${VERSION:-}" ]; then
  echo "Cannot read workspace.package.version from Cargo.toml" >&2
  exit 1
fi

NAME="Hunter-${VERSION}-linux-x64"
STAGE="$ROOT/target/package/$NAME"
DIST="$ROOT/dist"
ARCHIVE="$DIST/$NAME.tar.gz"

for binary in target/release/hunter-cli target/release/hunter; do
  if [ ! -x "$binary" ]; then
    echo "Missing release binary: $binary" >&2
    exit 1
  fi
done

rm -rf "$STAGE"
mkdir -p "$STAGE/docs" "$STAGE/assets" "$DIST"
rm -f "$ARCHIVE" "$ARCHIVE.sha256"

install -m 755 target/release/hunter-cli "$STAGE/hunter-cli"
install -m 755 target/release/hunter "$STAGE/hunter"
for file in README.md LICENSE THIRD_PARTY_NOTICES.md; do
  cp "$file" "$STAGE/$file"
done
cp -R docs/. "$STAGE/docs/"
# Application icons are compiled into the executables. Only the PNG shown by
# README.md is useful to the unpacked user-facing package.
install -m 644 assets/hunter-256.png "$STAGE/assets/hunter-256.png"

tar -C "$STAGE" -czf "$ARCHIVE" .
(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256"
  else
    shasum -a 256 "$NAME.tar.gz" > "$NAME.tar.gz.sha256"
  fi
)
ls -lh "$ARCHIVE" "$ARCHIVE.sha256"
