#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-1.4.2}"
PREFIX="${PREFIX:-$HOME/.local}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL "https://github.com/example/tool/releases/download/v${VERSION}/tool-linux-amd64.tar.gz" -o "$TMP/tool.tgz"
curl -fsSL "https://github.com/example/tool/releases/download/v${VERSION}/SHA256SUMS" -o "$TMP/SHA256SUMS"
(cd "$TMP" && grep tool-linux-amd64.tar.gz SHA256SUMS | sed 's/tool-linux-amd64.tar.gz/tool.tgz/' | sha256sum -c -)
tar -xzf "$TMP/tool.tgz" -C "$TMP"
install -m 0755 "$TMP/tool" "$PREFIX/bin/tool"
echo "installed tool $VERSION to $PREFIX/bin"
