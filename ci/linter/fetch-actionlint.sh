#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/fetch-actionlint.sh DEST-DIR -- download the pinned actionlint and
# leave the binary at DEST-DIR/actionlint.
#
# The one place the version and digest live. install-linters.sh calls this, for a
# developer and for lint.yml, so both lint with the same binary.
#
# The digest is a literal in this repo and is COMPARED. Checking the tarball
# against the checksums file from the same release proves only that the download
# was not truncated: whoever can replace the asset can replace the checksums
# next to it. Version and digest sit on adjacent lines so one cannot move while
# the other stays behind; take a new digest from the release's
# actionlint_<ver>_checksums.txt.
#
# Exit: 0 installed, 1 download, digest or archive failure, 2 usage.
set -euo pipefail

ver="1.7.7"
sha="023070a287cd8cccd71515fedc843f1985bf96c436b7effaecce67290e7e0757"

dest="${1:-}"
[ -d "$dest" ] || { echo "usage: fetch-actionlint.sh DEST-DIR (existing)" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT

curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-delay 2 \
    --connect-timeout 30 --max-time 120 -o "$tmp/al.tgz" \
    "https://github.com/rhysd/actionlint/releases/download/v${ver}/actionlint_${ver}_linux_amd64.tar.gz" \
    || { echo "actionlint ${ver}: download failed" >&2; exit 1; }

got="$(sha256sum "$tmp/al.tgz" | cut -d' ' -f1)"
if [ "$got" != "$sha" ]; then
    echo "actionlint ${ver}: sha256 mismatch" >&2
    echo "  expected: $sha" >&2
    echo "  got:      $got" >&2
    exit 1
fi

tar -xzf "$tmp/al.tgz" -C "$tmp" actionlint
install -m0755 "$tmp/actionlint" "$dest/actionlint"
