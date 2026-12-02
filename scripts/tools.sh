#!/usr/bin/env bash
# Downloads the pinned cosign v2, cosign v3 and crane into .bin, each checked
# against the SHA-256 in its release's checksums file.
set -euo pipefail
. "$(dirname "$0")/env.sh"
mkdir -p "$BIN"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { # url checksums-url name-in-checksums out
	curl -fsSL -o "$tmp/$3" "$1"
	curl -fsSL -o "$tmp/sums" "$2"
	(cd "$tmp" && grep " $3\$" sums | sha256sum -c -) >&2
	mv "$tmp/$3" "$4"
}

for v in "$COSIGN2" "$COSIGN3"; do
	out=$BIN/cosign-${v%%.*}
	[ -x "$out" ] && continue
	base=https://github.com/sigstore/cosign/releases/download/$v
	fetch "$base/cosign-linux-amd64" "$base/cosign_checksums.txt" cosign-linux-amd64 "$out"
	chmod +x "$out"
done

if [ ! -x "$BIN/crane" ]; then
	base=https://github.com/google/go-containerregistry/releases/download/$GGCR
	fetch "$base/go-containerregistry_Linux_x86_64.tar.gz" "$base/checksums.txt" go-containerregistry_Linux_x86_64.tar.gz "$tmp/ggcr.tgz"
	tar -xzf "$tmp/ggcr.tgz" -C "$BIN" crane
fi
# python-tuf, for the local TUF repository that serves Kyverno the test CA
[ -x "$BIN/py/bin/python" ] || { python3 -m venv "$BIN/py" && "$BIN/py/bin/pip" install -q tuf==6.0.0 cryptography==51.0.0; }
"$BIN/cosign-v2" version 2>&1 | grep GitVersion
"$BIN/cosign-v3" version 2>&1 | grep GitVersion
"$BIN/crane" version
