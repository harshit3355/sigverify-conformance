#!/usr/bin/env bash
# Builds one tiny image per case in each registry and signs it as the case says.
# Writes .work/cases.tsv: case, registry, image@digest, signing key, format, and
# whether `cosign verify` (the baseline) accepted it.
set -euo pipefail
. "$(dirname "$0")/env.sh"
mkdir -p "$WORK"
cd "$WORK"
export COSIGN_PASSWORD= # throwaway test keys, no passphrase
HTTP=(--allow-http-registry --allow-insecure-registry)
[ -f k1.key ] || cosign-v3 generate-key-pair --output-key-prefix k1 >/dev/null
[ -f k2.key ] || cosign-v3 generate-key-pair --output-key-prefix k2 >/dev/null

push() { # registry case -> prints image@digest
	mkdir -p "layer/$2"
	echo "$2 $(date +%s%N)" >"layer/$2/case.txt" # a fresh digest every run
	tar -C "layer/$2" -cf "layer/$2.tar" case.txt
	crane append --insecure -f "layer/$2.tar" -t "$1/sv/$2:latest"
}

# case: signer, key, format. Formats: legacy = the .sig tag (cosign v2, or v3
# with --new-bundle-format=false); bundle = a Sigstore bundle attached as an
# OCI 1.1 referrer (cosign v3's default; on registry:2 it lands in the
# sha256-<digest> fallback tag).
sign() { # case ref
	case $1 in
	unsigned) ;;
	v2-legacy) cosign-v2 sign --yes --key k1.key --tlog-upload=false "${HTTP[@]}" "$2" ;;
	v3-legacy) cosign-v3 sign --yes --key k1.key --tlog-upload=false --new-bundle-format=false --use-signing-config=false "${HTTP[@]}" "$2" ;;
	v3-bundle) cosign-v3 sign --yes --key k1.key --tlog-upload=false --use-signing-config=false "${HTTP[@]}" "$2" ;;
	v3-bundle-k2) cosign-v3 sign --yes --key k2.key --tlog-upload=false --use-signing-config=false "${HTTP[@]}" "$2" ;;
	esac
}

baseline() { # case ref -> accept|reject, by cosign v3 verify with the trusted key
	local fmt=(--new-bundle-format=false)
	[[ $1 == *bundle* ]] && fmt=(--new-bundle-format=true)
	if cosign-v3 verify --key k1.pub --insecure-ignore-tlog "${fmt[@]}" "${HTTP[@]}" "$2" >/dev/null 2>"verify-$3-$1.log"; then
		echo accept
	else
		echo reject
	fi
}

printf 'case\tregistry\timage\tkey\tformat\tcosign_verify\n' >cases.tsv
for reg in "zot $ZOT" "dist $DIST"; do
	read -r rname raddr <<<"$reg"
	for c in unsigned v2-legacy v3-legacy v3-bundle v3-bundle-k2; do
		ref=$(push "$raddr" "$c")
		sign "$c" "$ref" >"sign-$rname-$c.log" 2>&1 || {
			echo "signing $c on $rname failed:" >&2
			cat "sign-$rname-$c.log" >&2
			exit 1
		}
		key=k1 fmt=legacy
		[[ $c == unsigned ]] && key=- fmt=-
		[[ $c == *k2 ]] && key=k2
		[[ $c == *bundle* ]] && fmt=bundle
		printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$rname" "$ref" "$key" "$fmt" "$(baseline "$c" "$ref" "$rname")" >>cases.tsv
	done
done
column -t -s $'\t' cases.tsv
