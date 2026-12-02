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
rm -f rows-*.tsv # matrix rows for the previous set of digests

# Local test CA for the keyless cases. A leaf carries what Fulcio would put in
# it: the subject as a SAN URI and the OIDC issuer extension in both forms
# (1.1 raw string, 1.8 DER UTF8String).
[ -f ca.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout ca.key -out ca.pem -days 30 -subj /CN=sigverify-test-ca \
	-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
leaf() { # name subject
	[ -f "$1.crt" ] && return
	openssl ecparam -name prime256v1 -genkey -noout -out "$1-ec.key"
	openssl req -new -key "$1-ec.key" -subj /O=sigverify -out "$1.csr"
	printf '%s\n' basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature \
		extendedKeyUsage=codeSigning "subjectAltName=URI:$2" \
		"1.3.6.1.4.1.57264.1.1=DER:$(printf %s "$ISSUER" | xxd -p | tr -d '\n')" \
		"1.3.6.1.4.1.57264.1.8=ASN1:UTF8String:$ISSUER" >"$1.ext"
	openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 \
		-extfile "$1.ext" -out "$1.crt" 2>/dev/null
	cosign-v3 import-key-pair --key "$1-ec.key" --output-key-prefix "$1" >/dev/null
}
leaf id-a "$SUBJECT_A"
leaf id-b "$SUBJECT_B"
# The same CA as a sigstore-go trusted root, served to Kyverno through a local
# TUF repository (its keyless path always reads the root over TUF). Kyverno
# also insists on a log key in that root even with the log ignored, so a
# throwaway key stands in as tlog and ctlog; nothing is ever signed with it.
[ -f log.key ] || openssl ecparam -name prime256v1 -genkey -noout -out log.key
if [ ! -f tuf/root.json ]; then # once: a running Kyverno keeps the first TUF root it saw
	start=$(date -u -d "$(openssl x509 -in ca.pem -noout -startdate | cut -d= -f2)" +%Y-%m-%dT%H:%M:%SZ)
	logpub=$(openssl ec -in log.key -pubout -outform DER 2>/dev/null | base64 -w0)
	logid=$(openssl ec -in log.key -pubout -outform DER 2>/dev/null | openssl dgst -sha256 -binary | base64 -w0)
	log='{"baseUrl":"https://log.sigverify.test","hashAlgorithm":"SHA2_256","publicKey":{"rawBytes":"'$logpub'","keyDetails":"PKIX_ECDSA_P256_SHA_256","validFor":{"start":"'$start'"}},"logId":{"keyId":"'$logid'"}}'
	cat >trusted_root.json <<EOF
{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[$log],"certificateAuthorities":[{"subject":{"organization":"sigverify","commonName":"sigverify-test-ca"},"uri":"https://ca.sigverify.test","certChain":{"certificates":[{"rawBytes":"$(openssl x509 -in ca.pem -outform DER | base64 -w0)"}]},"validFor":{"start":"$start"}}],"ctlogs":[$log],"timestampAuthorities":[]}
EOF
	"$BIN/py/bin/python" "$ROOT/scripts/tufrepo.py" trusted_root.json tuf
fi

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
	keyless-a | keyless-b) # legacy format: a bundle without a tlog entry or timestamp has no trusted time
		local id=id-${1#keyless-}
		cosign-v3 sign --yes --key "$id.key" --certificate "$id.crt" --certificate-chain ca.pem \
			--tlog-upload=false --new-bundle-format=false --use-signing-config=false "${HTTP[@]}" "$2"
		;;
	esac
}

baseline() { # case ref -> accept|reject, by cosign v3 verify with the trusted key or identity
	local fmt=(--new-bundle-format=false) who=(--key k1.pub)
	[[ $1 == *bundle* ]] && fmt=(--new-bundle-format=true)
	[[ $1 == keyless-* ]] && who=(--ca-roots ca.pem --certificate-identity "$SUBJECT_A"
		--certificate-oidc-issuer "$ISSUER" --insecure-ignore-sct)
	if cosign-v3 verify "${who[@]}" --insecure-ignore-tlog "${fmt[@]}" "${HTTP[@]}" "$2" >/dev/null 2>"verify-$3-$1.log"; then
		echo accept
	else
		echo reject
	fi
}

printf 'case\tregistry\timage\tkey\tformat\tcosign_verify\n' >cases.tsv
for reg in "zot $ZOT" "dist $DIST"; do
	read -r rname raddr <<<"$reg"
	for c in unsigned v2-legacy v3-legacy v3-bundle v3-bundle-k2 keyless-a keyless-b; do
		ref=$(push "$raddr" "$c")
		sign "$c" "$ref" >"sign-$rname-$c.log" 2>&1 || {
			echo "signing $c on $rname failed:" >&2
			cat "sign-$rname-$c.log" >&2
			exit 1
		}
		key=k1 fmt=legacy
		[[ $c == unsigned ]] && key=- fmt=-
		[[ $c == *k2 ]] && key=k2
		[[ $c == keyless-* ]] && key=id-${c#keyless-}
		[[ $c == *bundle* ]] && fmt=bundle
		printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$rname" "$ref" "$key" "$fmt" "$(baseline "$c" "$ref" "$rname")" >>cases.tsv
	done
done
column -t -s $'\t' cases.tsv
