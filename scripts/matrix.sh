#!/usr/bin/env bash
# Applies each policy in turn, sends every case from .work/cases.tsv as a
# server-side dry-run Pod, and compares the admission verdict with the expected
# one. Each policy's rows go to .work/rows-<policy>.tsv; reports/matrix.tsv and
# reports/matrix.md are rebuilt from all of them, so a later run of one policy
# (the Kyverno v1.19 column, after `make legacy` swaps Kyverno) joins the same
# report. Exits 1 on any mismatch in the policies it ran.
# Usage: matrix.sh [policy...]  (default: every policy except kyverno119-*)
set -euo pipefail
. "$(dirname "$0")/env.sh"
cd "$ROOT"
mkdir -p reports
kubectl config use-context "kind-$CLUSTER" >/dev/null
pem() { sed "s/^/$(printf '%*s' "$1" '')/" "$WORK/$2"; } # a PEM file, indented for YAML

# name namespace formats-it-accepts signers-it-trusts. Expected verdict: allow
# when the case's signer and its format are both in the policy's lists, else deny.
# kyverno-* run on Kyverno v1.20, which refuses kyverno.io/v1 ClusterPolicy, so
# they use ImageValidatingPolicy; kyverno119-cpol runs on Kyverno v1.19.
POLICIES=(
	"kyverno-ivp sv-kyverno legacy,bundle k1"
	"kyverno-ivp-keyless sv-kyverno legacy,bundle id-a"
	"kyverno-ivp-subjexpr sv-kyverno legacy,bundle id-a"
	"pc-simplesigning sv-pc legacy k1"
	"pc-bundle sv-pc bundle k1"
	"pc-keyless sv-pc legacy id-a"
	"kyverno119-cpol sv-kyverno legacy k1"
	"kyverno119-cpol-bundle sv-kyverno bundle k1"
)

ivp() { # attestor lines (under "cosign:")
	cat <<EOF
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata: {name: sv-verify}
spec:
  validationActions: [Deny]
  failurePolicy: Fail
  webhookConfiguration: {timeoutSeconds: 30}
  matchConstraints:
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}
    namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: sv-kyverno}}
  matchImageReferences: [{glob: "172.18.0.*"}]
  credentials: {allowInsecureRegistry: true}
  attestors:
    - name: trusted
      cosign:
$1
        ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
  validations:
    - expression: images.containers.map(image, verifyImageSignatures(image, [attestors.trusted])).all(e, e > 0)
      message: image is not signed by the trusted signer
EOF
}

policy_yaml() {
	local id="{issuer: \"$ISSUER\", subject: \"$SUBJECT_A\"}"
	case $1 in
	kyverno-ivp) ivp "        key:
          data: |
$(pem 12 k1.pub)" ;;
	kyverno-ivp-keyless | kyverno-ivp-subjexpr)
		# kyverno#18759: the same identity, pinned only through subjectExpression
		[[ $1 == *subjexpr ]] && id="{issuer: \"$ISSUER\", subjectExpression: \"'^$SUBJECT_A\$'\"}"
		# Kyverno fetches a Sigstore trust root over TUF for every keyless
		# attestor (roots or trustedRoot don't skip it), so it gets the local one.
		ivp "        keyless:
          identities: [$id]
          roots: |
$(pem 12 ca.pem)
        tuf: {mirror: \"http://$TUF\", root: {data: \"$(base64 -w0 "$WORK/tuf/root.json")\"}}"
		;;
	pc-*)
		local fmt="" auth="key:
        hashAlgorithm: sha256
        data: |
$(pem 10 k1.pub)"
		[[ $1 == pc-bundle ]] && fmt="signatureFormat: bundle"
		# v0.15.1 parses keyless ca-cert (inline or from a Secret) as a public
		# key, so it can't hold a CA certificate; a TrustRoot can. url is only
		# there because validation wants url or ca-cert; nothing calls it.
		[[ $1 == pc-keyless ]] && auth="keyless:
        url: https://fulcio.sigverify.test
        trustRootRef: sv-root
        identities: [$id]
        insecureIgnoreSCT: true" && cat <<EOF
apiVersion: policy.sigstore.dev/v1alpha1
kind: TrustRoot
metadata: {name: sv-root}
spec:
  sigstoreKeys:
    certificateAuthorities:
      - subject: {organization: sigverify, commonName: sigverify-test-ca}
        uri: https://ca.sigverify.test
        certChain: $(base64 -w0 "$WORK/ca.pem")
---
EOF
		cat <<EOF
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata: {name: sv-verify}
spec:
  images: [{glob: "**"}]
  authorities:
    - name: trusted
      $fmt
      $auth
EOF
		;;
	kyverno119-cpol | kyverno119-cpol-bundle)
		# The default type (Cosign) reads .sig signatures; SigstoreBundle reads
		# bundles found through the referrers API, the path of kyverno#16664.
		local typ=""
		[[ $1 == *bundle ]] && typ="type: SigstoreBundle"
		cat <<EOF
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: sv-verify}
spec:
  webhookTimeoutSeconds: 30
  rules:
    - name: verify
      match: {any: [{resources: {kinds: [Pod], namespaces: [sv-kyverno]}}]}
      verifyImages:
        - imageReferences: ["172.18.0.*"]
          $typ
          failureAction: Enforce
          mutateDigest: false
          required: true
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
$(pem 22 k1.pub)
                    rekor: {ignoreTlog: true}
                    ctlog: {ignoreSCT: true}
EOF
		;;
	esac
}

wait_ready() {
	case $1 in
	kyverno-ivp*) kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true imagevalidatingpolicy/sv-verify --timeout=120s >/dev/null ;;
	kyverno119-*) kubectl wait --for=condition=Ready clusterpolicy/sv-verify --timeout=120s >/dev/null ;;
	*) sleep 15 ;; # ClusterImagePolicy has no status; give the webhook time to load it
	esac
}

verdict() { # namespace image -> sets V (allow|deny|error) and M (message)
	local out
	if out=$(kubectl apply --dry-run=server -f - 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: {name: probe, namespace: $1}
spec: {containers: [{name: app, image: "$2"}]}
EOF
	); then
		V=allow M=
	elif grep -q "denied the request" <<<"$out"; then
		V=deny M=$out
	else
		V=error M=$out
	fi
	M=$(tr '\n\t' '  ' <<<"$M" | cut -c1-1000)
}

# The local TUF repository for Kyverno's keyless path, on the kind gateway.
"$BIN/py/bin/python" -m http.server "${TUF#*:}" --bind "${TUF%:*}" --directory "$WORK/tuf" >/dev/null 2>&1 &
trap 'kill $! 2>/dev/null' EXIT

run=()
for p in "${POLICIES[@]}"; do
	n=${p%% *}
	if (($#)); then
		[[ " $* " == *" $n "* ]] && run+=("$p")
	else
		[[ $n == kyverno119-* ]] || run+=("$p")
	fi
done

mismatch=0
for p in "${run[@]}"; do
	read -r pname ns formats signers <<<"$p"
	rows=$WORK/rows-$pname.tsv
	: >"$rows"
	policy_yaml "$pname" | kubectl apply -f - >/dev/null
	wait_ready "$pname"
	while IFS=$'\t' read -r c reg image key fmt _; do
		[[ $c == case ]] && continue
		want=deny
		[[ ,$signers, == *,$key,* && ,$formats, == *,$fmt,* ]] && want=allow
		verdict "$ns" "$image"
		res=ok
		if [[ $V == error ]]; then
			res=error
		elif [[ $V != "$want" ]]; then
			[[ $want == allow ]] && res="false reject" || res="FALSE ACCEPT"
		fi
		[[ $res == ok ]] || mismatch=1
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pname" "$c" "$reg" "$want" "$V" "$res" "$M" >>"$rows"
		echo "$pname $c@$reg: want $want, got $V ($res)"
	done <"$WORK/cases.tsv"
	policy_yaml "$pname" | kubectl delete -f - --wait=true >/dev/null
	sleep 5
done

{
	printf 'policy\tcase\tregistry\texpected\tgot\tresult\tmessage\n'
	for p in "${POLICIES[@]}"; do
		f=$WORK/rows-${p%% *}.tsv
		[[ ! -f $f ]] || cat "$f"
	done
} >reports/matrix.tsv

{
	echo "# Admission matrix"
	echo
	echo "Run $(date -u +%Y-%m-%dT%H:%M:%SZ). kyverno-* columns: Kyverno chart 3.10.0 (v1.20.0); kyverno119-*: chart $KYVERNO_LEGACY_CHART (v1.19.2). policy-controller $PC_VERSION, cosign $COSIGN2 and $COSIGN3, kind node \`${NODE_IMAGE%@*}\`."
	echo
	echo "| case | registry | cosign verify | $(printf '%s | ' "${POLICIES[@]%% *}")"
	echo "|---|---|---|$(printf -- '---|%.0s' "${POLICIES[@]}")"
	while IFS=$'\t' read -r c reg image key fmt base; do
		[[ $c == case ]] && continue
		row="| $c | $reg | $base |"
		for p in "${POLICIES[@]}"; do
			cell=$(awk -F'\t' -v p="${p%% *}" -v c="$c" -v r="$reg" '$1==p && $2==c && $3==r {print ($6=="ok" ? $5 : "**" $6 "** (" $5 ")")}' reports/matrix.tsv)
			row+=" ${cell:-not run} |"
		done
		echo "$row"
	done <"$WORK/cases.tsv"
	echo
	echo "Policies (signers they trust, formats they accept): $(printf '%s; ' "${POLICIES[@]}")"
	echo
	echo "Expected: allow when the case's signer and format are both in the policy's lists, else deny. Signers: k1 and k2 are static keys; id-a and id-b are leaf certificates from one local test CA with the same issuer ($ISSUER) and different subjects ($SUBJECT_A, $SUBJECT_B). The cosign verify column checks k1 for key cases and the id-a identity for keyless cases."
	echo
	echo "Trust roots: key policies trust only the static public key k1; keyless policies trust only the local test CA and the id-a identity. No Fulcio, no Rekor, no public Sigstore root: every signature is made without a transparency-log upload, and every policy ignores the log and SCTs (Kyverno \`insecureIgnoreTlog\`/\`insecureIgnoreSCT\`, \`rekor.ignoreTlog\`/\`ctlog.ignoreSCT\` in the v1.19 ClusterPolicy; policy-controller sets no \`ctlog\` and \`insecureIgnoreSCT\`). policy-controller runs with TUF disabled (\`-disable-tuf=true\`); its keyless authority reads the test CA from a TrustRoot (\`sigstoreKeys\`). Kyverno's keyless attestors always load a trust root over TUF, so they get the test CA from a local TUF repository (\`scripts/tufrepo.py\`, served on the kind gateway) whose trusted root also lists a throwaway, never-used log key that Kyverno requires. No case depends on the public Sigstore root, so none is excluded."
	echo
	echo "## Messages for mismatches"
	echo
	awk -F'\t' 'NR>1 && $6!="ok" {printf "- %s, %s@%s: %s\n", $1, $2, $3, ($7 ~ /[^ ]/ ? $7 : "admitted (no message)")}' reports/matrix.tsv
} >reports/matrix.md
cat reports/matrix.md
exit $mismatch
