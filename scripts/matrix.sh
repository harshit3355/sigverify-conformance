#!/usr/bin/env bash
# Applies each policy in turn, sends every case from .work/cases.tsv as a
# server-side dry-run Pod, and compares the admission verdict with the expected
# one. Writes reports/matrix.tsv and reports/matrix.md. Exits 1 on any mismatch.
set -euo pipefail
. "$(dirname "$0")/env.sh"
cd "$ROOT"
mkdir -p reports
kubectl config use-context "kind-$CLUSTER" >/dev/null
pub() { sed "s/^/$(printf '%*s' "$1" '')/" "$WORK/k1.pub"; } # the trusted key, indented for YAML

# name namespace formats-it-accepts. Expected verdict for a case: allow if it is
# signed with the trusted key k1 in a format the policy accepts, else deny.
# Kyverno v1.20 refuses to create kyverno.io/v1 ClusterPolicy objects, so its
# column uses the ImageValidatingPolicy that replaces verifyImages.
POLICIES=(
	"kyverno-ivp sv-kyverno legacy,bundle"
	"pc-simplesigning sv-pc legacy"
	"pc-bundle sv-pc bundle"
)

policy_yaml() {
	case $1 in
	kyverno-ivp)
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
    - name: k1
      cosign:
        key:
          data: |
$(pub 12)
        ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
  validations:
    - expression: images.containers.map(image, verifyImageSignatures(image, [attestors.k1])).all(e, e > 0)
      message: image is not signed with the trusted key
EOF
		;;
	pc-simplesigning | pc-bundle)
		local fmt=""
		[[ $1 == pc-bundle ]] && fmt="signatureFormat: bundle"
		cat <<EOF
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata: {name: sv-verify}
spec:
  images: [{glob: "**"}]
  authorities:
    - name: k1
      $fmt
      key:
        hashAlgorithm: sha256
        data: |
$(pub 10)
EOF
		;;
	esac
}

wait_ready() {
	case $1 in
	kyverno-*) kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true imagevalidatingpolicy/sv-verify --timeout=120s >/dev/null ;;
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
	M=$(tr '\n\t' '  ' <<<"$M" | cut -c1-400)
}

printf 'policy\tcase\tregistry\texpected\tgot\tresult\tmessage\n' >reports/matrix.tsv
mismatch=0
for p in "${POLICIES[@]}"; do
	read -r pname ns formats <<<"$p"
	policy_yaml "$pname" | kubectl apply -f - >/dev/null
	wait_ready "$pname"
	while IFS=$'\t' read -r c reg image key fmt _; do
		[[ $c == case ]] && continue
		want=deny
		[[ $key == k1 && ,$formats, == *,$fmt,* ]] && want=allow
		verdict "$ns" "$image"
		res=ok
		if [[ $V == error ]]; then
			res=error
		elif [[ $V != "$want" ]]; then
			[[ $want == allow ]] && res="false reject" || res="FALSE ACCEPT"
		fi
		[[ $res == ok ]] || mismatch=1
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pname" "$c" "$reg" "$want" "$V" "$res" "$M" >>reports/matrix.tsv
		echo "$pname $c@$reg: want $want, got $V ($res)"
	done <"$WORK/cases.tsv"
	policy_yaml "$pname" | kubectl delete -f - --wait=true >/dev/null
	sleep 5
done

{
	echo "# Admission matrix"
	echo
	echo "Run $(date -u +%Y-%m-%dT%H:%M:%SZ). Kyverno chart $KYVERNO_CHART, policy-controller $PC_VERSION, cosign $COSIGN2 and $COSIGN3, kind node \`${NODE_IMAGE%@*}\`."
	echo
	echo "| case | registry | cosign verify | $(printf '%s | ' "${POLICIES[@]%% *}")"
	echo "|---|---|---|$(printf -- '---|%.0s' "${POLICIES[@]}")"
	while IFS=$'\t' read -r c reg image key fmt base; do
		[[ $c == case ]] && continue
		row="| $c | $reg | $base |"
		for p in "${POLICIES[@]}"; do
			cell=$(awk -F'\t' -v p="${p%% *}" -v c="$c" -v r="$reg" '$1==p && $2==c && $3==r {print ($6=="ok" ? $5 : "**" $6 "** (" $5 ")")}' reports/matrix.tsv)
			row+=" $cell |"
		done
		echo "$row"
	done <"$WORK/cases.tsv"
	echo
	echo "Expected: allow when the image is signed with the trusted key in a format the policy accepts (Kyverno: both; policy-controller: the one it is configured for), else deny."
	echo
	echo "Trust roots: every policy trusts only the static public key k1 generated for this run. policy-controller runs with TUF disabled (\`-disable-tuf=true\`), so it loads no public Sigstore root; its key authority sets no \`ctlog\`. Kyverno's attestor sets \`ctlog.insecureIgnoreTlog\` and \`ctlog.insecureIgnoreSCT\`. No case uses keyless signing, Fulcio or Rekor, so no case depends on the public Sigstore root and none is excluded."
	echo
	echo "## Messages for mismatches"
	echo
	awk -F'\t' 'NR>1 && $6!="ok" {printf "- %s, %s@%s: %s\n", $1, $2, $3, $7}' reports/matrix.tsv
} >reports/matrix.md
cat reports/matrix.md
exit $mismatch
