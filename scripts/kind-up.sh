#!/usr/bin/env bash
# Creates the kind cluster, the two registries on kind's network, Kyverno and
# policy-controller. Safe to rerun.
set -euo pipefail
. "$(dirname "$0")/env.sh"

kind get clusters 2>/dev/null | grep -qx "$CLUSTER" ||
	kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --config "$ROOT/kind.yaml" --wait 10m
kubectl config use-context "kind-$CLUSTER" >/dev/null

for r in "sv-zot $ZOT $ZOT_IMAGE" "sv-dist $DIST $DIST_IMAGE"; do
	read -r name addr image <<<"$r"
	docker start "$name" >/dev/null 2>&1 ||
		docker run -d --name "$name" --network kind --ip "${addr%:*}" "$image" >/dev/null
done

retry() { "$@" || { sleep 10; "$@"; }; } # chart downloads time out on a slow link
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo add sigstore https://sigstore.github.io/helm-charts >/dev/null 2>&1 || true

# Pulls every image a chart uses into the node first, with retries: on a flaky
# link containerd gives up at the first connection reset, and Helm's hook and
# rollout deadlines run out while the kubelet backs off.
prepull() { # helm chart args
	mkdir -p "$WORK"
	retry helm template x "$@" >"$WORK/chart.yaml"
	grep -oE 'image: *"?[^" ]+' "$WORK/chart.yaml" | sed -E 's/image: *"?//' | sort -u | while read -r img; do
		docker exec "$CLUSTER-control-plane" crictl inspecti "$img" >/dev/null 2>&1 && continue
		for _ in $(seq 1 20); do docker exec "$CLUSTER-control-plane" crictl pull "$img" >/dev/null 2>&1 && break; sleep 5; done
	done
}

# Kyverno: only the admission controller; reports and background scans would
# only add noise to a dry-run matrix.
KY=(kyverno/kyverno --version "$KYVERNO_CHART" -n kyverno
	--set backgroundController.enabled=false --set cleanupController.enabled=false
	--set reportsController.enabled=false)
# policy-controller: the newest chart (its CRDs, which it always renders) with the
# v0.15.1 image. The chart's CRDs already carry every field the policies here use.
# TUF is off: every policy here trusts a static key or the local test CA, and the
# webhook otherwise panics at start when it cannot reach the TUF mirror.
PC=(sigstore/policy-controller --version "$PC_CHART" -n cosign-system
	--set webhook.image.repository="$PC_IMAGE" --set webhook.image.version="$PC_DIGEST"
	--set webhook.extraArgs.disable-tuf=true)
prepull "${KY[@]}"
retry helm upgrade --install kyverno "${KY[@]}" --create-namespace --wait --timeout 15m
# Install once: its webhook then owns fields of its own webhook configuration,
# so a later server-side-apply upgrade conflicts (as `make legacy` would).
if ! helm status policy-controller -n cosign-system >/dev/null 2>&1; then
	prepull "${PC[@]}"
	retry helm upgrade --install policy-controller "${PC[@]}" --create-namespace --wait --timeout 15m
fi

kubectl create namespace sv-kyverno --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create namespace sv-pc --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label namespace sv-pc policy.sigstore.dev/include=true --overwrite >/dev/null
kubectl get pods -A -o wide | grep -E "kyverno|cosign-system"
