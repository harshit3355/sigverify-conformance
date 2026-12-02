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
	docker inspect "$name" >/dev/null 2>&1 ||
		docker run -d --name "$name" --network kind --ip "${addr%:*}" "$image" >/dev/null
done

retry() { "$@" || { sleep 10; "$@"; }; } # chart downloads time out on a slow link
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo add sigstore https://sigstore.github.io/helm-charts >/dev/null 2>&1 || true

# Kyverno: only the admission controller; reports and background scans would
# only add noise to a dry-run matrix.
retry helm upgrade --install kyverno kyverno/kyverno --version "$KYVERNO_CHART" \
	-n kyverno --create-namespace --wait --timeout 15m \
	--set backgroundController.enabled=false --set cleanupController.enabled=false \
	--set reportsController.enabled=false

# policy-controller: the newest chart (its CRDs, which it always renders) with the
# v0.15.1 image. The chart's CRDs already carry every field the policies here use.
# TUF is off: every policy here uses a static key and no transparency log, and
# the webhook otherwise panics at start when it cannot reach the TUF mirror.
retry helm upgrade --install policy-controller sigstore/policy-controller --version "$PC_CHART" \
	-n cosign-system --create-namespace --wait --timeout 15m \
	--set webhook.image.repository="$PC_IMAGE" --set webhook.image.version="$PC_DIGEST" \
	--set webhook.extraArgs.disable-tuf=true

kubectl create namespace sv-kyverno --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create namespace sv-pc --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label namespace sv-pc policy.sigstore.dev/include=true --overwrite >/dev/null
kubectl get pods -A -o wide | grep -E "kyverno|cosign-system"
