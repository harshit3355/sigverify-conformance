# make kind-up matrix   build the fixture, sign the cases, run the matrix
# make legacy           swap Kyverno v1.20 for v1.19 and add its ClusterPolicy column
# make kind-down        delete the cluster and the two registries
SHELL := bash
.PHONY: tools kind-up sign matrix legacy kind-down

tools:
	scripts/tools.sh

kind-up: tools
	scripts/kind-up.sh

sign: tools
	scripts/sign.sh

matrix: sign
	scripts/matrix.sh

# Same signed cases as the last `make matrix`; no re-signing.
legacy:
	helm uninstall kyverno -n kyverno --wait --timeout 10m
	. scripts/env.sh && KYVERNO_CHART=$$KYVERNO_LEGACY_CHART scripts/kind-up.sh
	scripts/matrix.sh kyverno119-cpol kyverno119-cpol-bundle

kind-down:
	. scripts/env.sh && kind delete cluster --name $$CLUSTER; docker rm -f sv-zot sv-dist
