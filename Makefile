# make kind-up matrix   build the fixture, sign the cases, run the matrix
# make kind-down        delete the cluster and the two registries
SHELL := bash
.PHONY: tools kind-up sign matrix kind-down

tools:
	scripts/tools.sh

kind-up: tools
	scripts/kind-up.sh

sign: tools
	scripts/sign.sh

matrix: sign
	scripts/matrix.sh

kind-down:
	. scripts/env.sh && kind delete cluster --name $$CLUSTER; docker rm -f sv-zot sv-dist
