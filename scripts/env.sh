# shellcheck shell=bash disable=SC2034 # sourced; the scripts use these
# Pinned versions and fixed addresses, sourced by every script.
# Registries sit on kind's Docker network at private (RFC 1918) addresses:
# go-containerregistry, which cosign, Kyverno and policy-controller all use,
# talks plain HTTP to those, so no TLS setup is needed.
CLUSTER=sigverify
# kind v0.30.0's default node; v1.36 nodes need a newer kind (kubeadm never comes up)
NODE_IMAGE=kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a
KYVERNO_CHART=${KYVERNO_CHART:-3.10.0} # Kyverno v1.20.0
KYVERNO_LEGACY_CHART=3.9.2 # Kyverno v1.19.2, the newest that still runs kyverno.io/v1 ClusterPolicy
PC_CHART=0.10.8      # newest chart (app 0.13.1, and its CRDs); the image below is v0.15.1
PC_VERSION=v0.15.1
PC_IMAGE=ghcr.io/sigstore/policy-controller/policy-controller
PC_DIGEST=sha256:0492bb264fb1d9bdc8e3f343ef542cc85b7dd7c7fd8d9524b453c2bd31a1d128
COSIGN2=v2.6.5
COSIGN3=v3.1.4
GGCR=v0.22.1 # crane
ZOT_IMAGE=ghcr.io/project-zot/zot-linux-amd64:v2.1.22@sha256:46f688dc26315a35a247e1784368829e66a67bf91de94c7d8d1645044fac1d5b
DIST_IMAGE=registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
ZOT=172.18.0.250:5000  # implements the OCI 1.1 referrers API
DIST=172.18.0.251:5000 # registry:2, no referrers API (cosign falls back to a tag)
TUF=172.18.0.1:8099    # kind network gateway: matrix.sh serves the local TUF repo here
# Keyless cases: a local test CA stands in for Fulcio and writes these into its
# leaf certificates (no Fulcio, no Rekor, nothing public).
ISSUER=https://issuer.sigverify.test        # OIDC issuer extension
SUBJECT_A=https://ci.sigverify.test/team-a/release # the identity keyless policies trust
SUBJECT_B=https://ci.sigverify.test/team-b/release # same CA and issuer, another subject
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=$ROOT/.bin
WORK=$ROOT/.work # keys, certificates and digests of the current run
export PATH=$BIN:$PATH
