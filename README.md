# sigverify-conformance

Do Kubernetes admission controllers admit exactly the images that `cosign verify` accepts?

cosign v3 signs in the new Sigstore bundle format by default. This fixture signs
the same tiny images in every format cosign v2 and v3 produce, pushes them to two
registries (one with the OCI 1.1 referrers API, one without), and asks Kyverno
and sigstore policy-controller for an admission verdict on each. The expected
verdict is exact by construction: allow only when the image is signed with the
trusted key in a format the policy accepts.

## Measured results (2026-12-02)

Kyverno v1.20.0 (chart 3.10.0), policy-controller v0.15.1, cosign v2.6.5 and v3.1.4, kind node v1.34.0.
Full output: [`reports/matrix.md`](reports/matrix.md), raw rows with admission messages: [`reports/matrix.tsv`](reports/matrix.tsv).

| case | registry | `cosign verify` | Kyverno ImageValidatingPolicy | policy-controller, simple signing | policy-controller, bundle |
|---|---|---|---|---|---|
| unsigned | zot | reject | deny | deny | deny |
| v2-legacy | zot | accept | allow | allow | deny (format not enabled) |
| v3-legacy | zot | accept | allow | allow | deny (format not enabled) |
| v3-bundle | zot | accept | allow | deny (format not enabled) | **deny: false reject** |
| v3-bundle-k2 | zot | reject | deny | deny | deny |
| unsigned | registry:2 | reject | deny | deny | deny |
| v2-legacy | registry:2 | accept | allow | allow | deny (format not enabled) |
| v3-legacy | registry:2 | accept | allow | allow | deny (format not enabled) |
| v3-bundle | registry:2 | accept | allow | deny (format not enabled) | **deny: false reject** |
| v3-bundle-k2 | registry:2 | reject | deny | deny | deny |

What it shows:

1. **No false accept anywhere.** Unsigned images and images signed with the
   wrong key (k2) were denied by all three policies on both registries.
2. **Kyverno's ImageValidatingPolicy got 10 of 10 right**, including a cosign v3
   bundle on `registry:2`, which has no referrers API, so the bundle sits in the
   `sha256-<digest>` fallback tag.
   [kyverno/kyverno#16664](https://github.com/kyverno/kyverno/issues/16664) (open)
   reports that the legacy `verifyImages` path misses exactly these signatures.
   That path can't be tested on v1.20: the admission webhook refuses to create
   `kyverno.io/v1` ClusterPolicy objects ("Kyverno v1.20 removed execution of
   legacy kyverno.io policy types").
3. **policy-controller v0.15.1 can't admit a key-signed cosign v3 bundle, which is
   cosign v3's default output.** In simple-signing mode it doesn't see the
   bundle. In bundle mode it refuses the policy's key authority outright:
   `when using the new bundle format, the authority must be keyless`. It fails
   closed, and legacy-format signatures still work, so signing with
   `--new-bundle-format=false` is the workaround (the v3-legacy rows). This
   reproduces [sigstore/policy-controller#1958](https://github.com/sigstore/policy-controller/issues/1958) (open).

## Run it

Needs Docker, kind (tested with v0.30.0), kubectl and helm. cosign v2, cosign v3
and crane are downloaded into `.bin/` with SHA-256 checks.

```sh
make kind-up   # kind cluster, zot + registry:2 on kind's network, Kyverno, policy-controller
make matrix    # sign fresh images, cosign baseline, admission verdicts; exits 1 on any mismatch
make kind-down # delete the cluster and both registries
```

How it works:

- `scripts/sign.sh` builds one image per case with a fresh digest, signs it, and
  records what `cosign v3 verify --key k1.pub` says.
- `scripts/matrix.sh` applies one policy at a time. For each case it sends a Pod
  as a server-side dry run, so the admission webhooks run but no image is pulled.
- Both registries sit on kind's Docker network at private addresses, which
  cosign, Kyverno and policy-controller all reach over plain HTTP.

## Limits

- **Keys only.** No keyless signing, no Fulcio certificates, no Rekor
  transparency log, no SCTs: every signature is made with `--tlog-upload=false`,
  and every policy trusts only the static key k1. Keyless bugs such as
  [kyverno/kyverno#18759](https://github.com/kyverno/kyverno/issues/18759)
  (ImageValidatingPolicy ignores `subjectExpression`) are not covered. They need
  a local Fulcio/Rekor stack, and the public log would publish signing
  identities.
- **policy-controller runs with TUF disabled** (`-disable-tuf=true`). It loads no
  public Sigstore trust root; its only trust root is the static key k1 in the
  ClusterImagePolicy, which sets no `ctlog`. No case depends on the public root,
  so none is excluded or changed. TUF is off because the webhook panics at start
  when it can't fetch the TUF mirror, which happened on this machine's network.
- **One run, one version of each controller.** Kyverno is tested only through
  ImageValidatingPolicy; v1.20 refuses the legacy ClusterPolicy.
- policy-controller comes from the newest Helm chart (0.10.8, app 0.13.1), with
  its CRDs and the v0.15.1 image pinned by digest. The chart's hook image
  `cgr.dev/chainguard/kubectl:latest-dev` is the chart default and is not pinned.
- The test cluster's etcd keeps its data on tmpfs and skips fsync (`kind.yaml`),
  because on a busy laptop HDD the API server otherwise restarts in a loop. This
  changes cluster durability, not admission verdicts.
