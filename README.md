# sigverify-conformance

Do Kubernetes admission controllers admit exactly the images that `cosign verify` accepts?

cosign v3 signs in the new Sigstore bundle format by default. This fixture signs
the same tiny images in every format cosign v2 and v3 produce, with static keys
and with "keyless" certificates from a local test CA. It pushes them to two
registries (one with the OCI 1.1 referrers API, one without) and asks Kyverno
and sigstore policy-controller for an admission verdict on each. The expected
verdict is exact by construction: allow only when the image is signed by the
signer the policy trusts, in a format the policy accepts.

Write-up on Medium: [108 of 112: Do Kubernetes Admission Controllers Agree With Cosign?](https://medium.com/@harshitnagila555/108-of-112-do-kubernetes-admission-controllers-agree-with-cosign-e23da87a488b)

## Measured results (2026-12-02)

Kyverno v1.20.0 (chart 3.10.0) and v1.19.2 (chart 3.9.2), policy-controller v0.15.1,
cosign v2.6.5 and v3.1.4, kind node v1.34.0. 14 cases (7 per registry) × 8 policies.
Full matrix: [`reports/matrix.md`](reports/matrix.md); raw rows with admission
messages: [`reports/matrix.tsv`](reports/matrix.tsv).

**108 of 112 verdicts were correct. The 4 wrong ones: 2 false accepts and 2 false rejects.**

| column | controller | policy | trusts | correct | wrong |
|---|---|---|---|---|---|
| kyverno-ivp | Kyverno v1.20.0 | ImageValidatingPolicy, key | k1; legacy + bundle | 14/14 | |
| kyverno-ivp-keyless | Kyverno v1.20.0 | ImageValidatingPolicy, keyless, identity pinned with `subject` | team-a | 14/14 | |
| kyverno-ivp-subjexpr | Kyverno v1.20.0 | ImageValidatingPolicy, keyless, identity pinned only with `subjectExpression` | team-a | 12/14 | **false accept**: team-b's image, on both registries |
| pc-simplesigning | policy-controller v0.15.1 | key, simple signing | k1; legacy | 14/14 | |
| pc-bundle | policy-controller v0.15.1 | key, `signatureFormat: bundle` | k1; bundle | 12/14 | false reject: the v3 bundle, on both registries |
| pc-keyless | policy-controller v0.15.1 | keyless, CA from a TrustRoot | team-a; legacy | 14/14 | |
| kyverno119-cpol | Kyverno v1.19.2 | ClusterPolicy `verifyImages`, default type (Cosign), key | k1; legacy | 14/14 | |
| kyverno119-cpol-bundle | Kyverno v1.19.2 | ClusterPolicy `verifyImages`, `type: SigstoreBundle`, key | k1; bundle | 14/14 | |

Cases, each on zot and on registry:2: unsigned; signed with k1 by cosign v2
(legacy), by cosign v3 in legacy format and by cosign v3 in its default bundle
format; a v3 bundle signed with another key (k2); and two keyless signatures from
the same test CA and issuer, one for subject `https://ci.sigverify.test/team-a/release`
(team-a) and one for `…/team-b/release` (team-b).

What it shows:

1. **False accept: kyverno#18759 reproduces on the released Kyverno v1.20.0.**
   An ImageValidatingPolicy whose keyless identity pins the subject only through
   `subjectExpression` (`'^https://ci.sigverify.test/team-a/release$'`) admitted
   the image signed by team-b, on both registries, in two separate runs. The
   same identity written with `subject` denies it. The expression is never
   applied, so any certificate from the trusted CA and issuer passes.
   [kyverno/kyverno#18759](https://github.com/kyverno/kyverno/issues/18759)
   (open) reports this from source on `main`; this is the admission-level
   reproduction. Tested with classic (legacy-format) keyless signatures only.
2. **policy-controller v0.15.1 can't admit a key-signed cosign v3 bundle**, which
   is cosign v3's default output. In bundle mode it refuses the key authority:
   `when using the new bundle format, the authority must be keyless`. This
   reproduces [sigstore/policy-controller#1958](https://github.com/sigstore/policy-controller/issues/1958)
   (open). It fails closed; signing with `--new-bundle-format=false` works.
3. **kyverno#16664 does not reproduce with cosign v3.1.4.** Kyverno v1.19.2's
   `type: SigstoreBundle` found the v3 bundle on registry:2, which has no referrers
   API (HTTP 404), through the `sha256-<digest>` fallback tag. cosign v3.1.4 writes
   that index entry with `artifactType: application/vnd.dev.sigstore.bundle.v0.3+json`,
   so the filter the issue describes keeps it. The issue reports cosign v3.1.0
   writing `application/vnd.oci.empty.v1+json` there, on GHCR; neither was tested
   here. [kyverno/kyverno#16664](https://github.com/kyverno/kyverno/issues/16664) is open.
   Kyverno v1.19's default `type: Cosign` reads only legacy `.sig` signatures;
   bundles need `type: SigstoreBundle`. v1.20 refuses `kyverno.io/v1`
   ClusterPolicy objects altogether.
4. **Everything else held.** Unsigned images, k2-signed images and team-b's
   image were denied by every other policy, on both registries.

What each controller needed to trust a private CA, without public Sigstore:

- **policy-controller v0.15.1:** `keyless.ca-cert` can't hold a CA certificate.
  Inline `data` is validated as a public key ("invalid value"), and so is a
  `secretRef` ("contains an invalid public key: unknown Public key PEM file type:
  CERTIFICATE"). The route that works is a `TrustRoot` with `sigstoreKeys`,
  referenced by `trustRootRef`. Validation still wants `url` or `ca-cert`, so the
  policy sets a `url` that is never contacted.
- **Kyverno v1.20.0:** every keyless attestor loads a Sigstore trust root over
  TUF, even with `roots` or `trustedRoot` set and the log and SCTs ignored (only
  key and certificate attestors skip it). The trust root must also list a Rekor
  key, even with the log ignored. And the TUF client is shared across the
  admission controller: once a keyless policy had used the default mirror, a
  later policy's `tuf.mirror` was ignored until the pod restarted. The fixture
  serves the test CA from a local TUF repository.

## Run it

The code is public for reading; for permission to use it, open an issue.

Needs Docker, kind (tested with v0.30.0), kubectl, helm, openssl and python3.
`make tools` downloads cosign v2, cosign v3 and crane into `.bin/` with SHA-256
checks, and creates a venv there with python-tuf.

```sh
make kind-up   # kind cluster, zot + registry:2 on kind's network, Kyverno v1.20, policy-controller
make matrix    # test CA and keys, sign fresh images, cosign baseline, the six v1.20/policy-controller columns
make legacy    # swap Kyverno v1.20 for v1.19.2 and add its two ClusterPolicy columns
make check     # compare the 112 verdicts of this run with the committed report
make kind-down # delete the cluster and both registries
```

CI does all of this on a fresh runner whenever the scripts or the report change
([`ci.yaml`](.github/workflows/ci.yaml)).

How it works:

- `scripts/sign.sh` makes the keys and the test CA (its leaf certificates carry
  the SAN URI subject and the Fulcio OIDC-issuer extensions), builds one image per
  case with a fresh digest, signs it, and records what `cosign v3 verify` says.
- `scripts/matrix.sh` applies one policy at a time. For each case it sends a Pod
  as a server-side dry run, so the admission webhooks run but no image is pulled.
- The registries and the local TUF repository sit on kind's Docker network
  (the registries at private addresses, the TUF repository on the gateway), all
  plain HTTP.

## Limits

- **No public Sigstore.** No Fulcio, no Rekor, no CT log: every signature is made
  without a log upload, and every policy ignores the log and SCTs. The keyless
  certificates come from a local CA. The log key in the local trusted root is a
  throwaway that nothing is signed with.
- **policy-controller runs with TUF disabled** (`-disable-tuf=true`) and loads no
  public root. Its key authorities trust only k1; its keyless authority trusts
  the test CA through a TrustRoot. Kyverno's keyless columns get the same CA from
  the local TUF repository. No case depends on the public Sigstore root, so none
  is excluded. (In the recorded run the public TUF mirror wasn't reachable from the
  cluster either: a DNS search domain sent those lookups to a local server.)
- **Keyless signatures are legacy format only.** A keyless bundle needs a log
  entry or a timestamp for its signing time, so the bundle path of #18759 isn't
  tested.
- **One run per column**, except that the false accept was run twice. One version
  per controller line. The v1.19.2 columns run in the same cluster after
  uninstalling v1.20, against the same signed cases.
- policy-controller comes from the newest Helm chart (0.10.8, app 0.13.1), with
  its CRDs and the v0.15.1 image pinned by digest. The chart's hook image
  `cgr.dev/chainguard/kubectl:latest-dev` is the chart default and is not pinned.
- The test cluster's etcd keeps its data on tmpfs and skips fsync (`kind.yaml`),
  because on a slow disk the API server otherwise restarts in a loop. This
  changes cluster durability, not admission verdicts.

## License

All rights reserved; see [LICENSE](LICENSE).
