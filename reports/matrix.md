# Admission matrix

Run 2026-12-02T11:40:00Z. Kyverno chart 3.10.0, policy-controller v0.15.1, cosign v2.6.5 and v3.1.4, kind node `kindest/node:v1.34.0`.

| case | registry | cosign verify | kyverno-ivp | pc-simplesigning | pc-bundle | 
|---|---|---|---|---|---|
| unsigned | zot | reject | deny | deny | deny |
| v2-legacy | zot | accept | allow | allow | deny |
| v3-legacy | zot | accept | allow | allow | deny |
| v3-bundle | zot | accept | allow | deny | **false reject** (deny) |
| v3-bundle-k2 | zot | reject | deny | deny | deny |
| unsigned | dist | reject | deny | deny | deny |
| v2-legacy | dist | accept | allow | allow | deny |
| v3-legacy | dist | accept | allow | allow | deny |
| v3-bundle | dist | accept | allow | deny | **false reject** (deny) |
| v3-bundle-k2 | dist | reject | deny | deny | deny |

Expected: allow when the image is signed with the trusted key in a format the policy accepts (Kyverno: both; policy-controller: the one it is configured for), else deny.

Trust roots: every policy trusts only the static public key k1 generated for this run. policy-controller runs with TUF disabled (`-disable-tuf=true`), so it loads no public Sigstore root; its key authority sets no `ctlog`. Kyverno's attestor sets `ctlog.insecureIgnoreTlog` and `ctlog.insecureIgnoreSCT`. No case uses keyless signing, Fulcio or Rekor, so no case depends on the public Sigstore root and none is excluded.

## Messages for mismatches

- pc-bundle, v3-bundle@zot: Error from server (BadRequest): error when creating "STDIN": admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: sv-verify: spec.containers[0].image 172.18.0.250:5000/sv/v3-bundle@sha256:dfe8a34bbe1fa510d77e2646ccb2189297f3341800c3e206e41a51464de53754 constructing checkOpts for k1: when using the new bundle format, the authority must be keyless 
- pc-bundle, v3-bundle@dist: Error from server (BadRequest): error when creating "STDIN": admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: sv-verify: spec.containers[0].image 172.18.0.251:5000/sv/v3-bundle@sha256:0308ec0a4cb66eeb1b5767f0018557affdd3be733a9c57fac3aaba70e886fe7f constructing checkOpts for k1: when using the new bundle format, the authority must be keyless 
