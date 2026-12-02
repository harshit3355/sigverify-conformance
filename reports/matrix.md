# Admission matrix

Run 2026-12-02T13:50:09Z. kyverno-* columns: Kyverno chart 3.10.0 (v1.20.0); kyverno119-*: chart 3.9.2 (v1.19.2). policy-controller v0.15.1, cosign v2.6.5 and v3.1.4, kind node `kindest/node:v1.34.0`.

| case | registry | cosign verify | kyverno-ivp | kyverno-ivp-keyless | kyverno-ivp-subjexpr | pc-simplesigning | pc-bundle | pc-keyless | kyverno119-cpol | kyverno119-cpol-bundle | 
|---|---|---|---|---|---|---|---|---|---|---|
| unsigned | zot | reject | deny | deny | deny | deny | deny | deny | deny | deny |
| v2-legacy | zot | accept | allow | deny | deny | allow | deny | deny | allow | deny |
| v3-legacy | zot | accept | allow | deny | deny | allow | deny | deny | allow | deny |
| v3-bundle | zot | accept | allow | deny | deny | deny | **false reject** (deny) | deny | deny | allow |
| v3-bundle-k2 | zot | reject | deny | deny | deny | deny | deny | deny | deny | deny |
| keyless-a | zot | accept | deny | allow | allow | deny | deny | allow | deny | deny |
| keyless-b | zot | reject | deny | deny | **FALSE ACCEPT** (allow) | deny | deny | deny | deny | deny |
| unsigned | dist | reject | deny | deny | deny | deny | deny | deny | deny | deny |
| v2-legacy | dist | accept | allow | deny | deny | allow | deny | deny | allow | deny |
| v3-legacy | dist | accept | allow | deny | deny | allow | deny | deny | allow | deny |
| v3-bundle | dist | accept | allow | deny | deny | deny | **false reject** (deny) | deny | deny | allow |
| v3-bundle-k2 | dist | reject | deny | deny | deny | deny | deny | deny | deny | deny |
| keyless-a | dist | accept | deny | allow | allow | deny | deny | allow | deny | deny |
| keyless-b | dist | reject | deny | deny | **FALSE ACCEPT** (allow) | deny | deny | deny | deny | deny |

Policies (signers they trust, formats they accept): kyverno-ivp sv-kyverno legacy,bundle k1; kyverno-ivp-keyless sv-kyverno legacy,bundle id-a; kyverno-ivp-subjexpr sv-kyverno legacy,bundle id-a; pc-simplesigning sv-pc legacy k1; pc-bundle sv-pc bundle k1; pc-keyless sv-pc legacy id-a; kyverno119-cpol sv-kyverno legacy k1; kyverno119-cpol-bundle sv-kyverno bundle k1; 

Expected: allow when the case's signer and format are both in the policy's lists, else deny. Signers: k1 and k2 are static keys; id-a and id-b are leaf certificates from one local test CA with the same issuer (https://issuer.sigverify.test) and different subjects (https://ci.sigverify.test/team-a/release, https://ci.sigverify.test/team-b/release). The cosign verify column checks k1 for key cases and the id-a identity for keyless cases.

Trust roots: key policies trust only the static public key k1; keyless policies trust only the local test CA and the id-a identity. No Fulcio, no Rekor, no public Sigstore root: every signature is made without a transparency-log upload, and every policy ignores the log and SCTs (Kyverno `insecureIgnoreTlog`/`insecureIgnoreSCT`, `rekor.ignoreTlog`/`ctlog.ignoreSCT` in the v1.19 ClusterPolicy; policy-controller sets no `ctlog` and `insecureIgnoreSCT`). policy-controller runs with TUF disabled (`-disable-tuf=true`); its keyless authority reads the test CA from a TrustRoot (`sigstoreKeys`). Kyverno's keyless attestors always load a trust root over TUF, so they get the test CA from a local TUF repository (`scripts/tufrepo.py`, served on the kind gateway) whose trusted root also lists a throwaway, never-used log key that Kyverno requires. No case depends on the public Sigstore root, so none is excluded.

## Messages for mismatches

- kyverno-ivp-subjexpr, keyless-b@zot: admitted (no message)
- kyverno-ivp-subjexpr, keyless-b@dist: admitted (no message)
- pc-bundle, v3-bundle@zot: Error from server (BadRequest): error when creating "STDIN": admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: sv-verify: spec.containers[0].image 172.18.0.250:5000/sv/v3-bundle@sha256:5f4f4590e9dfaebbd896c75eb5f86d91b6a6178e68caf70d63cbe386a4526d85 constructing checkOpts for trusted: when using the new bundle format, the authority must be keyless 
- pc-bundle, v3-bundle@dist: Error from server (BadRequest): error when creating "STDIN": admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: sv-verify: spec.containers[0].image 172.18.0.251:5000/sv/v3-bundle@sha256:a94613361c9b2087f306335d580f932f76e6dba3dec29ff09ef51fe6945c80fa constructing checkOpts for trusted: when using the new bundle format, the authority must be keyless 
