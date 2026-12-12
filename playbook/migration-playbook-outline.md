# Post-quantum migration playbook — outline (v0.1)

Audience: small organisations and small teams inside larger ones.
Promise: plain English, mapped to standards, finishable in 90 days for a first pass.

## 1. Why move now

- Harvest now, decrypt later: data captured today can be decrypted when a cryptographically relevant quantum computer exists.
- Migration takes years: inventory, vendor dependencies, certificate lifecycles, and embedded systems move slowly.
- Standards are final: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205).

## 2. Finding → fix map

| Scanner finding | Risk | Migration direction |
|---|---|---|
| RSA key generation/use | Shor-broken key establishment/signatures | ML-KEM for key establishment; ML-DSA for signatures; hybrid during transition |
| ECDSA signatures | Shor-broken signatures | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for hash-based preference |
| ECDH / X25519 | Shor-broken key agreement; recorded sessions exposed | Hybrid ML-KEM + classical (e.g. X25519MLKEM768 in TLS 1.3) |
| Finite-field DH | Shor-broken key agreement | Hybrid ML-KEM key establishment |
| DSA | Shor-broken signatures | ML-DSA or SLH-DSA |
| MD5 / SHA-1 | Classically collision-broken | SHA-256 or SHA-3; re-issue affected signatures |
| TLS 1.0/1.1, SSL | Legacy protocol risk; blocks PQC key exchange | TLS 1.3 required; enable hybrid groups as stacks support them |

## 3. The 90-day first pass

**Days 1–14 — Inventory.** Run the scanner on codebases; list TLS endpoints and certificates; record data sensitivity and retention per system. Output: a cryptography inventory a non-specialist can read.

**Days 15–30 — Prioritise.** Score findings by harvest-now-decrypt-later exposure (sensitivity × retention × algorithm). Long-retention, high-sensitivity data on RSA/ECDH goes first. Identify vendor dependencies that block migration.

**Days 31–60 — Hybrid pilot.** Enable hybrid ML-KEM key exchange on one non-critical TLS service; test interoperability, latency, and failure modes. Draft certificate migration plan (ML-DSA) with your CA/provider.

**Days 61–90 — Rollout plan.** Sequence remaining systems by exposure score; set procurement language requiring PQC roadmaps from vendors; schedule re-scans quarterly; brief leadership on residual risk and timelines.

## 4. Hybrid deployment notes

- Hybrid key establishment (classical + ML-KEM) protects against both classical cryptanalysis of new algorithms and quantum attacks on classical ones during transition.
- Prefer TLS 1.3; test middlebox compatibility before enforcing hybrid groups.
- Crypto-agility: centralise algorithm choices so the next migration is a configuration change, not a rewrite.

## 5. What "done" looks like

- Inventory exists and is re-scanned on a cadence.
- Highest-exposure flows run hybrid PQC key establishment.
- Signature migration (ML-DSA) is scheduled with certificate owners.
- Vendors have dated PQC commitments or replacement plans.
- Residual quantum-vulnerable usage is documented with owners and dates.

## 6. Worked examples (to be added in v0.3)

- Sample scan report → prioritised fix list.
- TLS endpoint report → hybrid enablement checklist.
- Small-team budget and time estimates per phase.
