# PQGC-06-C2: subfield evaluation lowering

**PARTIAL | STAGING_ONLY | UNVERIFIED**. The result applies to field kernels. Full Flock/SHZ verification, garbling, authority and custody remain separate. No broadcast or release.

Base compiler: `3feafa536cffd0c16a9afeeb3e3ea79bab797b8c` (all four push/PR CI runs completed successfully). Native source: Flock `d5050a6baaccec3270c0609dd74c9f8d75dd5f24`, specifically `crates/flock-field/src/gf2_128.rs` and `gf2_256.rs`. GSV pin: `af374b4a5bb5a805ecaea749c61ff446986e8f10`. Prior sidecar Karatsuba component: `76c5cb1fca2c0d05863472b39fd0850a74887345`, `integrations/flock-gym/pqgc06-math/field.rs`. All these pins are independent of the new clear model.

## Construction and exact check

Let F be Flock's binary field with modulus t^128+t^7+t^2+t+1. Embed the AES field K=GF(256) by finding a root r of Z^8+Z^4+Z^3+Z+1 in F. The deterministic search obtains r=`3d5bd35c94646a247573da4a5f7710ed` in the little-coefficient GHASH basis. The 128 elements r^j t^i (0<=j<8, 0<=i<16) form a basis over GF(2), verified by binary elimination. Thus each field element is a polynomial of degree at most 15 in t, with K coefficients. Use public binary linear maps to change basis and evaluate both polynomials at the 31 distinct AES bytes 0..30. Their product has degree at most 30; reconstruct using the public Lagrange polynomials and reduce in F. The post-map combines interpolation, embedding and reduction. The coefficient matrix is verified on all 16,384 pairs (t^i,t^j) of the original binary basis, along with 961 interpolation cardinality checks. Since both the reference and the constructed map are bilinear over GF(2), equality on every basis pair implies equality on every input pair. This argument and the exhaustive coefficients are computational evidence; no formal Lean certificate is claimed.

Every dynamic nonlinear operation is one of 31 GF(256) products. Each uses three levels of polynomial Karatsuba (27 ANDs), followed by AES reduction using XOR only. The basis change, evaluation, interpolation and modulus reduction use only XOR gates. A public six-bit block subset-XOR cache minimizes XOR count within the tested block widths 1..8. The gate compiler shares identical subset XORs within a block and performs public constant folding. The receipt's 32-bit graph checksum is diagnostic, while the proposed GSV harness hashes the expanded topology with SHA-256.

| Dynamic F128 product | ANDs | XORs | Total logical gates |
|---|---:|---:|---:|
| Schoolbook | 16,384 | 16,637 | 33,021 |
| Polynomial Karatsuba | 2,187 | 12,608 | 14,795 |
| Subfield evaluation | 837 | 23,623 | 24,460 |

837 is 61.73% fewer ANDs than the existing recursive Karatsuba construction; it costs 11,015 additional XORs. These are exact logical gate counts on the clear graph with independent dynamic inputs. Under a 16-byte-per-AND model with no dead gates, the per-product ciphertext projections are 13,392 and 34,992 bytes respectively. Neither projection establishes observed physical writer size. The whole-verifier cost remains unknown: many native multiplications are by constants, squarings or in setup/inversion, and many intermediate wires can share work. The tradeoff in real CPU time remains to be measured.

Other new kernels: F128 square (0 ANDs, 201 XORs), public constant multiplication (0 ANDs, 3,779 XORs for the measured constant), F256 dynamic multiplication (2,511 ANDs; Flock's extension u^2+u+t^-1), F256 square (0 ANDs, 533 XORs). The 127-exponent addition chain for F128 inversion uses ten dynamic products and direct linear Frobenius maps; including the explicit nonzero flag it emits 8,497 ANDs and 255,550 XORs. Zero maps to zero and raises the invalid flag; a verifier must enforce it when inverting. Fixed multipliers must really be fixed by the verifier; do not turn proof-dependent values into public constants.

## Evidence and reproduction

`field_receipt.json` records the executed clear model (37 dynamic base pairs, five inverse cases, twelve extension products and squares, unchanged topology for each tested family). The native library and GSV harness are separate execution gates.

```sh
node research/pqgc06/compiler/wire_field.js | diff - research/pqgc06/compiler/field_receipt.json
sha256sum -c research/pqgc06/compiler/FIELD_SHA256SUMS
```

The workflow `.github/workflows/pqgc06-field.yml` builds a local component harness with the pinned Flock and GSV checkouts, generates 76 native differential cases, then executes six fresh separate-process GSV sessions (three public inputs for each of Karatsuba and subfield evaluation). It checks native outputs, expanded topology identity across values, selected-label mutation rejection, actual ciphertext counts and local setup/selection bytes. It records the resolved Cargo.lock hash from the disposable build; an independently pinned lockfile remains to be retained for a follow-up. Only aggregate receipts are emitted. No peer-supplied graph or wallet is involved. This small gym has a trusted topology and honest setup, not malicious-garbler security. It uses the existing GSV APIs via external dependencies, not copied upstream sources.

## Next

1. Complete the hosted field/native/GSV controls and retain actual physical writer receipts. Keep the measured clear model separate from the native and garbled execution receipts.
2. Extend the same graph lowering to the transcript replay with a machine-readable accepting 29-row Flock schedule and a distinct 30-row SHZ schedule. Use actual proof/cap/record inputs, never expected challenges as data. The scaled F128 slot can now use the field kernel. Match every squeeze and nonce and enforce all fork joins. Preserve early-abort prefixes only as negative observations.
3. Profile the dynamic multiplication mix and share constant, squaring, Frobenius and evaluation maps across wiring, sparse matrix, assist and opening arithmetic. Merge all outputs into a single verifier acceptance bit. Compare the complete native tape and separately evaluated GSV sessions before measuring physical size. Any unclosed PCS claim blocks completion.
4. Only a complete accepted/rejected verifier-controlled output can proceed to the isolated Signet dispute harness. Keep every qualification and authorization flag false.
