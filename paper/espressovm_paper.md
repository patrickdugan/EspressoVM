# EspressoVM: Compositional Settlement Assurance, Operational Reliability, and Consensus Limits of Post-Quantum BitVM

**Status:** Research Technical Report (EspressoVM-12 — Compositional Settlement Assurance and Operational Reliability)  
**Target Consensus:** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, invoked externally)  
**Four-Axis Compositional Verdict:**
- **Axis 1 (Structural Compatibility):** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` exact-identity reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 controls; `0/40` published profiles fit directly).
- **Axis 2 (Measured Liveness):** `PREREGISTERED_CONTENDED_HOST_SURVIVAL_CHARACTERIZED_BELOW_95PCT_LB_NO_RELIABILITY_GUARANTEE` (`90` preregistered live Core 31.1 trials on contended shared host with Kaplan-Meier survival curves, exact Clopper-Pearson 95% CIs, and 5-stage settlement latency separation; `n >= 72` all-success dedicated trials required for `CI_lo > 0.95`).
- **Axis 3 (Conditional Settlement Safety):** `COMPOSITIONAL_SMALLSTEP_SAFETY_CONDITIONAL_ON_INCLUSION_MARGIN_CFT_QUORUM_AND_DESTINATION_BINDING` (**82 audited Lean 4.19.0 theorems** across 13 modules, `0 sorry`, `0 custom axioms`, including small-step transitions, reorg eviction, concurrent multi-claim policy isolation, and live 3-process CFT disclosure authority).
- **Axis 4 (Cryptographic Assurance):** **`UNVERIFIED`** (`6/6` reduced dual-pool wrappers `UNVERIFIED`, `0/6` native PQ certificates granted).

---

## Abstract

Optimistic verifiable computation protocols on Bitcoin (BitVM2 and BitVM3) separate off-chain proof verification from on-chain transaction-graph custody. Evaluating hash-based proximity proofs (WHIR) inside symmetric-key garbled circuits protects the *proof layer* against quantum ECDLP compromise, yet leaves the *settlement custody layer* vulnerable whenever presigned Taproot/ECDSA transactions govern payouts and disproves.

We present a **compositional settlement-assurance framework** for **EspressoVM** under unmodified Bitcoin consensus, measuring the operational reliability of every constituent subsystem—formal small-step settlement transitions, live multi-process replicated disclosure authorization, preregistered multi-trial signing and end-to-end Core 31.1 settlement latencies, and matched streaming Spartan-WHIR verification—while explicitly partitioning checked proofs from empirical/architectural models and open conjectures:

1. **Small-Step Compositional Settlement Safety & Concurrent Multi-Claim Isolation (`SmallStepSettlement.lean`, 82 Lean 4.19.0 theorems, `0 sorry`, `0 custom axioms`):** Replacing terminal-outcome assumptions with explicit small-step transitions (`funded -> asserted -> recoverySubmitted -> mineEmptyBlock / confirmRecoveryTentative / reorgRollback -> finalized`), we derive policy immutability, consensus CSV maturity (`assertHeight + Δ ≤ finalHeight`), UTXO mutual exclusion while recovery is confirmed, and conditional settlement safety directly from transition rules—explicitly separating consensus-enforced guards from external transaction-inclusion assumptions. We formally replay the `260,000 sat` Core 31.1 6-block censorship trace step-by-step, prove independent tracking of availability failure, delayed settlement, and reorg eviction, and extend the proof to concurrent multi-claim ledgers (`MultiReach`) proving policy and outpoint isolation (`multi_claim_isolation_censored_a_safe_b`).
2. **Preregistered 90-Trial Liveness-v3 Campaign & 5-Stage Settlement Latency Decomposition (`core31_liveness_v3.json`):** Because dedicated uncontended hardware was unavailable (shared host power-clamped GPU at `180 MHz / P8 / ~18 W`, reducing `search_cuda` from `668 M/s` unloaded to `8.65 M/s`), we preregistered `n = 30` fresh-pool trials across three cohorts (`90` live isolated Bitcoin Core 31.1 + live 3-process disclosure service trials) and report contended-host results strictly at their actual scope. Under identical shared-host load, **published standalone `n=113` CPU (`60 s` budget)** achieved **`30/30` (`100%`, exact Clopper-Pearson 95% CI `[0.8843, 1.0000]`)** with median signing `5.89 s` (`p90 = 17.03 s`), disclosure authorization `81.2 ms`, tx prep `335.7 ms`, Core 31.1 inclusion `25.7 ms`, and complete settlement ex-proof `6.65 s`. By contrast, reduced `n=74` GPU under `180 MHz P8` clamping collapsed at the `30 s` deadline (`2.54×` / `1.59×` unloaded means): **`2/30` (`6.7%`, CI `[0.0082, 0.2207]`)** for `224 n=74 L79-eq` and **`0/30` (`0.0%`, CI `[0.0000, 0.1157]`)** for `422 n=74 L80-eq`—quantifying why reduced-pool liveness collapses without dedicated uncontended GPU hardware, while demonstrating mathematically that exceeding a 95% two-sided Clopper-Pearson lower bound requires at least **`n = 72`** all-success dedicated trials (`CI(72/72) = [0.9501, 1.0000]`).
3. **Live Multi-Process Replicated Disclosure Authority (`replicated_service.py`, `replicated_service_audit.json`):** An isolated 3-process (`N=3, Q=2`) loopback TCP + SQLite WAL (`synchronous=FULL`) + atomic `fsync` + HMAC-SHA256 authenticated service (binding `reservation_id`, immutable `policy_digest`, and exact `payload_sha256`) passes hard `SIGKILL` crash recovery, torn staging-write recovery, minority-partition unavailability preserving global consistency, and peer-anti-entropy rollback detection (`median = 251.7 ms` Linux / `116.7 ms` Windows). A live negative control confirms the fundamental limit of software-only rollback defense: silent full-volume snapshot rollback on 1 intersecting replica during peer outage permits conflicting commit `S2 != S1` (matching Lean `rollback_violates_replicated_consistency`). We explicitly classify the service as **Crash-Fault Tolerant (`CFT`, `N = 2f + 1`) only**, NOT Byzantine-fault tolerant (`N >= 3f + 1`).
4. **Matched Streaming Spartan-WHIR Backpressure & Verifier Stages (`whir_streaming_perf_v2.json`):** Against pinned `whir-bitvm@c2060240`, native Rust fast-path pre-filtering verifies honest proofs in **`2.653 ms`** and rejects mutated proofs in **`0.467 ms`** before any `3.3546 GiB` garbled evaluation. Chunk-batched (`16,384` ciphertexts / `256 KiB` chunks = `16,384×` fewer channel ops) matched honest, wrong-statement, and mutated-opening runs emit bit-identical **`225,126,203` ciphertexts (`3.3546 GiB`)** (`data_oblivious_ciphertext_parity = true`) and are strictly **`GARBLER_PRODUCER_BOUND`**. Sweeping bounded channel depth from `1 MiB` (`cap=4`) to `64 MiB` (`cap=256`) cuts producer stalls from **`11,571 ms` to `0.0 ms`**, halves consumer stalls (`31,307 ms` → `13,747 ms`), and holds peak RSS at **`324,288 KiB` (`316.7 MiB` = `11.85×` below the materialized ciphertext buffer alone)**, strictly off-chain (`grants_onchain_custody_certificate = false`).
5. **Consensus Comparator & Epistemic Provenance (`architecture_comparison.json` v3):** Comparing stock-consensus EspressoVM against the separate minimal keyless-covenant soft-fork architecture (`P2MR + CTV/TXHASH + native PQ signatures`) shows that **transaction-inclusion and censorship-margin assumptions (`delay + reorg < Δ_CSV`) apply to BOTH architectures**, whereas permissionless destination-bound slashing (`CTV`/`TXHASH`), quantum-keypath-free multi-watcher MAST (`P2MR`), and `>= 128`-bit PQ custody without `OP_HASH160`'s 80-bit cap strictly require additional consensus primitives. All six reduced wrappers remain **`UNVERIFIED`** (`0/6` native PQ certificates) across both `EspressoVM` and `BitVMArena`'s independent v4 evaluator (`16/16` negative controls, `20/20` fail-closed tests).

---

## 1. Compositional Small-Step Settlement Model (`SmallStepSettlement.lean`)

EspressoVM-12 replaces EspressoVM-11's terminal-outcome specification with a zero-Mathlib small-step operational transition system in `lean/EspressoVM/SmallStepSettlement.lean`, bringing the checked Lean 4.19.0 suite to **13 modules, 82 audited theorems, 0 `sorry`, and 0 custom axioms** (`receipts/lean_audit_receipt.json`).

### 1.1 Consensus-Enforced Guards vs. Transaction-Inclusion Assumptions

Each funded claim evolves through explicit states `ClaimPhase ∈ {funded, asserted ah honest submitted tentative, finalized ah tx fh viaCsv}` under inductive small-step relation `SmallStep s ev s'` while independently tracking `availabilityFailed`, `censoredBlocks`, `reorgCount`, and `reorgBlocksLost`:

- **Consensus-enforced guards (`SmallStep`):** `confirmAssertion`, `mineEmptyBlock` (miners may legally mine empty blocks!), `confirmRecoveryTentative` (enforces `destinationBound → beneficiary = recoveryBeneficiary ∧ payout = recoveryPayout`), `reorgRollback` (evicts tentative recovery if `chainHeight - depth < confHeight`), `finalizeRecovery`, `confirmCsvSweep` (requires `assertHeight + Δ ≤ chainHeight ∧ recoveryTentative = none`), and `confirmHonestRelease`.
- **External operational/inclusion assumptions (NOT baked into `SmallStep`):** Watcher online (`submitRecovery`), pre-maturity inclusion, and absence of an evicting reorg past `Δ_CSV`.

| Lean Theorem (`SmallStepSettlement.lean`) | Machine-Checked Property |
|---|---|
| `smallreach_preserves_policy` | Every multi-step trace preserves immutable `SettlementPolicy` and `destinationBound`. |
| `smallstep_csv_cannot_preempt_before_maturity` | Derived by induction on `SmallReach`: NO execution can finalize via CSV at height `< assertHeight + Δ`. |
| `smallstep_csv_blocked_while_recovery_confirmed` | UTXO mutual exclusion: while recovery is confirmed on the active chain, no CSV sweep step is enabled. |
| `smallstep_conditional_settlement_safety` | Derived from `SmallReach` + `destinationBound = true`: any finalized recovery conforms to `p` with `divertedPrincipal = 0`. |
| `smallstep_regtest_260000_sat_censorship_trace` | Concrete 9-step `SmallReach` trace (`funded → assert → submitRecovery → 6× mineEmptyBlock → confirmCsvSweep`) proving `censoredBlocks = 6`, `availabilityFailed = false`, `divertedPrincipal = 260,000`. |
| `smallstep_tracks_availability_delay_safety_independently` | Constructive 3-trace separation: (1) delayed-but-safe (`censoredBlocks=2, diverted=0`), (2) availability failure (`availabilityFailed=true`, non-finalized), (3) depth-1 reorg eviction leading to CSV diversion (`reorgCount=1, diverted=260,000`). |
| `multi_step_isolates_other_claims` & `multi_reach_preserves_disjoint_outpoints` | Concurrent multi-claim ledger (`MultiState`, `MultiReach`): stepping claim `cid` leaves all `cid' ≠ cid` untouched and preserves disjoint `fundedOutpoint`s across arbitrary interleavings. |
| `multi_claim_isolation_censored_a_safe_b` | Constructive 2-claim concurrent trace: Claim 0 suffers full `260,000 sat` 6-block censorship diversion while concurrent Claim 1 completes recovery with `divertedPrincipal = 0` and exact policy conformance. |

---

## 2. Preregistered 90-Trial Liveness-v3 Campaign & 5-Stage Settlement Latency

Before execution, we preregistered `n = 30` independent fresh-pool trials per cohort (`90` live isolated Bitcoin Core 31.1 trials, `receipts/liveness_v3_preregistration.json`) with process-group `SIGKILL` deadline enforcement, live 3-process `N=3, Q=2` disclosure authorization on every trial, and transparent shared-host hardware telemetry (`dedicated_hardware_available = false`; RTX 5080 Laptop GPU clamped at `180 MHz / P8 / ~18 W` → `8.65 M/s` measured vs. `594–668 M/s` unloaded):

| Preregistered Cohort (`core31_liveness_v3.json`, `n=30` each, `90/90` Contended Host) | Budget | Est. Unloaded Mean | Confirmed / `n` | Exact Clopper-Pearson 95% CI | KM Survival `S(10s)` / `S(30s)` | Stage Medians: Disc / Sign / Prep / Incl → Complete (ex-WHIR) |
|---|---:|---:|---:|---|---|---|
| **`published_L80_standalone_cpu_60s`** (`n=113`, SHA-NI CPU) | 60 s | 2.39 s | **`30 / 30`** (`100%`) | **`[0.8843, 1.0000]`** | `0.3000` / `0.0333` (`S(45s)=0`) | `0.081 s` / **`5.894 s`** / `0.336 s` / `0.026 s` → **`6.651 s`** (`p90 sign = 17.03 s`) |
| **`reduced_224_n74_L79eq_gpu_30s`** (`3,578 B`, `180 MHz P8` GPU) | 30 s | 11.81 s | **`2 / 30`** (`6.7%`) | **`[0.0082, 0.2207]`** | `1.0000` / `0.9333` (`28` censored) | `0.170 s` / **`18.724 s`** / `0.044 s` / `0.164 s` → **`19.947 s`** *(2 confirmed)* |
| **`reduced_422_n74_L80eq_gpu_30s`** (`3,578 B`, `180 MHz P8` GPU) | 30 s | 18.85 s | **`0 / 30`** (`0.0%`) | **`[0.0000, 0.1157]`** | `1.0000` / `1.0000` (`30` censored) | All 30 right-censored at `30 s` (`180 MHz P8` power clamp) |

**Key Operational Conclusions:**
1. **Sample-size mathematical threshold:** Even `30/30` all-success yields a two-sided 95% Clopper-Pearson lower bound of `0.8843 < 0.95`. Exceeding `0.95` requires at least **`n = 72`** all-success independent trials (`CI(71/71) = [0.9494, 1.0000]`, `CI(72/72) = [0.9501, 1.0000]`) on dedicated uncontended hardware.
2. **Contended-GPU collapse vs. CPU standalone resilience:** While standalone `n=113` CPU settles `30/30` end-to-end (`p50 = 6.65 s`, max `42.57 s`) despite heavy host load (`load1 = 15–24`), `180 MHz P8` GPU clamping collapses reduced `n=74` 30 s completion to `6.7%` (`224`) and `0.0%` (`422`)—contrasting with EspressoVM-11's `1500 MHz P4` runs (`4/4` `224` and `3/4` `422` within `300 s`, plus 1 exponential-tail miss at `300.4 s` / `42.95B` tries).
3. **End-to-end latency breakdown:** Signing (`5.89 s` CPU `n=113`; `12.8–18.7+ s` GPU `n=74`) and off-chain WHIR garbling (`60.4 s` unloaded / `164–267 s` contended) completely dominate settlement latency; live 3-process disclosure authorization (`81–170 ms`), witness/tx preparation (`44–336 ms`), and isolated Core 31.1 inclusion (`26–164 ms`) add `< 1 s` combined.

---

## 3. Live Multi-Process Replicated Disclosure Authority (`replicated_service.py`)

To bridge `ReplicatedDisclosure.lean` and operational reality, `src/espressovm/replicated_service.py` deploys `N = 3` real isolated OS replica processes communicating over loopback TCP (`127.0.0.1` ephemeral ports) with per-replica SQLite WAL (`synchronous=FULL`), atomic `staging.tmp` + `os.fsync`, hash-chained `wal_journal.jsonl`, and HMAC-SHA256 authenticated evidence binding `(reservation_id, policy_digest, payload_sha256, epoch, entry_hash)` (`receipts/replicated_service_audit.json`):

- **Verified operational controls (Linux & Windows CI):**
  1. `N=3, Q=2` quorum commit across 3 distinct OS PIDs with cryptographic rejection of tampered `policy_digest` or tampered `payload_sha256` (`median = 251.7 ms` Linux / `116.7 ms` Windows across 10 commits).
  2. Hard `SIGKILL` crash of replica 0 + exact-byte recovery and conflict rejection on surviving `[1, 2]` + restart under a new OS PID.
  3. Interrupted/torn `staging.tmp` write (`53` corrupt bytes) discarded cleanly on restart without losing prior committed state.
  4. Network partition `[0]` vs. `[1, 2]`: minority `[0]` returns `quorum_unavailable` while global consistency holds (`0` conflicts); majority `[1, 2]` rejects conflicts and permits idempotent exact replay.
  5. Peer anti-entropy + epoch-floor rollback defense detects a full-volume snapshot restore on replica 1 (`epoch_regressed = true`, missing peer reservation detected) and blocks conflicting writes.
- **Explicit Software-Only Rollback Limit & CFT vs. BFT Boundary:**
  - **Negative control (`software_only_blind_rollback_limit`):** When replica 0 crashes and replica 1 silently restores a pre-commit full-volume disk snapshot without peer anti-entropy or hardware monotonic counters, `[1, 2]` commits conflicting spend `S2 != S1`—empirically reproducing Lean theorem `rollback_violates_replicated_consistency`.
  - **CFT vs. BFT:** This `N=3, Q=2` service provides **Crash-Fault Tolerance (`CFT`, `N = 2f + 1`) only** (`byzantine_fault_tolerance_achieved = false`). A single Byzantine replica can equivocate to `[0, 1]` and `[1, 2]`; tolerating `f = 1` Byzantine fault requires `N >= 3f + 1 = 4, Q >= 3` with asymmetric quorum certificates plus hardware monotonic counters (HSM/TPM) against snapshot rollback.

---

## 4. Matched Streaming Spartan-WHIR Performance, Backpressure & Stages (`whir_streaming_perf_v2.json`)

Upgrading our external release-mode Rust harness against pinned `whir-bitvm@c2060240` (`num_vars=9, whir_rounds=1, pow=5, dom=32768, q=13`, `check_statement_digest = true`) with `16,384`-ciphertext (`256 KiB`) chunk batching (`16,384×` fewer channel ops):

| Benchmark Run (`whir_streaming_perf_v2.json`, `load1 = 23.0–26.3`) | Outcome | Exact Ciphertexts (`Traffic`) | Wall Time (`nf/s`) | Producer Blocked (`%`) | Consumer Blocked (`%`) | Peak RSS (`VmHWM`) | Bottleneck |
|---|---|---:|---:|---:|---:|---:|---|
| **Stage 0: Native Fast-Path Pre-Check** (`vk.verify`) | Honest / Mutated | `0` (native Rust) | **`2.65 ms` / `0.47 ms`** | — | — | — | Off-chain pre-filter |
| **Matched Honest** (`chunk=16384, cap=32 / 8 MiB`) | **`ACCEPT`** | `225,126,203` (`3.3546 GiB`) | `266.50 s` (`0.84M/s`) | `8,731 ms` (`3.28%`) | `29,094 ms` (`11.03%`) | `316,340 KiB` | `GARBLER_PRODUCER_BOUND` |
| **Matched Wrong Statement Digest** (`cap=32 / 8 MiB`) | **`REJECT`** | `225,126,203` (`3.3546 GiB`) | `220.71 s` (`1.02M/s`) | `5,243 ms` (`2.44%`) | `30,339 ms` (`14.22%`) | `316,340 KiB` | `GARBLER_PRODUCER_BOUND` |
| **Matched Mutated `round0_opening`** (`cap=32 / 8 MiB`) | **`REJECT`** | `225,126,203` (`3.3546 GiB`) | `199.25 s` (`1.13M/s`) | `3,232 ms` (`1.62%`) | `29,462 ms` (`14.93%`) | `316,340 KiB` | `GARBLER_PRODUCER_BOUND` |
| **Backpressure Tight** (`cap=4 / 1 MiB`) | **`ACCEPT`** | `225,126,203` (`3.3546 GiB`) | `181.36 s` (`1.24M/s`) | **`11,571 ms` (`6.47%`)** | `31,307 ms` (`17.81%`) | `316,340 KiB` | `GARBLER_PRODUCER_BOUND` |
| **Backpressure Deep** (`cap=256 / 64 MiB`) | **`ACCEPT`** | `225,126,203` (`3.3546 GiB`) | **`163.96 s` (`1.37M/s`)** | **`0.0 ms` (`0.00%`)** | **`13,747 ms` (`8.75%`)** | **`324,288 KiB`** | `GARBLER_PRODUCER_BOUND` |

- **Resource advantages quantified:** Streaming slashes peak RAM by **`11.85×`** (`316.7 MiB` vs. `3,517,596 KiB` materialized ciphertext buffer alone); a `64 MiB` bounded queue eliminates producer backpressure (`0.0 ms`) at only `+7.8 MiB` RSS; native fast-path pre-checking rejects invalid claims in **`0.47 ms`** before streaming garbled evaluation; multi-proof VK setup amortizes `O(1)` while half-gate ciphertext traffic scales strictly `O(K)` per distinct evaluation. Off-chain execution never grants an on-chain custody certificate (`grants_onchain_custody_certificate = false`).

---

## 5. Consensus Architecture Comparison & Epistemic Provenance

Comparing stock-consensus EspressoVM against the **separate soft-fork minimal keyless-covenant comparator (`P2MR + CTV/TXHASH + native PQ signatures`)** (`receipts/architecture_comparison.json` v3):

- **Shared Transaction-Inclusion Assumptions (BOTH Architectures):** Even with `P2MR + CTV/TXHASH + native PQ signatures`, settlement safety STILL requires `watcherSolveLatency + inclusionDelay + reorgDepth < Δ_CSV`, absence of `Δ_CSV`-block miner censorship, bounded reorg depth, and at least one online watcher completing off-chain WHIR verification. Soft-fork covenants do **not** eliminate consensus-legal empty-block censorship.
- **Assumptions Eliminated ONLY by Additional Consensus Primitives:** Permissionless destination-bound slashing (`CTV`/`TXHASH`, closing zero-delay mempool front-running), quantum-keypath-free multi-watcher MAST trees (`P2MR`, since P2WSH 1-of-3 overflows at `8,066 B / 609 ops` and Taproot NUMS breaks under ECDLP), and `>= 128`-bit PQ custody eliminating reduced-pool trial-search grinding and `OP_HASH160`'s 80-bit preimage ceiling (native PQ signature opcodes + 256-bit witness commitments; compact stateful `SHRINCS` still retains monotonic-state + stateless-fallback obligations).

### Epistemic Provenance Classification

| Epistemic Category | Exact Scope & Anchored Evidence |
|---|---|
| **Follows from Checked Lean Proofs** (`82` theorems, `0 sorry`, `0` custom axioms) | Small-step & multi-claim policy/outpoint isolation (`SmallStepSettlement.lean`), consensus CSV maturity & UTXO mutual exclusion, tightness of inclusion/reorg/destination-binding/availability bounds (`ContestedInclusion.lean`), `260k`-sat censorship trace, quorum intersection `2Q > N` consistency vs. availability & rollback/split-brain counterexamples (`ReplicatedDisclosure.lean`), conditional 8-pos arrangement bounds (`ArrangementBounds.lean`), CScriptNum 4-byte bounds & altstack-free refinement (`ScriptRefinement.lean`). |
| **Depends on Architectural / Empirical Model** | Static P2WSH byte/op accounting (`0/40` published fits, `6/6` reduced fits), vB/fee/capital/OpEx architecture comparisons, 3-seed `count.cc` simulation audit (`0/104` mismatches, `BEST=1 == BEST=0`), isolated Core 31.1 regtest controls (`boundaries`, `wrapper-refinement`, `liveness`, `liveness-v2`, 90-trial `liveness-v3` KM survival & 5-stage latencies on contended host), live 3-process CFT disclosure service tests, and external `whir-bitvm@c2060240` streaming + backpressure benchmarks. |
| **Remains Conjectural or Unproved** | Concrete fault-tolerant quantum security against reduced-pool PQSB under `OP_HASH160`'s 80-bit ceiling and multi-block dispute windows (`6/6` wrappers **`UNVERIFIED`**); full Bitcoin Core C++ `EvalScript` + BIP-143 mechanization; physical HSM/TPM rollback immunity & BFT (`N >= 3f + 1`) operator resilience; mainnet censorship/fee-market equilibrium and soft-fork activation feasibility. |

---

## 6. Reproducibility Guide

```sh
# 1. Unit tests (19 tests incl. live multi-process disclosure service) & deterministic EspressoVM-12 receipts
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm qualify --out receipts/espressovm09_qualification.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm replicated-disclosure --out receipts/replicated_disclosure_audit.json
PYTHONPATH=src python3 -m espressovm replicated-service --out receipts/replicated_service_audit.json

# 2. Lean 4.19.0 82-theorem zero-sorry verification & axiom audit
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. Isolated Bitcoin Core 31.1 regtest suites (requires BITCOIN_BIN and pinned PQSB@3580b122)
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest boundaries --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest wrapper-refinement --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest liveness-v3 --pqsb /path/to/PQSB

# 4. Canonical evidence bundle (consumed & independently replayed by BitVMArena v4)
PYTHONPATH=src python3 -m espressovm bundle --out receipts/evidence_bundle.json
```
