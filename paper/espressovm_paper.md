# EspressoVM: Settlement Safety, Liveness, and Architectural Limits of Post-Quantum BitVM Under Stock Bitcoin Consensus

**Status:** Research Technical Report (EspressoVM-11 — Settlement Safety Under Contested Inclusion)  
**Target Consensus:** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, invoked externally)  
**Four-Axis Verdict:**
- **Axis 1 (Structural Compatibility):** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 controls; `0/40` published profiles fit directly).
- **Axis 2 (Measured Liveness):** `OBSERVED_UNDER_CONTENTION_WITH_TAIL_DEADLINE_CENSORING_NO_RELIABILITY_GUARANTEE` (live `L79/L80-eq` confirmations observed under grouped CUDA launches, alongside exponential-tail right-censoring and wide small-sample exact Clopper-Pearson 95% CIs).
- **Axis 3 (Conditional Settlement Safety):** `CONDITIONAL_ON_INCLUSION_MARGIN_ROLLBACK_FREE_QUORUM_AND_DESTINATION_BINDING` (69 Lean 4.19.0 theorems, `0 sorry`, `0 custom axioms`, encoding the `260,000 sat` Core 31.1 censorship failure as a machine-checked regression obligation).
- **Axis 4 (Cryptographic Assurance):** **`UNVERIFIED`** (`6/6` reduced dual-pool wrappers `UNVERIFIED`, `0/6` native PQ certificates granted).

---

## Abstract

Optimistic verifiable computation protocols on Bitcoin (BitVM2 and BitVM3) separate off-chain proof verification from on-chain transaction-graph custody. Replacing pairing-based Groth16 verifiers with hash-based proximity proofs such as WHIR evaluated inside symmetric-key garbled circuits protects the *proof layer* against quantum elliptic-curve discrete logarithm (ECDLP) attacks, yet leaves the *settlement custody layer* exposed whenever presigned Taproot/ECDSA transactions govern claims, disproves, payouts, and recovery.

We investigate **EspressoVM** under **unmodified Bitcoin consensus** to determine the **weakest transaction-inclusion and recovery-availability assumptions** under which settlement safety holds and to establish the **architectural feasibility frontier** between stock Bitcoin consensus and additional consensus primitives. Combining static Script resource metering (`20` published profiles, `1,388` reduced wrapper triples), a 3-seed pooled upstream `count.cc` simulation audit (`180k` / `60k` draws), locally measured CPU/GPU solver benchmarks strictly separated from upstream extrapolations, a **69-theorem Lean 4.19.0** formal assurance framework (`0 sorry`, `0 custom axioms`), **31 isolated Bitcoin Core 31.1 semantic and full-size wrapper controls**, **35 live Core 31.1 liveness, deadline-censoring, and censorship trials across EspressoVM-10 and EspressoVM-11**, **end-to-end streaming `GarbleMode` + `EvaluateMode` verification of actual multi-round + PoW Spartan-WHIR proofs** against pinned `whir-bitvm@c2060240`, and independent 4-axis evaluation in BitVMArena, we establish five core results:

1. **Machine-Checked Weakest Assumptions for Contested Settlement Safety:** In `ContestedInclusion.lean`, we prove that a valid recovery opportunity preserves full principal (`divertedPrincipal = 0`) if and only if three operational conditions hold jointly: (i) recovery witness & signer availability (`recoveryAvailable = true`), (ii) strict contested-inclusion margin **`watcherSolveLatency + inclusionDelay + reorgDepth < Δ_CSV`**, and (iii) on-chain output destination binding (`destinationBound = true`). Relaxing *any* single assumption—including exact boundary equality `delay + reorgDepth = Δ_CSV`, zero-delay front-running when `destinationBound = false`, or watcher unavailability—provably enables full principal diversion. The empirical EspressoVM-10 **`260,000 sat` Core 31.1 censorship failure** is formalized as a machine-checked Lean regression theorem (`regtest_260000_sat_censorship_regression`).
2. **Reconciling Projected L80 GPU Feasibility with Observed Deadline Censoring:** Unloaded local RTX 5080 Laptop GPU benchmarks (`594–668M` tries/s) project `11.81 s` (`224 n=74 L79-eq`) and `18.85 s` (`422 n=74 L80-eq`), whereas EspressoVM-10's ungrouped single-sequence trials failed 120 s deadlines (`142.9–161.5 s`) due to per-sequence WSL/CUDA launch overhead and ~18 W GPU throttling. Adopting grouped 8-sequence CUDA launches in EspressoVM-11 (`receipts/core31_liveness_v2.json`, `15` trials on a contended shared host with full clock/P-state/power/load telemetry) achieves live Core 31.1 confirmations on full-size `3,578 B / 199 ops` wrappers: **`4/4` (`100%`, exact Clopper-Pearson 95% CI `[0.3976, 1.0000]`)** for `224 n=74 L79-eq` (`5.77–17.72 s`) and **`3/4` (`75%`, exact Clopper-Pearson 95% CI `[0.1941, 0.9937]`)** for `422 n=74 L80-eq` (`10.66–67.97 s`), **plus `1/4` genuine heavy-tail right-censored deadline miss at `300.42 s` after `42.95B` tries (`3.41×` expected mean)**. Neither expected-value projections nor small samples justify claiming guaranteed reliability.
3. **Replicated Disclosure Authority — Consistency vs. Availability:** In `ReplicatedDisclosure.lean` and `disclosure.py`, we prove via zero-Mathlib pigeonhole quorum intersection (`2*Q > N`) that rollback-free write-ahead quorums guarantee unique exact-byte recovery and global consistency across arbitrary crashes, restarts, and partitions—strictly separating **global consistency** (which survives minority partitions) from **service availability** (which requires $\ge Q$ reachable replicas). Constructive negative controls prove that silent storage rollback on a single intersecting replica (`N=3, Q=2`) or non-intersecting split-brain quorums (`N=4, Q=2`) break safety immediately.
4. **End-to-End Multi-Round Spartan-WHIR Streaming Garble+Evaluate:** External release-mode execution of pinned `whir-bitvm@c2060240` with cryptographic statement-digest binding (`check_statement_digest = true`, `num_vars=9, whir_rounds=1, pow=5`) streams **`225,126,203` exact half-gate ciphertexts (`225,126,451` non-free gates, `248` constant-folded, `3,602,019,248 B` = `3.3546 GiB` traffic)** at **`360,864 KiB` (`352.4 MiB`) peak RSS** in **`60.39 s`** unloaded (`3.73M` non-free gates/s; `149.52–547.92 s` under CPU contention), accepting honest proofs and outputting garbled `reject_label` on both wrong statement-digest bindings and mutated intermediate openings—strictly off-chain.
5. **Stock-Consensus Frontier vs. Separate Soft-Fork Architecture:** Under unmodified Bitcoin consensus, no architecture achieves trustless permissionless post-quantum slashing: monolithic `n=74` suffers a `52.6×–68.2×` signing penalty and shared recovery pools; decoupled and segregated-recovery custody fail closed at the assertion handoff without `CTV`/`TXHASH` or a trusted relay; in-script multi-watcher P2WSH overflows consensus (`8,066 B / 609 ops`); Taproot/Tapscript NUMS key paths break under quantum ECDLP; and segregated watcher bounty vaults require linear $M\times$ capital lockup. Only a **separate soft-fork architecture (`P2MR + CTV/TXHASH + native PQ signatures`)** achieves `1.0×` capital, permissionless slashing, and `6.4×–7.1×` lower on-chain footprint. All six stock-consensus wrappers remain **`UNVERIFIED`**.

---

## 1. Threat Model, Research Question, and Four-Axis Evaluation Discipline

> **EspressoVM-11 Objective:** *Determine the weakest transaction-inclusion and recovery-availability assumptions under which EspressoVM can guarantee settlement safety, and establish the architectural feasibility frontier under stock Bitcoin consensus.*

Following BitVMArena's `PQ-RACE-01..03` all-ECC-loss threat model (secp256k1 ECDSA and BIP-340 Schnorr cease to provide unforgeability), both `EspressoVM` and `BitVMArena` enforce **four strictly orthogonal qualification axes**:
1. **Structural Compatibility:** Does the script fit stock Bitcoin Core 31.1 P2WSH limits (`<= 3,600 B`, `<= 201 ops`, `<= 100` witness items) and pass native branch/altstack/CSV/cleanstack controls?
2. **Measured Liveness:** What are the *observed* honest completion rates, exact Clopper-Pearson 95% CIs, right-censored deadline failures, and host contention telemetry—kept strictly separate from *estimated* unloaded throughput?
3. **Conditional Settlement Safety:** Under what weakest inclusion, reorg, destination-binding, and replicated-quorum assumptions is principal preserved?
4. **Cryptographic Assurance:** Have concrete quantum security, complete Core `EvalScript` refinement, and multi-disclosure proofs been discharged? (All six reduced wrappers remain **`UNVERIFIED`**.)

---

## 2. Formal Settlement Safety Under Contested Inclusion (`ContestedInclusion.lean`)

EspressoVM-11 extends the zero-Mathlib Lean 4.19.0 assurance framework (`lean/EspressoVM/`) to **12 modules, 69 audited theorems, 0 `sorry`, and 0 custom axioms** (standard `[propext, Quot.sound, Classical.choice]` only; `receipts/lean_audit_receipt.json`).

### 2.1 Weakest Assumptions and Tightness Theorems

For a false assertion confirmed at `assertHeight` with relative dispute window $\Delta = \text{policy.disputeWindowBlocks}$, define effective un-reorged recovery inclusion blocks as:
$$\text{effectiveRecoveryBlocks}(tr) = \text{watcherSolveLatency} + \text{inclusionDelay} + \text{reorgDepth}$$

`ContestedInclusion.lean` proves six machine-checked theorems establishing exact sufficiency and necessity:

| Lean Theorem | Formal Statement & Significance |
|---|---|
| `contested_recovery_preserves_principal` | Under `ContestedExecutionRules` (CSV consensus cannot settle before `assertHeight + Δ`), `recoveryAvailable = true`, `effectiveRecoveryBlocks < Δ`, and `destinationBound = true`, recovery preempts CSV, conforms to original policy, and achieves **`divertedPrincipal = 0`**. |
| `inclusion_bound_is_tight` | Relaxing `< Δ` to exact boundary **`effectiveRecoveryBlocks = Δ`** admits a valid execution where the competing CSV sweep confirms and diverts full `recoveryPayout > 0`. |
| `reorg_erodes_effective_dispute_window` | Even when initial inclusion delay $d < \Delta$, a chain reorg of depth $r$ with $d + r \ge \Delta$ erodes the effective dispute window and permits full principal diversion. |
| `missing_destination_binding_permits_zero_delay_frontrun` | Dropping `destinationBound` (unauthenticated stock-consensus `SHA256(reject_label)`) admits principal diversion even at **`0` latency, `0` delay, and `0` reorg**. |
| `unavailability_permits_csv_diversion` | Dropping `recoveryAvailable` (watcher offline or signing deadline failure) permits competing CSV diversion even at `0` censorship delay and `0` reorg. |
| **`regtest_260000_sat_censorship_regression`** | Machine-checked regression obligation encoding EspressoVM-10's exact Core 31.1 trace (`funded=300,000`, `payout=260,000`, `Δ=6`, `inclusionDelay=6`, watcher mempool-valid at `t=0` bypassed by CSV sweep at `t=6`), proving `¬ ContestedSafetyAssumptions`, `¬ conformsToPolicy`, and **`divertedPrincipal = 260,000`**. |

### 2.2 Replicated Disclosure Authority (`ReplicatedDisclosure.lean` & `disclosure.py`)

Single-host SQLite cannot prevent cross-host split-brain or storage rollback. `ReplicatedDisclosure.lean` formalizes an `N`-replica, quorum-`Q` write-ahead reservation authority over `ExactSpend = (digest, rawBytesId)` and proves six theorems (mirrored operationally in `ReplicatedReservationAuthority` / `receipts/replicated_disclosure_audit.json`):
- **`quorum_intersection` & `replicated_quorum_consistency`:** Pure pigeonhole proof that whenever `2 * Q > N` and persistence is rollback-free (`monotonicCluster`), any two quorum commits across arbitrary crashes, restarts, and partitions agree identically (`s₁ = s₂`).
- **`exact_byte_recovery_unique`:** Any surviving read quorum after crashes uniquely recovers the exact persisted `(digest, rawBytesId)` and rejects conflicting spends.
- **`partition_unavailability_preserves_consistency`:** Strictly separates **global consistency** from **service availability**—under a minority partition (`< Q` online on `N=3, Q=2`), `¬ QuorumAvailable` holds while global consistency remains unbroken.
- **`rollback_violates_replicated_consistency` & `split_brain_nonintersecting_violates_consistency`:** Constructive negative controls proving that silent disk/snapshot rollback on just **1 intersecting replica** (`N=3, Q=2`) or non-intersecting quorums (`N=4, Q=2`) immediately permit conflicting commitments `s₁ ≠ s₂`.

---

## 3. Stock Consensus Resource Frontier & Simulation Audit

Standard SegWit v0 P2WSH limits scripts to $\le 3,600$ bytes, $\le 201$ consensus-counted opcodes (across all branches), and $\le 100$ witness items. All `20/20` published Espresso PQSB profiles consume `201/201` opcodes (`0/40` direct dual-pool wrapper fits). Scanning `1,388` reduced triples yields `616` resource-feasible configurations (`338` grouped-tag) and six maximum-pool candidates at $n \in \{74, 56, 48\}$.

Our EspressoVM-10 simulation audit (`receipts/simulation_audit_receipt.json`) established `0/104` draw-by-draw parity mismatches against pinned `PQSB@3580b122`, exact bit-for-bit reproduction of upstream's published `422`/`224` $n=113$ histograms, binomial consistency across all 7 layouts ($|z| \le 1.63$, $p \ge 0.103$) using 3-seed pooled `count.cc` (`180k` / `60k` draws), and **0.0% `kept` recovery** from exhaustive `BEST=1` tag search over `BEST=0` first-fit:

| Layout ($n, A$) | 3-Seed `kept` (Wilson 95% CI) | $T_0=56$ Expected Trials | Penalty vs. Pub. | **Unloaded Measured** RTX 5080M (`sm_120`) | **Unloaded Measured** Ryzen AI 9 365 CPU | *Upstream Extrap.* RTX 5090 / 4-Core Xeon *(unmeasured)* |
|---|---:|---:|---:|---|---|---|
| `422` (`113, 1`) pub. | `32.51%` `[32.30, 32.73]` | $2^{27.47}$ (`186.0M`) | 1.0× | **0.29 s** (`652.0M/s`) | **2.39 s** (`77.7M/s`) | *0.03 s / 4.42 s* |
| **`422` (`74, 1`) red.** | **`16.30%`** `[16.13, 16.47]` | **$2^{33.55}$ (`12.59B`)** | **68.2× (+6.09 b)** | **18.85 s** (`668.2M/s`) | **331.6 s / 5.5 m** (`38.0M/s`) | *2.33 s / 4.98 m* |
| `224` (`113, 2`) pub. | `45.39%` `[45.16, 45.62]` | $2^{26.99}$ (`133.2M`) | 1.0× | **0.20 s** (`652.0M/s`) | **1.72 s** (`77.7M/s`) | *0.02 s / 3.16 s* |
| **`224` (`74, 2`) red.** | **`29.29%`** `[29.08, 29.50]` | **$2^{32.71}$ (`7.01B`)** | **52.6× (+5.72 b)** | **11.81 s** (`593.6M/s`) | **142.4 s / 2.4 m** (`49.2M/s`) | *1.30 s / 2.77 m* |
| `424` (`82, 4`) pub. | `18.62%` `[18.31, 18.94]` | $2^{32.91}$ (`8.09B`) | 1.0× | *CUDA h=9 timed out* | **254.4 s / 4.2 m** (`31.8M/s`) | *1.50 s / 3.20 m* |
| **`424` (`56, 4`) red.** | **`3.86%`** `[3.71, 4.02]` | **$2^{40.46}$ (`1.51T`)** | **187.9× (+7.55 b)** | *CUDA h=9 timed out* | **13.18 hr** (`31.8M/s`) | *4.66 m / 9.96 hr* |
| **`424` (`48, 4`) red.** | **`1.43%`** `[1.34, 1.53]` | **$2^{44.07}$ (`18.42T`)** | **2,292.6× (+11.16 b)** | *CUDA h=9 timed out* | **5.62 days** (`37.9M/s`) | *56.8 m / 5.06 days* |

**Classical vs. Idealized Quantum vs. Concrete Quantum Security:** Classical per-query exponents (`80.00`, `79.00`, `85.00` bits at $T_0=56$) correspond to idealized single-thread QROM Grover query counts of `39.65`, `39.15`, and `42.15` query bits under an 80-bit `OP_HASH160` Grover preimage ceiling (`53.33`-bit BHT collision ceiling). Idealized QROM query complexity is strictly distinct from **concrete quantum security** (`concrete_quantum_security_proved = false`), and illustrative QROM exposure sensitivity ratios in receipts are sensitivity envelopes, **not** demonstrated attacks.

---

## 4. Measured Liveness Frontier: Reconciling Projected GPU Feasibility with Observed Deadline Trials

A central finding of EspressoVM-11 is the sharp distinction between **projected expected solve time** (derived from unloaded solver throughput) and **observed end-to-end Bitcoin Core 31.1 settlement completion** under real batching, contention, and exponential tail variance.

### 4.1 Why EspressoVM-10 Failed at 120 s vs. EspressoVM-11 Grouped-CUDA Results

- **EspressoVM-10 (`receipts/core31_liveness_campaign.json`, `20` trials):** Confirmed `9/9` published standalone `L64/L72/L80` controls (`0.64–4.45 s`) and `4/4` reduced `assertion_422_n74` at `L64-eq/L72-eq` (`0.66–1.58 s`), but BOTH real `L80-eq` (`422 n=74`) and `L79-eq` (`224 n=74`) GPU trials hit `DEADLINE_FAILURE` under 120 s budgets (`142.86 s` / `3.76B` tries; `161.53 s` / `2.15B` tries), alongside 3 tight-budget failures and the `260,000 sat` live censorship custody loss. **Root cause:** EspressoVM-10 spawned a fresh WSL/CUDA context per single sequence (`2^29 = 537M` tries) while a competing GPU job held power at ~18 W (`~26M/s` effective).
- **EspressoVM-11 (`receipts/core31_liveness_v2.json`, `15` trials):** Upgraded to grouped multi-sequence CUDA launches (matching upstream `solver.py`, restoring `~259–513M tries/s` effective rate) with per-trial `nvidia-smi` clock/P-state/power/VRAM and `/proc/loadavg` contention telemetry (`15/15` trials transparently logged as `CONTENDED_SHARED_HOST` with `gpu_vram_used_mib = 2,275 MiB`, `cpu_load1 = 10–17`, `0` truly unloaded dedicated trials available on the shared host):

| Cohort / Probe (Isolated Core 31.1, `-acceptnonstdtxn=0`) | Budget | Estimated Unloaded Mean | Observed Confirmed / `n` | Exact Clopper-Pearson 95% CI | Observed Confirmed Times (s) | Right-Censored Failures & Host State |
|---|---:|---:|---:|---|---|---|
| `published_L80_standalone_anchor` (`2,686 B`, GPU & CPU) | 60 s | 0.29 s / 2.39 s | **2 / 2** (`100%`) | — | GPU `6.08 s`; CPU `15.16 s` | `0` (Contended `load1=16.2`, `2,275 MiB` VRAM) |
| **`reduced_422_n74_L80eq_gpu_300s`** (`3,578 B / 199 ops`) | **300 s** | **18.85 s** | **3 / 4** (`75.0%`) | **`[0.1941, 0.9937]`** | **`10.66 s`, `17.25 s`, `67.97 s`** (med `17.25 s`) | **`1 / 4` RIGHT-CENSORED at `300.42 s` (`42.95B` tries = `3.41×` mean!)** |
| **`reduced_224_n74_L79eq_gpu_300s`** (`3,578 B / 199 ops`) | **300 s** | **11.81 s** | **4 / 4** (`100.0%`) | **`[0.3976, 1.0000]`** | **`5.77 s`, `6.36 s`, `12.84 s`, `17.72 s`** (med `12.84 s`) | `0 / 4` (Contended `1500 MHz P4`, `22–26 W`) |
| `stress_422_n74_L80eq_gpu_tight30s` / `stress_224_n74_L79eq_gpu_tight30s` | 30 s | 18.85 s / 11.81 s | **2 / 2** (`100%`) | — | `24.34 s` (`9.09B`) / `15.14 s` (`4.73B`) | `0 / 2` |
| `stress_422_n74_L80eq_cpu_tight30s` / `L88eq_gpu_tight45s` / `424_n48_cpu_tight30s` | 30–45 s | 331.6 s / 4,824 s / 5.62 d | **0 / 3** (`0%`) | — | — | **`3 / 3` RIGHT-CENSORED** (`29.95 s`, `45.19 s` / `21.47B`, `30.23 s`) |

**Key Reconciliation & Non-Inference Discipline:**
1. **Batching resolves the EspressoVM-10 systematic bottleneck:** Grouped CUDA launches achieved the first live Bitcoin Core 31.1 confirmations of full-size `assertion_reduced_422_n74` at real `L80-eq` (`T_0=56`) and `assertion_reduced_224_n74` at real `L79-eq` (`T_0=56`)—with median confirmed times (`17.25 s` and `12.84 s`) closely tracking unloaded expectations (`18.85 s` and `11.81 s`).
2. **Exponential tail + contention preclude guaranteed-reliability claims:** Trial `r3` of `422 n=74 L80-eq` searched **`42.95B` tries (`3.41×` mean)** and still missed a 300 s deadline (`P(T > 3.41\mu) \approx 3.3\%` for geometric/exponential trial search). Exact Clopper-Pearson 95% CIs (`[0.1941, 0.9937]` and `[0.3976, 1.0000]`) remain wide at $n=4$, and all 15 trials ran on a contended shared host (`0` isolated dedicated runs). Operational deployment at `L79/L80-eq` would require dedicated uncontended GPUs, multi-block dispute margins ($\Delta \ge 24\text{–}144$ blocks), and larger dedicated-hardware reliability campaigns.

---

## 5. End-to-End Multi-Round Spartan-WHIR Streaming `GarbleMode` + `EvaluateMode`

Extending EspressoVM-10's ExecuteMode measurements against pinned `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked via an external release-mode Rust harness, never vendored), EspressoVM-11 executed **complete concurrent streaming `GarbleMode` + `EvaluateMode`** over the multi-round + PoW Spartan-WHIR verifier with cryptographic proof-statement digest binding enabled (`check_statement_digest = true`; `receipts/whir_multiround_streaming_receipt.json`):

| Streaming `GarbleMode` + `EvaluateMode` Run (`num_vars=9, whir_rounds=1, pow=5, dom=32768, q=13`) | Outcome | Non-Free Gates (`Constant-Folded`) | Exact Half-Gate Ciphertexts | Ciphertext Traffic | Elapsed Wall Time | Peak RSS (`VmHWM`) |
|---|---|---:|---:|---:|---:|---:|
| **Pass 1: Honest Multi-Round Proof** (`DynamicInput` + `statement_digest`) | **`ACCEPT`** (`is_accept=true`) | `225,126,451` (`248`) | **`225,126,203`** | **`3,602,019,248 B` (`3.3546 GiB`)** | `547.92 s` *(under host CPU load)* | **`360,864 KiB` (`352.4 MiB`)** |
| **Pass 2: Wrong Statement-Digest Binding** (honest proof + tampered `stmt_digest[0]`) | **`REJECT`** (`garbled reject_label`) | `225,126,451` (`248`) | `225,126,203` | `3.3546 GiB` | `149.52 s` *(load clearing)* | `360,864 KiB` (`352.4 MiB`) |
| **Pass 3: Mutated `round0_opening`** (intermediate WHIR round mutation) | **`REJECT`** (`garbled reject_label`) | `225,126,451` (`248`) | `225,126,203` | `3.3546 GiB` | **`60.39 s`** *(`3.73M` nonfree/s unloaded!)* | `360,864 KiB` (`352.4 MiB`) |

**Strict Off-Chain vs. On-Chain Enforcement Boundary:** Streaming `GarbleMode` + `EvaluateMode` confirms that even a full multi-round + PoW + statement-bound Spartan-WHIR verifier streams across ~3.35 GiB in **~60 seconds unloaded and only `352.4 MiB` peak RAM**—comfortably fitting inside BitVM dispute windows off-chain. However, Bitcoin Core 31.1 verifies **only** the 32-byte `SHA256(reject_label)` hash-lock, CSV timelock, and custody script; off-chain proof verification **never** certifies on-chain post-quantum custody (`grants_onchain_custody_certificate = false`).

---

## 6. Architectural Comparison Under Stock Bitcoin Consensus

Evaluating five stock-consensus custody architectures (`receipts/architecture_comparison.json`, $M=3$ watchers):

| Stock-Consensus Architecture | Fits P2WSH? | Perm. Slash? | Honest / Dispute vB (`10–100 sat/vB`) | Capital Lockup | Est. Monthly OpEx / Operator | Conditions to Preserve Original Policy & Blocking Verdict |
|---|---:|---:|---|---:|---|---|
| **Monolithic Dual-Pool (`n=74` + L80)** | Yes (`3,578 B / 199 ops`) | No (perm.) | `4,287 / 4,507 vB` (`45k–451k sat`) | `1.0×` | `$450–$900` (dedicated GPU + `N=3, Q=2` quorum) | Requires `delay + reorg < Δ`, dedicated GPU, rollback-free quorum, & unproved crypto/shared-pool bounds → **`UNVERIFIED`** |
| **Decoupled Two-Stage (`n=113`)** | Yes (`2,686 B / 201 ops`) | No (front-run) | `1,567 / 1,787 vB` (`18k–179k sat`) | `1.0×` | `$120–$280` (CPU + `N=3, Q=2` quorum) | Zero-delay mempool front-running steals `reject_label` unless trusted miner/relay → **`BLOCKED_COVENANT_FRONT_RUNNING_GAP`** |
| **Segregated Recovery Custody (`n=113`)** | Yes (`2,686 B / 201 ops`) | No (handoff gap) | `1,567 / 1,787 vB` (`18k–179k sat`) | `1.1×` | `$240–$500` (2 CPU `N=3, Q=2` clusters) | Eliminates `68×` reduced-pool penalty & shared recovery pool, yet assertion→recovery handoff still needs covenant or trusted relay → **`BLOCKED_WITHOUT_COVENANT_OR_TRUSTED_RELAY`** |
| **In-Script 1-of-3 Watchers (P2WSH)** | **No (`8,066 B / 609 ops`)** | No | Infeasible | `1.0×` | Infeasible | Exceeds stock P2WSH `3,600 B / 201 ops`; Tapscript NUMS key path broken under ECDLP → **`INFEASIBLE_STOCK_P2WSH_LIMITS`** |
| **3 Segregated Watcher Bounty Vaults (`n=113`)** | Yes (`2,686 B / 201 ops`) | No (bounty only) | `4,116 / 4,776 vB` (`48k–478k sat`) | **`3.0×`** | `$360–$900` (`3×` independent clusters) | Isolates watcher disclosure pools & liveness for bounty vaults only; cannot trustlessly slash a single shared principal UTXO → **`UNVERIFIED`** |

---

## 7. Separate Soft-Fork Architecture: The Minimal Keyless-Covenant Comparator

Because unmodified Bitcoin consensus cannot simultaneously eliminate the quantum-vulnerable Taproot NUMS key path, enforce permissionless destination-bound disprove slashing, and avoid `OP_HASH160`'s 80-bit preimage ceiling, we analyze the **minimal keyless-covenant soft-fork architecture (`P2MR + CTV/TXHASH + native PQ signatures`)** strictly as a **separate consensus-requiring architecture** (not a stock-consensus target):

- **Required Consensus Primitives:**
  1. **`P2MR` (Pay-to-Merkle-Root):** Multi-leaf MAST script trees with **no quantum-vulnerable internal key path**.
  2. **`CTV` or `TXHASH`:** Keyless output-template covenant binding the disprove spend's exact destination (`recoveryBeneficiary`) and amount without secret signing keys.
  3. **Native PQ Signature Opcode (e.g., `SHRINCS` / `SPHINCS+`):** Deterministic millisecond-scale signing with $\ge 128$-bit PQ security and 256-bit witness commitments.
- **Resource, Capital, and Operating Profile:** `96 B / 6 ops` assertion script, **`674 vB` honest / `634 vB` dispute** (`6.4×–7.1×` smaller than monolithic `n=74`, `6,340–67,400 sat` @ `10–100 sat/vB`), **`1.0×` capital lockup**, commodity CPU watcher (`$30–$100/mo`), and **1-of-N permissionless slashing**.
- **Explicit Remaining Operational Conditions:** Even with these soft-fork primitives, settlement safety still requires: (i) `watcherSolveLatency + inclusionDelay + reorgDepth < Δ_CSV` (`ContestedInclusion.lean`), (ii) at least one online watcher executing off-chain Spartan-WHIR verification (`~60 s` streaming), and (iii) monotonic signing state + stateless fallback auditing if compact stateful `SHRINCS` is used (`PQ-RACE-03`).

---

## 8. Stock-Consensus Feasibility Frontier Verdict

| Guarantee / Capability | Achievable Under Stock Bitcoin Core 31.1? | Required Consensus Primitive If No |
|---|---|---|
| Quantum-keypath-free standalone P2WSH vaults (`n=113`, CPU/GPU solving in seconds) | **Yes** (cryptographically conditional, `<= 80`-bit `HASH160` ceiling) | Native $\ge 128$-bit PQ signatures for NIST Level 1 |
| Syntactic dual-pool wrappers (`n=74/56/48`) & off-chain streaming multi-round WHIR (`3.35 GiB`, `60 s`, `352 MiB` RSS) | **Yes** (with `52.6×–2,292.6×` signing penalty & heavy-tail risk) | Native PQ signatures eliminate trial grinding |
| Replicated off-chain quorum disclosure consistency (`2*Q > N`, rollback-free persistence) | **Yes** (off-chain HSM/WAL assumption; consistency $\ne$ availability) | Stateless native PQ signatures eliminate one-time pools |
| **Permissionless destination-bound disprove slashing (closing zero-delay mempool front-running)** | **NO** | **`CTV` or `TXHASH` keyless covenant** |
| **In-script multi-watcher MAST trees without quantum-vulnerable NUMS key path** | **NO** | **`P2MR` soft fork** |
| **$\ge 128$-bit concrete PQ authorization without `OP_HASH160` 80-bit preimage cap** | **NO** | **Native PQ signature opcode + 256-bit witness commitments** |

All six stock-consensus reduced dual-pool wrapper candidates remain **`UNVERIFIED`** (`0/6` native PQ certificates) across both `EspressoVM` and `BitVMArena`.

---

## 9. Reproducibility Guide

```sh
# 1. Unit tests & deterministic EspressoVM-11 receipts
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm qualify --out receipts/espressovm09_qualification.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm replicated-disclosure --out receipts/replicated_disclosure_audit.json

# 2. Lean 4.19.0 69-theorem zero-sorry verification & axiom audit
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. Isolated Bitcoin Core 31.1 regtest suites (requires BITCOIN_BIN and pinned PQSB@3580b122)
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest boundaries --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest wrapper-refinement --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest liveness-v2 --pqsb /path/to/PQSB

# 4. Canonical evidence bundle (consumed independently by BitVMArena)
PYTHONPATH=src python3 -m espressovm bundle --out receipts/evidence_bundle.json
```
