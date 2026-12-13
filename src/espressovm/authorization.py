"""Interface 2: PQSB authorization evidence and classical/quantum security bounds.

Computes exact classical per-query forgery bounds alpha(A, D) using secp256k1
group constants (independently verified against EspressoSystems/PQSB predicate.py),
and models concrete quantum security estimates and exposure-lifetime budgets as
STRICTLY SEPARATE quantities.

Classical per-query exponents are NEVER promoted to quantum security levels.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import functools
import math
import random

from .accounting import tag_events

# secp256k1 constants
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# r = X(((N+1)/2) * G) mod N — 21-byte DER payload, N - r has 33-byte DER payload
PQSB_R = 0x3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63
DER_LEN_R = 21
DER_LEN_NEG_R = 33

# Exposure windows in seconds (1-block mempool vs BitVM dispute windows)
EXPOSURE_WINDOWS_SECONDS: dict[str, int] = {
    "mempool_1_block": 600,
    "dispute_6_blocks": 3_600,
    "dispute_24_blocks": 14_400,
    "dispute_144_blocks": 86_400,
    "lockup_1008_blocks": 604_800,
}

# Published upstream simulated draw histograms (EspressoSystems/PQSB@3580b122 p2wsh_tags.DRAWS)
UPSTREAM_PUBLISHED_DRAWS: dict[tuple[str, str, int], tuple[int, ...]] = {
    ("AllBlCllllf", "422", 113): (29290, 19644, 7504, 2277, 797, 282, 101, 105),
    ("AlBllCllllf", "224", 113): (28816, 19032, 8149, 2410, 975, 323, 172, 123),
    ("AllBlClllllf", "424", 82): (5406, 293, 427, 420, 361, 288, 215, 590),
}


def falling_factorial(n: int, k: int) -> int:
    if k < 0 or k > n:
        return 0
    return math.prod(range(n - k + 1, n + 1))


def der_bounds(D: int) -> tuple[int, int]:
    """(a, L): T = (r, u) has exactly D DER bytes when a <= u <= L, b = D - 28."""
    b = D - 28
    if b < 2:
        raise ValueError("D must be at least 30")
    return 1 << (8 * b - 9), (1 << (8 * b - 1)) - 1


def p_exact(D: int) -> float:
    a, L = der_bounds(D)
    return 4 * (L - a + 1) / SECP256K1_N


def p_upto(D: int) -> float:
    _, L = der_bounds(D)
    return 4 * L / SECP256K1_N


def _count_der_len(length: int) -> int:
    if length < 1:
        return 0
    lo = 1 if length == 1 else 1 << (8 * length - 9)
    hi = min((1 << (8 * length - 1)) - 1, SECP256K1_N - 1)
    return max(0, hi - lo + 1)


@functools.lru_cache(maxsize=None)
def delta_exceptional(D: int) -> float:
    """Exceptional-signature correction Delta(D): other first coords x, x = -r, other sighashes."""
    c = D - 7 - DER_LEN_NEG_R
    Lc = (1 << (8 * c - 1)) - 1 if c >= 1 else 0
    pq = SECP256K1_P - SECP256K1_N
    KD = JD = 0
    for lx in range(1, 34):
        for lt in range(1, 34):
            if lx + lt > D - 7:
                continue
            n_t = _count_der_len(lt)
            KD += _count_der_len(lx) * n_t
            lo = 1 if lx == 1 else 1 << (8 * lx - 9)
            hi = min((1 << (8 * lx - 1)) - 1, pq - 1)
            JD += max(0, hi - lo + 1) * n_t
    return 4 * Lc / SECP256K1_N + 256 * (16 * KD + 48 * JD) / (SECP256K1_N ** 2)


@dataclass(frozen=True)
class ClassicalForgeryBound:
    """Classical per-query single-spend forgery bound (strictly conditional)."""

    t_lengths: tuple[int, ...]
    arrangement_cap: int
    ordinary_term: float
    exceptional_term: float
    alpha_per_query: float
    ordinary_bits: float
    exceptional_bits: float
    total_classical_bits_per_query: float
    classical_2pow40_queries_prob: float
    conditional_premises: tuple[str, ...]


def _sig(x: float, digits: int = 10) -> float:
    """Canonical platform-independent float rounding (eliminates 1-ULP libm drift)."""
    return float(f"{x:.{digits}g}")


def compute_classical_bound(t_lengths: tuple[int, ...], arrangement_cap: int) -> ClassicalForgeryBound:
    if arrangement_cap < 1:
        raise ValueError("arrangement_cap must be >= 1")
    h = len(t_lengths)
    p = [p_upto(d) for d in t_lengths]
    ordinary = arrangement_cap * math.prod(p)
    exceptional = sum(
        falling_factorial(h, l) * math.prod(p[: l - 1]) * delta_exceptional(t_lengths[l - 1])
        for l in range(1, h + 1)
    )
    alpha = ordinary + exceptional
    return ClassicalForgeryBound(
        t_lengths=t_lengths,
        arrangement_cap=arrangement_cap,
        ordinary_term=_sig(ordinary),
        exceptional_term=_sig(exceptional),
        alpha_per_query=_sig(alpha),
        ordinary_bits=round(-math.log2(ordinary), 4),
        exceptional_bits=round(-math.log2(exceptional), 4),
        total_classical_bits_per_query=round(-math.log2(alpha), 4),
        classical_2pow40_queries_prob=_sig(min(1.0, (2 ** 40) * alpha)),
        conditional_premises=(
            "random-oracle independence across distinct BIP-143 sighash digests",
            "HASH160 preimage and second-preimage resistance on 20-byte commitments",
            "strictly one disclosed spend on a fresh commitment pool",
            "arrangements left to forger bounded by arrangement_cap (proved conditionally in Lean 4.19.0 for all 6 reduced layouts: 8-pos 422/224 n=74 and 9-pos 424 n=56/n=48; QROM security-gap theorem in QromExposureBounds.lean)",
            "exact Script-to-selection refinement under Bitcoin Core consensus (unproved in full)",
        ),
    )


@dataclass(frozen=True)
class QuantumSecurityEstimate:
    """Idealized QROM query-complexity envelope — strictly distinct from concrete quantum security.

    IMPORTANT SCIENTIFIC BOUNDARY:
    - Reports idealized QROM query counts (Grover unstructured search ~ (pi/4)*alpha^(-1/2)
      and HASH160 160-bit preimage/BHT ceilings).
    - Idealized query complexity is NOT a concrete quantum security proof (which requires
      accounting for fault-tolerant surface-code gate depth, reversible BIP-143 SHA-256d +
      secp256k1 oracle circuit cost, and adaptive multi-spend QROM reductions).
    - Illustrative exposure-window parameters are sensitivity stress ratios, NOT
      demonstrated attacks or realized quantum hardware rates.
    """

    idealized_grover_query_bits: float
    grover_expected_iterations: float
    hash160_preimage_quantum_ceiling_bits: float
    hash160_collision_bht_ceiling_bits: float
    effective_single_spend_idealized_ceiling_bits: float
    concrete_quantum_security_proved: bool
    meets_nist_level1_128bit_pq: bool
    illustrative_qrom_exposure_sensitivity: dict[str, dict[str, float | str]]
    scope_warning: str


def compute_quantum_estimate(
    classical: ClassicalForgeryBound,
    *,
    illustrative_oracle_hz: float = 1e6,
    parallel_processors: int = 1024,
) -> QuantumSecurityEstimate:
    alpha = classical.alpha_per_query
    grover_iters = (math.pi / 4.0) / math.sqrt(alpha)
    grover_bits = math.log2(grover_iters)
    hash160_preimage_bits = 80.0
    hash160_collision_bht_bits = round(160.0 / 3.0, 2)
    effective_ceiling = min(grover_bits, hash160_preimage_bits)

    # Idealized QROM depth-limited query-complexity sensitivity table (NOT a demonstrated attack).
    window_stress: dict[str, dict[str, float | str]] = {}
    for label, secs in EXPOSURE_WINDOWS_SECONDS.items():
        depth = illustrative_oracle_hz * secs
        success_ub = _sig(min(1.0, parallel_processors * ((2.0 * depth + 1.0) ** 2) * alpha))
        window_stress[label] = {
            "window_seconds": float(secs),
            "illustrative_sequential_oracle_depth": depth,
            "illustrative_parallel_processors": float(parallel_processors),
            "idealized_qrom_query_upper_bound": success_ub,
            "model_classification": "ILLUSTRATIVE_IDEALIZED_QROM_SENSITIVITY_NOT_DEMONSTRATED_ATTACK",
            "sensitivity_band": "EXCEEDS_1E-6_IDEALIZED_ENVELOPE" if success_ub >= 1e-6 else (
                "EXCEEDS_1E-12_IDEALIZED_ENVELOPE" if success_ub >= 1e-12 else "WITHIN_1E-12_IDEALIZED_ENVELOPE"
            ),
        }

    return QuantumSecurityEstimate(
        idealized_grover_query_bits=round(grover_bits, 4),
        grover_expected_iterations=_sig(grover_iters),
        hash160_preimage_quantum_ceiling_bits=hash160_preimage_bits,
        hash160_collision_bht_ceiling_bits=hash160_collision_bht_bits,
        effective_single_spend_idealized_ceiling_bits=round(effective_ceiling, 4),
        concrete_quantum_security_proved=False,
        meets_nist_level1_128bit_pq=False,
        illustrative_qrom_exposure_sensitivity=window_stress,
        scope_warning=(
            "Idealized QROM query-complexity envelope only; strictly distinct from concrete quantum security. "
            "Concrete quantum security requires fault-tolerant surface-code resource accounting for reversible "
            "BIP-143/ECDSA oracles plus adaptive multi-spend QROM reductions. Illustrative exposure ratios are "
            "sensitivity stress envelopes, NOT demonstrated attacks. Classical exponents are never promoted to quantum bits."
        ),
    )


def _join_val(kind: str, w: list[int]) -> int:
    if kind == "2":
        return abs(w[0] - w[1])
    if kind == "3":
        return w[0] + w[1] - w[2]
    if kind == "4":
        return w[0] - w[1] + w[2]
    raise ValueError(f"unknown join kind: {kind}")


def _prep_schedule(sched: str, joins: str):
    ev_raw, cp = tag_events(sched, joins)
    # Reproduce p2wsh_tags.events shape: [typ, group, copy, above, pos]
    m = [2 if c == "2" else 3 for c in joins]
    st: list[tuple[int, int]] = []
    ev = []
    pos = 0
    for ch in sched:
        if ch in "ABCD":
            g = "ABCD".index(ch)
            st += [(g, j) for j in range(m[g])]
            ev.append(("T", g, None, len(st), None))
        elif ch == "l":
            g, j = st.pop()
            ev.append(("l", g, j, len(st), pos))
            pos += 1
        elif ch == "f":
            ev.append(("f", None, None, len(st), pos))
            pos += 1
    last = {g: max(i for i, e in enumerate(ev) if e[0] == "l" and e[1] == g) for g in cp}
    tev = {g: next(i for i, e in enumerate(ev) if e[0] == "T" and e[1] == g) for g in cp}
    inner = {g: not any(ev[k][0] == "T" for k in range(tev[g] + 1, last[g])) for g in cp}
    return ev, cp, pos, last, inner


def solve_tags_pure(n: int, sched: str, joins: str, by_pos: tuple[int, ...]):
    """Pure-Python tag solver matching EspressoSystems/PQSB p2wsh_tags.solve_tags."""
    ev, cp, h, last, inner = _prep_schedule(sched, joins)
    opens = set(by_pos)

    def go(i, pool, trank, w, tags_map):
        if i == len(ev):
            return tags_map, w
        typ, g, j, above, p = ev[i]
        if typ == "T":
            if inner[g]:
                cands = []
                pp = list(pool)
                r0, oo, ab = {}, {}, {}
                for k in range(i + 1, last[g] + 1):
                    t2, g2, j2, a2, p2 = ev[k]
                    o = by_pos[p2]
                    if o not in pp:
                        return None
                    if t2 == "l":
                        r0[j2] = pp.index(o)
                        oo[j2] = o
                        ab[j2] = a2
                    pp.remove(o)
                m = len(cp[g])
                for mask in range(1 << m):
                    R = _join_val(joins[g], [r0[q] - ((mask >> q) & 1) + ab[q] for q in range(m)]) - above
                    if 0 <= R < len(pool):
                        t = pool[R]
                        if t not in opens and all((t < oo[q]) == bool((mask >> q) & 1) for q in range(m)):
                            cands.append(t)
            else:
                cands = [t for t in pool if t not in opens]
            for t in cands:
                p2 = list(pool)
                r = p2.index(t)
                p2.remove(t)
                got = go(i + 1, p2, {**trank, g: (r, above)}, w, {**tags_map, g: t})
                if got is not None:
                    return got
            return None
        o = by_pos[p]
        if o not in pool:
            return None
        w2 = list(w)
        w2[p] = pool.index(o) + above
        p2 = list(pool)
        p2.remove(o)
        if typ == "l" and i == last[g]:
            r, ab = trank[g]
            if _join_val(joins[g], [w2[q] for q in cp[g]]) - ab != r:
                return None
        return go(i + 1, p2, trank, w2, tags_map)

    return go(0, list(range(n)), {}, [None] * h, {})


def count_arrangements_pure(
    n: int, sched: str, joins: str, opens: list[int], tag_entries: list[int], cap: int
) -> int:
    """Exact arrangement counter up to cap + 1, matching p2wsh_tags.arrangements."""
    ev, cp, h, last, _ = _prep_schedule(sched, joins)
    found = 0

    def go(i, pool, usedo, usedt, trank, w):
        nonlocal found
        if found > cap:
            return
        if i == len(ev):
            found += 1
            return
        typ, g, j, above, p = ev[i]
        if typ == "T":
            for t in tag_entries:
                if t in usedt or t not in pool:
                    continue
                p2 = list(pool)
                r = p2.index(t)
                p2.remove(t)
                go(i + 1, p2, usedo, usedt | {t}, {**trank, g: (r, above)}, w)
            return
        for o in opens:
            if o in usedo or o not in pool:
                continue
            w2 = list(w)
            w2[p] = pool.index(o) + above
            if typ == "l" and i == last[g]:
                r, ab = trank[g]
                if _join_val(joins[g], [w2[q] for q in cp[g]]) - ab != r:
                    continue
            p2 = list(pool)
            p2.remove(o)
            go(i + 1, p2, usedo | {o}, usedt, trank, w2)

    go(0, list(range(n)), frozenset(), frozenset(), {}, [None] * h)
    return found


def simulate_kept_rate(
    n: int, sched: str, joins: str, cap: int, runs: int = 500, seed: int = 20261209
) -> dict:
    """Deterministic seeded Monte Carlo estimate of kept(n, sched, joins, cap) with Wilson 95% CI."""
    rng = random.Random(seed)
    _, _, h, _, _ = _prep_schedule(sched, joins)
    hist: dict[int, int] = {k: 0 for k in range(cap + 2)}
    for _ in range(runs):
        entries = tuple(rng.sample(range(n), h))
        got = solve_tags_pure(n, sched, joins, entries)
        if got is None:
            a = 0
        else:
            a = count_arrangements_pure(n, sched, joins, list(entries), list(got[0].values()), cap)
        key = a if a <= cap else cap + 1
        hist[key] = hist.get(key, 0) + 1
    kept_count = sum(hist[k] for k in range(1, cap + 1))
    kept = kept_count / runs
    z = 1.959963984540054
    denom = 1.0 + (z * z) / runs
    center = (kept + (z * z) / (2.0 * runs)) / denom
    half = z * math.sqrt((kept * (1.0 - kept) + (z * z) / (4.0 * runs)) / runs) / denom
    return {
        "n": n,
        "schedule": sched,
        "joins": joins,
        "cap": cap,
        "runs": runs,
        "seed": seed,
        "kept_count": kept_count,
        "kept_rate": round(kept, 6),
        "wilson_95_ci": [round(max(0.0, center - half), 6), round(min(1.0, center + half), 6)],
        "histogram": {str(k): v for k, v in sorted(hist.items())},
        "method": "simulated_deterministic_seed_not_proved",
    }


# Locally measured EspressoVM-10 solver throughput (tries/s) on owned workstation hardware
LOCAL_MEASURED_RATES_TRIES_PER_SEC: dict[str, dict[str, float | None]] = {
    "ryzen_ai9_365_shani_cpu": {
        "published_422_n113": 77_651_648.0,
        "published_224_n113": 77_651_648.0,
        "reduced_422_n74": 37_969_564.0,
        "reduced_224_n74": 49_230_612.0,
        "reduced_424_n56": 31_811_684.0,
        "reduced_424_n48": 37_902_536.0,
    },
    "rtx5080_laptop_sm120_cuda": {
        "published_422_n113": 651_956_283.0,
        "published_224_n113": 651_956_283.0,
        "reduced_422_n74": 668_153_130.0,
        "reduced_224_n74": 593_594_436.0,
        "reduced_424_n56": None,
        "reduced_424_n48": None,
    },
}


def estimate_signer_trials(
    n: int,
    t_lengths: tuple[int, ...],
    kept_rate: float,
    *,
    layout_key: str | None = None,
) -> dict:
    """Expected signer transaction trials = 1 / ((n)_h * prod p_exact(D_i) * kept).

    Strictly separates locally measured workstation solver rates from upstream-reported
    hardware extrapolations (which were NOT locally measured).
    """
    h = len(t_lengths)
    ff_nh = falling_factorial(n, h)
    prob_exact = math.prod(p_exact(d) for d in t_lengths)
    if kept_rate <= 0.0 or ff_nh == 0:
        return {"log2_expected_trials": None, "expected_trials": None, "falling_factorial_nh": ff_nh}
    expected = 1.0 / (ff_nh * prob_exact * kept_rate)
    cpu_rate = LOCAL_MEASURED_RATES_TRIES_PER_SEC["ryzen_ai9_365_shani_cpu"].get(layout_key or "")
    gpu_rate = LOCAL_MEASURED_RATES_TRIES_PER_SEC["rtx5080_laptop_sm120_cuda"].get(layout_key or "")
    return {
        "falling_factorial_nh": ff_nh,
        "log2_falling_factorial": round(math.log2(ff_nh), 4),
        "log2_prod_p_exact": round(math.log2(prob_exact), 4),
        "kept_rate": kept_rate,
        "expected_trials": _sig(expected),
        "log2_expected_trials": round(math.log2(expected), 4),
        "locally_measured_workstation_estimates": {
            "evidence_class": "DERIVED_FROM_LOCALLY_MEASURED_SOLVER_RATES",
            "ryzen_ai9_365_shani_cpu_seconds": round(expected / cpu_rate, 4) if cpu_rate else None,
            "rtx5080_laptop_sm120_cuda_seconds": round(expected / gpu_rate, 4) if gpu_rate else None,
        },
        "upstream_hardware_extrapolations": {
            "evidence_class": "UPSTREAM_REPORTED_EXTRAPOLATION_NOT_LOCALLY_MEASURED",
            "extrapolated_rtx5090_desktop_seconds": round(expected / 5.4e9, 4),
            "extrapolated_m3_hybrid_seconds": round(expected / 141.4e6, 4),
            "extrapolated_xeon_4core_seconds": round(expected / 4.21e7, 4),
        },
    }


def authorization_profile_summary(
    name: str,
    n: int,
    sched: str,
    joins: str,
    cap: int,
    t_lengths: tuple[int, ...],
    kept_rate: float,
    baseline_n: int,
    baseline_kept_rate: float,
    *,
    layout_key: str | None = None,
    baseline_layout_key: str | None = None,
) -> dict:
    """Bundle classical bound, idealized QROM envelope, and reduced-pool signer work penalty."""
    classical = compute_classical_bound(t_lengths, cap)
    quantum = compute_quantum_estimate(classical)
    signer = estimate_signer_trials(n, t_lengths, kept_rate, layout_key=layout_key)
    baseline_signer = estimate_signer_trials(
        baseline_n, t_lengths, baseline_kept_rate, layout_key=baseline_layout_key
    )
    penalty_bits = None
    penalty_factor = None
    if signer["log2_expected_trials"] is not None and baseline_signer["log2_expected_trials"] is not None:
        penalty_bits = round(signer["log2_expected_trials"] - baseline_signer["log2_expected_trials"], 4)
        penalty_factor = round(2 ** penalty_bits, 3)
    return {
        "profile": name,
        "n": n,
        "h": len(t_lengths),
        "schedule": sched,
        "joins": joins,
        "cap": cap,
        "classical_per_query_bound": asdict(classical),
        "quantum_security_envelope": asdict(quantum),
        "signer_work": signer,
        "vs_published_standalone": {
            "published_n": baseline_n,
            "published_kept_rate": baseline_kept_rate,
            "signer_work_penalty_bits": penalty_bits,
            "signer_work_penalty_factor": penalty_factor,
            "falling_factorial_loss_bits": round(
                math.log2(falling_factorial(baseline_n, len(t_lengths)) / falling_factorial(n, len(t_lengths))), 4
            ),
        },
    }
