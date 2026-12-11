"""Interface 4: Static Script resource accounting.

Reproduces and extends EspressoVM-01 and EspressoVM-03 resource accounting:
- All 20 published Espresso PQSB SegWit v0 profiles (10 pins + 10 grouped tags)
- All 40 direct wrapper substitutions (0/40 fit)
- All 1,388 reduced wrapper/geometry/pool-size configurations (616 feasible, 338 grouped-tag)
- Witness item counts, serialized virtual byte (vsize) & fee accounting
- Research comparator against a hypothetical native keyless covenant + PQ opcode soft fork
  (comparator only; implementation target remains unmodified Bitcoin consensus).
"""

from __future__ import annotations

from dataclasses import dataclass

# Upstream EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5
LEVELS: tuple[int, ...] = (64, 72, 77, 79, 80, 85, 87, 88, 93, 95)

# (first_T_len, h, n, k_pins, log2_signer_trials, script_bytes, advertised_classical_bits)
PINS_PROFILES = (
    (58, 9, 79, 4, 15.79, 1985, 64.09),
    (57, 9, 79, 4, 23.79, 1985, 72.09),
    (56, 8, 99, 5, 28.11, 2402, 77.42),
    (56, 8, 88, 6, 29.79, 2176, 79.00),
    (56, 9, 79, 4, 31.79, 1985, 80.09),
    (55, 8, 99, 5, 36.11, 2402, 85.42),
    (55, 8, 88, 6, 37.79, 2176, 87.00),
    (55, 9, 79, 4, 39.79, 1985, 88.09),
    (54, 8, 99, 5, 44.11, 2402, 93.42),
    (55, 8, 88, 6, 45.79, 2176, 95.00),
)

# (first_T_len, h, n, schedule, joins, cap, log2_signer_trials, script_bytes, advertised_classical_bits)
TAGS_PROFILES = (
    (58, 8, 113, "AllBlCllllf", "422", 1, 11.46, 2686, 64.0),
    (57, 8, 113, "AllBlCllllf", "422", 1, 19.46, 2686, 72.0),
    (57, 9, 82, "AllBlClllllf", "424", 4, 24.90, 2036, 77.0),
    (56, 8, 113, "AlBllCllllf", "224", 2, 26.99, 2686, 79.0),
    (56, 8, 113, "AllBlCllllf", "422", 1, 27.46, 2686, 80.0),
    (56, 9, 82, "AllBlClllllf", "424", 4, 32.90, 2036, 85.0),
    (55, 8, 113, "AlBllCllllf", "224", 2, 34.99, 2686, 87.0),
    (55, 8, 113, "AllBlCllllf", "422", 1, 35.46, 2686, 88.0),
    (55, 9, 82, "AllBlClllllf", "424", 4, 40.90, 2036, 93.0),
    (54, 8, 113, "AlBllCllllf", "224", 2, 42.99, 2686, 95.0),
)

# Standard Bitcoin Core P2WSH relay & consensus caps
MAX_P2WSH_SCRIPT_BYTES = 3600
MAX_SCRIPT_OPS_CONSENSUS = 201
MAX_P2WSH_WITNESS_ITEMS = 100
MAX_P2WSH_WITNESS_ITEM_BYTES = 80
MAX_LEGACY_SCRIPT_BYTES = 10000

# Two-branch wrapper prefix overheads (EspressoVM-03 / EspressoVM-08)
WRAPPERS: dict[str, tuple[int, int]] = {
    "reserve": (143, 11),
    "assertion": (148, 15),
}

SHAPES = (
    ("pins_9_4", 9, 4, None),
    ("pins_8_5", 8, 5, None),
    ("pins_8_6", 8, 6, None),
    ("tags_8_422", 8, "AllBlCllllf", "422"),
    ("tags_8_224", 8, "AlBllCllllf", "224"),
    ("tags_9_424", 9, "AllBlClllllf", "424"),
)

# The 6 boundary-selected reduced dual-pool wrappers from EspressoVM-03..08
REDUCED_SIX_WRAPPERS = (
    ("reserve", "reduced_422_n74", 74, 8, "AllBlCllllf", "422", 1),
    ("reserve", "reduced_224_n74", 74, 8, "AlBllCllllf", "224", 2),
    ("reserve", "reduced_424_n56", 56, 9, "AllBlClllllf", "424", 4),
    ("assertion", "reduced_422_n74", 74, 8, "AllBlCllllf", "422", 1),
    ("assertion", "reduced_224_n74", 74, 8, "AlBllCllllf", "224", 2),
    ("assertion", "reduced_424_n48", 48, 9, "AllBlClllllf", "424", 4),
)

# Historical JB-PQVM-04 baseline script sizes
HISTORICAL_BASELINE = {
    "reserve": (2758, 197),
    "assert_A": (2763, 201),
    "holding": (1660, 189),
    "terminal_legacy": (9987, 199),
}


def script_number_size(n: int) -> int:
    """Serialized push byte size of a nonnegative Bitcoin Script integer."""
    if type(n) is not int or n < 0:
        raise ValueError("expected nonnegative integer")
    if n <= 16:
        return 1
    return 1 + (n.bit_length() + 8) // 8


class ScriptMeter:
    """Exact static byte and counted-opcode meter for SegWit v0 PQSB scripts."""

    def __init__(self, pool: int, below: list[tuple[str, int]]) -> None:
        self.pool = pool
        self.below = below
        self.top = 0
        self.size = 21 * pool  # 20-byte HASH160 commitments + 1-byte push opcode each
        self.ops = 0

    def count(self, n: int) -> None:
        self.size += n
        self.ops += n

    def number(self, n: int) -> None:
        self.size += script_number_size(n)

    def depth(self, item: tuple[str, int], remove: bool = False) -> None:
        d = self.top + self.pool + len(self.below) - 1 - self.below.index(item)
        self.number(d)
        if remove:
            self.below.remove(item)

    def finish(self, h: int) -> tuple[int, int]:
        if self.top != 0 or self.pool < 0:
            raise ValueError("inconsistent stack accounting")
        self.count((self.pool + 1) // 2)  # OP_2DROP / OP_DROP cleanup
        self.size += 15 * h + 35  # h ECDSA gates + 34-byte pubkey push + OP_CHECKSIG
        self.ops += 11 * h + 1
        return self.size, self.ops


def _position_fields(i: int) -> list[tuple[str, int]]:
    return [(role, i) for role in ("T", "A", "H", "B", "idx")]


def pin_budget(h: int, n: int, k: int) -> tuple[int, int]:
    below: list[tuple[str, int]] = []
    for i in reversed(range(h)):
        below += ([("tag", i)] if i < k else []) + _position_fields(i)
    m = ScriptMeter(n, below)
    for i in range(h):
        m.depth(("idx", i), remove=i >= k)
        m.count(2)
        m.pool -= 1
        m.top = 1
        m.depth(("H", i))
        m.count(3)
        m.top = 0
        if i < k:
            m.depth(("idx", i), remove=True)
            m.count(1)
            if i:
                m.number(i)
                m.count(1)
            m.count(1)
            m.pool -= 1
            m.top = 1
            m.depth(("tag", i), remove=True)
            m.count(3)
            m.top = 0
    return m.finish(h)


def tag_events(schedule: str, joins: str) -> tuple[list[tuple[str, int | None, int | None]], dict[int, list[int]]]:
    stack: list[tuple[int, int]] = []
    events: list[tuple[str, int | None, int | None]] = []
    copies: dict[int, dict[int, int]] = {}
    for ch in schedule:
        if ch in "ABCD":
            g = "ABCD".index(ch)
            stack += [(g, j) for j in range(2 if joins[g] == "2" else 3)]
            events.append(("tag", g, None))
        elif ch == "l":
            g, j = stack.pop()
            p = sum(t != "tag" for t, _, _ in events)
            copies.setdefault(g, {})[j] = p
            events.append(("lookup", g, p))
        elif ch == "f":
            p = sum(t != "tag" for t, _, _ in events)
            events.append(("free", None, p))
        else:
            raise ValueError(f"invalid schedule symbol: {ch!r}")
    if stack:
        raise ValueError("unfinished schedule")
    return events, {g: [d[j] for j in sorted(d)] for g, d in copies.items()}


def tag_budget(h: int, n: int, schedule: str, joins: str) -> tuple[int, int]:
    events, copies = tag_events(schedule, joins)
    if sum(t != "tag" for t, _, _ in events) != h:
        raise ValueError("position count mismatch")
    below: list[tuple[str, int]] = [("tag", g) for g in sorted(copies)]
    for i in reversed(range(h)):
        below += _position_fields(i)
    m = ScriptMeter(n, below)
    for typ, g, p in events:
        if typ == "tag":
            assert g is not None
            for q in copies[g]:
                m.depth(("idx", q), remove=True)
                m.count(1)
                m.top += 1
            m.count(3)
            m.top += 1
            m.count(1)
            m.pool -= 1
            m.depth(("tag", g), remove=True)
            m.count(3)
            m.top -= 1
        else:
            assert p is not None
            if typ == "free":
                m.depth(("idx", p), remove=True)
                m.count(1)
                m.top += 1
            m.count(1)
            m.pool -= 1
            m.depth(("H", p))
            m.count(3)
            m.top -= 1
    return m.finish(h)


def wrapped_budget(n: int, standalone: tuple[int, int], wrapper: str) -> tuple[int, int]:
    """Compute (script_bytes, counted_ops) for a two-branch dual-pool wrapper."""
    b, o = standalone
    prefix_b, prefix_o = WRAPPERS[wrapper]
    # Extra branch commitments (21*n) + extra compressed pubkey push (34) + TOALTSTACK/FROMALTSTACK (2)
    return b + 21 * n + 34 + 2 + prefix_b, o + 2 + prefix_o


def fits_standard_p2wsh(script_bytes: int, counted_ops: int) -> bool:
    return script_bytes <= MAX_P2WSH_SCRIPT_BYTES and counted_ops <= MAX_SCRIPT_OPS_CONSENSUS


def estimate_spend_vsize(
    script_bytes: int,
    h: int,
    g: int,
    t_lengths: tuple[int, ...],
    extra_witness_items: tuple[int, ...] = (),
    output_script_bytes: int = 34,  # P2WSH / P2TR output default
) -> int:
    """Upper-bound virtual bytes (vB) of a 1-input 1-output P2WSH PQSB spend."""
    def compact_size(x: int) -> int:
        return 1 if x < 253 else 3

    items = [73] + [32] * g
    for d in t_lengths:
        items += [d, 33, 72, 33, 2]  # T, A, opening (<=72 B), B, index (<=2 B)
    items.extend(extra_witness_items)
    items.append(script_bytes)
    witness_bytes = 2 + compact_size(len(items)) + sum(compact_size(x) + x for x in items)
    base_bytes = 4 + 1 + 41 + 1 + 8 + compact_size(output_script_bytes) + output_script_bytes + 4
    weight = 4 * base_bytes + witness_bytes
    return (weight + 3) // 4


@dataclass(frozen=True)
class SoftForkComparator:
    """Analytical research comparator only — NOT an implementation target."""

    architecture: str
    consensus_change_required: bool
    script_bytes: int
    counted_ops: int
    witness_items: int
    estimated_spend_vsize: int
    signing_work_description: str
    keyless_covenant_binding: bool
    notes: str


def stock_vs_softfork_comparison() -> list[dict]:
    """Compare stock-consensus EspressoVM against hypothetical soft-fork comparators."""
    entries = [
        SoftForkComparator(
            architecture="Stock Bitcoin Core 31.1 — Standalone Grouped-Tag P2WSH (L80, n=113)",
            consensus_change_required=False,
            script_bytes=2686,
            counted_ops=201,
            witness_items=44,
            estimated_spend_vsize=estimate_spend_vsize(2686, 8, 3, (56,) + (59,) * 7),
            signing_work_description="2^27.46 expected trials (~0.03 s RTX 5090 / ~2 s M3 CPU, upstream-reported)",
            keyless_covenant_binding=False,
            notes="Zero remaining op headroom; cannot embed even 1 branch opcode without shrinking pool n.",
        ),
        SoftForkComparator(
            architecture="Stock Bitcoin Core 31.1 — Reduced Dual-Pool Assertion Wrapper (422, n=74)",
            consensus_change_required=False,
            script_bytes=3578,
            counted_ops=199,
            witness_items=48,
            estimated_spend_vsize=estimate_spend_vsize(3578, 8, 3, (56,) + (59,) * 7, (1, 32, 32, 1)),
            signing_work_description="Reduced pool n=74 adds ~5.2-6.1 bits signer work penalty vs n=113; UNVERIFIED",
            keyless_covenant_binding=False,
            notes="22 B / 2 op headroom; requires fresh commitment pools & one-time disclosure mediation; UNVERIFIED.",
        ),
        SoftForkComparator(
            architecture="Stock Bitcoin Core 31.1 — Reduced Dual-Pool Assertion Wrapper (424, n=48)",
            consensus_change_required=False,
            script_bytes=2496,
            counted_ops=201,
            witness_items=53,
            estimated_spend_vsize=estimate_spend_vsize(2496, 9, 3, (56,) + (59,) * 8, (1, 32, 32, 1)),
            signing_work_description="Reduced pool n=48 adds >7 bits signer work penalty vs n=82; UNVERIFIED",
            keyless_covenant_binding=False,
            notes="1,104 B / 0 op headroom; UNVERIFIED.",
        ),
        SoftForkComparator(
            architecture="Stock Bitcoin Core 31.1 — Legacy Bare PQSB (L124, nonstandard)",
            consensus_change_required=False,
            script_bytes=9987,
            counted_ops=199,
            witness_items=0,
            estimated_spend_vsize=10450,
            signing_work_description="2^28.71 expected trials (~0.76 s RTX 5090, upstream-reported)",
            keyless_covenant_binding=False,
            notes="Nonstandard bare script; requires direct miner submission, bypassing default P2P mempool relay.",
        ),
        SoftForkComparator(
            architecture="Hypothetical Soft-Fork Comparator — Native Keyless Covenant (CTV/TXHASH) + P2MR + SHRINCS",
            consensus_change_required=True,
            script_bytes=96,
            counted_ops=6,
            witness_items=3,
            estimated_spend_vsize=260,
            signing_work_description="Deterministic O(1) hash-based signature (~ms CPU); no nonce grinding",
            keyless_covenant_binding=True,
            notes="Research comparator only (requires soft fork: e.g., BIP 360 P2MR + CTV/TXHASH + PQ CHECKSIG). Eliminates 201-op cliff, 3600 B limit, grinding latency, and permissioned-disprove dilemma.",
        ),
    ]
    return [e.__dict__ for e in entries]


def full_accounting_report() -> dict:
    """Reproduce all 20 published profiles and the complete 1,388-entry wrapper frontier."""
    published_profiles = []
    for level, p, t in zip(LEVELS, PINS_PROFILES, TAGS_PROFILES, strict=True):
        _, ph, pn, pk, pwork, pbytes, pbound = p
        _, th, tn, sched, joins, cap, twork, tbytes, tbound = t
        psize, pops = pin_budget(ph, pn, pk)
        tsize, tops = tag_budget(th, tn, sched, joins)
        if (psize, pops, tsize, tops) != (pbytes, 201, tbytes, 201):
            raise AssertionError(f"published budget mismatch at level {level}")
        published_profiles.append(
            {
                "level": level,
                "pins_bytes": psize,
                "pins_ops": pops,
                "tags_bytes": tsize,
                "tags_ops": tops,
                "tags_cap": cap,
                "tags_witness_items": 1 + 5 * th + len(joins),
                "pins_witness_items": 1 + 5 * ph + pk,
                "tags_classical_bound_bits": tbound,
                "pins_classical_bound_bits": pbound,
                "work_ratio_pins_over_tags": round(2 ** (pwork - twork), 3),
                "tags_headroom_ops": MAX_SCRIPT_OPS_CONSENSUS - tops,
                "tags_headroom_bytes": MAX_P2WSH_SCRIPT_BYTES - tsize,
            }
        )

    published_wrapper_checks = []
    for family, rows in (("pins", PINS_PROFILES), ("tags", TAGS_PROFILES)):
        for level, row in zip(LEVELS, rows, strict=True):
            n = row[2]
            standalone_bytes = row[-2]
            for wrapper in WRAPPERS:
                b, o = wrapped_budget(n, (standalone_bytes, 201), wrapper)
                published_wrapper_checks.append(
                    {
                        "family": family,
                        "level": level,
                        "wrapper": wrapper,
                        "bytes": b,
                        "ops": o,
                        "fits": fits_standard_p2wsh(b, o),
                    }
                )

    envelope = []
    grouped_tag_feasible = 0
    for label, h, spec, joins in SHAPES:
        minimum = h + (spec if joins is None else len(joins))
        for wrapper in WRAPPERS:
            feasible: list[int] = []
            for n in range(minimum, 128):
                stand = pin_budget(h, n, spec) if joins is None else tag_budget(h, n, spec, joins)
                b, o = wrapped_budget(n, stand, wrapper)
                if fits_standard_p2wsh(b, o):
                    feasible.append(n)
            if joins is not None:
                grouped_tag_feasible += len(feasible)
            envelope.append(
                {
                    "shape": label,
                    "wrapper": wrapper,
                    "examined": 128 - minimum,
                    "feasible_count": len(feasible),
                    "min_pool": min(feasible, default=None),
                    "max_pool": max(feasible, default=None),
                }
            )

    reduced_six = []
    for wrapper, name, n, h, sched, joins, cap in REDUCED_SIX_WRAPPERS:
        sb, so = tag_budget(h, n, sched, joins)
        wb, wo = wrapped_budget(n, (sb, so), wrapper)
        reduced_six.append(
            {
                "wrapper": wrapper,
                "layout": name,
                "n": n,
                "h": h,
                "g": len(joins),
                "schedule": sched,
                "joins": joins,
                "cap": cap,
                "standalone_bytes": sb,
                "standalone_ops": so,
                "wrapped_bytes": wb,
                "wrapped_ops": wo,
                "byte_headroom": MAX_P2WSH_SCRIPT_BYTES - wb,
                "op_headroom": MAX_SCRIPT_OPS_CONSENSUS - wo,
                "fits_standard_p2wsh": fits_standard_p2wsh(wb, wo),
                "cryptographic_qualification": "UNVERIFIED",
            }
        )

    return {
        "schema": "espressovm-accounting-v1",
        "scope": "static Script resource accounting; arithmetic feasibility is not cryptographic qualification",
        "published_profiles_checked": 2 * len(published_profiles),
        "published_profiles": published_profiles,
        "published_wrapper_substitutions_checked": len(published_wrapper_checks),
        "published_wrapper_substitutions_fit": sum(x["fits"] for x in published_wrapper_checks),
        "frontier_examined": sum(x["examined"] for x in envelope),
        "frontier_feasible_total": sum(x["feasible_count"] for x in envelope),
        "frontier_feasible_grouped_tag": grouped_tag_feasible,
        "envelope": envelope,
        "reduced_six_wrappers": reduced_six,
        "historical_baseline": {
            k: {
                "bytes": b,
                "ops": o,
                "op_headroom": MAX_SCRIPT_OPS_CONSENSUS - o,
                "byte_headroom": (MAX_LEGACY_SCRIPT_BYTES if k == "terminal_legacy" else MAX_P2WSH_SCRIPT_BYTES) - b,
            }
            for k, (b, o) in HISTORICAL_BASELINE.items()
        },
        "soft_fork_comparator": stock_vs_softfork_comparison(),
    }
