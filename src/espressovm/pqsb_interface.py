"""Espresso PQSB signing/verification interface inspection and custody profiles.

Inspects ONLY the MIT-licensed implementation under `EspressoSystems/PQSB`
(`3580b122962cca4089b92ae11cbd0ab1791682c5`, `pqai-btc-everything/implementation-app/qsb2/`)
excluding the unlicensed Paper/ files and the 7 excluded explorer files listed
in upstream `LICENSE` and `THIRD_PARTY_NOTICES.md`.

Establishes exact one-time authorization semantics before integrating with
conventional SatsHedgeZero Taproot/DLC/MuSig2 multisignature machinery.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from .accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_P2WSH_WITNESS_ITEM_BYTES,
    MAX_P2WSH_WITNESS_ITEMS,
    MAX_SCRIPT_OPS_CONSENSUS,
    REDUCED_SIX_WRAPPERS,
    TAGS_PROFILES,
    WRAPPERS,
    estimate_spend_vsize,
    fits_standard_p2wsh,
    tag_budget,
    wrapped_budget,
)

PINNED_PQSB_COMMIT = "3580b122962cca4089b92ae11cbd0ab1791682c5"

EXCLUDED_UNLICENSED_PQSB_FILES: tuple[str, ...] = (
    "Paper/introspection-pqsb.tex",
    "Paper/introspection-pqsb.pdf",
    "Paper/references.bib",
    "pqai-btc-everything/implementation-app/explorer/",
    "pqai-btc-everything/implementation-app/qsb2/scan.py",
    "pqai-btc-everything/implementation-app/qsb2/rpc.py",
    "pqai-btc-everything/implementation-app/qsb2/esplora.py",
    "pqai-btc-everything/implementation-app/tests/scan.py",
    "pqai-btc-everything/implementation-app/tests/explorer_ui.py",
    "pqai-btc-everything/implementation-app/docs/explorer.md",
)

MIT_INSPECTED_PQSB_MODULES: tuple[str, ...] = (
    "qsb2/ecc.py",
    "qsb2/script.py",
    "qsb2/tx.py",
    "qsb2/predicate.py",
    "qsb2/p2wsh.py",
    "qsb2/p2wsh_pins.py",
    "qsb2/p2wsh_tags.py",
    "qsb2/model.py",
)


@dataclass(frozen=True)
class CustodyProfileSpec:
    """Explicit custody profile registered on an Espresso Vault."""

    profile_id: str
    family: str  # "espresso_reduced_p2wsh" | "espresso_standalone_p2wsh" | "shz_taproot_dlc_p2tr" | "wallet_bip68_comparator"
    script_type: str  # "p2wsh" | "p2tr" | "p2wpkh"
    wrapper_kind: str | None
    witness_script_bytes: int
    counted_ops: int
    witness_items: int
    max_witness_item_bytes: int
    estimated_spend_vsize: int
    fits_standard_relay: bool
    one_time_pool_required: bool
    compatible_with_taproot_musig2: bool
    security_qualification: str  # Always "UNVERIFIED" for PQSB/reduced profiles
    notes: str


def build_custody_profile_catalog() -> dict[str, CustodyProfileSpec]:
    """Build exact static resource & policy profiles for all supported custody rails."""
    catalog: dict[str, CustodyProfileSpec] = {}

    # 1. All 6 EspressoVM reduced P2WSH wrapper candidates (initial Espresso Vaults candidates)
    for wrapper_kind, layout_name, n_pool, h_pos, schedule, joins, cap in REDUCED_SIX_WRAPPERS:
        inner_b, inner_ops = tag_budget(h_pos, n_pool, schedule, joins)
        prefix_b, prefix_ops = WRAPPERS[wrapper_kind]
        w_bytes, w_ops = wrapped_budget(n_pool, (inner_b, inner_ops), wrapper_kind)
        w_items = 1 + len(joins) + 5 * h_pos + 2  # trailing sig + group tags + 5*h + branch selector + witnessScript
        t_lengths = (56,) + (59,) * (h_pos - 1)
        vsize = estimate_spend_vsize(w_bytes, h_pos, len(joins), t_lengths, extra_witness_items=(1,), output_script_bytes=22)
        fits = fits_standard_p2wsh(w_bytes, w_ops) and w_items <= MAX_P2WSH_WITNESS_ITEMS
        pid = f"espresso_{wrapper_kind}_{layout_name}"
        catalog[pid] = CustodyProfileSpec(
            profile_id=pid,
            family="espresso_reduced_p2wsh",
            script_type="p2wsh",
            wrapper_kind=wrapper_kind,
            witness_script_bytes=w_bytes,
            counted_ops=w_ops,
            witness_items=w_items,
            max_witness_item_bytes=73,
            estimated_spend_vsize=vsize,
            fits_standard_relay=fits,
            one_time_pool_required=True,
            compatible_with_taproot_musig2=False,
            security_qualification="UNVERIFIED",
            notes=(
                f"EspressoVM reduced grouped-tag P2WSH wrapper ({wrapper_kind}: +{prefix_b}B/+{prefix_ops}ops, "
                f"n={n_pool}, h={h_pos}, sched={schedule}, joins={joins}, cap={cap}). "
                "Requires strictly one-time commitment-pool reservation and fresh rollover vault on change."
            ),
        )

    # 2. Published standalone PQSB grouped-tag P2WSH controls (L64 & L80)
    for level, row in ((64, TAGS_PROFILES[0]), (80, TAGS_PROFILES[4])):
        first_t, h_pos, n_pool, schedule, joins, cap, log2_tries, s_bytes, c_bits = row
        b_calc, ops_calc = tag_budget(h_pos, n_pool, schedule, joins)
        assert b_calc == s_bytes
        w_items = 1 + len(joins) + 5 * h_pos + 1  # sig + tags + 5*h + witnessScript
        t_lengths = (first_t,) + (59,) * (h_pos - 1)
        vsize = estimate_spend_vsize(s_bytes, h_pos, len(joins), t_lengths, output_script_bytes=22)
        pid = f"espresso_standalone_p2wsh_l{level}"
        catalog[pid] = CustodyProfileSpec(
            profile_id=pid,
            family="espresso_standalone_p2wsh",
            script_type="p2wsh",
            wrapper_kind=None,
            witness_script_bytes=s_bytes,
            counted_ops=ops_calc,
            witness_items=w_items,
            max_witness_item_bytes=73,
            estimated_spend_vsize=vsize,
            fits_standard_relay=fits_standard_p2wsh(s_bytes, ops_calc) and w_items <= MAX_P2WSH_WITNESS_ITEMS,
            one_time_pool_required=True,
            compatible_with_taproot_musig2=False,
            security_qualification="UNVERIFIED",
            notes=(
                f"Published standalone EspressoSystems/PQSB L{level} grouped-tag P2WSH vault "
                f"(n={n_pool}, h={h_pos}, first_T={first_t}, ~2^{log2_tries:.2f} signer tries, "
                f"classical per-query ~{c_bits:.1f} bits; concrete quantum security UNVERIFIED)."
            ),
        )

    # 3. Conventional SatsHedgeZero Taproot/DLC compatibility profile (preserved separately)
    catalog["shz_taproot_dlc_p2tr_v0"] = CustodyProfileSpec(
        profile_id="shz_taproot_dlc_p2tr_v0",
        family="shz_taproot_dlc_p2tr",
        script_type="p2tr",
        wrapper_kind=None,
        witness_script_bytes=73,  # Leaf 0/1/2 tapscript: <pk0> CHECKSIGVERIFY <pk1> CHECKSIG (+ CLTV)
        counted_ops=4,
        witness_items=4,  # 2 BIP-340 sigs + tapscript + control block
        max_witness_item_bytes=97,  # control block + tapscript (P2TR has no 80-byte P2WSH item standardness cap)
        estimated_spend_vsize=257,  # matches measured SHZ MNR-02 Leaf 1/2 CET vsize
        fits_standard_relay=True,
        one_time_pool_required=False,
        compatible_with_taproot_musig2=True,
        security_qualification="UNVERIFIED",
        notes=(
            "Conventional SatsHedgeZero BIP-341 NUMS Taproot/DLC compatibility profile (secp256k1/BIP-340). "
            "Preserved separately from PQSB; NOT post-quantum safe after elliptic-curve authority fails."
        ),
    )

    # 4. Wallet-controlled BIP68 P2WPKH comparator (explicitly NOT proof-conditioned settlement)
    catalog["wallet_p2wpkh_bip68_comparator"] = CustodyProfileSpec(
        profile_id="wallet_p2wpkh_bip68_comparator",
        family="wallet_bip68_comparator",
        script_type="p2wpkh",
        wrapper_kind=None,
        witness_script_bytes=0,
        counted_ops=0,
        witness_items=2,  # ECDSA sig + 33-byte pubkey
        max_witness_item_bytes=73,
        estimated_spend_vsize=110,
        fits_standard_relay=True,
        one_time_pool_required=False,
        compatible_with_taproot_musig2=False,
        security_qualification="UNVERIFIED",
        notes=(
            "Wallet-controlled BIP68 relative-timelock comparator (matching pqgc05/lifecycle.py). "
            "Useful maturity/relay/reorg control ONLY; never establishes proof-conditioned BitVM enforcement."
        ),
    )

    return catalog


def inspect_pqsb_authorization_semantics(pqsb_repo: Path | None = None) -> dict:
    """Audit actual MIT-licensed PQSB signing/verification interfaces and multisig boundary."""
    present_modules: list[str] = []
    if pqsb_repo is not None:
        app = pqsb_repo / "pqai-btc-everything" / "implementation-app"
        for rel in MIT_INSPECTED_PQSB_MODULES:
            if (app / rel).is_file():
                present_modules.append(rel)

    return {
        "schema": "espressovm-pqsb-interface-audit/v1",
        "upstream_repo": "https://github.com/EspressoSystems/PQSB",
        "pinned_commit": PINNED_PQSB_COMMIT,
        "license": "MIT (implementation-app/qsb2 core modules only; Paper/ and 7 explorer files strictly excluded)",
        "excluded_unlicensed_files_count": len(EXCLUDED_UNLICENSED_PQSB_FILES),
        "inspected_mit_modules": list(MIT_INSPECTED_PQSB_MODULES),
        "verified_present_modules": present_modules,
        "signing_api": {
            "vault_construction": "qsb2.p2wsh_tags.TagLock.level(64|72|79|80|...) -> witnessScript pushing n HASH160(opening_j) commitments + grouped tag checks + h ECDSA length-gated checks + trailing OP_CHECKSIG",
            "tx_matching": "Lock.try_tx(tx, amount) and Lock.search(tx, amount) grind (nSequence | SEQ_NO_RELATIVE, nLockTime in [500_000_000, 500_000_000 + 2^29)) until h+1 OP_CODESEPARATOR-separated BIP-143 digests land inside distinct scalar acceptance windows with valid grouped tags",
            "witness_assembly": "Lock.witness(tx, amount, sol) emits [trailing_ecdsa_sig, *group_tags, *(T_i, A_i, opening_j, B_i, idx_i), witnessScript]",
            "verification_oracle": "qsb2.model.run(script, witness[:-1], tx, 0, amount, legacy=False) and Bitcoin Core 31.1 P2WSH script interpreter",
            "vsize_estimator": "Lock.spend_vsize(out_script) -> ~1,130-1,140 vB for standalone L64/L80 grouped-tag P2WSH with 1 P2WPKH output",
        },
        "one_time_authorization_semantics": {
            "strictly_single_use_pool": True,
            "reason": (
                "Disclosing a single valid spend reveals h openings and |groups| tags from the n-commitment pool; "
                "signing a second distinct transaction on the same pool exposes additional openings and collapses "
                "the forgery bound. Exact byte-for-byte replay of the same reserved spend is safe; signing a replacement "
                "(including RBF fee bumps that alter BIP-143 digests) is forbidden."
            ),
            "durable_pre_disclosure_reservation_required": True,
            "change_output_must_use_fresh_vault_domain": True,
            "fee_bumping_strategy": "Recipient/anchor CPFP without re-signing the PQSB vault spend",
            "bip143_all_digest_binding": True,
            "standard_p2wsh_limits": {
                "max_witness_script_bytes": MAX_P2WSH_SCRIPT_BYTES,
                "max_counted_ops": MAX_SCRIPT_OPS_CONSENSUS,
                "max_witness_items": MAX_P2WSH_WITNESS_ITEMS,
                "max_witness_item_bytes": MAX_P2WSH_WITNESS_ITEM_BYTES,
            },
        },
        "multisig_and_taproot_boundary": {
            "drop_in_compatible_with_shz_musig2_p2tr": False,
            "obstacles": [
                "PQSB relies on SegWit v0 P2WSH OP_CODESEPARATOR + BIP-143 ECDSA DER length checks (T_i length = 54..59 B); BIP-342 Tapscript uses fixed 64-byte Schnorr signatures and cannot execute DER-length predicates.",
                "PQSB grinds tx.nLockTime and tx.nSequence to find a witness match; pre-signed BIP-327 MuSig2/DLC CETs fix nLockTime/nSequence and cannot be arbitrarily ground without invalidating counterparty co-signatures.",
                "PQSB locks have 0 spare counted opcodes at standalone n=113 (201/201 ops) and only 0-2 spare ops in reduced dual-pool wrappers (199-201/201 ops); arbitrary multisig or BitVM state-verification opcodes cannot be added inside the same P2WSH script.",
                "Therefore, conventional SHZ Taproot/DLC funding MUST remain a separate compatibility profile (shz_taproot_dlc_p2tr_v0), while Espresso Vaults custody uses dedicated single-use P2WSH domains with fresh rollover domains on partial withdrawal.",
            ],
        },
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
    }


def catalog_as_dicts() -> dict[str, dict]:
    return {k: asdict(v) for k, v in build_custody_profile_catalog().items()}
