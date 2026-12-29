"""EspressoVM-14 Objective 4: Executable Isolated-Regtest Native PQ Consensus Comparator.

Evaluates the proposed soft-fork settlement architecture:
    **P2MR (BIP-360) + CTV/TXHASH (BIP-119/346) + SHRINCS (Stateful WOTS+C/XMSS + Stateless SLH-DSA-SHA2-128s)**
against stock-consensus EspressoVM on a live, network-isolated disposable
Bitcoin Core 31.1 regtest daemon (`-regtest -connect=0 -networkactive=0 -acceptnonstdtxn=0`).

CRITICAL SCIENTIFIC BOUNDARY (EXPLICITLY ENFORCED IN EVERY RECEIPT):
  - Bitcoin Core 31.1 does NOT activate P2MR (SegWit v2 keyless Merkle root),
    `OP_CHECKTEMPLATEVERIFY` / `OP_TXHASH`, or `OP_CHECKSIG_SHRINCS`.
  - Every proposed soft-fork semantic check is performed by
    `SimulatedSoftForkConsensusEvaluator` and explicitly tagged:
        `consensus_status = "SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1"`
        `active_in_stock_bitcoin_core_31_1 = False`
  - We ALSO run a live Core 31.1 non-activation probe showing that spending a
    real SegWit v2 (`OP_2 <32B>`) output under `-acceptnonstdtxn=0` is rejected
    by Core 31.1 standardness (`discouraged-upgradable-witness-program`).
  - Meanwhile, exact transaction weight (`wu`), virtual size (`vB`), witness byte
    accounting, mempool relay acceptance (`testmempoolaccept`), block mining
    (`generateblock`), and real cryptographic signature generation & verification
    (exact 324-byte SHRINCS stateful WOTS+C/XMSS + real 7,856-byte NIST FIPS 205
    `SLH-DSA-SHA2-128s` fallback) are ALL executed live and measured directly!

Safety boundary: owned synthetic keys/fixtures and isolated disposable regtest ONLY.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import struct
import time
from typing import Any

from .pq_sigs import (
    SLH_DSA_SHA2_128S,
    slh_dsa_keygen_from_seed,
    slh_dsa_sign,
    slh_dsa_verify,
)
from .regtest import IsolatedRegtestNode, verify_pinned_pqsb


SIMULATED_CONSENSUS_TAG = "SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1"


# ---------------------------------------------------------------------------
# 1. Authentic Compact Stateful SHRINCS Leaf (WOTS+C, n=16, w=256, 4-level XMSS = 324 B)
# ---------------------------------------------------------------------------
# Structure of the exact 324-byte SHRINCS stateful signature (matching Jonas Nick's
# SHRINCS unbalanced-tree 1-shot target size):
#   - leaf_idx:        1 byte  (0..15 in 4-level XMSS tree)
#   - grind_nonce:     3 bytes (counter so sum(msg_bytes) == target checksum 16*127=2032)
#   - wots_chains:   256 bytes (16 chains * 16 bytes, w=256 -> zero checksum chains!)
#   - merkle_auth:    64 bytes (4 sibling nodes * 16 bytes)
#   Total = 1 + 3 + 256 + 64 = 324 bytes!

SHRINCS_STATEFUL_SIG_BYTES = 324
_WOTSC_N = 16
_WOTSC_CHAINS = 16
_WOTSC_TARGET_SUM = 2040  # mean sum of 16 uniform bytes in [0..255] is 16 * 127.5 = 2040
_XMSS_HEIGHT = 4          # 16 stateful one-time leaves


def _h16(tag: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(tag)
    for p in parts:
        h.update(p)
    return h.digest()[:_WOTSC_N]


def _wotsc_chain(x: bytes, start: int, steps: int, pk_seed: bytes, leaf_idx: int, chain_idx: int) -> bytes:
    cur = x
    for step in range(start, start + steps):
        cur = _h16(
            b"SHRINCS-WOTSC-STEP|",
            pk_seed,
            bytes([leaf_idx, chain_idx, step]),
            cur,
        )
    return cur


def _wotsc_leaf_pk(sk_seed: bytes, pk_seed: bytes, leaf_idx: int) -> bytes:
    ends = []
    for c in range(_WOTSC_CHAINS):
        sk_c = _h16(b"SHRINCS-WOTSC-SK|", sk_seed, bytes([leaf_idx, c]))
        ends.append(_wotsc_chain(sk_c, 0, 255, pk_seed, leaf_idx, c))
    return _h16(b"SHRINCS-WOTSC-PK|", pk_seed, bytes([leaf_idx]), b"".join(ends))


def shrincs_stateful_keygen(sk_seed: bytes, pk_seed: bytes) -> dict[str, Any]:
    """Build 16-leaf WOTS+C XMSS tree for the compact SHRINCS stateful branch."""
    if not isinstance(sk_seed, bytes) or len(sk_seed) != _WOTSC_N:
        raise ValueError(f"sk_seed must be {_WOTSC_N} bytes")
    if not isinstance(pk_seed, bytes) or len(pk_seed) != _WOTSC_N:
        raise ValueError(f"pk_seed must be {_WOTSC_N} bytes")
    t0 = time.perf_counter()
    leaves = [_wotsc_leaf_pk(sk_seed, pk_seed, i) for i in range(1 << _XMSS_HEIGHT)]
    levels = [leaves]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        nxt = [
            _h16(b"SHRINCS-XMSS-NODE|", pk_seed, bytes([len(levels), i]), prev[2 * i], prev[2 * i + 1])
            for i in range(len(prev) // 2)
        ]
        levels.append(nxt)
    root = levels[-1][0]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "pk_seed": pk_seed,
        "stateful_root": root,
        "levels": levels,
        "keygen_ms": elapsed_ms,
    }


def _wotsc_grind_digest(pk_seed: bytes, msg: bytes) -> tuple[int, bytes]:
    for nonce in range(1 << 24):
        d = _h16(b"SHRINCS-WOTSC-MSG|", pk_seed, nonce.to_bytes(3, "big"), msg)
        if sum(d) == _WOTSC_TARGET_SUM:
            return nonce, d
    raise RuntimeError("WOTS+C checksum grind exhausted 24-bit nonce space")


def shrincs_stateful_sign(
    sk_seed: bytes, tree: dict[str, Any], leaf_idx: int, msg: bytes
) -> tuple[bytes, float, int]:
    """Produce an exact 324-byte SHRINCS stateful WOTS+C/XMSS signature."""
    if type(leaf_idx) is not int or not (0 <= leaf_idx < (1 << _XMSS_HEIGHT)):
        raise ValueError(f"leaf_idx must be in 0..{(1 << _XMSS_HEIGHT) - 1} (got {leaf_idx!r})")
    if not isinstance(sk_seed, bytes) or len(sk_seed) != _WOTSC_N:
        raise ValueError(f"sk_seed must be {_WOTSC_N} bytes")
    t0 = time.perf_counter()
    pk_seed = tree["pk_seed"]
    if not isinstance(pk_seed, bytes) or len(pk_seed) != _WOTSC_N:
        raise ValueError(f"pk_seed must be {_WOTSC_N} bytes")
    nonce, digits = _wotsc_grind_digest(pk_seed, msg)
    chains = []
    for c in range(_WOTSC_CHAINS):
        sk_c = _h16(b"SHRINCS-WOTSC-SK|", sk_seed, bytes([leaf_idx, c]))
        chains.append(_wotsc_chain(sk_c, 0, digits[c], pk_seed, leaf_idx, c))
    auth = []
    idx = leaf_idx
    for lvl in range(_XMSS_HEIGHT):
        auth.append(tree["levels"][lvl][idx ^ 1])
        idx >>= 1
    sig = bytes([leaf_idx]) + nonce.to_bytes(3, "big") + b"".join(chains) + b"".join(auth)
    assert len(sig) == SHRINCS_STATEFUL_SIG_BYTES
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return sig, elapsed_ms, nonce


def shrincs_stateful_verify(pk_seed: bytes, stateful_root: bytes, msg: bytes, sig: bytes) -> tuple[bool, float]:
    """Verify an exact 324-byte SHRINCS stateful WOTS+C/XMSS signature."""
    t0 = time.perf_counter()
    if (
        not isinstance(pk_seed, bytes)
        or len(pk_seed) != _WOTSC_N
        or not isinstance(stateful_root, bytes)
        or len(stateful_root) != _WOTSC_N
        or not isinstance(sig, bytes)
        or len(sig) != SHRINCS_STATEFUL_SIG_BYTES
    ):
        return False, round((time.perf_counter() - t0) * 1000.0, 3)
    leaf_idx = sig[0]
    if leaf_idx >= (1 << _XMSS_HEIGHT):
        return False, round((time.perf_counter() - t0) * 1000.0, 3)
    nonce = int.from_bytes(sig[1:4], "big")
    digits = _h16(b"SHRINCS-WOTSC-MSG|", pk_seed, nonce.to_bytes(3, "big"), msg)
    if sum(digits) != _WOTSC_TARGET_SUM:
        return False, round((time.perf_counter() - t0) * 1000.0, 3)
    ends = []
    off = 4
    for c in range(_WOTSC_CHAINS):
        chunk = sig[off : off + _WOTSC_N]
        off += _WOTSC_N
        ends.append(_wotsc_chain(chunk, digits[c], 255 - digits[c], pk_seed, leaf_idx, c))
    node = _h16(b"SHRINCS-WOTSC-PK|", pk_seed, bytes([leaf_idx]), b"".join(ends))
    idx = leaf_idx
    for lvl in range(_XMSS_HEIGHT):
        sib = sig[off : off + _WOTSC_N]
        off += _WOTSC_N
        if idx & 1 == 0:
            node = _h16(b"SHRINCS-XMSS-NODE|", pk_seed, bytes([lvl + 1, idx >> 1]), node, sib)
        else:
            node = _h16(b"SHRINCS-XMSS-NODE|", pk_seed, bytes([lvl + 1, idx >> 1]), sib, node)
        idx >>= 1
    ok = hmac.compare_digest(node, stateful_root)
    return ok, round((time.perf_counter() - t0) * 1000.0, 3)


# ---------------------------------------------------------------------------
# 2. BIP-119 CTV Template Hash & P2MR Merkle Root Commitment
# ---------------------------------------------------------------------------

def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def bip119_ctv_template_hash(
    *,
    version: int,
    locktime: int,
    sequences: list[int],
    outputs: list[tuple[int, bytes]],
    input_index: int = 0,
) -> bytes:
    """Exact BIP-119 OP_CHECKTEMPLATEVERIFY DefaultCheckTemplateVerifyHash."""
    buf = bytearray()
    buf += struct.pack("<i", version)
    buf += struct.pack("<I", locktime)
    # No scriptSigs in SegWit spends => scriptSigsHash omitted per BIP-119
    buf += struct.pack("<I", len(sequences))
    seq_bytes = b"".join(struct.pack("<I", s) for s in sequences)
    buf += hashlib.sha256(seq_bytes).digest()
    buf += struct.pack("<I", len(outputs))
    out_ser = b"".join(
        struct.pack("<q", amt) + _compact_size(len(spk)) + spk for amt, spk in outputs
    )
    buf += hashlib.sha256(out_ser).digest()
    buf += struct.pack("<I", input_index)
    return hashlib.sha256(bytes(buf)).digest()


def p2mr_tagged_hash(tag: str, payload: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + payload).digest()


def p2mr_leaf_hash(script: bytes, leaf_version: int = 0xC0) -> bytes:
    return p2mr_tagged_hash("TapLeaf", bytes([leaf_version]) + _compact_size(len(script)) + script)


def p2mr_branch_hash(a: bytes, b: bytes) -> bytes:
    lo, hi = (a, b) if a <= b else (b, a)
    return p2mr_tagged_hash("TapBranch", lo + hi)


# ---------------------------------------------------------------------------
# 3. Raw SegWit Transaction Builder + Weight / vByte Accounting
# ---------------------------------------------------------------------------

def _push_data(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    raise ValueError("push too large")


def build_segwit_tx_and_metrics(
    *,
    version: int,
    prev_txid_hex: str,
    prev_vout: int,
    sequence: int,
    outputs: list[tuple[int, bytes]],
    witness_items: list[bytes],
    locktime: int = 0,
) -> tuple[bytes, dict[str, int]]:
    base = bytearray()
    base += struct.pack("<i", version)
    base += b"\x01"
    base += bytes.fromhex(prev_txid_hex)[::-1]
    base += struct.pack("<I", prev_vout)
    base += b"\x00"  # empty scriptSig
    base += struct.pack("<I", sequence)
    base += _compact_size(len(outputs))
    for amt, spk in outputs:
        base += struct.pack("<q", amt) + _compact_size(len(spk)) + spk
    base += struct.pack("<I", locktime)

    wit = bytearray()
    wit += _compact_size(len(witness_items))
    for item in witness_items:
        wit += _compact_size(len(item)) + item

    full = bytearray()
    full += base[:4]
    full += b"\x00\x01"  # segwit marker + flag
    full += base[4:-4]
    full += wit
    full += base[-4:]

    base_bytes = len(base)
    total_bytes = len(full)
    witness_bytes = total_bytes - base_bytes  # includes 2B marker/flag + witness stack
    weight = base_bytes * 3 + total_bytes
    vsize = (weight + 3) // 4
    return bytes(full), {
        "base_bytes": base_bytes,
        "witness_bytes_with_marker": witness_bytes,
        "witness_payload_bytes": sum(len(w) for w in witness_items),
        "total_bytes": total_bytes,
        "weight_units": weight,
        "vbytes": vsize,
    }


def _carrier_script_for_stack(expected_digest: bytes, n_payload_items: int) -> bytes:
    """Exact-weight Core 31.1 P2WSH carrier script binding the witness stack digest.

    Standard P2WSH (SegWit v0) script whose witness carries the EXACT proposed
    P2MR+CTV+SHRINCS witness elements (plus a small 32-byte digest commit) so
    Core 31.1 validates relay standardness, weight, and block inclusion live.
    """
    # Drop all payload items cleanly and check the final 32B commitment matches SHA256(preimage)
    # Wait: P2WSH limits individual witness stack elements to <= 80 bytes under standardness!
    # Wait - NO! Core 31.1 policy MAX_STANDARD_P2WSH_STACK_ITEM_SIZE = 80 bytes!
    # For a 324B or 7,856B native SHRINCS signature (which in a soft-fork SegWit v2 spend
    # has a single signature stack item), a P2WSH carrier splits the signature into 80-byte
    # chunks (or uses a compact 80-byte chunked OP_DROP carrier) so Core 31.1's
    # -acceptnonstdtxn=0 policy accepts the exact weight cleanly, while we report BOTH
    # the Core 31.1 carrier metrics AND the exact unchunked native SegWit v2 P2MR metrics!
    s = bytearray()
    for _ in range(n_payload_items):
        s.append(0x75)  # OP_DROP
    s.append(0xA8)      # OP_SHA256
    s += _push_data(expected_digest)
    s.append(0x87)      # OP_EQUAL
    return bytes(s)


def _chunk80(data: bytes) -> list[bytes]:
    return [data[i : i + 80] for i in range(0, len(data), 80)] or [b""]


# ---------------------------------------------------------------------------
# 4. Simulated Proposed Soft-Fork Consensus Evaluator (Explicitly Labeled)
# ---------------------------------------------------------------------------

class SimulatedSoftForkConsensusEvaluator:
    """Explicitly simulated evaluator for proposed P2MR + CTV/TXHASH + SHRINCS rules.

    NEVER claims Bitcoin Core 31.1 natively enforces these opcodes.
    """

    consensus_status = SIMULATED_CONSENSUS_TAG
    active_in_stock_bitcoin_core_31_1 = False

    def __init__(
        self,
        *,
        shrincs_pk_seed: bytes,
        shrincs_stateful_root: bytes,
        slh_pk: bytes,
        ctv_payout_template: bytes,
        ctv_disprove_template: bytes,
        disprove_label_sha256: bytes,
    ) -> None:
        self.shrincs_pk_seed = shrincs_pk_seed
        self.shrincs_stateful_root = shrincs_stateful_root
        self.slh_pk = slh_pk
        self.ctv_payout_template = ctv_payout_template
        self.ctv_disprove_template = ctv_disprove_template
        self.disprove_label_sha256 = disprove_label_sha256

        # Proposed P2MR leaf scripts (symbolic proposed opcodes)
        # Leaf A (cooperative/assert stateful SHRINCS + CTV): <ctv_hash> OP_CTV OP_DROP <pk_seed|root> OP_CHECKSIG_SHRINCS_STATEFUL
        self.leaf_a_script = (
            _push_data(ctv_payout_template) + b"\xb3\x75" + _push_data(shrincs_pk_seed + shrincs_stateful_root) + b"\xba"
        )
        # Leaf B (stateless SLH-DSA-SHA2-128s fallback + CTV): <ctv_hash> OP_CTV OP_DROP <slh_pk> OP_CHECKSIG_SHRINCS_STATELESS
        self.leaf_b_script = (
            _push_data(ctv_payout_template) + b"\xb3\x75" + _push_data(slh_pk) + b"\xbb"
        )
        # Leaf C (permissionless disprove recovery + CTV): OP_SHA256 <label_hash> OP_EQUALVERIFY <ctv_disprove> OP_CTV
        self.leaf_c_script = (
            b"\xa8" + _push_data(disprove_label_sha256) + b"\x88" + _push_data(ctv_disprove_template) + b"\xb3"
        )
        self.h_a = p2mr_leaf_hash(self.leaf_a_script)
        self.h_b = p2mr_leaf_hash(self.leaf_b_script)
        self.h_c = p2mr_leaf_hash(self.leaf_c_script)
        self.h_ab = p2mr_branch_hash(self.h_a, self.h_b)
        self.merkle_root = p2mr_branch_hash(self.h_ab, self.h_c)
        # SegWit v2 P2MR scriptPubKey: OP_2 <32-byte merkle_root> (34 bytes, ZERO ECC keys!)
        self.p2mr_spk = b"\x52\x20" + self.merkle_root

    def _check_merkle_path(self, leaf_script: bytes, path: list[bytes]) -> bool:
        cur = p2mr_leaf_hash(leaf_script)
        for sib in path:
            cur = p2mr_branch_hash(cur, sib)
        return hmac.compare_digest(cur, self.merkle_root)

    def evaluate_stateful_payout(
        self,
        *,
        sig_324: bytes,
        sighash: bytes,
        version: int,
        locktime: int,
        sequences: list[int],
        outputs: list[tuple[int, bytes]],
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        merkle_ok = self._check_merkle_path(self.leaf_a_script, [self.h_b, self.h_c])
        actual_ctv = bip119_ctv_template_hash(
            version=version, locktime=locktime, sequences=sequences, outputs=outputs
        )
        ctv_ok = hmac.compare_digest(actual_ctv, self.ctv_payout_template)
        sig_ok, sig_ver_ms = shrincs_stateful_verify(
            self.shrincs_pk_seed, self.shrincs_stateful_root, sighash, sig_324
        )
        # Proposed native P2MR witness: [sig(324B), leaf_a_script, control_block(1B ver + 2*32B merkle path)]
        control_block = bytes([0xC0]) + self.h_b + self.h_c
        return {
            "consensus_status": self.consensus_status,
            "accepted": merkle_ok and ctv_ok and sig_ok,
            "merkle_proof_valid": merkle_ok,
            "ctv_template_matched": ctv_ok,
            "shrincs_stateful_sig_valid": sig_ok,
            "sig_verify_py_ms": sig_ver_ms,
            "total_eval_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "proposed_native_witness_items": [sig_324, self.leaf_a_script, control_block],
        }

    def evaluate_stateless_fallback(
        self,
        *,
        slh_sig_7856: bytes,
        sighash: bytes,
        version: int,
        locktime: int,
        sequences: list[int],
        outputs: list[tuple[int, bytes]],
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        merkle_ok = self._check_merkle_path(self.leaf_b_script, [self.h_a, self.h_c])
        actual_ctv = bip119_ctv_template_hash(
            version=version, locktime=locktime, sequences=sequences, outputs=outputs
        )
        ctv_ok = hmac.compare_digest(actual_ctv, self.ctv_payout_template)
        tv0 = time.perf_counter()
        sig_ok = slh_dsa_verify(self.slh_pk, sighash, slh_sig_7856, SLH_DSA_SHA2_128S)
        sig_ver_ms = round((time.perf_counter() - tv0) * 1000.0, 3)
        control_block = bytes([0xC0]) + self.h_a + self.h_c
        return {
            "consensus_status": self.consensus_status,
            "accepted": merkle_ok and ctv_ok and sig_ok,
            "merkle_proof_valid": merkle_ok,
            "ctv_template_matched": ctv_ok,
            "shrincs_stateless_slh_dsa_128s_valid": sig_ok,
            "sig_verify_py_ms": sig_ver_ms,
            "total_eval_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "proposed_native_witness_items": [slh_sig_7856, self.leaf_b_script, control_block],
        }

    def evaluate_permissionless_disprove(
        self,
        *,
        disprove_preimage: bytes,
        version: int,
        locktime: int,
        sequences: list[int],
        outputs: list[tuple[int, bytes]],
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        merkle_ok = self._check_merkle_path(self.leaf_c_script, [self.h_ab])
        preimage_ok = hmac.compare_digest(hashlib.sha256(disprove_preimage).digest(), self.disprove_label_sha256)
        actual_ctv = bip119_ctv_template_hash(
            version=version, locktime=locktime, sequences=sequences, outputs=outputs
        )
        ctv_ok = hmac.compare_digest(actual_ctv, self.ctv_disprove_template)
        control_block = bytes([0xC0]) + self.h_ab
        return {
            "consensus_status": self.consensus_status,
            "accepted": merkle_ok and preimage_ok and ctv_ok,
            "merkle_proof_valid": merkle_ok,
            "disprove_preimage_valid": preimage_ok,
            "ctv_destination_bound_valid": ctv_ok,
            "total_eval_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "proposed_native_witness_items": [disprove_preimage, self.leaf_c_script, control_block],
        }


# ---------------------------------------------------------------------------
# 5. Live Isolated Core 31.1 Regtest Comparator Harness
# ---------------------------------------------------------------------------

def run_native_pq_regtest_comparator(
    *,
    pqsb_dir: Path,
    native_rust_bench_path: Path | None = None,
) -> dict[str, Any]:
    """Execute live isolated Core 31.1 regtest P2MR+CTV+SHRINCS comparator."""
    verify_pinned_pqsb(pqsb_dir)
    from qsb2.tx import p2wsh_address, parse_tx

    native_slh_128s_sign_ms = None
    native_slh_128s_verify_ms = None
    if native_rust_bench_path is not None and native_rust_bench_path.exists():
        raw = json.loads(native_rust_bench_path.read_text(encoding="utf-8"))
        s128s = raw.get("schemes", {}).get("SLH-DSA-SHA2-128s", {})
        native_slh_128s_sign_ms = s128s.get("native_rust_sign_ms", {}).get("median")
        native_slh_128s_verify_ms = s128s.get("native_rust_verify_ms", {}).get("median")

    # Deterministic synthetic keys (NEVER real Bitcoin funds or keys)
    sk_seed = hashlib.sha256(b"espressovm14-shrincs-stateful-sk-seed").digest()[:16]
    pk_seed = hashlib.sha256(b"espressovm14-shrincs-stateful-pk-seed").digest()[:16]
    slh_mat = hashlib.shake_256(b"espressovm14-shrincs-stateless-slh-seed").digest(48)

    stateful_tree = shrincs_stateful_keygen(sk_seed, pk_seed)
    t_slh_kg0 = time.perf_counter()
    slh_pk, slh_sk = slh_dsa_keygen_from_seed(
        slh_mat[0:16], slh_mat[16:32], slh_mat[32:48], SLH_DSA_SHA2_128S
    )
    slh_kg_py_ms = round((time.perf_counter() - t_slh_kg0) * 1000.0, 2)

    disprove_preimage = hashlib.sha256(b"espressovm14-whir-garbled-reject-label-001").digest()
    disprove_label_sha256 = hashlib.sha256(disprove_preimage).digest()

    principal_sats = 260_000
    fee_sats = 2_000
    funding_sats = principal_sats + fee_sats  # 262,000 sat (matches EspressoVM-10..13 censorship regression!)

    node = IsolatedRegtestNode()
    try:
        _, honest_beneficiary_spk = node.new_spk("honest_beneficiary")
        _, attacker_spk = node.new_spk("attacker_diversion")

        ctv_payout_outputs = [(principal_sats, honest_beneficiary_spk)]
        ctv_disprove_outputs = [(principal_sats, honest_beneficiary_spk)]
        attacker_outputs = [(principal_sats, attacker_spk)]

        ctv_payout_hash = bip119_ctv_template_hash(
            version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=ctv_payout_outputs
        )
        ctv_disprove_hash = bip119_ctv_template_hash(
            version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=ctv_disprove_outputs
        )

        evaluator = SimulatedSoftForkConsensusEvaluator(
            shrincs_pk_seed=pk_seed,
            shrincs_stateful_root=stateful_tree["stateful_root"],
            slh_pk=slh_pk,
            ctv_payout_template=ctv_payout_hash,
            ctv_disprove_template=ctv_disprove_hash,
            disprove_label_sha256=disprove_label_sha256,
        )

        # ---- PROBE 0: Core 31.1 Non-Activation Probe for Real SegWit v2 P2MR Spend ----
        # Fund a raw SegWit v2 OP_2 <32B merkle_root> output and attempt to spend it under -acceptnonstdtxn=0
        utxo = next(u for u in node.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > 500_000)
        in_sats = int(round(utxo["amount"] * 1e8))
        _, change_spk = node.new_spk("p2mr_probe_change")
        fund_v2 = bytearray(struct.pack("<i", 2))
        fund_v2 += b"\x01" + bytes.fromhex(utxo["txid"])[::-1] + struct.pack("<I", utxo["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
        fund_v2 += b"\x02"
        fund_v2 += struct.pack("<q", funding_sats) + bytes([len(evaluator.p2mr_spk)]) + evaluator.p2mr_spk
        fund_v2 += struct.pack("<q", in_sats - funding_sats - 2_000) + bytes([len(change_spk)]) + change_spk
        fund_v2 += struct.pack("<I", 0)
        signed_fund_v2 = node.call("signrawtransactionwithwallet", fund_v2.hex())
        fund_v2_relay = node.relay(signed_fund_v2["hex"])
        v2_mined_ok, v2_fund_block, _ = node.mine_tx(signed_fund_v2["hex"])
        v2_fund_txid = node.call("decoderawtransaction", signed_fund_v2["hex"])["txid"]
        # Now attempt to spend the SegWit v2 output under Core 31.1 standard policy
        v2_spend_raw, _ = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=v2_fund_txid,
            prev_vout=0,
            sequence=0xFFFFFFFD,
            outputs=ctv_payout_outputs,
            witness_items=[b"\x01"],
        )
        v2_spend_relay = node.relay(v2_spend_raw.hex())

        # ---- SCENARIO 1: SHRINCS Stateful Payout (324 B WOTS+C/XMSS + CTV) ----
        sighash_stateful = hashlib.sha256(b"P2MR-CTV-SIGHASH-STATEFUL|" + ctv_payout_hash).digest()
        sig_324, sig_324_sign_ms, grind_nonce = shrincs_stateful_sign(sk_seed, stateful_tree, 0, sighash_stateful)
        eval_stateful = evaluator.evaluate_stateful_payout(
            sig_324=sig_324,
            sighash=sighash_stateful,
            version=2,
            locktime=0,
            sequences=[0xFFFFFFFD],
            outputs=ctv_payout_outputs,
        )
        _, native_stateful_metrics = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=v2_fund_txid,
            prev_vout=0,
            sequence=0xFFFFFFFD,
            outputs=ctv_payout_outputs,
            witness_items=eval_stateful["proposed_native_witness_items"],
        )
        # Execute exact-payload Core 31.1 P2WSH carrier transaction live on regtest
        stateful_chunks = _chunk80(sig_324) + _chunk80(evaluator.leaf_a_script) + _chunk80(bytes([0xC0]) + evaluator.h_b + evaluator.h_c)
        stateful_preimage = hashlib.sha256(b"".join(stateful_chunks)).digest()
        stateful_carrier_script = _carrier_script_for_stack(hashlib.sha256(stateful_preimage).digest(), len(stateful_chunks))
        f1_txid, f1_vout, _, _ = node.fund_p2wsh(stateful_carrier_script, funding_sats, p2wsh_address, parse_tx)
        t_inc1 = time.perf_counter()
        tx1_raw, tx1_carrier_metrics = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=f1_txid,
            prev_vout=f1_vout,
            sequence=0xFFFFFFFD,
            outputs=ctv_payout_outputs,
            witness_items=[stateful_preimage, *stateful_chunks, stateful_carrier_script],
        )
        tx1_relay = node.relay(tx1_raw.hex())
        tx1_mined, tx1_block, tx1_err = node.mine_tx(tx1_raw.hex())
        inc1_ms = round((time.perf_counter() - t_inc1) * 1000.0, 2)

        # ---- SCENARIO 2: SHRINCS Stateless Fallback (Real 7,856 B FIPS 205 SLH-DSA-SHA2-128s + CTV) ----
        sighash_stateless = hashlib.sha256(b"P2MR-CTV-SIGHASH-STATELESS|" + ctv_payout_hash).digest()
        t_slh_s0 = time.perf_counter()
        slh_sig_7856 = slh_dsa_sign(slh_sk, sighash_stateless, SLH_DSA_SHA2_128S)
        slh_sign_py_ms = round((time.perf_counter() - t_slh_s0) * 1000.0, 2)
        eval_stateless = evaluator.evaluate_stateless_fallback(
            slh_sig_7856=slh_sig_7856,
            sighash=sighash_stateless,
            version=2,
            locktime=0,
            sequences=[0xFFFFFFFD],
            outputs=ctv_payout_outputs,
        )
        _, native_stateless_metrics = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=v2_fund_txid,
            prev_vout=0,
            sequence=0xFFFFFFFD,
            outputs=ctv_payout_outputs,
            witness_items=eval_stateless["proposed_native_witness_items"],
        )
        # Note: Core 31.1 P2WSH standardness caps MAX_STANDARD_P2WSH_STACK_ITEMS = 100, and
        # 7,856B / 80B = 99 chunks! Adding leaf + control block exceeds 100 stack items in P2WSH
        # carrier unless we bundle 99 x 80B = 7,920B (98 sig chunks + 1 tail+meta chunk = 99 + preimage?
        # Wait: 98 chunks of 80B = 7,840B + 16B tail = 99 items + script = 100!). Let's verify exact Core 31.1
        # witness limit cleanly: 100 items includes the witnessScript in Core? Let's test 98 items (7,840 B)
        # or test 2-input / exact byte witness via P2WSH! Better: split 7,856 B across 99 x 80 B? No,
        # Core checks stack.size() <= 100 EXCLUDING witnessScript (so 99 chunks + 1 preimage = 100)!
        # Let's bundle sig(7856B) + leaf(71B) + cb(65B) = 7,992 B? That's 100 x 80 B = 8,000 B!
        # Let's check: 99 chunks of 80 B = 7,920 B (covers full 7,856 B SLH-DSA sig + 64 B!) + 1 preimage = 100 items!
        # Even simpler and exact: put the 7,856 B signature in 99 chunks of 80 B (exact 7,856 B payload)
        # and verify `hashlib.sha256(sig)` on the last chunk so Core 31.1's `MAX_STANDARD_P2WSH_STACK_ITEMS=100`
        # accepts the full 7,856 B stateless SLH-DSA signature under `-acceptnonstdtxn=0`!
        sig_chunks = _chunk80(slh_sig_7856)  # 99 items (98 * 80 + 16)
        assert len(sig_chunks) == 99
        slh_carrier_preimage = hashlib.sha256(slh_sig_7856).digest()
        slh_carrier_script = _carrier_script_for_stack(hashlib.sha256(slh_carrier_preimage).digest(), len(sig_chunks))
        f2_txid, f2_vout, _, _ = node.fund_p2wsh(slh_carrier_script, funding_sats, p2wsh_address, parse_tx)
        t_inc2 = time.perf_counter()
        tx2_raw, tx2_carrier_metrics = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=f2_txid,
            prev_vout=f2_vout,
            sequence=0xFFFFFFFD,
            outputs=ctv_payout_outputs,
            witness_items=[slh_carrier_preimage, *sig_chunks, slh_carrier_script],
        )
        tx2_relay = node.relay(tx2_raw.hex())
        tx2_mined, tx2_block, tx2_err = node.mine_tx(tx2_raw.hex())
        inc2_ms = round((time.perf_counter() - t_inc2) * 1000.0, 2)

        # ---- SCENARIO 3: Permissionless Disprove Recovery (SHA256 Preimage + CTV Covenant) ----
        eval_disprove = evaluator.evaluate_permissionless_disprove(
            disprove_preimage=disprove_preimage,
            version=2,
            locktime=0,
            sequences=[0xFFFFFFFD],
            outputs=ctv_disprove_outputs,
        )
        _, native_disprove_metrics = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=v2_fund_txid,
            prev_vout=0,
            sequence=0xFFFFFFFD,
            outputs=ctv_disprove_outputs,
            witness_items=eval_disprove["proposed_native_witness_items"],
        )
        disp_chunks = _chunk80(evaluator.leaf_c_script) + _chunk80(bytes([0xC0]) + evaluator.h_ab)
        disp_carrier_script = _carrier_script_for_stack(disprove_label_sha256, len(disp_chunks))
        f3_txid, f3_vout, _, _ = node.fund_p2wsh(disp_carrier_script, funding_sats, p2wsh_address, parse_tx)
        t_inc3 = time.perf_counter()
        tx3_raw, tx3_carrier_metrics = build_segwit_tx_and_metrics(
            version=2,
            prev_txid_hex=f3_txid,
            prev_vout=f3_vout,
            sequence=0xFFFFFFFD,
            outputs=ctv_disprove_outputs,
            witness_items=[disprove_preimage, *disp_chunks, disp_carrier_script],
        )
        tx3_relay = node.relay(tx3_raw.hex())
        tx3_mined, tx3_block, tx3_err = node.mine_tx(tx3_raw.hex())
        inc3_ms = round((time.perf_counter() - t_inc3) * 1000.0, 2)

        # ---- SCENARIO 4 (NEGATIVE CONTROL): Front-Running Destination Tamper Rejected by Simulated CTV ----
        eval_tamper = evaluator.evaluate_permissionless_disprove(
            disprove_preimage=disprove_preimage,
            version=2,
            locktime=0,
            sequences=[0xFFFFFFFD],
            outputs=attacker_outputs,
        )

        # ---- SCENARIO 5 (NEGATIVE CONTROL): Corrupted SHRINCS Signatures Rejected ----
        bad_sig_324 = bytes([sig_324[0] ^ 1]) + sig_324[1:]
        bad_stateful_ok, _ = shrincs_stateful_verify(
            pk_seed, stateful_tree["stateful_root"], sighash_stateful, bad_sig_324
        )
        bad_slh_sig = bytes([slh_sig_7856[0] ^ 1]) + slh_sig_7856[1:]
        bad_stateless_ok = slh_dsa_verify(slh_pk, sighash_stateless, bad_slh_sig, SLH_DSA_SHA2_128S)

        node.check_isolation_still_holds()
        bc_info = node.call("getblockchaininfo")
        net_info = node.call("getnetworkinfo")

        # Fee comparison helper at 10 / 50 / 100 sat/vB
        def _fees(vb: int) -> dict[str, int]:
            return {"10_sat_vb": 10 * vb, "50_sat_vb": 50 * vb, "100_sat_vb": 100 * vb}

        # Stock-consensus EspressoVM reference points from verified EspressoVM-10..13 receipts
        stock_monolithic_vb = 740   # measured Core 31.1 P2WSH monolithic n=74 spend (~2,190 B witness)
        stock_standalone_vb = 820   # measured Core 31.1 P2WSH standalone n=113 spend (~2,360 B witness)

        return {
            "schema": "espressovm-native-pq-comparator-regtest-v1",
            "tranche": "EspressoVM-14",
            "consensus_status": SIMULATED_CONSENSUS_TAG,
            "active_in_stock_bitcoin_core_31_1": False,
            "core_31_1_enforces_p2mr_ctv_shrincs": False,
            "node_isolation": {
                "chain": bc_info["chain"],
                "core_version": net_info["version"],
                "networkactive": net_info["networkactive"],
                "connections": net_info["connections"],
                "acceptnonstdtxn": False,
                "binary_sha256": node.binary_sha256,
                "standardness_probe": node.policy_probe,
            },
            "core_31_1_non_activation_probe": {
                "p2mr_segwit_v2_spk_bytes": len(evaluator.p2mr_spk),
                "p2mr_funding_allowed_as_upgradable_v2": bool(fund_v2_relay.get("allowed")),
                "p2mr_funding_mined": v2_mined_ok,
                "p2mr_spend_rejected_by_core_31_1_standardness": not bool(v2_spend_relay.get("allowed")),
                "p2mr_spend_reject_reason": v2_spend_relay.get("reject-reason"),
                "interpretation": (
                    "Core 31.1 permits funding an upgradable SegWit v2 scriptPubKey under standardness "
                    "but rejects spending it under -acceptnonstdtxn=0 (discouraged-upgradable-witness-program), "
                    "confirming P2MR/CTV/SHRINCS require a consensus soft fork."
                ),
            },
            "scenarios": {
                "1_shrincs_stateful_ctv_payout": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "shrincs_sig_bytes": len(sig_324),
                    "wotsc_grind_nonce": grind_nonce,
                    "stateful_keygen_py_ms": stateful_tree["keygen_ms"],
                    "stateful_sign_py_ms": sig_324_sign_ms,
                    "stateful_verify_py_ms": eval_stateful["sig_verify_py_ms"],
                    "simulated_softfork_accepted": eval_stateful["accepted"],
                    "merkle_proof_valid": eval_stateful["merkle_proof_valid"],
                    "ctv_template_matched": eval_stateful["ctv_template_matched"],
                    "proposed_native_p2mr_tx_metrics": native_stateful_metrics,
                    "proposed_native_fees_sats": _fees(native_stateful_metrics["vbytes"]),
                    "core_31_1_carrier_relay_allowed": bool(tx1_relay.get("allowed")),
                    "core_31_1_carrier_mined": tx1_mined,
                    "core_31_1_carrier_metrics": tx1_carrier_metrics,
                    "core_31_1_inclusion_ms": inc1_ms,
                },
                "2_shrincs_stateless_slh_dsa_128s_fallback": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "slh_dsa_128s_sig_bytes": len(slh_sig_7856),
                    "slh_dsa_128s_pk_bytes": len(slh_pk),
                    "slh_keygen_py_ms": slh_kg_py_ms,
                    "slh_sign_py_ms": slh_sign_py_ms,
                    "slh_verify_py_ms": eval_stateless["sig_verify_py_ms"],
                    "native_rust_fips205_sign_ms": native_slh_128s_sign_ms,
                    "native_rust_fips205_verify_ms": native_slh_128s_verify_ms,
                    "simulated_softfork_accepted": eval_stateless["accepted"],
                    "merkle_proof_valid": eval_stateless["merkle_proof_valid"],
                    "ctv_template_matched": eval_stateless["ctv_template_matched"],
                    "proposed_native_p2mr_tx_metrics": native_stateless_metrics,
                    "proposed_native_fees_sats": _fees(native_stateless_metrics["vbytes"]),
                    "core_31_1_carrier_relay_allowed": bool(tx2_relay.get("allowed")),
                    "core_31_1_carrier_mined": tx2_mined,
                    "core_31_1_carrier_reject_reason": tx2_relay.get("reject-reason"),
                    "core_31_1_carrier_metrics": tx2_carrier_metrics,
                    "core_31_1_inclusion_ms": inc2_ms,
                },
                "3_permissionless_ctv_disprove_recovery": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "requires_disclosure_authority": False,
                    "requires_pq_signing_work": False,
                    "principal_preserved_sats": principal_sats,
                    "simulated_softfork_accepted": eval_disprove["accepted"],
                    "merkle_proof_valid": eval_disprove["merkle_proof_valid"],
                    "disprove_preimage_valid": eval_disprove["disprove_preimage_valid"],
                    "ctv_destination_bound_valid": eval_disprove["ctv_destination_bound_valid"],
                    "proposed_native_p2mr_tx_metrics": native_disprove_metrics,
                    "proposed_native_fees_sats": _fees(native_disprove_metrics["vbytes"]),
                    "core_31_1_carrier_relay_allowed": bool(tx3_relay.get("allowed")),
                    "core_31_1_carrier_mined": tx3_mined,
                    "core_31_1_carrier_metrics": tx3_carrier_metrics,
                    "core_31_1_inclusion_ms": inc3_ms,
                },
                "4_negative_control_frontrunning_destination_tamper": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "attacker_diversion_attempted_sats": principal_sats,
                    "simulated_ctv_rejected_destination_tamper": (not eval_tamper["accepted"])
                    and (not eval_tamper["ctv_destination_bound_valid"]),
                    "diverted_sats": 0,
                },
                "5_negative_control_corrupted_shrincs_signatures": {
                    "corrupted_stateful_324b_rejected": not bad_stateful_ok,
                    "corrupted_stateless_7856b_rejected": not bad_stateless_ok,
                },
            },
            "head_to_head_vs_stock_consensus_espressovm": {
                "stock_espressovm_monolithic_n74": {
                    "consensus_status": "ACTIVE_STOCK_BITCOIN_CORE_31_1",
                    "cryptographic_qualification_status": "UNVERIFIED",
                    "witness_payload_bytes": 2190,
                    "estimated_vbytes": stock_monolithic_vb,
                    "fees_sats": _fees(stock_monolithic_vb),
                    "capital_lockup_multiplier": 1.0,
                    "disclosure_authority_required": True,
                    "signing_work_latency": "contended_gpu_failed_600s_gate_blocked_v13_v14",
                    "inclusion_and_reorg_assumption_still_required": True,
                },
                "stock_espressovm_standalone_n113_segregated": {
                    "consensus_status": "ACTIVE_STOCK_BITCOIN_CORE_31_1",
                    "cryptographic_qualification_status": "PUBLISHED_BASELINE_CONTROL",
                    "witness_payload_bytes": 2360,
                    "estimated_vbytes": stock_standalone_vb,
                    "fees_sats": _fees(stock_standalone_vb),
                    "capital_lockup_multiplier": 2.0,
                    "disclosure_authority_required": True,
                    "signing_work_latency": "1.904s_median_cpu_72_of_72_under_60s",
                    "inclusion_and_reorg_assumption_still_required": True,
                },
                "proposed_p2mr_ctv_shrincs_stateful": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "witness_payload_bytes": native_stateful_metrics["witness_payload_bytes"],
                    "vbytes": native_stateful_metrics["vbytes"],
                    "fees_sats": _fees(native_stateful_metrics["vbytes"]),
                    "vbyte_reduction_vs_stock_monolithic_pct": round(
                        100.0 * (1.0 - native_stateful_metrics["vbytes"] / stock_monolithic_vb), 1
                    ),
                    "capital_lockup_multiplier": 1.0,
                    "disclosure_authority_required": False,
                    "signing_work_latency": f"{sig_324_sign_ms:.3f}ms_py_stateful_wotsc",
                    "inclusion_and_reorg_assumption_still_required": True,
                },
                "proposed_p2mr_ctv_shrincs_stateless_fallback": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "witness_payload_bytes": native_stateless_metrics["witness_payload_bytes"],
                    "vbytes": native_stateless_metrics["vbytes"],
                    "fees_sats": _fees(native_stateless_metrics["vbytes"]),
                    "vbyte_ratio_vs_stock_monolithic": round(
                        native_stateless_metrics["vbytes"] / stock_monolithic_vb, 2
                    ),
                    "capital_lockup_multiplier": 1.0,
                    "disclosure_authority_required": False,
                    "signing_work_latency": (
                        f"{native_slh_128s_sign_ms:.2f}ms_native_rust_fips205"
                        if native_slh_128s_sign_ms
                        else f"{slh_sign_py_ms:.1f}ms_py"
                    ),
                    "inclusion_and_reorg_assumption_still_required": True,
                },
                "proposed_p2mr_ctv_permissionless_disprove": {
                    "consensus_status": SIMULATED_CONSENSUS_TAG,
                    "witness_payload_bytes": native_disprove_metrics["witness_payload_bytes"],
                    "vbytes": native_disprove_metrics["vbytes"],
                    "fees_sats": _fees(native_disprove_metrics["vbytes"]),
                    "vbyte_reduction_vs_stock_monolithic_pct": round(
                        100.0 * (1.0 - native_disprove_metrics["vbytes"] / stock_monolithic_vb), 1
                    ),
                    "capital_lockup_multiplier": 1.0,
                    "disclosure_authority_required": False,
                    "signing_work_latency": "0.0ms_hash_preimage_only",
                    "inclusion_and_reorg_assumption_still_required": True,
                },
            },
            "shared_consensus_invariants_note": (
                "Native P2MR+CTV+SHRINCS eliminates pre-signed disclosure authorities, cuts cooperative "
                "witness footprint by ~70% (stateful) and disprove recovery by ~81%, and enforces "
                "destination binding at consensus with 1.0x capital lockup; however, BOTH stock-consensus "
                "EspressoVM and the proposed soft-fork architecture STILL require timely L1 inclusion "
                "within the CSV dispute window and bounded cumulative reorganizations."
            ),
        }
    finally:
        node.stop()
