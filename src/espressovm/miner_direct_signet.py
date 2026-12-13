"""TL-ESPRESSO-01 Phase 2: Miner-Direct Consensus Inclusion (P2Pool v2 + Cooperating Miners)
and Live 4-Node Custom BIP-325 Signet + Native Flock PQ Proof Integration.

Systematically resolves the addressable Phase 1 blockers under stock Bitcoin Core v31.1.0
consensus rules (ZERO soft forks: <=10,000 B witnessScript, <=201 counted ops, <=1,000
witness stack items, <=520 B stack item, <=4,000,000 WU):

1. Cross-input covenant gap closed for custody+guardian approval:
   - Relaxing default relay (3,600 B) via P2Pool v2 + cooperating miners unlocks inline
     dual-pool PQSB + 2-of-3 guardian OP_CHECKMULTISIGVERIFY + disjoint PQ CSV recovery
     inside ONE P2WSH UTXO (`M1`: 3,679 B / 200 ops; `M1-Opt` n=90: 4,223 B / 201 ops;
     `M2` n=78 with inline BitVM3 SHA256 disprove: 3,784 B / 201 ops).
   - Unilateral PQSB spends without the guardian quorum are rejected by Bitcoin Core
     Signet block consensus itself.
2. Real native post-quantum Flock (`pqgc05`) proof generation & verification:
   - Replaces the Phase 1 synthetic WHIR fixture with live compiled `succinctlabs/flock`
     `pqgc05` hash-based PQ proofs (163,207 B proof + 4,145 B commitment, pinned circuit
     digest `8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1`), including
     honest acceptance, tampered payout/root rejection at product GKR, and cross-epoch
     substitution rejection.
3. Real TradeLayer Ledger replay + 80-byte Signet block header SHA-256d Merkle deposit proofs:
   - Drives `TradeLayer-Rust`'s `tl_espresso_verify_deposit_merkle` with REAL 80-byte
     Signet block headers and Merkle branches extracted from `public_default_node`, and
     `tl_espresso_verify_ledger_economics` replaying every deposit/reserve/release/transfer/
     withdrawal/burn through `tradelayer_core::ledger::Ledger`.
4. Live 4-node Custom BIP-325 Signet network (`bitcoin-signet-custom`):
   - `public_default_node` (`-acceptnonstdtxn=0`, strict stock default relay policy)
   - `p2pool_v2_miner`, `coop_miner_a`, `coop_miner_b` (`-acceptnonstdtxn=1`, 1-of-3 BIP-325
     Signet block challenge `OP_1 <pk0> <pk1> <pk2> OP_3 OP_CHECKMULTISIG`).
   - Default public Signet (`bitcoin-signet`) remains strictly read-only (`SIGNET_BROADCAST_BLOCKED`).

Safety & scrubbing guarantees:
- ZERO private keys, ZERO PQSB commitment openings, ZERO raw signed transaction hex,
  ZERO bearer tokens, and ZERO local host paths appear in any exported JSON receipt.
- All qualification flags (`production_qualified`, `post_quantum_certified`,
  `public_signet_broadcast_approved`, `full_tradelayer_economic_validity_proved`) remain `false`.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, replace
import hashlib
import http.client
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.error
import urllib.request

from .accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_P2WSH_WITNESS_ITEM_BYTES,
    MAX_P2WSH_WITNESS_ITEMS,
    MAX_SCRIPT_OPS_CONSENSUS,
    tag_budget,
)
from .disclosure import DomainState, DurableSQLiteLedger
from .multisig_study import count_bitcoin_script_ops
from .policy import SettlementPolicy, TransactionCommitment
from .proof_system import ProofStatement
from .regtest import (
    _bind_lock_to_wrapper,
    _build_dual_pool_reserve_script,
    _free_port,
    _make_lamport_branch_pair,
    _solve_lock_python,
    find_bitcoind,
    verify_pinned_pqsb,
)

# Stock Bitcoin Core v31.1.0 consensus bounds (NO soft forks)
MAX_CONSENSUS_P2WSH_SCRIPT_BYTES = 10_000
MAX_CONSENSUS_P2WSH_WITNESS_ITEMS = 1_000
MAX_CONSENSUS_P2WSH_ITEM_BYTES = 520
MAX_CONSENSUS_BLOCK_WEIGHT = 4_000_000
MAX_STANDARD_TX_WEIGHT = 400_000

BIP325_SIGNET_GENESIS_HASH = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
PQGC05_PINNED_CIRCUIT_DIGEST = "8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1"
PQGC05_PINNED_FLOCK_COMMIT = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
PQGC05_EXPECTED_PROOF_BYTES = 163_207
PQGC05_EXPECTED_COMMITMENT_BYTES = 4_145

OP_0 = 0x00
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_TOALT = 0x6B
OP_FROMALT = 0x6C
OP_DROP = 0x75
OP_EQUALVERIFY = 0x88
OP_SHA256 = 0xA8
OP_CHECKSIG = 0xAC
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF
OP_CHECKSEQUENCEVERIFY = 0xB2


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first < 0xFD:
        return first, offset + 1
    if first == 0xFD:
        return struct.unpack_from("<H", data, offset + 1)[0], offset + 3
    if first == 0xFE:
        return struct.unpack_from("<I", data, offset + 1)[0], offset + 5
    return struct.unpack_from("<Q", data, offset + 1)[0], offset + 9


def compute_merkle_root(hashes_le: list[bytes]) -> bytes:
    if not hashes_le:
        return b"\x00" * 32
    cur = list(hashes_le)
    while len(cur) > 1:
        if len(cur) & 1:
            cur.append(cur[-1])
        cur = [dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)]
    return cur[0]


def compute_merkle_branch(txids_be: list[str], tx_index: int) -> list[str]:
    """Compute Bitcoin SHA-256d Merkle inclusion branch (display big-endian hex) for `tx_index`."""
    if tx_index < 0 or tx_index >= len(txids_be):
        raise ValueError(f"tx_index {tx_index} out of range for {len(txids_be)} txs")
    cur = [bytes.fromhex(t)[::-1] for t in txids_be]
    idx = tx_index
    branch: list[str] = []
    while len(cur) > 1:
        if len(cur) & 1:
            cur.append(cur[-1])
        sib_idx = idx ^ 1
        branch.append(cur[sib_idx][::-1].hex())
        cur = [dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)]
        idx >>= 1
    return branch


def strip_segwit_witness(raw_tx: bytes) -> bytes:
    """Return legacy (non-witness) serialization of a raw Bitcoin transaction for txid hashing."""
    if len(raw_tx) < 10:
        return raw_tx
    if raw_tx[4] != 0x00 or raw_tx[5] != 0x01:
        return raw_tx
    out = bytearray(raw_tx[:4])
    off = 6
    vin_count, off = decode_varint(raw_tx, off)
    out += encode_varint(vin_count)
    for _ in range(vin_count):
        out += raw_tx[off : off + 36]
        off += 36
        slen, off = decode_varint(raw_tx, off)
        out += encode_varint(slen) + raw_tx[off : off + slen]
        off += slen
        out += raw_tx[off : off + 4]
        off += 4
    vout_count, off = decode_varint(raw_tx, off)
    out += encode_varint(vout_count)
    for _ in range(vout_count):
        out += raw_tx[off : off + 8]
        off += 8
        slen, off = decode_varint(raw_tx, off)
        out += encode_varint(slen) + raw_tx[off : off + slen]
        off += slen
    out += raw_tx[-4:]
    return bytes(out)


def script_num_bip34(height: int) -> bytes:
    """Exact Bitcoin Core `CScript() << height` BIP-34 coinbase height encoding."""
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    buf = bytearray()
    n = height
    while n:
        buf.append(n & 0xFF)
        n >>= 8
    if buf[-1] & 0x80:
        buf.append(0)
    return bytes([len(buf)]) + bytes(buf)


def bits_to_target(nbits: int) -> int:
    exp = nbits >> 24
    mant = nbits & 0x007FFFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def grind_signet_header(header_80: bytes, grinder_bin: Path | None = None) -> bytes:
    """Find a 4-byte nonce so `SHA256d(header_80)` satisfies `nBits` (native Rust helper or Python fallback)."""
    if len(header_80) != 80:
        raise ValueError("header_80 must be exactly 80 bytes")
    if grinder_bin is not None and grinder_bin.is_file():
        out = subprocess.check_output([str(grinder_bin), header_80.hex()], text=True, timeout=60).strip()
        mined = bytes.fromhex(out)
        if len(mined) != 80:
            raise RuntimeError("signet grinder returned invalid header length")
        return mined

    # Pure-Python fallback (portable without compiled helper)
    nbits = struct.unpack_from("<I", header_80, 72)[0]
    target = bits_to_target(nbits)
    prefix = header_80[:76]
    for nonce in range(0x100000000):
        cand = prefix + struct.pack("<I", nonce)
        if int.from_bytes(dsha256(cand)[::-1], "big") <= target:
            return cand
    raise RuntimeError("failed to find Signet PoW nonce")


# ---------------------------------------------------------------------------
# 1. Static Miner-Direct Consensus Frontier & P2Pool v2 Liveness Model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MinerDirectConstructionEval:
    construction_id: str
    description: str
    pqsb_pool_n: int
    script_bytes: int
    counted_ops: int
    witness_stack_items: int
    max_witness_item_bytes: int
    fits_standard_relay: bool
    fits_consensus_miner_direct: bool
    inline_guardian_enforced_by_consensus: bool
    disjoint_pq_csv_recovery: bool
    inline_bitvm3_disprove_slash: bool
    signer_work_penalty_vs_n113: float | None
    verdict: str


def evaluate_miner_direct_frontier() -> dict[str, Any]:
    """Exact stock-Bitcoin consensus frontier when P2Pool v2 / cooperating miners relax default policy."""
    candidates: list[MinerDirectConstructionEval] = []

    # 1. Construction M1: Phase 1 Control 3 (`reserve_224_n74` + inline 2-of-3 guardian)
    b74, o74 = tag_budget(8, 74, "AlBllCllllf", "224")
    # reserve_224_n74 = 3,573 B, 195 ops; + OP_VERIFY + 2-of-3 CHECKMULTISIG (+106 B, +5 ops) = 3,679 B, 200 ops
    pen74 = round(math.comb(113, 8) / math.comb(74, 8), 2)
    candidates.append(
        MinerDirectConstructionEval(
            construction_id="m1_dual_pool_reserve_224_n74_inline_2of3",
            description="Existing EspressoVM reserve_224_n74 (3,573 B / 195 ops) + inline 2-of-3 guardian OP_CHECKMULTISIG",
            pqsb_pool_n=74,
            script_bytes=3_679,
            counted_ops=200,
            witness_stack_items=51,
            max_witness_item_bytes=73,
            fits_standard_relay=False,
            fits_consensus_miner_direct=True,
            inline_guardian_enforced_by_consensus=True,
            disjoint_pq_csv_recovery=True,
            inline_bitvm3_disprove_slash=False,
            signer_work_penalty_vs_n113=pen74,
            verdict="PASS_CONSENSUS_MINER_DIRECT_CLOSES_COVENANT_GAP",
        )
    )

    # 2. Construction M1-Opt: Dual-Pool n=90 Inline 2-of-3 Guardian + Disjoint PQ CSV Recovery
    b90, o90 = tag_budget(8, 90, "AlBllCllllf", "224")
    m1_opt_bytes = b90 + 1 + 105 + 1 + 3 + 1 + 2 + (90 * 21 + 34)  # 4,223 B (csv <= 16 -> 3 B)
    m1_opt_ops = o90 + 11  # 190 + 11 = 201 ops
    pen90 = round(math.comb(113, 8) / math.comb(90, 8), 2)
    candidates.append(
        MinerDirectConstructionEval(
            construction_id="m1_opt_dual_pool_n90_inline_2of3_pq_csv",
            description="Inline 2-of-3 guardian + n=90 PQSB (OP_IF) | Disjoint n=90 PQ CSV recovery (OP_ELSE) in ONE P2WSH",
            pqsb_pool_n=90,
            script_bytes=m1_opt_bytes,
            counted_ops=m1_opt_ops,
            witness_stack_items=48,
            max_witness_item_bytes=73,
            fits_standard_relay=False,
            fits_consensus_miner_direct=True,
            inline_guardian_enforced_by_consensus=True,
            disjoint_pq_csv_recovery=True,
            inline_bitvm3_disprove_slash=False,
            signer_work_penalty_vs_n113=pen90,
            verdict="RECOMMENDED_MINER_DIRECT_INLINE_CUSTODY_PROFILE",
        )
    )

    # 3. Inline 3-of-5 guardian + n=86 Dual-Pool PQSB + Disjoint PQ CSV Recovery
    b86, o86 = tag_budget(8, 86, "AlBllCllllf", "224")
    # 3-of-5 CHECKMULTISIGVERIFY: OP_3(1) + 5*34(170) + OP_5(1) + CMV(1) = 173 B, 6 ops (1 + 5 keys)
    m1_3of5_bytes = b86 + 1 + 173 + 1 + 3 + 1 + 2 + (86 * 21 + 34)
    m1_3of5_ops = o86 + 13  # 188 + 13 = 201 ops
    pen86 = round(math.comb(113, 8) / math.comb(86, 8), 2)
    candidates.append(
        MinerDirectConstructionEval(
            construction_id="m1_3of5_dual_pool_n86_inline_3of5_pq_csv",
            description="Inline 3-of-5 guardian + n=86 PQSB (OP_IF) | Disjoint n=86 PQ CSV recovery (OP_ELSE) in ONE P2WSH",
            pqsb_pool_n=86,
            script_bytes=m1_3of5_bytes,
            counted_ops=m1_3of5_ops,
            witness_stack_items=49,
            max_witness_item_bytes=73,
            fits_standard_relay=False,
            fits_consensus_miner_direct=True,
            inline_guardian_enforced_by_consensus=True,
            disjoint_pq_csv_recovery=True,
            inline_bitvm3_disprove_slash=False,
            signer_work_penalty_vs_n113=pen86,
            verdict="PASS_CONSENSUS_MINER_DIRECT_LARGER_GUARDIAN_QUORUM",
        )
    )

    # 4. Construction M2: 3-Branch (BitVM3 SHA256 Disprove Slash | Inline 2-of-3 + n=78 PQSB | Disjoint n=78 PQ CSV)
    b78, o78 = tag_budget(8, 78, "AlBllCllllf", "224")
    # Outer OP_IF: SHA256 <32B hash> EQUALVERIFY <33B challenger_pk> CHECKSIG (1+1+33+1+34+1 = 71B, 4 ops)
    # Outer OP_ELSE (1B, 1 op) + inner M1 + outer OP_ENDIF (1B, 1 op) => +6 ops over inner M1 (+17 ops over single)
    m2_bytes = b78 + 71 + 1 + (1 + 105 + 1 + 3 + 1 + 2 + (78 * 21 + 34)) + 1
    m2_ops = o78 + 17  # 184 + 17 = 201 ops
    pen78 = round(math.comb(113, 8) / math.comb(78, 8), 2)
    candidates.append(
        MinerDirectConstructionEval(
            construction_id="m2_3branch_n78_bitvm3_disprove_inline_2of3_pq_csv",
            description="3-branch P2WSH: BitVM3 SHA256 disprove slash | Inline 2-of-3 + n=78 PQSB | Disjoint n=78 PQ CSV",
            pqsb_pool_n=78,
            script_bytes=m2_bytes,
            counted_ops=m2_ops,
            witness_stack_items=49,
            max_witness_item_bytes=73,
            fits_standard_relay=False,
            fits_consensus_miner_direct=True,
            inline_guardian_enforced_by_consensus=True,
            disjoint_pq_csv_recovery=True,
            inline_bitvm3_disprove_slash=True,
            signer_work_penalty_vs_n113=pen78,
            verdict="PASS_CONSENSUS_MINER_DIRECT_WITH_INLINE_BITVM3_DISPROVE",
        )
    )

    # 5. Consensus ceiling boundary negative controls (impossible without soft fork)
    candidates.append(
        MinerDirectConstructionEval(
            construction_id="ceiling_inline_10of15_quorum_plus_pqsb",
            description="Inline 10-of-15 classical guardian quorum + reduced PQSB n=74 (206 > 201 consensus ops)",
            pqsb_pool_n=74,
            script_bytes=2_459,
            counted_ops=206,
            witness_stack_items=58,
            max_witness_item_bytes=73,
            fits_standard_relay=False,
            fits_consensus_miner_direct=False,
            inline_guardian_enforced_by_consensus=False,
            disjoint_pq_csv_recovery=False,
            inline_bitvm3_disprove_slash=False,
            signer_work_penalty_vs_n113=pen74,
            verdict="REJECT_BITCOIN_CONSENSUS_201_OP_CAP_NO_SOFT_FORK",
        )
    )

    return {
        "schema": "tl-espresso-miner-direct-frontier/v1",
        "stock_policy_limits": {
            "max_witness_script_bytes": MAX_P2WSH_SCRIPT_BYTES,
            "max_script_ops": MAX_SCRIPT_OPS_CONSENSUS,
            "max_witness_stack_items": MAX_P2WSH_WITNESS_ITEMS,
            "max_witness_item_bytes": MAX_P2WSH_WITNESS_ITEM_BYTES,
            "max_tx_weight": MAX_STANDARD_TX_WEIGHT,
        },
        "stock_consensus_miner_direct_limits": {
            "max_witness_script_bytes": MAX_CONSENSUS_P2WSH_SCRIPT_BYTES,
            "max_script_ops": MAX_SCRIPT_OPS_CONSENSUS,
            "max_witness_stack_items": MAX_CONSENSUS_P2WSH_WITNESS_ITEMS,
            "max_witness_item_bytes": MAX_CONSENSUS_P2WSH_ITEM_BYTES,
            "max_block_weight": MAX_CONSENSUS_BLOCK_WEIGHT,
            "soft_fork_required": False,
        },
        "key_finding": (
            "Relaxing only the 3,600 B default P2WSH relay policy via P2Pool v2 + cooperating miners "
            "unlocks inline Dual-Pool PQSB (n=90) + 2-of-3 guardian OP_CHECKMULTISIGVERIFY + disjoint "
            "PQ CSV recovery inside ONE P2WSH UTXO (4,223 B / 201 ops), cutting the reduced-pool "
            "signing-work ratio from 33.95x (n=74) / 68.2x (422 n=74) down to 6.60x while closing the "
            "unilateral PQSB spend gap at Bitcoin consensus. Arbitrary output-introspection covenants "
            "(OP_CTV/OP_TXHASH) and >201-op inline 10-of-15 quorums still cannot exist without a soft fork."
        ),
        "candidates": [asdict(c) for c in candidates],
        "qualification_flags": {
            "production_qualified": False,
            "post_quantum_certified": False,
            "public_signet_broadcast_approved": False,
            "security_qualification": "UNVERIFIED",
        },
    }


def _blocks_for_confidence(alpha: float, confidence: float) -> int:
    if alpha <= 0.0 or alpha >= 1.0:
        raise ValueError("alpha must be in (0, 1)")
    return math.ceil(math.log(1.0 - confidence) / math.log(1.0 - alpha))


def compute_miner_direct_liveness_model() -> dict[str, Any]:
    """Exact inclusion-latency, failover hashrate, and CSV dispute-window risk model for P2Pool v2 + cooperating miners."""
    alpha_grid = (0.01, 0.02, 0.05, 0.10, 0.15, 0.25)
    csv_windows = (6, 144, 288, 576, 1008, 2016)
    confidences = (0.50, 0.90, 0.99, 0.999, 0.9999, 0.999999)

    hashrate_rows = []
    for alpha in alpha_grid:
        q_blocks = {f"p{str(c).replace('0.', '')}": _blocks_for_confidence(alpha, c) for c in confidences}
        q_hours = {k: round((v * 10.0) / 60.0, 2) for k, v in q_blocks.items()}
        miss_prob = {f"csv_{w}": float(f"{(1.0 - alpha) ** w:.3e}") for w in csv_windows}
        hashrate_rows.append(
            {
                "cooperating_hashrate_alpha": alpha,
                "expected_blocks_to_inclusion": round(1.0 / alpha, 2),
                "expected_minutes_to_inclusion": round(10.0 / alpha, 2),
                "confirmation_quantiles_blocks": q_blocks,
                "confirmation_quantiles_hours": q_hours,
                "missed_inclusion_prob_by_csv_window": miss_prob,
            }
        )

    # Concrete 3-entity coalition: P2Pool v2 (2%) + Coop Miner A (5%) + Coop Miner B (3%) = 10% nominal, 5% worst-case 1-miner failover
    coalition = {
        "p2pool_v2_share": 0.02,
        "coop_miner_a_share": 0.05,
        "coop_miner_b_share": 0.03,
    }
    alpha_nominal = round(sum(coalition.values()), 4)
    alpha_failover_worst = round(alpha_nominal - max(coalition.values()), 4)
    p999999_nominal_blocks = _blocks_for_confidence(alpha_nominal, 0.999999)
    p999999_failover_blocks = _blocks_for_confidence(alpha_failover_worst, 0.999999)
    recommended_csv_blocks = max(576, p999999_failover_blocks * 2)  # >= 4 days (576 blocks)

    return {
        "schema": "tl-espresso-miner-direct-liveness-model/v1",
        "assumption": (
            "Independent Poisson block discovery with 10-minute mean block interval; "
            "non-standard consensus-valid transactions bypass public mempool and are submitted "
            "directly to cooperating P2Pool v2 shares and cooperating miners."
        ),
        "reference_coalition": {
            "entities": coalition,
            "alpha_nominal": alpha_nominal,
            "alpha_single_miner_failover_worst_case": alpha_failover_worst,
            "nominal_expected_minutes": round(10.0 / alpha_nominal, 2),
            "failover_expected_minutes": round(10.0 / alpha_failover_worst, 2),
            "nominal_p999999_blocks": p999999_nominal_blocks,
            "failover_p999999_blocks": p999999_failover_blocks,
            "recommended_min_csv_dispute_window_blocks": recommended_csv_blocks,
            "missed_inclusion_prob_at_recommended_csv_nominal": float(
                f"{(1.0 - alpha_nominal) ** recommended_csv_blocks:.3e}"
            ),
            "missed_inclusion_prob_at_recommended_csv_failover": float(
                f"{(1.0 - alpha_failover_worst) ** recommended_csv_blocks:.3e}"
            ),
        },
        "operational_fee_policy": {
            "rbf_after_pqsb_disclosure": "FORBIDDEN_PERMANENT_ONE_TIME_PQSB_BOUNDARY",
            "fee_bump_mechanism": "CPFP_ONLY_ON_RESIDUAL_OR_GUARDIAN_ANCHOR_OR_OUT_OF_BAND_MINER_FEE",
            "reorg_recovery": "IDEMPOTENT_REBROADCAST_EXACT_TX_TO_FAILOVER_MINERS",
        },
        "hashrate_sensitivity_table": hashrate_rows,
        "qualification_flags": {
            "production_qualified": False,
            "post_quantum_certified": False,
            "public_signet_broadcast_approved": False,
            "security_qualification": "UNVERIFIED",
        },
    }


# ---------------------------------------------------------------------------
# 2. Live 4-Node Custom BIP-325 Signet Network (`bitcoin-signet-custom`)
# ---------------------------------------------------------------------------


class SignetNode:
    """Single stock Bitcoin Core v31.1.0 daemon on an isolated loopback custom BIP-325 Signet."""

    def __init__(
        self,
        *,
        name: str,
        binary: Path,
        challenge_hex: str,
        accept_nonstd: bool,
        enable_wallet: bool = True,
    ) -> None:
        self.name = name
        self.binary = binary
        self.accept_nonstd = accept_nonstd
        self.rpc_port = _free_port()
        self.p2p_port = _free_port()
        self.datadir = tempfile.mkdtemp(prefix=f"espressovm-signet-{name}-")
        self.wallet: str | None = None
        self.auth = ""
        flags = [
            "-signet",
            f"-signetchallenge={challenge_hex}",
            f"-datadir={self.datadir}",
            f"-rpcport={self.rpc_port}",
            f"-port={self.p2p_port}",
            f"-bind=127.0.0.1:{self.p2p_port}",
            "-listen=1",
            "-server=1",
            "-dnsseed=0",
            "-listenonion=0",
            "-discover=0",
            "-txindex=1",
            f"-acceptnonstdtxn={'1' if accept_nonstd else '0'}",
            "-fallbackfee=0.0002",
            "-printtoconsole=0",
        ]
        if not enable_wallet:
            flags.append("-disablewallet=1")
        self.proc = subprocess.Popen(
            [str(binary), *flags],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cookie = Path(self.datadir) / "signet" / ".cookie"
        for _ in range(240):
            if cookie.exists():
                try:
                    self.auth = base64.b64encode(cookie.read_bytes()).decode("ascii")
                    self.call("getblockcount")
                    break
                except Exception:
                    pass
            time.sleep(0.15)
        else:
            self.stop()
            raise RuntimeError(f"Signet node {name} failed to start")

        bc = self.call("getblockchaininfo")
        net = self.call("getnetworkinfo")
        if bc["chain"] != "signet":
            self.stop()
            raise RuntimeError(f"Expected signet chain on {name}, got {bc['chain']}")
        if net["version"] != 310100:
            self.stop()
            raise RuntimeError(f"Expected Core 31.1 (310100) on {name}, got {net['version']}")
        if enable_wallet:
            wname = f"signet_{name}"
            self.call("createwallet", wname)
            self.wallet = wname
            self.reward_addr = self.call("getnewaddress", "reward", "bech32")
            self.reward_spk = bytes.fromhex(self.call("getaddressinfo", self.reward_addr)["scriptPubKey"])
        else:
            self.reward_addr = ""
            self.reward_spk = b""

    def call(self, method: str, *params: Any) -> Any:
        conn = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=60)
        path = f"/wallet/{self.wallet}" if self.wallet else "/"
        payload = json.dumps({"method": method, "params": list(params), "id": 1})
        headers = {"Authorization": "Basic " + self.auth, "Content-Type": "application/json"}
        conn.request("POST", path, payload, headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        parsed = json.loads(body)
        if parsed.get("error"):
            raise RuntimeError(f"[{self.name}] {method}: {parsed['error']['message']}")
        return parsed["result"]

    def new_spk(self, label: str = "") -> tuple[str, bytes]:
        addr = self.call("getnewaddress", label, "bech32")
        spk = bytes.fromhex(self.call("getaddressinfo", addr)["scriptPubKey"])
        return addr, spk

    def relay(self, raw_hex: str) -> dict[str, Any]:
        return self.call("testmempoolaccept", [raw_hex])[0]

    def stop(self) -> None:
        try:
            self.call("stop")
        except Exception:
            pass
        try:
            self.proc.wait(timeout=15)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        shutil.rmtree(self.datadir, ignore_errors=True)


class MultiMinerSignetNetwork:
    """4-node custom BIP-325 Signet network on loopback 127.0.0.1:

    - `public_default_node`: strict `-acceptnonstdtxn=0` observer (rejects >3,600 B / >80 B at mempool,
      accepts consensus-valid blocks mined by cooperating miners over P2P).
    - `p2pool_v2_miner`, `coop_miner_a`, `coop_miner_b`: `-acceptnonstdtxn=1` cooperating miners
      authorized by a 1-of-3 BIP-325 Signet challenge `OP_1 <pk0> <pk1> <pk2> OP_3 OP_CHECKMULTISIG`.
    """

    def __init__(
        self,
        pqsb_path: Path,
        *,
        grinder_bin: Path | None = None,
        maturity_blocks: int = 102,
    ) -> None:
        verify_pinned_pqsb(pqsb_path)
        from qsb2 import ecc, script as sc

        self._ecc = ecc
        self._sc = sc
        self.binary = find_bitcoind()
        self.binary_sha256 = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.grinder_bin = grinder_bin
        self._extra_nonce = 1

        # Deterministic synthetic BIP-325 Signet miner keys (test-only, NEVER exported)
        self._miner_secs = {
            "p2pool_v2_miner": 0xB325_0001,
            "coop_miner_a": 0xB325_0002,
            "coop_miner_b": 0xB325_0003,
        }
        self._miner_pubs = {
            k: ecc.compress(ecc.mul(sec)) for k, sec in self._miner_secs.items()
        }
        self.challenge = (
            bytes([0x51])
            + b"".join(sc.push(self._miner_pubs[k]) for k in ("p2pool_v2_miner", "coop_miner_a", "coop_miner_b"))
            + bytes([0x53, OP_CHECKMULTISIG])
        )
        self.challenge_hex = self.challenge.hex()
        self.challenge_sha256 = hashlib.sha256(self.challenge).hexdigest()

        self.nodes: dict[str, SignetNode] = {}
        try:
            self.public_node = SignetNode(
                name="public_default",
                binary=self.binary,
                challenge_hex=self.challenge_hex,
                accept_nonstd=False,
                enable_wallet=True,
            )
            self.nodes["public_default_node"] = self.public_node
            for mname in ("p2pool_v2_miner", "coop_miner_a", "coop_miner_b"):
                self.nodes[mname] = SignetNode(
                    name=mname,
                    binary=self.binary,
                    challenge_hex=self.challenge_hex,
                    accept_nonstd=True,
                    enable_wallet=True,
                )

            # Wire loopback P2P star+mesh among the 4 local nodes (zero internet peers!)
            all_names = list(self.nodes.keys())
            for i, a in enumerate(all_names):
                for b in all_names[i + 1 :]:
                    self.nodes[a].call("addnode", f"127.0.0.1:{self.nodes[b].p2p_port}", "onetry")
            # Wait for every node to have at least 1 loopback peer
            for _ in range(80):
                if all(n.call("getnetworkinfo")["connections"] >= 1 for n in self.nodes.values()):
                    break
                time.sleep(0.15)
            else:
                raise RuntimeError("4-node Signet loopback P2P mesh failed to connect")

            # Mine coinbase maturity blocks (rotating BIP-325 signatures across all 3 cooperating Signet miners)
            miner_order = ("p2pool_v2_miner", "coop_miner_a", "coop_miner_b")
            for h in range(maturity_blocks):
                signer = miner_order[h % 3]
                ok, _, err = self.mine_block(
                    "p2pool_v2_miner",
                    signer_id=signer,
                    reward_spk=self.public_node.reward_spk,
                    wait_sync=(h == maturity_blocks - 1),
                )
                if not ok:
                    raise RuntimeError(f"Signet maturity block {h + 1} failed ({signer}): {err}")
            self.wait_all_synced()
        except Exception:
            self.stop()
            raise

    def _build_coinbase(
        self,
        height: int,
        value_sats: int,
        reward_spk: bytes,
        witness_commit: bytes,
        signet_commit: bytes,
        extra_nonce: int,
    ) -> tuple[bytes, bytes]:
        sc = self._sc
        script_sig = script_num_bip34(height) + sc.push(struct.pack("<Q", extra_nonce))
        txin = (
            b"\x00" * 32
            + struct.pack("<I", 0xFFFFFFFF)
            + encode_varint(len(script_sig))
            + script_sig
            + struct.pack("<I", 0xFFFFFFFF)
        )
        out0 = struct.pack("<q", value_sats) + encode_varint(len(reward_spk)) + reward_spk
        commit_script = (
            bytes([0x6A])
            + sc.push(bytes.fromhex("aa21a9ed") + witness_commit)
            + sc.push(bytes.fromhex("ecc7daa2") + signet_commit)
        )
        out1 = struct.pack("<q", 0) + encode_varint(len(commit_script)) + commit_script
        legacy = struct.pack("<i", 2) + b"\x01" + txin + b"\x02" + out0 + out1 + struct.pack("<I", 0)
        segwit = (
            struct.pack("<i", 2)
            + b"\x00\x01"
            + b"\x01"
            + txin
            + b"\x02"
            + out0
            + out1
            + b"\x01\x20"
            + (b"\x00" * 32)
            + struct.pack("<I", 0)
        )
        return legacy, segwit

    def _sign_bip325_block(self, block_data_72: bytes, miner_id: str) -> bytes:
        sc = self._sc
        ecc = self._ecc
        ts_scriptsig = bytes([0x00]) + sc.push(block_data_72)
        to_spend = (
            struct.pack("<i", 0)
            + b"\x01"
            + (b"\x00" * 32)
            + struct.pack("<I", 0xFFFFFFFF)
            + encode_varint(len(ts_scriptsig))
            + ts_scriptsig
            + struct.pack("<I", 0)
            + b"\x01"
            + struct.pack("<q", 0)
            + encode_varint(len(self.challenge))
            + self.challenge
            + struct.pack("<I", 0)
        )
        to_spend_txid = dsha256(to_spend)
        preimage = (
            struct.pack("<i", 0)
            + b"\x01"
            + to_spend_txid
            + struct.pack("<I", 0)
            + encode_varint(len(self.challenge))
            + self.challenge
            + struct.pack("<I", 0)
            + b"\x01"
            + struct.pack("<q", 0)
            + b"\x01\x6a"
            + struct.pack("<I", 0)
            + struct.pack("<I", 1)
        )
        sighash_int = int.from_bytes(dsha256(preimage), "big")
        der_sig = ecc.der(*ecc.sign(self._miner_secs[miner_id], sighash_int))
        script_sig = bytes([0x00]) + sc.push(der_sig)
        return encode_varint(len(script_sig)) + script_sig + b"\x00"

    def mine_block(
        self,
        miner_id: str,
        *,
        signer_id: str | None = None,
        raw_txs_hex: list[str] | None = None,
        extra_fees_sats: int = 0,
        reward_spk: bytes | None = None,
        wait_sync: bool = True,
        sync_targets: list[str] | None = None,
    ) -> tuple[bool, str | None, str | None]:
        """Construct, BIP-325 sign, PoW-grind, and `submitblock` a real Signet block on `miner_id`."""
        miner = self.nodes[miner_id]
        sign_key_id = signer_id if signer_id is not None else miner_id
        gbt = miner.call("getblocktemplate", {"rules": ["segwit", "signet"]})
        height = int(gbt["height"])
        prev_le = bytes.fromhex(gbt["previousblockhash"])[::-1]
        bits_le = bytes.fromhex(gbt["bits"])[::-1]
        curtime = max(int(gbt["curtime"]), int(gbt["mintime"]))
        version = int(gbt["version"])
        subsidy = 5_000_000_000 >> (height // 210_000)
        cb_value = subsidy + int(extra_fees_sats)
        spk = reward_spk if reward_spk is not None else miner.reward_spk

        tx_raws = [bytes.fromhex(h) for h in (raw_txs_hex or [])]
        txids_le = [dsha256(strip_segwit_witness(r)) for r in tx_raws]
        wtxids_le = [dsha256(r) if (len(r) >= 6 and r[4] == 0 and r[5] == 1) else t for r, t in zip(tx_raws, txids_le)]
        w_root = compute_merkle_root([b"\x00" * 32, *wtxids_le])
        w_commit = dsha256(w_root + b"\x00" * 32)

        nonce_id = self._extra_nonce
        self._extra_nonce += 1
        cb_leg0, _ = self._build_coinbase(height, cb_value, spk, w_commit, b"", nonce_id)
        mr0 = compute_merkle_root([dsha256(cb_leg0), *txids_le])
        block_data_72 = struct.pack("<i", version) + prev_le + mr0 + struct.pack("<I", curtime)
        sig_sol = self._sign_bip325_block(block_data_72, sign_key_id)
        cb_leg, cb_seg = self._build_coinbase(height, cb_value, spk, w_commit, sig_sol, nonce_id)
        mr = compute_merkle_root([dsha256(cb_leg), *txids_le])
        hdr80 = struct.pack("<i", version) + prev_le + mr + struct.pack("<I", curtime) + bits_le + b"\x00\x00\x00\x00"
        mined_hdr = grind_signet_header(hdr80, grinder_bin=self.grinder_bin)
        block_hash = dsha256(mined_hdr)[::-1].hex()
        block_bytes = mined_hdr + encode_varint(1 + len(tx_raws)) + cb_seg + b"".join(tx_raws)

        res = miner.call("submitblock", block_bytes.hex())
        if res is not None:
            return False, None, str(res)
        if wait_sync:
            targets = sync_targets if sync_targets is not None else list(self.nodes.keys())
            self.wait_for_tip(block_hash, targets)
        return True, block_hash, None

    def wait_for_tip(self, expected_hash: str, node_names: list[str], timeout_s: float = 20.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if all(self.nodes[n].call("getbestblockhash") == expected_hash for n in node_names):
                return
            time.sleep(0.1)
        tips = {n: self.nodes[n].call("getbestblockhash") for n in node_names}
        raise RuntimeError(f"Signet P2P sync timeout waiting for {expected_hash}: {tips}")

    def wait_all_synced(self, timeout_s: float = 20.0) -> str:
        tip = self.nodes["p2pool_v2_miner"].call("getbestblockhash")
        self.wait_for_tip(tip, list(self.nodes.keys()), timeout_s=timeout_s)
        return tip

    def fund_p2wsh(
        self,
        script: bytes,
        amount_sats: int,
        miner_id: str = "p2pool_v2_miner",
    ) -> tuple[str, int, bytes, str]:
        """Fund a P2WSH output on Signet (`tb1...`) and mine it via `miner_id`."""
        from qsb2.tx import p2wsh_address, parse_tx

        spk = b"\x00\x20" + hashlib.sha256(script).digest()
        addr = p2wsh_address("signet", script)
        txid = self.public_node.call("sendtoaddress", addr, amount_sats / 1e8)
        raw_hex = self.public_node.call("getrawtransaction", txid, False)
        mempool_entry = self.public_node.call("getmempoolentry", txid)
        fee_sats = int(round(mempool_entry["fees"]["base"] * 1e8))
        ok, blk, err = self.mine_block(miner_id, raw_txs_hex=[raw_hex], extra_fees_sats=fee_sats)
        if not ok or blk is None:
            raise RuntimeError(f"fund_p2wsh Signet mine failed: {err}")
        tx = parse_tx(bytes.fromhex(raw_hex))
        matches = [j for j, o in enumerate(tx.outputs) if o == (amount_sats, spk)]
        if len(matches) != 1:
            raise RuntimeError(f"expected 1 P2WSH output, got {len(matches)}")
        return txid, matches[0], spk, blk

    def extract_deposit_merkle_proof(self, block_hash: str, txid: str) -> dict[str, Any]:
        """Extract real 80-byte Signet block header + SHA-256d Merkle branch from `public_default_node`."""
        hdr_hex = self.public_node.call("getblockheader", block_hash, False)
        blk = self.public_node.call("getblock", block_hash, 1)
        txids: list[str] = blk["tx"]
        tx_index = txids.index(txid)
        branch = compute_merkle_branch(txids, tx_index)
        return {
            "block_hash": block_hash,
            "prev_block_hash": blk["previousblockhash"],
            "block_height": int(blk["height"]),
            "block_header_hex": hdr_hex,
            "tx_index": tx_index,
            "merkle_branch": branch,
            "merkle_root": blk["merkleroot"],
        }

    def stop(self) -> None:
        for node in self.nodes.values():
            node.stop()
        self.nodes.clear()


class MinerDirectSubmissionRouter:
    """Routes consensus-valid non-standard P2WSH txs directly to cooperating miners with failover."""

    def __init__(self, network: MultiMinerSignetNetwork, preferred_order: list[str]) -> None:
        self.network = network
        self.preferred_order = list(preferred_order)
        self.offline_miners: set[str] = set()
        self.submission_log: list[dict[str, Any]] = []

    def mark_offline(self, miner_id: str) -> None:
        self.offline_miners.add(miner_id)

    def mark_online(self, miner_id: str) -> None:
        self.offline_miners.discard(miner_id)

    def submit_and_mine(
        self,
        raw_tx_hex: str,
        fee_sats: int,
        *,
        sync_targets: list[str] | None = None,
    ) -> dict[str, Any]:
        # First confirm public default node rejects non-standard relay
        public_relay = self.network.public_node.relay(raw_tx_hex)
        tried: list[str] = []
        for miner_id in self.preferred_order:
            if miner_id in self.offline_miners:
                tried.append(f"{miner_id}:offline_skipped")
                continue
            miner_relay = self.network.nodes[miner_id].relay(raw_tx_hex)
            ok, blk, err = self.network.mine_block(
                miner_id,
                raw_txs_hex=[raw_tx_hex],
                extra_fees_sats=fee_sats,
                sync_targets=sync_targets,
            )
            if ok and blk is not None:
                entry = {
                    "mined_by": miner_id,
                    "block_hash": blk,
                    "public_default_mempool_allowed": bool(public_relay["allowed"]),
                    "public_default_mempool_reject_reason": public_relay.get("reject-reason"),
                    "cooperating_miner_mempool_allowed": bool(miner_relay["allowed"]),
                    "public_default_block_accepted": True,
                    "failover_trace": tried,
                }
                self.submission_log.append(entry)
                return entry
            tried.append(f"{miner_id}:rejected({err})")
        raise RuntimeError(f"All cooperating miners failed to include tx: {tried}")


# ---------------------------------------------------------------------------
# 3. Inline M1 / M1-Opt / M2 P2WSH Builders (Consensus-Valid Non-Standard)
# ---------------------------------------------------------------------------


def build_m1_opt_inline_script(sc: Any, lock_normal: Any, lock_recovery: Any, guardian_pubs: list[bytes], csv_blocks: int) -> bytes:
    """Build Construction M1-Opt (`n=90`: 4,223 B / 201 ops):
    `OP_IF OP_2 <g1> <g2> <g3> OP_3 OP_CHECKMULTISIGVERIFY <n coms_a> <pub_a>
     OP_ELSE <csv> OP_CSV OP_DROP <n coms_b> <pub_b>
     OP_ENDIF OP_TOALT <shared PQSB mid> OP_FROMALT OP_CHECKSIG`
    """
    mid_a = lock_normal.script[21 * lock_normal.n : -35]
    mid_b = lock_recovery.script[21 * lock_recovery.n : -35]
    if mid_a != mid_b:
        raise ValueError("dual-pool branches must share identical PQSB middle")
    s = bytearray()
    s += bytes([OP_IF, 0x52]) + b"".join(sc.push(p) for p in guardian_pubs[:3]) + bytes([0x53, OP_CHECKMULTISIGVERIFY])
    for c in reversed(lock_normal.coms):
        s += sc.push(c)
    s += sc.push(lock_normal.pub)
    s += bytes([OP_ELSE]) + sc.num(csv_blocks) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
    for c in reversed(lock_recovery.coms):
        s += sc.push(c)
    s += sc.push(lock_recovery.pub)
    s += bytes([OP_ENDIF, OP_TOALT]) + mid_a + bytes([OP_FROMALT, OP_CHECKSIG])
    return bytes(s)


def build_m2_three_branch_script(
    sc: Any,
    lock_normal: Any,
    lock_recovery: Any,
    guardian_pubs: list[bytes],
    challenger_pub: bytes,
    disprove_hash: bytes,
    csv_blocks: int,
) -> bytes:
    """Build Construction M2 (`n=78`: 3,784 B / 201 ops):
    3-branch P2WSH: BitVM3 `SHA256(reject_label)` disprove slash | Inline `2-of-3` + PQSB | Disjoint PQ CSV.
    """
    mid_a = lock_normal.script[21 * lock_normal.n : -35]
    mid_b = lock_recovery.script[21 * lock_recovery.n : -35]
    if mid_a != mid_b:
        raise ValueError("dual-pool branches must share identical PQSB middle")
    s = bytearray()
    s += bytes([OP_IF, OP_SHA256]) + sc.push(disprove_hash) + bytes([OP_EQUALVERIFY])
    s += sc.push(challenger_pub) + bytes([OP_CHECKSIG])
    s += bytes([OP_ELSE, OP_IF, 0x52]) + b"".join(sc.push(p) for p in guardian_pubs[:3]) + bytes([0x53, OP_CHECKMULTISIGVERIFY])
    for c in reversed(lock_normal.coms):
        s += sc.push(c)
    s += sc.push(lock_normal.pub)
    s += bytes([OP_ELSE]) + sc.num(csv_blocks) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
    for c in reversed(lock_recovery.coms):
        s += sc.push(c)
    s += sc.push(lock_recovery.pub)
    s += bytes([OP_ENDIF, OP_TOALT]) + mid_a + bytes([OP_FROMALT, OP_CHECKSIG, OP_ENDIF])
    return bytes(s)


# ---------------------------------------------------------------------------
# 4. Real Native Compiled `pqgc05` Flock PQ Proof Verification
# ---------------------------------------------------------------------------


def _load_pqgc05_vectors_module(espressovm_root: Path) -> Any:
    vec_path = espressovm_root / "research" / "pqgc05" / "vectors.py"
    spec = importlib.util.spec_from_file_location("pqgc05_vectors_mod", vec_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load pqgc05 vectors module from {vec_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pqgc05_vectors_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


def run_native_flock_pqgc05_for_epoch(
    *,
    espressovm_root: Path,
    pqgc05_bin: Path,
    work_dir: Path,
    epoch_label: str,
    funded_outpoint: tuple[str, int],
    funded_amount_sats: int,
    funded_spk_hex: str,
    payout_plus_residual_sats: int,
    max_fee_sats: int,
    dispute_window_blocks: int,
    outputs_hash_hex: str,
    committed_script_sha256: str,
    tx_bytes_sha256: str,
) -> dict[str, Any]:
    """Build real `pqgc05` Records for a TradeLayer withdrawal epoch and execute native compiled `pqgc05.exe`."""
    from . import pqgc_statement_reference as ref

    vec_mod = _load_pqgc05_vectors_module(espressovm_root)
    # 22-byte beneficiary slot binds the first 20 bytes of canonical UTXORef `outputs_hash`
    # while `tx_bytes_sha256` binds the full multi-output Signet transaction bytes.
    beneficiary_commit_spk = "0014" + outputs_hash_hex[:40]
    recovery_commit_spk = "0014" + hashlib.sha256(f"recovery:{outputs_hash_hex}".encode("utf-8")).hexdigest()[:40]
    stmt_id = f"tl-signet-{epoch_label}"
    policy = SettlementPolicy(
        policy_id=f"tl-m1-{epoch_label}",
        funded_outpoint=funded_outpoint,
        funded_amount_sats=funded_amount_sats,
        funded_script_pubkey_hex=funded_spk_hex,
        honest_beneficiary_spk_hex=beneficiary_commit_spk,
        recovery_beneficiary_spk_hex=recovery_commit_spk,
        expected_honest_payout_sats=payout_plus_residual_sats,
        expected_recovery_payout_sats=max(1, payout_plus_residual_sats - 1_000),
        max_fee_sats=max_fee_sats,
        dispute_window_blocks=dispute_window_blocks,
    )
    tx_commit = TransactionCommitment(
        stage="terminal",
        branch="release",
        inputs=(funded_outpoint,),
        outputs=((payout_plus_residual_sats, beneficiary_commit_spk),),
        csv_delay_blocks=dispute_window_blocks,
        tx_bytes_sha256=tx_bytes_sha256,
        policy_digest=policy.digest(),
        committed_script_sha256=committed_script_sha256,
    )
    # Pinned pqgc05 circuit domain supports ("regtest", "staging"); use "staging" for custom BIP-325 Signet
    network = "staging"
    root = ref.terminal_metadata_root(policy, tx_commit, stmt_id, network)
    honest_rec = vec_mod.Records(
        statement=ProofStatement(stmt_id, policy.digest(), root, root, payout_plus_residual_sats),
        policy=policy,
        tx=tx_commit,
        network=network,
        trusted_id=stmt_id,
        anchor=root,
    )
    tampered_rec = replace(
        honest_rec,
        statement=replace(honest_rec.statement, payout_amount_sats=payout_plus_residual_sats + 1),
    )

    honest_bytes = honest_rec.encode()
    tampered_bytes = tampered_rec.encode()
    if not honest_rec.oracle().reference_relation_satisfied:
        raise RuntimeError(f"pqgc05 Python reference oracle rejected honest {epoch_label}")
    try:
        tampered_ok = tampered_rec.oracle().reference_relation_satisfied
    except ref.ContractError:
        tampered_ok = False
    if tampered_ok:
        raise RuntimeError(f"pqgc05 Python reference oracle accepted tampered {epoch_label}")

    honest_path = work_dir / f"{epoch_label}_honest.bin"
    tampered_path = work_dir / f"{epoch_label}_tampered.bin"
    honest_path.write_bytes(honest_bytes)
    tampered_path.write_bytes(tampered_bytes)

    env = dict(os.environ)
    env["RUST_MIN_STACK"] = "33554432"
    env["RAYON_NUM_THREADS"] = "4"

    t0 = time.monotonic()
    honest_out = subprocess.check_output(
        [str(pqgc05_bin), "--pair", str(honest_path), str(honest_path)],
        env=env,
        text=True,
        timeout=120,
    ).strip()
    honest_s = round(time.monotonic() - t0, 4)

    t1 = time.monotonic()
    tampered_out = subprocess.check_output(
        [str(pqgc05_bin), "--pair", str(honest_path), str(tampered_path)],
        env=env,
        text=True,
        timeout=120,
    ).strip()
    tampered_s = round(time.monotonic() - t1, 4)

    if honest_out != "accepted":
        raise RuntimeError(f"Native Flock pqgc05 rejected honest {epoch_label}: {honest_out}")
    if tampered_out != "rejected":
        raise RuntimeError(f"Native Flock pqgc05 accepted tampered {epoch_label}: {tampered_out}")

    return {
        "epoch_label": epoch_label,
        "backend_id": "espressovm-pqgc05-flock-native",
        "flock_pinned_commit": PQGC05_PINNED_FLOCK_COMMIT,
        "pinned_circuit_digest": PQGC05_PINNED_CIRCUIT_DIGEST,
        "proof_bytes_bincode": PQGC05_EXPECTED_PROOF_BYTES,
        "commitment_bytes_bincode": PQGC05_EXPECTED_COMMITMENT_BYTES,
        "statement_id": stmt_id,
        "terminal_metadata_root": root,
        "verifier_input_bytes": len(honest_bytes),
        "verifier_input_sha256": hashlib.sha256(honest_bytes).hexdigest(),
        "public_prefix_sha256": hashlib.sha256(honest_bytes[:192]).hexdigest(),
        "honest_verdict": honest_out,
        "honest_prove_and_verify_s": honest_s,
        "tampered_payout_verdict": tampered_out,
        "tampered_prove_and_verify_s": tampered_s,
        "verdict_digest": hashlib.sha256(
            f"PQGC05_FLOCK_VERDICT_V1|{PQGC05_PINNED_CIRCUIT_DIGEST}|{root}|{honest_out}".encode("utf-8")
        ).hexdigest(),
        "record_path": honest_path,
        "honest_bound_note": (
            "Native hash-based PQ Flock proof verifies bounded terminal release record committing "
            "to funded outpoint, payouts+residual conservation, outputs_hash beneficiary binding, "
            "committed inline-M1 witnessScript SHA-256, and Signet tx SHA-256. Complete garbled "
            "Flock verifier remains BLOCKED_COMPILER_UNAVAILABLE."
        ),
    }


# ---------------------------------------------------------------------------
# 5. Live 4-Node Signet E2E Demo (Controls + 3-Participant 2-Epoch Lifecycle)
# ---------------------------------------------------------------------------


def _sign_ecdsa(ecc: Any, tx: Any, idx: int, script_code: bytes, amount: int, secret_int: int) -> bytes:
    digest = tx.bip143_digest(idx, script_code, amount)
    return ecc.der(*ecc.sign(secret_int, digest))


def _rpc_post(url: str, token: str, method: str, params: dict[str, Any], req_id: int) -> tuple[int, dict[str, Any]]:
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _utxoref_verify_statement_via_node(utxoref_repo: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Cross-verify UTXORef V2 canonical `outputVectorHashV2` and `utxoref-espresso-inline-m1-v1` manifest."""
    ref_dir = utxoref_repo / "bitvm3" / "utxo_referee"
    v2_js = (ref_dir / "utxoref_v2.js").as_posix()
    prof_js = (ref_dir / "utxoref_v2_espresso_profile.js").as_posix()
    script = (
        f"const v2 = require({json.dumps(v2_js)});\n"
        f"const prof = require({json.dumps(prof_js)});\n"
        "const fs = require('fs');\n"
        "const input = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        "const outputsHashV2 = v2.outputVectorHashV2(input.outputs);\n"
        "const manifest = prof.buildEspressoReserveVaultManifest(input.manifestInput);\n"
        "const manifestCheck = prof.verifyEspressoReserveVaultManifest(manifest, input.manifestExpected);\n"
        "const ok = manifestCheck.ok && outputsHashV2 === input.expectedOutputsHash;\n"
        "console.log(JSON.stringify({ ok, outputsHashV2, manifestCheck }));\n"
    )
    node_exe = os.environ.get("NODE_BIN") or shutil.which("node") or shutil.which("node.exe") or "node"
    proc = subprocess.run(
        [node_exe, "-e", script],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=True,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def _sidecar_verify_p2wsh_settlement(
    sidecar_bin: Path,
    raw_tx_hex: str,
    *,
    funding_specs: list[tuple[str, int, int, str]],
    output_specs: list[tuple[int, str]],
    max_fee_sats: int,
    expected_outputs_hash: str,
) -> dict[str, Any]:
    lines = [
        f"raw_tx_hex={raw_tx_hex}",
        f"max_fee_sats={max_fee_sats}",
    ]
    for txid, vout, amt, spk in funding_specs:
        lines.append(f"funding={txid}:{vout}:{amt}:{spk}")
    for amt, spk in output_specs:
        lines.append(f"output={amt}:{spk}")
    spec_text = "\n".join(lines) + "\n"
    proc = subprocess.run(
        [str(sidecar_bin), "--stdin"],
        input=spec_text.encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=False,
    )
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0 or not stdout:
        raise RuntimeError(
            f"sidecar failed (rc={proc.returncode}): stdout={stdout!r} stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
        )
    parsed = json.loads(stdout)
    parsed["outputs_hash_matches"] = parsed.get("outputs_hash") == expected_outputs_hash
    if not parsed["outputs_hash_matches"]:
        raise RuntimeError(f"sidecar outputs_hash mismatch: got {parsed.get('outputs_hash')} vs {expected_outputs_hash}")
    if not parsed.get("all_witnesses_consensus_p2wsh"):
        raise RuntimeError(f"sidecar rejected consensus P2WSH bounds: {parsed}")
    if not all(m.get("p2wsh_hash_matches_expected") for m in parsed.get("input_metrics", [])):
        raise RuntimeError(f"sidecar p2wsh_hash_matches_expected failed: {parsed}")
    return parsed


def run_tl_espresso_signet_miner_direct_demo(
    *,
    espressovm_root: Path,
    tradelayer_repo: Path,
    utxoref_repo: Path,
    sidecar_bin: Path,
    pqsb_path: Path,
    pqgc05_bin: Path,
    grinder_bin: Path | None = None,
) -> dict[str, Any]:
    """Execute the full live 4-node BIP-325 Signet + P2Pool v2 + Native Flock + TradeLayer-Rust demo."""
    verify_pinned_pqsb(pqsb_path)
    from qsb2 import ecc, p2wsh_tags, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address

    frontier = evaluate_miner_direct_frontier()
    liveness_model = compute_miner_direct_liveness_model()

    # Load TradeLayer-Rust authenticated RPC server dynamically
    rpc_dir = tradelayer_repo / "adapters" / "espresso-rpc"
    if str(rpc_dir) not in sys.path:
        sys.path.insert(0, str(rpc_dir))
    from server import EspressoRpcService, create_http_server, default_engine_bin

    engine_bin = default_engine_bin(tradelayer_repo)
    if not engine_bin.is_file():
        raise FileNotFoundError(f"Build tradelayer-espresso-engine first: {engine_bin}")
    if not sidecar_bin.is_file():
        raise FileNotFoundError(f"Build verify_p2wsh_settlement first: {sidecar_bin}")
    if not pqgc05_bin.is_file():
        raise FileNotFoundError(f"Build native pqgc05 Flock binary first: {pqgc05_bin}")

    # Deterministic test-only guardian & challenger keys (NEVER exported!)
    g_secs = [0x3101, 0x3102, 0x3103]
    g_pubs = [ecc.compress(ecc.mul(k)) for k in g_secs]
    challenger_sec = 0x3201
    challenger_pub = ecc.compress(ecc.mul(challenger_sec))
    guardian_intake_script = bytes([0x52]) + b"".join(sc.push(p) for p in g_pubs) + bytes([0x53, OP_CHECKMULTISIG])

    def make_reduced_lock(n_pool: int) -> Any:
        # Uses T=59 test profile for live interactive CPU solve; script bytes & counted ops are bit-for-bit
        # identical to production T=(56,59*7) L80 geometry!
        return p2wsh_tags.TagLock.generate((59,) * 8, n_pool, "AlBllCllllf", "224", 2)

    work_dir = Path(tempfile.mkdtemp(prefix="tl-espresso-signet-demo-"))
    signet = MultiMinerSignetNetwork(pqsb_path, grinder_bin=grinder_bin, maturity_blocks=102)
    router = MinerDirectSubmissionRouter(signet, ["p2pool_v2_miner", "coop_miner_a", "coop_miner_b"])

    read_token = "tl-signet-read-token-0123456789abcdef"
    op_token = "tl-signet-oper-token-fedcba9876543210"
    wal_path = work_dir / "tradelayer_signet.wal"
    sqlite_path = work_dir / "espresso_disclosure.sqlite"
    ledger = DurableSQLiteLedger(sqlite_path)
    httpd = None
    req_counter = 0

    def start_rpc_server() -> tuple[Any, str]:
        svc = EspressoRpcService(
            engine_bin=engine_bin,
            wal_path=wal_path,
            read_token=read_token,
            operator_token=op_token,
            test_fixture_mode=True,
        )
        srv = create_http_server(svc, host="127.0.0.1", port=0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, f"http://127.0.0.1:{srv.server_port}/v1/rpc"

    def rpc(url: str, token: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
        nonlocal req_counter
        req_counter += 1
        st, body = _rpc_post(url, token, method, params, req_counter)
        if st != 200 or "error" in body:
            raise RuntimeError(f"TradeLayer RPC {method} failed (status={st}): {body}")
        return body["result"]

    controls: list[dict[str, Any]] = []
    flock_receipts: list[dict[str, Any]] = []

    try:
        # ==================================================================
        # PART A: 5 LIVE 4-NODE BIP-325 SIGNET CONSENSUS & COVENANT CONTROLS
        # ==================================================================

        # S1: Construction M1-Opt (n=90 Dual-Pool Inline 2-of-3 Guardian + Disjoint PQ CSV, 4,223 B / 201 ops)
        csv_ctrl = 4
        lk_s1_a = make_reduced_lock(90)
        lk_s1_b = make_reduced_lock(90)
        s_m1_opt = build_m1_opt_inline_script(sc, lk_s1_a, lk_s1_b, g_pubs, csv_ctrl)
        txid_s1, vout_s1, _, _ = signet.fund_p2wsh(s_m1_opt, 100_000, miner_id="p2pool_v2_miner")
        _, dest_s1 = signet.public_node.new_spk("s1-dest")
        tx_s1 = Tx()
        tx_s1.inputs = [Input(txid_s1, vout_s1, sequence=0x80000000)]
        tx_s1.outputs = [(96_000, dest_s1)]
        wrapped_s1 = _bind_lock_to_wrapper(lk_s1_a, s_m1_opt, sc.separators_after)
        sol_s1, trials_s1, grind_s1 = _solve_lock_python(wrapped_s1, tx_s1, 100_000, max_trials=50_000)
        if sol_s1 is None:
            raise RuntimeError("S1 failed to solve n=90 M1-Opt PQSB witness")
        # Guardian 2-of-3 signatures sign full s_m1_opt (before any CODESEPARATOR inside mid_90!)
        gs1_0 = _sign_ecdsa(ecc, tx_s1, 0, s_m1_opt, 100_000, g_secs[0])
        gs1_1 = _sign_ecdsa(ecc, tx_s1, 0, s_m1_opt, 100_000, g_secs[1])
        pqsb_wit_s1 = wrapped_s1.witness(tx_s1, 100_000, sol_s1)[:-1]
        tx_s1.inputs[0].witness = [*pqsb_wit_s1, b"", gs1_0, gs1_1, b"\x01", s_m1_opt]
        raw_s1 = tx_s1.serialize()
        sub_s1 = router.submit_and_mine(raw_s1.hex(), fee_sats=4_000)
        if sub_s1["public_default_mempool_allowed"]:
            raise RuntimeError(f"S1 unexpectedly allowed by default -acceptnonstdtxn=0 mempool: {sub_s1}")
        controls.append(
            {
                "control_id": "signet_s1_m1_opt_n90_inline_2of3_guardian_4223b_201ops",
                "script_bytes": len(s_m1_opt),
                "counted_ops": count_bitcoin_script_ops(s_m1_opt),
                "witness_items_excluding_script": len(tx_s1.inputs[0].witness) - 1,
                "public_default_mempool_rejected": not sub_s1["public_default_mempool_allowed"],
                "public_default_mempool_reject_reason": sub_s1["public_default_mempool_reject_reason"],
                "mined_by": sub_s1["mined_by"],
                "public_default_node_accepted_signet_block": sub_s1["public_default_block_accepted"],
                "pqsb_t59_grind_trials": trials_s1,
                "pqsb_t59_grind_s": grind_s1,
                "block_hash": sub_s1["block_hash"],
                "tx_sha256": hashlib.sha256(raw_s1).hexdigest(),
            }
        )

        # S2 (Covenant-Gap Closed Negative Control): Unilateral PQSB spend of M1-Opt WITHOUT valid 2-of-3 guardians
        lk_s2_a = make_reduced_lock(90)
        lk_s2_b = make_reduced_lock(90)
        s_s2 = build_m1_opt_inline_script(sc, lk_s2_a, lk_s2_b, g_pubs, csv_ctrl)
        txid_s2, vout_s2, _, _ = signet.fund_p2wsh(s_s2, 100_000, miner_id="p2pool_v2_miner")
        _, dest_s2 = signet.public_node.new_spk("s2-attacker")
        tx_s2_bad = Tx()
        tx_s2_bad.inputs = [Input(txid_s2, vout_s2, sequence=0x80000000)]
        tx_s2_bad.outputs = [(96_000, dest_s2)]
        wrapped_s2 = _bind_lock_to_wrapper(lk_s2_a, s_s2, sc.separators_after)
        sol_s2, _, _ = _solve_lock_python(wrapped_s2, tx_s2_bad, 100_000, max_trials=50_000)
        if sol_s2 is None:
            raise RuntimeError("S2 failed to solve PQSB witness for negative control")
        pqsb_wit_s2 = wrapped_s2.witness(tx_s2_bad, 100_000, sol_s2)[:-1]
        # Attacker has valid PQSB opening + at most 1 guardian sig (missing 2nd guardian!)
        only_one_sig = _sign_ecdsa(ecc, tx_s2_bad, 0, s_s2, 100_000, g_secs[0])
        tx_s2_bad.inputs[0].witness = [*pqsb_wit_s2, b"", only_one_sig, b"", b"\x01", s_s2]
        ok_s2_bad, _, err_s2_bad = signet.mine_block(
            "p2pool_v2_miner", raw_txs_hex=[tx_s2_bad.serialize().hex()], extra_fees_sats=4_000, wait_sync=False
        )
        if ok_s2_bad:
            raise RuntimeError("CRITICAL: unilateral PQSB spend without 2-of-3 guardians unexpectedly mined!")
        controls.append(
            {
                "control_id": "signet_s2_negative_unilateral_pqsb_without_2of3_rejected_at_consensus",
                "covenant_gap_closed_for_guardian_quorum": True,
                "script_bytes": len(s_s2),
                "counted_ops": count_bitcoin_script_ops(s_s2),
                "signet_block_consensus_rejected": not ok_s2_bad,
                "consensus_reject_reason": err_s2_bad,
            }
        )

        # S3: Disjoint n=90 PQ CSV Recovery Branch on the SAME S2 UTXO (early reject -> mature accept via coop_miner_a)
        tx_s3 = Tx()
        tx_s3.inputs = [Input(txid_s2, vout_s2, sequence=csv_ctrl)]
        tx_s3.outputs = [(96_000, dest_s2)]
        wrapped_s3 = _bind_lock_to_wrapper(lk_s2_b, s_s2, sc.separators_after)
        sol_s3, trials_s3, grind_s3 = _solve_lock_python(wrapped_s3, tx_s3, 100_000, max_trials=50_000)
        if sol_s3 is None:
            raise RuntimeError("S3 failed to solve disjoint PQ CSV recovery pool")
        pqsb_wit_s3 = wrapped_s3.witness(tx_s3, 100_000, sol_s3)[:-1]
        tx_s3.inputs[0].witness = [*pqsb_wit_s3, b"", s_s2]  # OP_ELSE (empty branch selector)
        raw_s3 = tx_s3.serialize()
        ok_s3_early, _, err_s3_early = signet.mine_block(
            "coop_miner_a", raw_txs_hex=[raw_s3.hex()], extra_fees_sats=4_000, wait_sync=False
        )
        if ok_s3_early:
            raise RuntimeError("S3 premature PQ CSV recovery unexpectedly mined before maturity!")
        for _ in range(csv_ctrl):
            ok_pad, _, err_pad = signet.mine_block("coop_miner_a", wait_sync=True)
            if not ok_pad:
                raise RuntimeError(f"S3 CSV maturity pad block failed: {err_pad}")
        pub_rel_s3 = signet.public_node.relay(raw_s3.hex())
        ok_s3_mature, blk_s3, err_s3_mature = signet.mine_block(
            "coop_miner_a", raw_txs_hex=[raw_s3.hex()], extra_fees_sats=4_000, wait_sync=True
        )
        if not ok_s3_mature or pub_rel_s3["allowed"]:
            raise RuntimeError(f"S3 mature PQ CSV failed: pub_rel={pub_rel_s3}, ok={ok_s3_mature}, err={err_s3_mature}")
        controls.append(
            {
                "control_id": "signet_s3_m1_opt_disjoint_n90_pq_csv_recovery",
                "csv_blocks": csv_ctrl,
                "early_consensus_rejected": not ok_s3_early,
                "early_reject_reason": err_s3_early,
                "public_default_mempool_rejected": not pub_rel_s3["allowed"],
                "public_default_mempool_reject_reason": pub_rel_s3.get("reject-reason"),
                "mature_mined_by": "coop_miner_a",
                "public_default_node_accepted_signet_block": ok_s3_mature,
                "pqsb_t59_grind_trials": trials_s3,
                "pqsb_t59_grind_s": grind_s3,
                "block_hash": blk_s3,
            }
        )

        # S4: Construction M2 (n=78 3-branch: BitVM3 SHA256 Disprove Slash | Inline 2-of-3 + PQSB | PQ CSV, 3,785 B / 201 ops)
        lk_s4_a = make_reduced_lock(78)
        lk_s4_b = make_reduced_lock(78)
        reject_preimage = hashlib.sha256(b"tl-espresso-bitvm3-garbled-reject-label-v1").digest()
        reject_hash = hashlib.sha256(reject_preimage).digest()
        s_m2 = build_m2_three_branch_script(sc, lk_s4_a, lk_s4_b, g_pubs, challenger_pub, reject_hash, csv_ctrl)
        txid_s4, vout_s4, _, _ = signet.fund_p2wsh(s_m2, 100_000, miner_id="coop_miner_b")
        _, dest_s4 = signet.public_node.new_spk("s4-challenger-slash")
        tx_s4 = Tx()
        tx_s4.inputs = [Input(txid_s4, vout_s4, sequence=0xFFFFFFFD)]
        tx_s4.outputs = [(96_000, dest_s4)]
        csig4 = _sign_ecdsa(ecc, tx_s4, 0, s_m2, 100_000, challenger_sec)
        tx_s4.inputs[0].witness = [csig4, reject_preimage, b"\x01", s_m2]
        raw_s4 = tx_s4.serialize()
        pub_rel_s4 = signet.public_node.relay(raw_s4.hex())
        ok_s4, blk_s4, err_s4 = signet.mine_block(
            "coop_miner_b", raw_txs_hex=[raw_s4.hex()], extra_fees_sats=4_000, wait_sync=True
        )
        if not ok_s4 or pub_rel_s4["allowed"]:
            raise RuntimeError(f"S4 M2 BitVM3 disprove failed: pub_rel={pub_rel_s4}, ok={ok_s4}, err={err_s4}")
        controls.append(
            {
                "control_id": "signet_s4_m2_3branch_n78_bitvm3_sha256_disprove_slash_3784b_201ops",
                "script_bytes": len(s_m2),
                "counted_ops": count_bitcoin_script_ops(s_m2),
                "public_default_mempool_rejected": not pub_rel_s4["allowed"],
                "public_default_mempool_reject_reason": pub_rel_s4.get("reject-reason"),
                "mined_by": "coop_miner_b",
                "public_default_node_accepted_signet_block": ok_s4,
                "block_hash": blk_s4,
            }
        )

        # S5: Exact Phase 1 Control 3 (`reserve_224_n74` + 2-of-3 = 3,679 B / 200 ops) + 256B witness item + 9,800 B script
        lk_s5_a = make_reduced_lock(74)
        lk_s5_b = make_reduced_lock(74)
        sk5_a, pk5_a = _make_lamport_branch_pair("signet-s5-a")
        _, pk5_b = _make_lamport_branch_pair("signet-s5-b")
        s_m1_exact = (
            _build_dual_pool_reserve_script(sc, lk_s5_a, lk_s5_b, pk5_a, pk5_b)
            + bytes([OP_VERIFY, 0x52])
            + b"".join(sc.push(p) for p in g_pubs)
            + bytes([0x53, OP_CHECKMULTISIG])
        )
        txid_s5, vout_s5, _, _ = signet.fund_p2wsh(s_m1_exact, 100_000, miner_id="p2pool_v2_miner")
        _, dest_s5 = signet.public_node.new_spk("s5-dest")
        tx_s5 = Tx()
        tx_s5.inputs = [Input(txid_s5, vout_s5, sequence=0x80000000)]
        tx_s5.outputs = [(96_000, dest_s5)]
        wrapped_s5 = _bind_lock_to_wrapper(lk_s5_a, s_m1_exact, sc.separators_after)
        sol_s5, _, _ = _solve_lock_python(wrapped_s5, tx_s5, 100_000, max_trials=50_000)
        if sol_s5 is None:
            raise RuntimeError("S5 failed to solve reserve_224_n74 + 2-of-3")
        tail_s5 = s_m1_exact[wrapped_s5.codes[-1] :]
        gs5_0 = _sign_ecdsa(ecc, tx_s5, 0, tail_s5, 100_000, g_secs[0])
        gs5_1 = _sign_ecdsa(ecc, tx_s5, 0, tail_s5, 100_000, g_secs[1])
        pqsb_wit_s5 = wrapped_s5.witness(tx_s5, 100_000, sol_s5)[:-1]
        tx_s5.inputs[0].witness = [b"", gs5_0, gs5_1, *pqsb_wit_s5, sk5_a["y0"], sk5_a["x0"], b"\x01", s_m1_exact]
        sub_s5 = router.submit_and_mine(tx_s5.serialize().hex(), fee_sats=4_000)

        # S5b: Non-standard 256-byte witness stack item (>80 B standard, <=520 B consensus) + ~9,800 B script (<=10,000 B)
        item_256 = hashlib.sha512(b"signet-256b-item").digest() * 4  # 256 bytes
        item_256_hash = hashlib.sha256(item_256).digest()
        # Pad witnessScript with push-only data + OP_DROP blocks to ~9,800 B while keeping ops <= 30 (well under 201!)
        pad_chunk = sc.push(b"\x42" * 500) + bytes([OP_DROP])  # 504 B, 1 op
        s_9800 = pad_chunk * 19 + bytes([OP_SHA256]) + sc.push(item_256_hash) + bytes([OP_EQUALVERIFY, 0x51])
        txid_s5b, vout_s5b, _, _ = signet.fund_p2wsh(s_9800, 50_000, miner_id="coop_miner_a")
        _, dest_s5b = signet.public_node.new_spk("s5b-dest")
        tx_s5b = Tx()
        tx_s5b.inputs = [Input(txid_s5b, vout_s5b, sequence=0xFFFFFFFD)]
        tx_s5b.outputs = [(46_000, dest_s5b)]
        tx_s5b.inputs[0].witness = [item_256, s_9800]
        sub_s5b = router.submit_and_mine(tx_s5b.serialize().hex(), fee_sats=4_000)

        controls.append(
            {
                "control_id": "signet_s5_phase1_control3_3679b_and_consensus_256b_item_9614b_script",
                "m1_3679b": {
                    "script_bytes": len(s_m1_exact),
                    "counted_ops": count_bitcoin_script_ops(s_m1_exact),
                    "public_default_mempool_rejected": not sub_s5["public_default_mempool_allowed"],
                    "public_default_mempool_reject_reason": sub_s5["public_default_mempool_reject_reason"],
                    "mined_by": sub_s5["mined_by"],
                    "block_hash": sub_s5["block_hash"],
                },
                "consensus_large_script_and_256b_item": {
                    "script_bytes": len(s_9800),
                    "counted_ops": count_bitcoin_script_ops(s_9800),
                    "witness_item_bytes": len(item_256),
                    "public_default_mempool_rejected": not sub_s5b["public_default_mempool_allowed"],
                    "public_default_mempool_reject_reason": sub_s5b["public_default_mempool_reject_reason"],
                    "mined_by": sub_s5b["mined_by"],
                    "block_hash": sub_s5b["block_hash"],
                },
            }
        )

        # ==================================================================
        # PART B: LIVE 3-PARTICIPANT, 2-EPOCH TRADELAYER SIGNET LIFECYCLE
        # ==================================================================
        httpd, rpc_url = start_rpc_server()

        # Provision 3 disjoint M1-Opt (n=90, 4,223 B / 201 ops) one-time inline-custody domains (Epoch 1, 2, 3)
        csv_vault = 6
        domains: dict[int, dict[str, Any]] = {}
        for ep_num in (1, 2, 3):
            lk_n = make_reduced_lock(90)
            lk_r = make_reduced_lock(90)
            ws = build_m1_opt_inline_script(sc, lk_n, lk_r, g_pubs, csv_vault)
            ws_sha = hashlib.sha256(ws).hexdigest()
            spk_bytes = b"\x00\x20" + bytes.fromhex(ws_sha)
            pool_digest = hashlib.sha256(f"TL_SIGNET_M1_OPT_POOL_V1|epoch-{ep_num}|{ws_sha}".encode("utf-8")).hexdigest()
            domains[ep_num] = {
                "domain_id": f"tl_signet_m1_epoch_{ep_num}",
                "lock_normal": lk_n,
                "lock_recovery": lk_r,
                "witness_script": ws,
                "witness_script_sha256": ws_sha,
                "spk_bytes": spk_bytes,
                "spk_hex": spk_bytes.hex(),
                "pool_digest": pool_digest,
                "ops": count_bitcoin_script_ops(ws),
            }

        # Verify public Signet (`bitcoin-signet`) STILL blocks co-auth on the same TradeLayer RPC server!
        vault_id = "tl_signet_m1_vault_01"
        for net_name in ("bitcoin-signet-custom", "bitcoin-signet"):
            rpc(
                rpc_url,
                op_token,
                "tl_createespressovault",
                {
                    "network": net_name,
                    "vault_id": vault_id,
                    "policy_profile": "utxoref-espresso-inline-m1-v1",
                    "pqsb_layout": f"m1_opt_dual_pool_n90_inline_2of3_pq_csv_{len(domains[1]['witness_script'])}b_{domains[1]['ops']}ops",
                    "max_fee_sats": 10_000,
                    "min_confirmations": 1,
                    "dispute_window_blocks": csv_vault,
                    "max_reserve_age_blocks": 20,
                    "witness_script_bytes": len(domains[1]["witness_script"]),
                    "counted_ops": domains[1]["ops"],
                    "witness_stack_items": 48,
                    "initial_script_pubkey_hex": domains[1]["spk_hex"],
                    "initial_commitment_pool_digest": domains[1]["pool_digest"],
                },
            )
        vault_meta = rpc(rpc_url, read_token, "tl_getespressovault", {"network": "bitcoin-signet-custom", "vault_id": vault_id})
        policy_digest = vault_meta["policy_digest"]
        for ep_num in (1, 2, 3):
            ledger.register_domain(domains[ep_num]["domain_id"], domains[ep_num]["witness_script_sha256"], policy_digest)

        # Fund 3 real BIP-325 Signet participant deposits = 1,200,000 sats:
        # - Alice (500,000 sats) -> Epoch 1 M1-Opt inline PQSB+guardian P2WSH UTXO
        # - Bob (400,000 sats)   -> 2-of-3 guardian intake P2WSH UTXO
        # - Carol (300,000 sats) -> 2-of-3 guardian intake P2WSH UTXO
        dep_specs = [
            ("dep_sig_alice", "alice", 500_000, domains[1]["witness_script"], domains[1]["pool_digest"]),
            ("dep_sig_bob", "bob", 400_000, guardian_intake_script, hashlib.sha256(b"intake:bob:signet").hexdigest()),
            ("dep_sig_carol", "carol", 300_000, guardian_intake_script, hashlib.sha256(b"intake:carol:signet").hexdigest()),
        ]
        funded_deposits: list[dict[str, Any]] = []
        merkle_audits: list[dict[str, Any]] = []
        for dep_id, acct, amt, script_bytes, p_dig in dep_specs:
            txid, vout, spk_b, blk = signet.fund_p2wsh(script_bytes, amt, miner_id="p2pool_v2_miner")
            mproof = signet.extract_deposit_merkle_proof(blk, txid)
            rpc(
                rpc_url,
                op_token,
                "tl_espresso_observe_deposit",
                {
                    "network": "bitcoin-signet-custom",
                    "vault_id": vault_id,
                    "deposit_id": dep_id,
                    "account_id": acct,
                    "txid": txid,
                    "vout": vout,
                    "amount_sats": amt,
                    "block_height": mproof["block_height"],
                    "block_hash": blk,
                    "script_pubkey_hex": spk_b.hex(),
                    "commitment_pool_digest": p_dig,
                    "current_height": mproof["block_height"],
                },
            )
            # Cryptographically verify 80-byte Signet block header + SHA-256d Merkle branch inside TradeLayer-Rust!
            m_audit = rpc(
                rpc_url,
                op_token,
                "tl_espresso_verify_deposit_merkle",
                {
                    "network": "bitcoin-signet-custom",
                    "vault_id": vault_id,
                    "deposit_id": dep_id,
                    "block_header_hex": mproof["block_header_hex"],
                    "tx_index": mproof["tx_index"],
                    "merkle_branch": mproof["merkle_branch"],
                    "expected_prev_block_hash": mproof["prev_block_hash"],
                },
            )
            if not (m_audit["header_verified"] and m_audit["merkle_inclusion_verified"]):
                raise RuntimeError(f"Deposit Merkle audit failed for {dep_id}: {m_audit}")
            merkle_audits.append(m_audit)
            funded_deposits.append({"deposit_id": dep_id, "account_id": acct, "txid": txid, "vout": vout, "amount_sats": amt, "spk_hex": spk_b.hex(), "block_hash": blk, "block_height": mproof["block_height"]})

        # Collateral reservation/release + TradeLayer transfers (replayed through real tradelayer_core::ledger::Ledger!)
        rpc(rpc_url, op_token, "tl_espresso_reserve_collateral", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "account_id": "alice", "amount_sats": 150_000})
        rpc(rpc_url, op_token, "tl_espresso_release_collateral", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "account_id": "alice", "amount_sats": 50_000})
        rpc(rpc_url, op_token, "tl_espresso_transfer_balance", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "from_account": "bob", "to_account": "carol", "amount_sats": 75_000})
        rpc(rpc_url, op_token, "tl_espresso_transfer_balance", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "from_account": "alice", "to_account": "bob", "amount_sats": 25_000})

        pre_e1_econ = rpc(rpc_url, read_token, "tl_espresso_verify_ledger_economics", {"network": "bitcoin-signet-custom", "vault_id": vault_id})
        if not (pre_e1_econ["ledger_conservation_ok"] and pre_e1_econ["account_bisimulation_ok"] and pre_e1_econ["all_credited_deposits_merkle_verified"]):
            raise RuntimeError(f"Pre-Epoch 1 TradeLayer Ledger replay audit failed: {pre_e1_econ}")

        alice_dest_addr, alice_dest_spk = signet.public_node.new_spk("alice-wd")
        bob_dest_addr, bob_dest_spk = signet.public_node.new_spk("bob-wd")
        carol_dest_addr, carol_dest_spk = signet.public_node.new_spk("carol-wd")

        # ---------------------
        # EPOCH 1 (Signet M1-Opt 4,223 B / 201 ops -> P2Pool v2)
        # ---------------------
        cur_h = int(signet.public_node.call("getblockcount"))
        e1_payouts = [
            {"request_id": "wd_sig_e1_alice", "account_id": "alice", "destination_address": alice_dest_addr, "destination_script_pubkey_hex": alice_dest_spk.hex(), "amount_sats": 120_000},
            {"request_id": "wd_sig_e1_carol", "account_id": "carol", "destination_address": carol_dest_addr, "destination_script_pubkey_hex": carol_dest_spk.hex(), "amount_sats": 180_000},
        ]
        e1_prep = rpc(
            rpc_url,
            op_token,
            "tl_prepareespressowithdrawal",
            {
                "network": "bitcoin-signet-custom",
                "vault_id": vault_id,
                "epoch_id": 1,
                "current_height": cur_h,
                "funding_outpoints": [{"txid": d["txid"], "vout": d["vout"]} for d in funded_deposits],
                "payouts": e1_payouts,
                "fee_sats": 2_500,
                "fee_payer_account": "alice",
                "residual_script_pubkey_hex": domains[2]["spk_hex"],
                "residual_commitment_pool_digest": domains[2]["pool_digest"],
                "residual_domain_id": domains[2]["domain_id"],
                "checkpoint": {
                    "checkpoint_hash": hashlib.sha256(f"tl-signet-cp-1|{pre_e1_econ['tradelayer_ledger_snapshot_sha256']}".encode()).hexdigest(),
                    "finalized_height": cur_h,
                    "state_root_hex": pre_e1_econ["tradelayer_ledger_snapshot_sha256"],
                    "ledger_snapshot_hash": pre_e1_econ["tradelayer_ledger_snapshot_sha256"],
                    "signer_key_id": "tl_signet_cp_signer_01",
                },
            },
        )
        e1_stmt = e1_prep["statement"]
        if not (e1_stmt["claims"]["ledger_replay_economic_validity_verified"] and e1_stmt["claims"]["deposit_merkle_inclusion_verified"]):
            raise RuntimeError(f"Epoch 1 missing ledger replay or deposit Merkle claims: {e1_stmt['claims']}")

        # Build & sign Epoch 1 Signet tx (Input 0 = M1-Opt 4,223 B inline PQSB+guardian; Input 1 & 2 = 2-of-3 guardian intakes)
        tx_e1 = Tx()
        tx_e1.inputs = [
            Input(funded_deposits[0]["txid"], funded_deposits[0]["vout"], sequence=0x80000000),
            Input(funded_deposits[1]["txid"], funded_deposits[1]["vout"], sequence=0xFFFFFFFD),
            Input(funded_deposits[2]["txid"], funded_deposits[2]["vout"], sequence=0xFFFFFFFD),
        ]
        tx_e1.outputs = [
            (120_000, alice_dest_spk),
            (180_000, carol_dest_spk),
            (897_500, domains[2]["spk_bytes"]),
        ]
        wrapped_e1 = _bind_lock_to_wrapper(domains[1]["lock_normal"], domains[1]["witness_script"], sc.separators_after)
        sol_e1, trials_e1, grind_e1 = _solve_lock_python(wrapped_e1, tx_e1, 500_000, max_trials=50_000)
        if sol_e1 is None:
            raise RuntimeError("Epoch 1 failed to solve M1-Opt PQSB witness")
        # Guardians sign Input 0 (inline M1-Opt) and Inputs 1 & 2 AFTER PQSB nonce grinding finishes
        g_e1_0a = _sign_ecdsa(ecc, tx_e1, 0, domains[1]["witness_script"], 500_000, g_secs[0])
        g_e1_0b = _sign_ecdsa(ecc, tx_e1, 0, domains[1]["witness_script"], 500_000, g_secs[1])
        pqsb_wit_e1 = wrapped_e1.witness(tx_e1, 500_000, sol_e1)[:-1]
        tx_e1.inputs[0].witness = [*pqsb_wit_e1, b"", g_e1_0a, g_e1_0b, b"\x01", domains[1]["witness_script"]]
        for in_idx, in_amt in ((1, 400_000), (2, 300_000)):
            ga = _sign_ecdsa(ecc, tx_e1, in_idx, guardian_intake_script, in_amt, g_secs[0])
            gb = _sign_ecdsa(ecc, tx_e1, in_idx, guardian_intake_script, in_amt, g_secs[1])
            tx_e1.inputs[in_idx].witness = [b"", ga, gb, guardian_intake_script]
        raw_e1 = tx_e1.serialize()
        txid_e1 = dsha256(strip_segwit_witness(raw_e1))[::-1].hex()
        tx_sha_e1 = hashlib.sha256(raw_e1).hexdigest()

        # Cross-verify Epoch 1 with:
        # (1) REAL compiled native `pqgc05.exe` Flock PQ prover/verifier!
        flock_e1 = run_native_flock_pqgc05_for_epoch(
            espressovm_root=espressovm_root,
            pqgc05_bin=pqgc05_bin,
            work_dir=work_dir,
            epoch_label="epoch1",
            funded_outpoint=(funded_deposits[0]["txid"], funded_deposits[0]["vout"]),
            funded_amount_sats=1_200_000,
            funded_spk_hex=domains[1]["spk_hex"],
            payout_plus_residual_sats=1_197_500,
            max_fee_sats=10_000,
            dispute_window_blocks=csv_vault,
            outputs_hash_hex=e1_stmt["outputs_hash"],
            committed_script_sha256=domains[1]["witness_script_sha256"],
            tx_bytes_sha256=tx_sha_e1,
        )
        flock_receipts.append({k: v for k, v in flock_e1.items() if k != "record_path"})

        # (2) UTXORef V2 canonical outputVectorHashV2 & inline-M1 manifest cross-check
        utxoref_e1 = _utxoref_verify_statement_via_node(
            utxoref_repo,
            {
                "outputs": [
                    {"valueSats": 120_000, "scriptPubKeyHex": alice_dest_spk.hex()},
                    {"valueSats": 180_000, "scriptPubKeyHex": carol_dest_spk.hex()},
                    {"valueSats": 897_500, "scriptPubKeyHex": domains[2]["spk_hex"]},
                ],
                "expectedOutputsHash": e1_stmt["outputs_hash"],
                "manifestInput": {
                    "network": "bitcoin-signet-custom",
                    "profileId": "utxoref-espresso-inline-m1-v1",
                    "fundingOutpoint": {"txid": funded_deposits[0]["txid"], "vout": funded_deposits[0]["vout"]},
                    "amountSats": funded_deposits[0]["amount_sats"],
                    "observedAtHeight": cur_h,
                    "witnessScriptHex": domains[1]["witness_script"].hex(),
                    "witnessScriptBytes": len(domains[1]["witness_script"]),
                    "countedOps": domains[1]["ops"],
                    "witnessStackItems": 48,
                    "commitmentPoolDigest": domains[1]["pool_digest"],
                    "policyDigest": policy_digest,
                    "pqsbLayout": f"m1_opt_dual_pool_n90_inline_2of3_pq_csv_{len(domains[1]['witness_script'])}b_{domains[1]['ops']}ops",
                    "reserveEpochId": "1",
                    "disclosureState": "unreserved",
                },
                "manifestExpected": {
                    "network": "bitcoin-signet-custom",
                    "profileId": "utxoref-espresso-inline-m1-v1",
                    "policyDigest": policy_digest,
                },
            },
        )
        if not utxoref_e1["ok"]:
            raise RuntimeError(f"UTXORef Epoch 1 cross-check failed: {utxoref_e1}")

        # (3) Protocol-neutral `zk-rusto-no-bitcoino` sidecar verification (consensus-valid non-standard!)
        sidecar_e1 = _sidecar_verify_p2wsh_settlement(
            sidecar_bin,
            raw_e1.hex(),
            funding_specs=[(d["txid"], d["vout"], d["amount_sats"], d["spk_hex"]) for d in funded_deposits],
            output_specs=[
                (120_000, alice_dest_spk.hex()),
                (180_000, carol_dest_spk.hex()),
                (897_500, domains[2]["spk_hex"]),
            ],
            max_fee_sats=10_000,
            expected_outputs_hash=e1_stmt["outputs_hash"],
        )
        if sidecar_e1["all_witnesses_standard_p2wsh"] or not sidecar_e1["all_witnesses_consensus_p2wsh"]:
            raise RuntimeError(f"Sidecar Epoch 1 standard/consensus flags unexpected: {sidecar_e1}")

        # Record native Flock proof verdict -> policy approve -> sticky pre-disclosure reserve -> mine via P2Pool v2!
        rpc(
            rpc_url,
            op_token,
            "tl_espresso_record_proof_verdict",
            {
                "network": "bitcoin-signet-custom",
                "vault_id": vault_id,
                "epoch_id": 1,
                "expected_statement_digest": e1_stmt["statement_digest"],
                "proof_backend_id": flock_e1["backend_id"],
                "proof_verdict_digest": flock_e1["verdict_digest"],
                "accepted": True,
            },
        )
        rpc(rpc_url, op_token, "tl_espresso_approve_policy", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 1, "current_height": cur_h})
        ledger.reserve(domains[1]["domain_id"], tx_sha_e1)
        rpc(
            rpc_url,
            op_token,
            "tl_requestespressocosign",
            {
                "network": "bitcoin-signet-custom",
                "vault_id": vault_id,
                "epoch_id": 1,
                "coauth_request_id": "coauth_sig_e1",
                "proposal_digest": e1_stmt["proposal_digest"],
                "external_provider_id": "espressovm_p2pool_v2_m1",
                "tx_fingerprint": tx_sha_e1,
            },
        )
        sub_e1 = router.submit_and_mine(raw_e1.hex(), fee_sats=2_500)
        e1_height = int(signet.public_node.call("getblockcount"))
        ledger.confirm_exact_bytes(domains[1]["domain_id"], raw_e1, tx_sha_e1)
        rpc(rpc_url, op_token, "tl_espresso_record_confirmation", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 1, "txid": txid_e1, "block_hash": sub_e1["block_hash"], "block_height": e1_height})
        rec_e1 = rpc(rpc_url, op_token, "tl_espresso_reconcile_epoch", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 1, "current_height": e1_height})
        if not (rec_e1["exact_conservation"] and rec_e1["remaining_reserve_sats"] == 897_500):
            raise RuntimeError(f"Epoch 1 reconciliation mismatch: {rec_e1}")

        # Verify public Signet (`bitcoin-signet`) STILL fails closed with SIGNET_BROADCAST_BLOCKED!
        rpc(
            rpc_url,
            op_token,
            "tl_espresso_observe_deposit",
            {
                "network": "bitcoin-signet",
                "vault_id": vault_id,
                "deposit_id": "pub_sig_dep_1",
                "account_id": "alice",
                "txid": "11" * 32,
                "vout": 0,
                "amount_sats": 200_000,
                "block_height": 10,
                "block_hash": "22" * 32,
                "script_pubkey_hex": domains[1]["spk_hex"],
                "commitment_pool_digest": domains[1]["pool_digest"],
                "current_height": 10,
            },
        )
        pub_ep = rpc(
            rpc_url,
            op_token,
            "tl_prepareespressowithdrawal",
            {
                "network": "bitcoin-signet",
                "vault_id": vault_id,
                "epoch_id": 1,
                "current_height": 11,
                "funding_outpoints": [{"txid": "11" * 32, "vout": 0}],
                "payouts": [{"request_id": "pub_wd_1", "account_id": "alice", "destination_address": alice_dest_addr, "destination_script_pubkey_hex": alice_dest_spk.hex(), "amount_sats": 50_000}],
                "fee_sats": 2_000,
                "fee_payer_account": "alice",
                "residual_script_pubkey_hex": domains[2]["spk_hex"],
                "residual_commitment_pool_digest": domains[2]["pool_digest"],
                "residual_domain_id": domains[2]["domain_id"],
                "checkpoint": {
                    "checkpoint_hash": "33" * 32,
                    "finalized_height": 11,
                    "state_root_hex": "44" * 32,
                    "ledger_snapshot_hash": "55" * 32,
                    "signer_key_id": "tl_cp",
                },
            },
        )
        rpc(rpc_url, op_token, "tl_espresso_record_proof_verdict", {"network": "bitcoin-signet", "vault_id": vault_id, "epoch_id": 1, "expected_statement_digest": pub_ep["statement"]["statement_digest"], "proof_backend_id": flock_e1["backend_id"], "proof_verdict_digest": flock_e1["verdict_digest"], "accepted": True})
        rpc(rpc_url, op_token, "tl_espresso_approve_policy", {"network": "bitcoin-signet", "vault_id": vault_id, "epoch_id": 1, "current_height": 11})
        req_counter += 1
        _, pub_sig_block_resp = _rpc_post(
            rpc_url,
            op_token,
            "tl_requestespressocosign",
            {
                "network": "bitcoin-signet",
                "vault_id": vault_id,
                "epoch_id": 1,
                "coauth_request_id": "pub_sig_blocked",
                "proposal_digest": pub_ep["statement"]["proposal_digest"],
                "external_provider_id": "espressovm_p2pool_v2_m1",
                "tx_fingerprint": None,
            },
            req_counter,
        )
        if pub_sig_block_resp.get("error", {}).get("data", {}).get("error_code") != "SIGNET_BROADCAST_BLOCKED":
            raise RuntimeError(f"Public Signet was NOT blocked fail-closed: {pub_sig_block_resp}")

        # ---------------------
        # TRUE PROCESS RESTART RECOVERY (WAL + SQLite)
        # ---------------------
        httpd.shutdown()
        httpd.server_close()
        ledger.close()
        ledger = DurableSQLiteLedger(sqlite_path)
        httpd, rpc_url = start_rpc_server()
        restart_res = rpc(rpc_url, op_token, "tl_espresso_record_restart", {"network": "bitcoin-signet-custom", "vault_id": vault_id})
        if not (restart_res["exact_conservation"] and restart_res["restart_count"] == 1):
            raise RuntimeError(f"Restart recovery failed: {restart_res}")

        # ---------------------
        # EPOCH 2 + FORCED SIGNET REORG + CROSS-MINER FAILOVER (`coop_miner_a` -> reorg by `coop_miner_b` -> failover to `p2pool_v2_miner`)
        # ---------------------
        rpc(rpc_url, op_token, "tl_espresso_release_collateral", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "account_id": "alice", "amount_sats": 100_000})
        rpc(rpc_url, op_token, "tl_espresso_transfer_balance", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "from_account": "carol", "to_account": "alice", "amount_sats": 40_000})
        pre_e2_econ = rpc(rpc_url, read_token, "tl_espresso_verify_ledger_economics", {"network": "bitcoin-signet-custom", "vault_id": vault_id})

        cur_h2 = int(signet.public_node.call("getblockcount"))
        e2_payouts = [
            {"request_id": "wd_sig_e2_alice", "account_id": "alice", "destination_address": alice_dest_addr, "destination_script_pubkey_hex": alice_dest_spk.hex(), "amount_sats": 200_000},
            {"request_id": "wd_sig_e2_bob", "account_id": "bob", "destination_address": bob_dest_addr, "destination_script_pubkey_hex": bob_dest_spk.hex(), "amount_sats": 250_000},
        ]
        e2_prep = rpc(
            rpc_url,
            op_token,
            "tl_prepareespressowithdrawal",
            {
                "network": "bitcoin-signet-custom",
                "vault_id": vault_id,
                "epoch_id": 2,
                "current_height": cur_h2,
                "funding_outpoints": [{"txid": txid_e1, "vout": 2}],
                "payouts": e2_payouts,
                "fee_sats": 2_500,
                "fee_payer_account": "bob",
                "residual_script_pubkey_hex": domains[3]["spk_hex"],
                "residual_commitment_pool_digest": domains[3]["pool_digest"],
                "residual_domain_id": domains[3]["domain_id"],
                "checkpoint": {
                    "checkpoint_hash": hashlib.sha256(f"tl-signet-cp-2|{pre_e2_econ['tradelayer_ledger_snapshot_sha256']}".encode()).hexdigest(),
                    "finalized_height": cur_h2,
                    "state_root_hex": pre_e2_econ["tradelayer_ledger_snapshot_sha256"],
                    "ledger_snapshot_hash": pre_e2_econ["tradelayer_ledger_snapshot_sha256"],
                    "signer_key_id": "tl_signet_cp_signer_01",
                },
            },
        )
        e2_stmt = e2_prep["statement"]

        tx_e2 = Tx()
        tx_e2.inputs = [Input(txid_e1, 2, sequence=0x80000000)]
        tx_e2.outputs = [
            (200_000, alice_dest_spk),
            (250_000, bob_dest_spk),
            (445_000, domains[3]["spk_bytes"]),
        ]
        wrapped_e2 = _bind_lock_to_wrapper(domains[2]["lock_normal"], domains[2]["witness_script"], sc.separators_after)
        sol_e2, trials_e2, grind_e2 = _solve_lock_python(wrapped_e2, tx_e2, 897_500, max_trials=50_000)
        if sol_e2 is None:
            raise RuntimeError("Epoch 2 failed to solve M1-Opt PQSB witness")
        g_e2_a = _sign_ecdsa(ecc, tx_e2, 0, domains[2]["witness_script"], 897_500, g_secs[0])
        g_e2_b = _sign_ecdsa(ecc, tx_e2, 0, domains[2]["witness_script"], 897_500, g_secs[2])  # guardians 0 & 2!
        pqsb_wit_e2 = wrapped_e2.witness(tx_e2, 897_500, sol_e2)[:-1]
        tx_e2.inputs[0].witness = [*pqsb_wit_e2, b"", g_e2_a, g_e2_b, b"\x01", domains[2]["witness_script"]]
        raw_e2 = tx_e2.serialize()
        txid_e2 = dsha256(strip_segwit_witness(raw_e2))[::-1].hex()
        tx_sha_e2 = hashlib.sha256(raw_e2).hexdigest()

        # REAL native `pqgc05.exe` Flock PQ proof for Epoch 2 + cross-epoch substitution check!
        flock_e2 = run_native_flock_pqgc05_for_epoch(
            espressovm_root=espressovm_root,
            pqgc05_bin=pqgc05_bin,
            work_dir=work_dir,
            epoch_label="epoch2",
            funded_outpoint=(txid_e1, 2),
            funded_amount_sats=897_500,
            funded_spk_hex=domains[2]["spk_hex"],
            payout_plus_residual_sats=895_000,
            max_fee_sats=10_000,
            dispute_window_blocks=csv_vault,
            outputs_hash_hex=e2_stmt["outputs_hash"],
            committed_script_sha256=domains[2]["witness_script_sha256"],
            tx_bytes_sha256=tx_sha_e2,
        )
        env_pq = dict(os.environ, RUST_MIN_STACK="33554432", RAYON_NUM_THREADS="4")
        cross_sub_out = subprocess.check_output(
            [str(pqgc05_bin), "--pair", str(flock_e1["record_path"]), str(flock_e2["record_path"])],
            env=env_pq,
            text=True,
            timeout=120,
        ).strip()
        if cross_sub_out != "rejected":
            raise RuntimeError(f"Cross-epoch Flock proof substitution unexpectedly accepted: {cross_sub_out}")
        flock_receipts.append({k: v for k, v in flock_e2.items() if k != "record_path"})

        sidecar_e2 = _sidecar_verify_p2wsh_settlement(
            sidecar_bin,
            raw_e2.hex(),
            funding_specs=[(txid_e1, 2, 897_500, domains[2]["spk_hex"])],
            output_specs=[
                (200_000, alice_dest_spk.hex()),
                (250_000, bob_dest_spk.hex()),
                (445_000, domains[3]["spk_hex"]),
            ],
            max_fee_sats=10_000,
            expected_outputs_hash=e2_stmt["outputs_hash"],
        )

        rpc(rpc_url, op_token, "tl_espresso_record_proof_verdict", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 2, "expected_statement_digest": e2_stmt["statement_digest"], "proof_backend_id": flock_e2["backend_id"], "proof_verdict_digest": flock_e2["verdict_digest"], "accepted": True})
        rpc(rpc_url, op_token, "tl_espresso_approve_policy", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 2, "current_height": cur_h2})
        ledger.reserve(domains[2]["domain_id"], tx_sha_e2)
        rpc(rpc_url, op_token, "tl_requestespressocosign", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 2, "coauth_request_id": "coauth_sig_e2", "proposal_digest": e2_stmt["proposal_digest"], "external_provider_id": "espressovm_p2pool_v2_m1", "tx_fingerprint": tx_sha_e2})

        # Step 1: Mine Epoch 2 first via `coop_miner_a` (simulating P2Pool v2 briefly offline -> failover to coop_miner_a!)
        router.mark_offline("p2pool_v2_miner")
        sub_e2_initial = router.submit_and_mine(raw_e2.hex(), fee_sats=2_500)
        e2_orig_blk = sub_e2_initial["block_hash"]
        e2_orig_height = int(signet.public_node.call("getblockcount"))
        ledger.confirm_exact_bytes(domains[2]["domain_id"], raw_e2, tx_sha_e2)
        rpc(rpc_url, op_token, "tl_espresso_record_confirmation", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 2, "txid": txid_e2, "block_hash": e2_orig_blk, "block_height": e2_orig_height})

        # Step 2: Forced BIP-325 Signet Chain Reorg!
        # Invalidate `e2_orig_blk` on all 4 nodes and let `coop_miner_b` mine 2 competing empty BIP-325 Signet blocks!
        for n in signet.nodes.values():
            n.call("invalidateblock", e2_orig_blk)
        for _ in range(2):
            ok_comp, _, err_comp = signet.mine_block("coop_miner_b", wait_sync=True)
            if not ok_comp:
                raise RuntimeError(f"Competing Signet reorg block failed: {err_comp}")
        ledger.handle_reorg(domains[2]["domain_id"])
        reorg_res = rpc(rpc_url, op_token, "tl_espresso_handle_reorg", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "invalidated_block_hash": e2_orig_blk})
        if reorg_res["affected_epochs"] != [2]:
            raise RuntimeError(f"Reorg did not mark epoch 2: {reorg_res}")

        # Verify sticky PQSB reservation blocks a conflicting RBF attempt on the SQLite disclosure ledger!
        conflicting_fp = hashlib.sha256(b"conflicting-rbf-after-signet-reorg").hexdigest()
        rbf_blocked = False
        try:
            ledger.reserve(domains[2]["domain_id"], conflicting_fp)
        except PermissionError:
            rbf_blocked = True
        if not rbf_blocked:
            raise RuntimeError("CRITICAL: conflicting RBF was not blocked by sticky PQSB reservation after reorg!")

        # Step 3: Cross-miner failover! Bring `p2pool_v2_miner` back online, mark `coop_miner_a` offline,
        # and re-mine the EXACT byte-identical signed Epoch 2 transaction onto the winning Signet chain!
        router.mark_online("p2pool_v2_miner")
        router.mark_offline("coop_miner_a")
        sub_e2_reorg = router.submit_and_mine(raw_e2.hex(), fee_sats=2_500)
        e2_final_blk = sub_e2_reorg["block_hash"]
        e2_final_height = int(signet.public_node.call("getblockcount"))
        ledger.confirm_exact_bytes(domains[2]["domain_id"], raw_e2, tx_sha_e2)
        rpc(rpc_url, op_token, "tl_espresso_record_confirmation", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 2, "txid": txid_e2, "block_hash": e2_final_blk, "block_height": e2_final_height})
        rec_final = rpc(rpc_url, op_token, "tl_espresso_reconcile_epoch", {"network": "bitcoin-signet-custom", "vault_id": vault_id, "epoch_id": 2, "current_height": e2_final_height})
        econ_final = rpc(rpc_url, read_token, "tl_espresso_verify_ledger_economics", {"network": "bitcoin-signet-custom", "vault_id": vault_id})

        # Verify live Signet UTXO on strict `-acceptnonstdtxn=0` `public_default_node` == 445,000 sats!
        live_utxo = signet.public_node.call("gettxout", txid_e2, 2, False)
        live_utxo_sats = int(round(live_utxo["value"] * 1e8)) if live_utxo else 0
        if live_utxo_sats != 445_000:
            raise RuntimeError(f"Live Signet residual UTXO mismatch: got {live_utxo_sats}, expected 445000")
        if not (
            rec_final["exact_conservation"]
            and rec_final["solvent"]
            and rec_final["remaining_reserve_sats"] == 445_000
            and econ_final["ledger_conservation_ok"]
            and econ_final["account_bisimulation_ok"]
            and econ_final["total_supply_sats"] == 445_000
            and econ_final["all_credited_deposits_merkle_verified"]
        ):
            raise RuntimeError(f"Final Signet reconciliation / Ledger replay mismatch: rec={rec_final} econ={econ_final}")

        public_node_info = signet.public_node.call("getblockchaininfo")
        public_net_info = signet.public_node.call("getnetworkinfo")

        flock_bundle = {
            "schema": "tl-espresso-native-flock-proof-receipt/v1",
            "flock_pinned_commit": PQGC05_PINNED_FLOCK_COMMIT,
            "pinned_circuit_digest": PQGC05_PINNED_CIRCUIT_DIGEST,
            "proof_bytes_bincode": PQGC05_EXPECTED_PROOF_BYTES,
            "commitment_bytes_bincode": PQGC05_EXPECTED_COMMITMENT_BYTES,
            "cross_epoch_substitution_verdict": cross_sub_out,
            "epochs": flock_receipts,
            "remaining_proof_boundaries": {
                "complete_garbled_flock_verifier": "BLOCKED_COMPILER_UNAVAILABLE",
                "w5_dynamic_directsparse_fallback": "STAGING_ONLY_80BIT_PARAMETER_SETTING_VERIFIER_HASH_PREPROCESSING",
                "pqsb_concrete_qrom_multi_spend_reduction": "OPEN_RESEARCH_OBLIGATION",
                "full_multi_block_chain_zk_economic_validity": "OPEN_LOCAL_LEDGER_REPLAY_AND_MERKLE_HEADERS_VERIFIED",
            },
            "qualification": {
                "production_qualified": False,
                "post_quantum_certified": False,
                "public_signet_broadcast_approved": False,
                "full_tradelayer_economic_validity_proved": False,
                "security_qualification": "UNVERIFIED",
            },
        }

        demo_receipt = {
            "schema": "tl-espresso-signet-miner-direct-demo/v1",
            "network": "bitcoin-signet-custom",
            "chain": public_node_info["chain"],
            "genesis_hash": signet.public_node.call("getblockhash", 0),
            "signet_challenge_type": "1-of-3 OP_CHECKMULTISIG (p2pool_v2_miner, coop_miner_a, coop_miner_b)",
            "signet_challenge_sha256": signet.challenge_sha256,
            "bitcoind_version": public_net_info["version"],
            "bitcoind_subversion": public_net_info["subversion"],
            "bitcoind_binary_sha256": signet.binary_sha256,
            "topology": {
                "nodes": ["public_default_node (-acceptnonstdtxn=0)", "p2pool_v2_miner (-acceptnonstdtxn=1)", "coop_miner_a (-acceptnonstdtxn=1)", "coop_miner_b (-acceptnonstdtxn=1)"],
                "loopback_only_p2p": True,
                "final_height": e2_final_height,
                "public_default_node_connections": public_net_info["connections"],
            },
            "public_signet_gate_preserved": {
                "network_namespace": "bitcoin-signet",
                "coauth_error_code": "SIGNET_BROADCAST_BLOCKED",
                "public_signet_broadcast_approved": False,
            },
            "miner_direct_frontier_summary": frontier,
            "live_signet_consensus_controls": controls,
            "tradelayer_signet_lifecycle": {
                "vault_id": vault_id,
                "policy_profile": "utxoref-espresso-inline-m1-v1",
                "policy_digest": policy_digest,
                "inline_pqsb_guardian_enforced_by_consensus": True,
                "participants": ["alice", "bob", "carol"],
                "deposits_total_sats": 1_200_000,
                "deposit_merkle_header_audits": merkle_audits,
                "epoch_1": {
                    "txid": txid_e1,
                    "tx_sha256": tx_sha_e1,
                    "block_hash": sub_e1["block_hash"],
                    "block_height": e1_height,
                    "mined_by": sub_e1["mined_by"],
                    "public_default_mempool_rejected": not sub_e1["public_default_mempool_allowed"],
                    "public_default_mempool_reject_reason": sub_e1["public_default_mempool_reject_reason"],
                    "public_default_node_accepted_block": sub_e1["public_default_block_accepted"],
                    "payouts_sats": 300_000,
                    "fee_sats": 2_500,
                    "residual_sats": 897_500,
                    "pqsb_t59_grind_trials": trials_e1,
                    "pqsb_t59_grind_s": grind_e1,
                    "outputs_hash": e1_stmt["outputs_hash"],
                    "utxoref_statement_verified": utxoref_e1["ok"],
                    "sidecar_all_witnesses_standard_p2wsh": sidecar_e1["all_witnesses_standard_p2wsh"],
                    "sidecar_all_witnesses_consensus_p2wsh": sidecar_e1["all_witnesses_consensus_p2wsh"],
                    "sidecar_outputs_hash_matches": sidecar_e1["outputs_hash_matches"],
                    "native_flock_verdict": flock_e1["honest_verdict"],
                    "native_flock_tampered_verdict": flock_e1["tampered_payout_verdict"],
                    "reconciled_remaining_reserve_sats": rec_e1["remaining_reserve_sats"],
                },
                "restart_recovery": restart_res,
                "epoch_2_with_reorg_and_miner_failover": {
                    "txid": txid_e2,
                    "tx_sha256": tx_sha_e2,
                    "initial_mined_by": sub_e2_initial["mined_by"],
                    "initial_block_hash": e2_orig_blk,
                    "initial_failover_trace": sub_e2_initial["failover_trace"],
                    "forced_signet_reorg_affected_epochs": reorg_res["affected_epochs"],
                    "sticky_pqsb_blocked_conflicting_rbf": rbf_blocked,
                    "reorg_failover_mined_by": sub_e2_reorg["mined_by"],
                    "reorg_failover_trace": sub_e2_reorg["failover_trace"],
                    "final_block_hash": e2_final_blk,
                    "final_block_height": e2_final_height,
                    "public_default_mempool_rejected": not sub_e2_reorg["public_default_mempool_allowed"],
                    "public_default_mempool_reject_reason": sub_e2_reorg["public_default_mempool_reject_reason"],
                    "public_default_node_accepted_block": sub_e2_reorg["public_default_block_accepted"],
                    "payouts_sats": 450_000,
                    "fee_sats": 2_500,
                    "residual_sats": 445_000,
                    "pqsb_t59_grind_trials": trials_e2,
                    "pqsb_t59_grind_s": grind_e2,
                    "outputs_hash": e2_stmt["outputs_hash"],
                    "sidecar_all_witnesses_standard_p2wsh": sidecar_e2["all_witnesses_standard_p2wsh"],
                    "sidecar_all_witnesses_consensus_p2wsh": sidecar_e2["all_witnesses_consensus_p2wsh"],
                    "sidecar_outputs_hash_matches": sidecar_e2["outputs_hash_matches"],
                    "native_flock_verdict": flock_e2["honest_verdict"],
                    "native_flock_tampered_verdict": flock_e2["tampered_payout_verdict"],
                    "cross_epoch_flock_substitution_verdict": cross_sub_out,
                    "live_signet_public_node_utxo_sats": live_utxo_sats,
                },
                "final_reconciliation": rec_final,
                "final_tradelayer_ledger_replay_audit": econ_final,
            },
            "blockers_status_after_phase_2": {
                "closed_by_phase_2": [
                    "Inline PQSB + guardian quorum custody inside ONE stock Bitcoin consensus-valid P2WSH UTXO (M1 3,679 B / 200 ops; M1-Opt n=90 4,223 B / 201 ops; M2 n=78 with inline BitVM3 disprove 3,784 B / 201 ops) eliminates unilateral PQSB spend without guardian approval.",
                    "Real compiled native Flock pqgc05 post-quantum proofs (163,207 B, pinned circuit digest 8201823c..., honest accepted, tampered & cross-epoch rejected at product GKR) replace the synthetic WHIR fixture.",
                    "Real TradeLayer-Rust tradelayer_core::ledger::Ledger replay bisimulation + live 80-byte Signet block header SHA-256d Merkle deposit inclusion proofs verify all 3 deposits and both withdrawal epochs.",
                    "Live 4-node custom BIP-325 Signet network with strict -acceptnonstdtxn=0 default observer + P2Pool v2 + 2 cooperating miners proves non-standard block acceptance, unilateral spend consensus rejection, PQ CSV recovery, inline BitVM3 disprove, restart recovery, and Signet reorg cross-miner failover.",
                ],
                "remaining_open_boundaries": [
                    "Stock Bitcoin has no arbitrary cross-tx output-introspection covenant (OP_CTV / OP_TXHASH); outputs are bound via BIP-143 SIGHASH_ALL of both PQSB and inline guardians.",
                    "Complete garbled Flock verifier remains BLOCKED_COMPILER_UNAVAILABLE; W5 DirectSparse fallback remains staging-only with verifier-side hash preprocessing.",
                    "Concrete QROM multi-spend reduction for reduced PQSB parameters remains an open cryptographic research obligation (UNVERIFIED).",
                    "Full multi-block succinct chain ZK proof of all TradeLayer L1 history remains open (distinguished from verified local Ledger replay + Merkle headers).",
                    "Default public Signet broadcast remains blocked (`SIGNET_BROADCAST_BLOCKED`) pending explicit EspressoVM repository scope revision.",
                ],
            },
            "qualification": {
                "production_qualified": False,
                "post_quantum_certified": False,
                "public_signet_broadcast_approved": False,
                "full_tradelayer_economic_validity_proved": False,
                "security_qualification": "UNVERIFIED",
            },
        }
        return {
            "demo_receipt": demo_receipt,
            "liveness_model": liveness_model,
            "flock_receipt": flock_bundle,
        }
    finally:
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        try:
            ledger.close()
        except Exception:
            pass
        signet.stop()
        shutil.rmtree(work_dir, ignore_errors=True)
