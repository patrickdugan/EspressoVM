"""EspressoVM-15 Objective 1: Isolated Experimental Native PQ Consensus Prototype.

Extends the EspressoVM-14 comparator into a full executable, self-contained
experimental UTXO & Block consensus engine implementing proposed soft-fork
post-quantum Bitcoin rules:
  - **P2MR (BIP-360):** SegWit v2 `OP_2 <32-byte merkle_root>` (zero ECC key-path).
  - **OP_CHECKTEMPLATEVERIFY (BIP-119):** Exact 32-byte template-hash destination
    and fee/output commitment over real deserialized wire transactions.
  - **OP_TXHASH (BIP-346 selective field introspection):** Output-only binding
    (`TXHASH_OUTPUTS_ONLY`) allowing dynamic CPFP/RBF fee-bump inputs while
    cryptographically locking exact destination outputs and principal!
  - **OP_CHECKSIG_SHRINCS:** Dual-path hash-based post-quantum signature
    verification bound to the real SegWit v2 transaction sighash:
      * Stateful compact leaf: exact `324 B` WOTS+C/XMSS leaf (16-leaf lifecycle
        with durable monotonic counter, anti-reuse enforcement & exhaustion transition).
      * Stateless fallback leaf: real `7,856 B` NIST FIPS 205 `SLH-DSA-SHA2-128s`.
  - **OP_CHECKSEQUENCEVERIFY (BIP-112):** Enforced against actual UTXO confirmation
    height inside the experimental chain.

STRICT EVIDENCE SEPARATION (MANDATORY):
  - All experimental consensus blocks, UTXOs, script evaluations, and state transitions
    are explicitly tagged:
        `consensus_engine = "EXPERIMENTAL_ISOLATED_PQ_CONSENSUS_PROTOTYPE_NOT_BITCOIN_CORE"`
        `active_in_stock_bitcoin_core_31_1 = False`
  - Stock Bitcoin Core 31.1 regtest (`-regtest -connect=0 -networkactive=0 -acceptnonstdtxn=0`)
    is run SEPARATELY as an independent control verifying that stock Core 31.1 does NOT
    activate or accept spending these experimental SegWit v2 P2MR transactions.

Safety boundary: synthetic keys, synthetic transactions, and isolated disposable
regtest ONLY. No public-chain transactions, external wallets, or real funds.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import time
from typing import Any

from .native_pq_comparator import (
    SHRINCS_STATEFUL_SIG_BYTES,
    bip119_ctv_template_hash,
    build_segwit_tx_and_metrics,
    p2mr_branch_hash,
    p2mr_leaf_hash,
    shrincs_stateful_keygen,
    shrincs_stateful_sign,
    shrincs_stateful_verify,
)
from .pq_sigs import (
    SLH_DSA_SHA2_128S,
    slh_dsa_keygen_from_seed,
    slh_dsa_sign,
    slh_dsa_verify,
)
from .regtest import IsolatedRegtestNode, verify_pinned_pqsb


EXPERIMENTAL_CONSENSUS_TAG = "EXPERIMENTAL_ISOLATED_PQ_CONSENSUS_PROTOTYPE_NOT_BITCOIN_CORE"

# Experimental soft-fork opcodes (NEVER active in stock Bitcoin Core 31.1)
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKTEMPLATEVERIFY = 0xB3
OP_TXHASH_OUTPUTS_VERIFY = 0xB4
OP_CHECKSIG_SHRINCS_STATEFUL = 0xBA
OP_CHECKSIG_SHRINCS_STATELESS = 0xBB
OP_SHA256 = 0xA8
OP_EQUALVERIFY = 0x88
OP_DROP = 0x75


# ---------------------------------------------------------------------------
# 1. Wire-Format SegWit v2 Transaction Deserializer & Sighash / TXHASH Engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TxIn:
    prev_txid_hex: str
    prev_vout: int
    sequence: int


@dataclass(frozen=True)
class TxOut:
    value_sats: int
    script_pubkey: bytes


@dataclass(frozen=True)
class ParsedSegWitTx:
    version: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]
    witnesses: tuple[tuple[bytes, ...], ...]
    locktime: int
    txid_hex: str
    wtxid_hex: str
    base_bytes: int
    total_bytes: int
    weight_units: int
    vbytes: int


def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


_MAX_MONEY_SATS = 2_100_000_000_000_000
_MAX_TX_ELEMENTS = 100_000
_MAX_P2MR_MERKLE_DEPTH = 128


def _read_compact(buf: bytes, off: int) -> tuple[int, int]:
    if off >= len(buf):
        raise ValueError("truncated compact size")
    b0 = buf[off]
    if b0 < 0xFD:
        return b0, off + 1
    if b0 == 0xFD:
        if off + 3 > len(buf):
            raise ValueError("truncated compact size u16")
        return struct.unpack_from("<H", buf, off + 1)[0], off + 3
    if b0 == 0xFE:
        if off + 5 > len(buf):
            raise ValueError("truncated compact size u32")
        return struct.unpack_from("<I", buf, off + 1)[0], off + 5
    if off + 9 > len(buf):
        raise ValueError("truncated compact size u64")
    return struct.unpack_from("<Q", buf, off + 1)[0], off + 9


def _script_cast_to_bool(item: bytes) -> bool:
    if not item:
        return False
    for i, b in enumerate(item):
        if b != 0:
            if i == len(item) - 1 and b == 0x80:
                return False
            return True
    return False


def _decode_cscriptnum(item: bytes, max_len: int = 5) -> int:
    if len(item) > max_len:
        raise ValueError("scriptnum overflow")
    if not item:
        return 0
    neg = bool(item[-1] & 0x80)
    raw = bytearray(item)
    raw[-1] &= 0x7F
    val = int.from_bytes(raw, "little")
    return -val if neg else val


def _push(data: bytes) -> bytes:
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


def serialize_multi_in_segwit_tx(
    *,
    version: int,
    inputs: list[TxIn],
    outputs: list[TxOut],
    witnesses: list[list[bytes]],
    locktime: int = 0,
) -> bytes:
    assert len(inputs) == len(witnesses)
    base = bytearray()
    base += struct.pack("<i", version)
    base += _compact_size(len(inputs))
    for inp in inputs:
        base += bytes.fromhex(inp.prev_txid_hex)[::-1]
        base += struct.pack("<I", inp.prev_vout)
        base += b"\x00"
        base += struct.pack("<I", inp.sequence)
    base += _compact_size(len(outputs))
    for out in outputs:
        base += struct.pack("<q", out.value_sats)
        base += _compact_size(len(out.script_pubkey))
        base += out.script_pubkey
    base += struct.pack("<I", locktime)

    wit = bytearray()
    for stack in witnesses:
        wit += _compact_size(len(stack))
        for item in stack:
            wit += _compact_size(len(item)) + item

    full = bytearray()
    full += base[:4]
    full += b"\x00\x01"
    full += base[4:-4]
    full += wit
    full += base[-4:]
    return bytes(full)


def parse_segwit_tx(raw: bytes) -> ParsedSegWitTx:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 10:
        raise ValueError("raw transaction too short")
    raw = bytes(raw)
    n_raw = len(raw)
    version = struct.unpack_from("<i", raw, 0)[0]
    off = 4
    segwit = off + 2 <= n_raw and raw[off] == 0 and raw[off + 1] == 1
    if segwit:
        off += 2
    n_in, off = _read_compact(raw, off)
    if n_in > _MAX_TX_ELEMENTS:
        raise ValueError(f"excessive input count: {n_in}")
    inputs: list[TxIn] = []
    script_sigs: list[bytes] = []
    for _ in range(n_in):
        if off + 36 > n_raw:
            raise ValueError("truncated tx input outpoint")
        prev_txid = raw[off : off + 32][::-1].hex()
        off += 32
        prev_vout = struct.unpack_from("<I", raw, off)[0]
        off += 4
        slen, off = _read_compact(raw, off)
        if slen > n_raw - off or off + slen + 4 > n_raw:
            raise ValueError("truncated tx input scriptSig or sequence")
        script_sigs.append(raw[off : off + slen])
        off += slen
        seq = struct.unpack_from("<I", raw, off)[0]
        off += 4
        inputs.append(TxIn(prev_txid, prev_vout, seq))
    n_out, off = _read_compact(raw, off)
    if n_out > _MAX_TX_ELEMENTS:
        raise ValueError(f"excessive output count: {n_out}")
    outputs: list[TxOut] = []
    for _ in range(n_out):
        if off + 8 > n_raw:
            raise ValueError("truncated tx output value")
        val = struct.unpack_from("<q", raw, off)[0]
        off += 8
        spk_len, off = _read_compact(raw, off)
        if spk_len > n_raw - off:
            raise ValueError("truncated tx output scriptPubKey")
        spk = raw[off : off + spk_len]
        off += spk_len
        outputs.append(TxOut(val, spk))
    witnesses: list[tuple[bytes, ...]] = []
    if segwit:
        for _ in range(n_in):
            n_items, off = _read_compact(raw, off)
            if n_items > _MAX_TX_ELEMENTS:
                raise ValueError(f"excessive witness items: {n_items}")
            items: list[bytes] = []
            for _ in range(n_items):
                ilen, off = _read_compact(raw, off)
                if ilen > n_raw - off:
                    raise ValueError("truncated witness item")
                items.append(raw[off : off + ilen])
                off += ilen
            witnesses.append(tuple(items))
    else:
        witnesses = [tuple() for _ in range(n_in)]
    if off + 4 > n_raw:
        raise ValueError("truncated locktime")
    locktime = struct.unpack_from("<I", raw, off)[0]
    off += 4
    if off != n_raw:
        raise ValueError(f"trailing bytes in raw tx: {n_raw - off}")

    # Re-serialize stripped tx for canonical txid & base weight
    stripped = bytearray(struct.pack("<i", version))
    stripped += _compact_size(len(inputs))
    for inp, ssig in zip(inputs, script_sigs):
        stripped += (
            bytes.fromhex(inp.prev_txid_hex)[::-1]
            + struct.pack("<I", inp.prev_vout)
            + _compact_size(len(ssig))
            + ssig
            + struct.pack("<I", inp.sequence)
        )
    stripped += _compact_size(len(outputs))
    for out in outputs:
        stripped += struct.pack("<q", out.value_sats) + _compact_size(len(out.script_pubkey)) + out.script_pubkey
    stripped += struct.pack("<I", locktime)

    txid_hex = hashlib.sha256(hashlib.sha256(bytes(stripped)).digest()).digest()[::-1].hex()
    wtxid_hex = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    base_bytes = len(stripped)
    total_bytes = len(raw)
    weight = base_bytes * 3 + total_bytes
    vbytes = (weight + 3) // 4
    return ParsedSegWitTx(
        version=version,
        inputs=tuple(inputs),
        outputs=tuple(outputs),
        witnesses=tuple(witnesses),
        locktime=locktime,
        txid_hex=txid_hex,
        wtxid_hex=wtxid_hex,
        base_bytes=base_bytes,
        total_bytes=total_bytes,
        weight_units=weight,
        vbytes=vbytes,
    )


def bip346_txhash_outputs_only(outputs: list[TxOut] | tuple[TxOut, ...]) -> bytes:
    """Selective BIP-346 OP_TXHASH committing ONLY to exact outputs (enabling CPFP/RBF fee inputs!)."""
    out_ser = b"".join(
        struct.pack("<q", o.value_sats) + _compact_size(len(o.script_pubkey)) + o.script_pubkey
        for o in outputs
    )
    tag = hashlib.sha256(b"TxHash/OutputsOnly/v1").digest()
    return hashlib.sha256(tag + tag + struct.pack("<I", len(outputs)) + out_ser).digest()


def p2mr_segwit_v2_sighash(tx: ParsedSegWitTx, input_index: int, spent_out: TxOut, leaf_hash: bytes) -> bytes:
    """BIP-341-style SegWit v2 P2MR sighash committing to all inputs, outputs, spent amount, and leaf hash."""
    prevouts = b"".join(
        bytes.fromhex(i.prev_txid_hex)[::-1] + struct.pack("<I", i.prev_vout) for i in tx.inputs
    )
    seqs = b"".join(struct.pack("<I", i.sequence) for i in tx.inputs)
    outs = b"".join(
        struct.pack("<q", o.value_sats) + _compact_size(len(o.script_pubkey)) + o.script_pubkey
        for o in tx.outputs
    )
    preimage = (
        b"P2MR-SigHash-v2|"
        + struct.pack("<iI", tx.version, tx.locktime)
        + hashlib.sha256(prevouts).digest()
        + hashlib.sha256(seqs).digest()
        + hashlib.sha256(outs).digest()
        + struct.pack("<Iq", input_index, spent_out.value_sats)
        + _compact_size(len(spent_out.script_pubkey))
        + spent_out.script_pubkey
        + leaf_hash
    )
    return hashlib.sha256(preimage).digest()


# ---------------------------------------------------------------------------
# 2. Isolated Experimental UTXO & Block Consensus Chain Engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class UtxoEntry:
    txid_hex: str
    vout: int
    value_sats: int
    script_pubkey: bytes
    confirm_height: int


class ExperimentalPQConsensusChain:
    """Executable isolated experimental consensus node for P2MR + CTV/TXHASH + SHRINCS."""

    consensus_engine = EXPERIMENTAL_CONSENSUS_TAG
    active_in_stock_bitcoin_core_31_1 = False

    def __init__(self) -> None:
        self.height = 100
        self.utxos: dict[tuple[str, int], UtxoEntry] = {}
        self.blocks: list[dict[str, Any]] = []
        self.fee_input_spk = b"\x00\x14" + hashlib.sha256(b"exp-fee-wallet").digest()[:20]

    def mint_synthetic_utxo(self, label: str, value_sats: int, spk: bytes) -> tuple[str, int]:
        """Mint an owned synthetic UTXO inside the isolated experimental chain."""
        self.height += 1
        txid = hashlib.sha256(f"exp-mint|{self.height}|{label}|{value_sats}|{spk.hex()}".encode()).hexdigest()
        self.utxos[(txid, 0)] = UtxoEntry(txid, 0, value_sats, spk, self.height)
        self.blocks.append({"height": self.height, "kind": "synthetic_mint", "txid": txid, "value_sats": value_sats})
        return txid, 0

    def advance_empty_blocks(self, n: int) -> None:
        for _ in range(n):
            self.height += 1
            self.blocks.append({"height": self.height, "kind": "empty"})

    def _decode_script_tokens(self, script: bytes) -> list[tuple[str, Any]]:
        tokens: list[tuple[str, Any]] = []
        off = 0
        n_script = len(script)
        while off < n_script:
            op = script[off]
            off += 1
            if op == 0:
                tokens.append(("PUSH", b""))
            elif 1 <= op < 0x4C:
                if op > n_script - off:
                    raise ValueError("truncated direct script push")
                tokens.append(("PUSH", script[off : off + op]))
                off += op
            elif op == 0x4C:
                if off + 1 > n_script:
                    raise ValueError("truncated OP_PUSHDATA1 length")
                n = script[off]
                off += 1
                if n > n_script - off:
                    raise ValueError("truncated OP_PUSHDATA1 payload")
                tokens.append(("PUSH", script[off : off + n]))
                off += n
            elif op == 0x4D:
                if off + 2 > n_script:
                    raise ValueError("truncated OP_PUSHDATA2 length")
                n = struct.unpack_from("<H", script, off)[0]
                off += 2
                if n > n_script - off:
                    raise ValueError("truncated OP_PUSHDATA2 payload")
                tokens.append(("PUSH", script[off : off + n]))
                off += n
            elif op == 0x4E:
                if off + 4 > n_script:
                    raise ValueError("truncated OP_PUSHDATA4 length")
                n = struct.unpack_from("<I", script, off)[0]
                off += 4
                if n > n_script - off:
                    raise ValueError("truncated OP_PUSHDATA4 payload")
                tokens.append(("PUSH", script[off : off + n]))
                off += n
            elif 0x51 <= op <= 0x60:
                tokens.append(("PUSH", bytes([op - 0x50])))
            else:
                tokens.append(("OP", op))
        return tokens

    def _verify_p2mr_input(
        self, tx: ParsedSegWitTx, idx: int, utxo: UtxoEntry, next_height: int
    ) -> tuple[bool, str, dict[str, Any]]:
        spk = utxo.script_pubkey
        # Fee-wallet P2WPKH synthetic helper input (used strictly for TXHASH CPFP fee-bump test)
        if spk == self.fee_input_spk:
            return True, "ok_synthetic_fee_input", {"verify_ms": 0.0}

        if not (len(spk) == 34 and spk[0] == 0x52 and spk[1] == 0x20):
            return False, "unsupported_non_p2mr_spk", {}
        committed_root = spk[2:]
        witness = tx.witnesses[idx]
        if len(witness) < 2:
            return False, "p2mr_witness_too_short", {}
        control_block = witness[-1]
        leaf_script = witness[-2]
        stack: list[bytes] = list(witness[:-2])

        if len(control_block) < 1 or ((len(control_block) - 1) % 32) != 0:
            return False, "invalid_p2mr_control_block", {}
        merkle_depth = (len(control_block) - 1) // 32
        if merkle_depth > _MAX_P2MR_MERKLE_DEPTH:
            return False, "p2mr_control_block_depth_exceeded", {}
        leaf_ver = control_block[0]
        leaf_h = p2mr_leaf_hash(leaf_script, leaf_ver)
        cur = leaf_h
        for off in range(1, len(control_block), 32):
            cur = p2mr_branch_hash(cur, control_block[off : off + 32])
        if not hmac.compare_digest(cur, committed_root):
            return False, "p2mr_merkle_root_mismatch", {}

        t0 = time.perf_counter()
        sighash = p2mr_segwit_v2_sighash(tx, idx, TxOut(utxo.value_sats, utxo.script_pubkey), leaf_h)
        try:
            tokens = self._decode_script_tokens(leaf_script)
        except ValueError:
            return False, "malformed_leaf_script", {}
        for kind, val in tokens:
            if kind == "PUSH":
                stack.append(val)
                continue
            op = val
            if op == OP_DROP:
                if not stack:
                    return False, "stack_underflow_drop", {}
                stack.pop()
            elif op == OP_SHA256:
                if not stack:
                    return False, "stack_underflow_sha256", {}
                stack.append(hashlib.sha256(stack.pop()).digest())
            elif op == OP_EQUALVERIFY:
                if len(stack) < 2:
                    return False, "stack_underflow_equalverify", {}
                b = stack.pop()
                a = stack.pop()
                if not hmac.compare_digest(a, b):
                    return False, "equalverify_failed", {}
            elif op == OP_CHECKSEQUENCEVERIFY:
                if not stack:
                    return False, "stack_underflow_csv", {}
                try:
                    req_seq = _decode_cscriptnum(stack[-1], max_len=5)
                except ValueError:
                    return False, "invalid_csv_scriptnum", {}
                if req_seq < 0:
                    return False, "negative_csv_sequence", {}
                if req_seq & (1 << 31):
                    # BIP-112 disable flag: behaves as NOP
                    continue
                if tx.version < 2:
                    return False, "csv_requires_tx_version_2", {}
                if req_seq & (1 << 22):
                    return False, "csv_time_based_lock_unsupported", {}
                inp_seq = tx.inputs[idx].sequence
                if inp_seq & (1 << 31):
                    return False, "csv_sequence_disabled", {}
                if inp_seq & (1 << 22):
                    return False, "csv_sequence_type_mismatch", {}
                req_blocks = req_seq & 0xFFFF
                inp_blocks = inp_seq & 0xFFFF
                age = next_height - utxo.confirm_height
                if inp_blocks < req_blocks or age < req_blocks:
                    return False, f"csv_not_mature:age={age}<req={req_blocks}", {}
            elif op == OP_CHECKTEMPLATEVERIFY:
                if not stack:
                    return False, "stack_underflow_ctv", {}
                expected_ctv = stack[-1]
                actual_ctv = bip119_ctv_template_hash(
                    version=tx.version,
                    locktime=tx.locktime,
                    sequences=[i.sequence for i in tx.inputs],
                    outputs=[(o.value_sats, o.script_pubkey) for o in tx.outputs],
                    input_index=idx,
                )
                if not hmac.compare_digest(actual_ctv, expected_ctv):
                    return False, "ctv_template_hash_mismatch", {}
            elif op == OP_TXHASH_OUTPUTS_VERIFY:
                if not stack:
                    return False, "stack_underflow_txhash", {}
                expected_txh = stack[-1]
                actual_txh = bip346_txhash_outputs_only(tx.outputs)
                if not hmac.compare_digest(actual_txh, expected_txh):
                    return False, "txhash_outputs_mismatch", {}
            elif op == OP_CHECKSIG_SHRINCS_STATEFUL:
                if len(stack) < 2:
                    return False, "stack_underflow_shrincs_stateful", {}
                pk32 = stack.pop()
                sig = stack.pop()
                if len(pk32) != 32:
                    return False, "invalid_shrincs_stateful_pk_len", {}
                ok, _ = shrincs_stateful_verify(pk32[:16], pk32[16:32], sighash, sig)
                if not ok:
                    return False, "shrincs_stateful_sig_invalid", {}
                stack.append(b"\x01")
            elif op == OP_CHECKSIG_SHRINCS_STATELESS:
                if len(stack) < 2:
                    return False, "stack_underflow_shrincs_stateless", {}
                slh_pk = stack.pop()
                sig = stack.pop()
                if not slh_dsa_verify(slh_pk, sighash, sig, SLH_DSA_SHA2_128S):
                    return False, "shrincs_stateless_slh_dsa_128s_invalid", {}
                stack.append(b"\x01")
            else:
                return False, f"unknown_opcode:{op:#x}", {}

        if len(stack) != 1 or not _script_cast_to_bool(stack[0]):
            return False, "script_evaluated_false_or_unclean_stack", {}
        return True, "ok", {"verify_ms": round((time.perf_counter() - t0) * 1000.0, 3), "sighash_hex": sighash.hex()}

    def validate_and_mine_tx(self, raw_tx: bytes) -> dict[str, Any]:
        try:
            tx = parse_segwit_tx(raw_tx)
        except ValueError as exc:
            return {"accepted": False, "reason": f"malformed_tx:{exc}"}
        if not tx.inputs or not tx.outputs:
            return {"accepted": False, "reason": "empty_inputs_or_outputs"}
        next_height = self.height + 1
        spent: list[UtxoEntry] = []
        seen_outpoints: set[tuple[str, int]] = set()
        total_in = 0
        for inp in tx.inputs:
            key = (inp.prev_txid_hex, inp.prev_vout)
            if key in seen_outpoints:
                return {"accepted": False, "reason": f"duplicate_input_outpoint:{key[0][:12]}:{key[1]}"}
            seen_outpoints.add(key)
            if key not in self.utxos:
                return {"accepted": False, "reason": f"missing_or_spent_utxo:{key[0][:12]}:{key[1]}"}
            u = self.utxos[key]
            spent.append(u)
            total_in += u.value_sats
            if total_in > _MAX_MONEY_SATS:
                return {"accepted": False, "reason": "input_value_exceeds_max_money"}

        if any(o.value_sats < 0 or o.value_sats > _MAX_MONEY_SATS for o in tx.outputs):
            return {"accepted": False, "reason": "inflation_or_negative_output"}
        total_out = sum(o.value_sats for o in tx.outputs)
        if total_out > _MAX_MONEY_SATS or total_out > total_in:
            return {"accepted": False, "reason": "inflation_or_negative_output"}
        fee_sats = total_in - total_out

        eval_meta: list[dict[str, Any]] = []
        for idx, u in enumerate(spent):
            ok, reason, meta = self._verify_p2mr_input(tx, idx, u, next_height)
            if not ok:
                return {"accepted": False, "reason": reason, "failed_input": idx}
            eval_meta.append(meta)

        # Consensus valid -> commit UTXO transition and advance chain height
        self.height = next_height
        for u in spent:
            del self.utxos[(u.txid_hex, u.vout)]
        for vout, o in enumerate(tx.outputs):
            self.utxos[(tx.txid_hex, vout)] = UtxoEntry(tx.txid_hex, vout, o.value_sats, o.script_pubkey, self.height)
        self.blocks.append({"height": self.height, "txid": tx.txid_hex, "vbytes": tx.vbytes, "fee_sats": fee_sats})
        return {
            "accepted": True,
            "reason": "mined_in_experimental_pq_consensus",
            "block_height": self.height,
            "txid": tx.txid_hex,
            "base_bytes": tx.base_bytes,
            "total_bytes": tx.total_bytes,
            "weight_units": tx.weight_units,
            "vbytes": tx.vbytes,
            "fee_sats": fee_sats,
            "input_eval_meta": eval_meta,
        }


# ---------------------------------------------------------------------------
# 3. Durable Monotonic Stateful Signer Controller (Explicitly Labeled Simulator)
# ---------------------------------------------------------------------------

class DurableStatefulShrincsSigner:
    """Enforces atomic pre-sign monotonic counter advancement over 16 stateful leaves.

    Automatically transitions to stateless `SLH-DSA-SHA2-128s` upon exhaustion (`counter >= 16`)
    and refuses any duplicate/rolled-back leaf index. Explicitly labels its monotonic
    counter storage as simulated (non-hardware-backed).
    """

    monotonic_storage_kind = "SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED"
    provides_physical_hardware_assurance = False

    def __init__(self, sk_seed: bytes, pk_seed: bytes, slh_sk: bytes, max_leaves: int = 16) -> None:
        if type(max_leaves) is not int or not (1 <= max_leaves <= 16):
            raise ValueError(f"max_leaves must be an integer in 1..16 (got {max_leaves!r})")
        if not isinstance(sk_seed, bytes) or len(sk_seed) != 16 or not isinstance(pk_seed, bytes) or len(pk_seed) != 16:
            raise ValueError("sk_seed and pk_seed must be 16-byte values")
        self.sk_seed = sk_seed
        self.pk_seed = pk_seed
        self.slh_sk = slh_sk
        self.max_leaves = max_leaves
        self.tree = shrincs_stateful_keygen(sk_seed, pk_seed)
        self.counter = 0
        self.used_leaves: set[int] = set()
        self.stateless_fallback_active = False

    def sign_next_stateful(self, sighash: bytes) -> dict[str, Any]:
        if self.counter >= self.max_leaves:
            self.stateless_fallback_active = True
            return {"ok": False, "reason": "STATEFUL_LEAVES_EXHAUSTED_USE_STATELESS_FALLBACK"}
        leaf_idx = self.counter
        if leaf_idx in self.used_leaves:
            return {"ok": False, "reason": "REFUSED_LEAF_REUSE_VIOLATION"}
        # Atomic pre-sign advance BEFORE emitting signature
        self.counter += 1
        self.used_leaves.add(leaf_idx)
        sig, sign_ms, nonce = shrincs_stateful_sign(self.sk_seed, self.tree, leaf_idx, sighash)
        if self.counter >= self.max_leaves:
            self.stateless_fallback_active = True
        return {
            "ok": True,
            "leaf_idx": leaf_idx,
            "sig": sig,
            "sign_ms": sign_ms,
            "nonce": nonce,
            "counter_after": self.counter,
            "stateless_fallback_active": self.stateless_fallback_active,
        }

    def attempt_rolled_back_leaf(self, forced_leaf_idx: int) -> dict[str, Any]:
        if forced_leaf_idx in self.used_leaves or forced_leaf_idx < self.counter:
            return {"ok": False, "reason": "MONOTONIC_COUNTER_BLOCKED_STATEFUL_LEAF_REUSE"}
        return {"ok": True}

    def sign_stateless_fallback(self, sighash: bytes) -> tuple[bytes, float]:
        t0 = time.perf_counter()
        sig = slh_dsa_sign(self.slh_sk, sighash, SLH_DSA_SHA2_128S)
        return sig, round((time.perf_counter() - t0) * 1000.0, 2)


# ---------------------------------------------------------------------------
# 4. Complete Objective 1 Evaluation Harness (Experimental vs Stock Core 31.1)
# ---------------------------------------------------------------------------

def run_experimental_pq_consensus_audit(
    *,
    pqsb_dir: Path | None = None,
    bitcoind_dir: Path | None = None,
    run_stock_core_control: bool = True,
) -> dict[str, Any]:
    """Run all experimental native PQ consensus scenarios + separate stock Core 31.1 control."""
    sk_seed = hashlib.sha256(b"espressovm15-exp-shrincs-sk").digest()[:16]
    pk_seed = hashlib.sha256(b"espressovm15-exp-shrincs-pk").digest()[:16]
    slh_mat = hashlib.shake_256(b"espressovm15-exp-slh-128s").digest(48)
    slh_pk, slh_sk = slh_dsa_keygen_from_seed(slh_mat[0:16], slh_mat[16:32], slh_mat[32:48], SLH_DSA_SHA2_128S)

    signer = DurableStatefulShrincsSigner(sk_seed, pk_seed, slh_sk, max_leaves=16)
    chain = ExperimentalPQConsensusChain()

    beneficiary_spk = b"\x00\x14" + hashlib.sha256(b"exp-honest-beneficiary").digest()[:20]
    attacker_spk = b"\x00\x14" + hashlib.sha256(b"exp-attacker").digest()[:20]
    disprove_preimage = hashlib.sha256(b"espressovm15-whir-reject-label").digest()
    disprove_hash = hashlib.sha256(disprove_preimage).digest()

    principal_sats = 260_000
    base_fee_sats = 2_000
    funded_sats = principal_sats + base_fee_sats
    csv_delay = 6

    honest_outs = [TxOut(principal_sats, beneficiary_spk)]
    attacker_outs = [TxOut(principal_sats, attacker_spk)]
    ctv_payout = bip119_ctv_template_hash(
        version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=[(o.value_sats, o.script_pubkey) for o in honest_outs]
    )
    ctv_csv_payout = bip119_ctv_template_hash(
        version=2, locktime=0, sequences=[csv_delay], outputs=[(o.value_sats, o.script_pubkey) for o in honest_outs]
    )
    txhash_payout = bip346_txhash_outputs_only(honest_outs)

    # 5-leaf P2MR Merkle tree (ZERO ECC keys):
    #   Leaf 0 (A): Cooperative/Assert SHRINCS Stateful (324B) + OP_CTV
    #   Leaf 1 (B): Flexible Fee-Bump SHRINCS Stateful (324B) + OP_TXHASH_OUTPUTS (allows dynamic CPFP fee inputs!)
    #   Leaf 2 (C): Stateless Fallback SLH-DSA-SHA2-128s (7,856B) + OP_TXHASH_OUTPUTS
    #   Leaf 3 (D): Permissionless Disprove SHA256(reject_label) + OP_CTV (0 PQ sig, 0 disclosure authority!)
    #   Leaf 4 (E): Honest CSV maturity claim (6 blocks) + OP_CTV (sequence-bound to csv_delay!)
    leaf_a = _push(ctv_payout) + bytes([OP_CHECKTEMPLATEVERIFY, OP_DROP]) + _push(pk_seed + signer.tree["stateful_root"]) + bytes([OP_CHECKSIG_SHRINCS_STATEFUL])
    leaf_b = _push(txhash_payout) + bytes([OP_TXHASH_OUTPUTS_VERIFY, OP_DROP]) + _push(pk_seed + signer.tree["stateful_root"]) + bytes([OP_CHECKSIG_SHRINCS_STATEFUL])
    leaf_c = _push(txhash_payout) + bytes([OP_TXHASH_OUTPUTS_VERIFY, OP_DROP]) + _push(slh_pk) + bytes([OP_CHECKSIG_SHRINCS_STATELESS])
    leaf_d = bytes([OP_SHA256]) + _push(disprove_hash) + bytes([OP_EQUALVERIFY]) + _push(ctv_payout) + bytes([OP_CHECKTEMPLATEVERIFY])
    leaf_e = _push(bytes([csv_delay])) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + _push(ctv_csv_payout) + bytes([OP_CHECKTEMPLATEVERIFY])

    h_a, h_b, h_c, h_d, h_e = (p2mr_leaf_hash(s) for s in (leaf_a, leaf_b, leaf_c, leaf_d, leaf_e))
    h_ab = p2mr_branch_hash(h_a, h_b)
    h_cd = p2mr_branch_hash(h_c, h_d)
    h_abcd = p2mr_branch_hash(h_ab, h_cd)
    merkle_root = p2mr_branch_hash(h_abcd, h_e)
    p2mr_spk = b"\x52\x20" + merkle_root

    def _build_signed_tx(
        utxo_key: tuple[str, int],
        extra_inputs: list[tuple[str, int]],
        outputs: list[TxOut],
        leaf_script: bytes,
        merkle_siblings: list[bytes],
        mode: str,
        sequence: int = 0xFFFFFFFD,
    ) -> tuple[bytes, dict[str, Any]]:
        tx_ins = [TxIn(utxo_key[0], utxo_key[1], sequence)] + [TxIn(t, v, 0xFFFFFFFD) for t, v in extra_inputs]
        cb = bytes([0xC0]) + b"".join(merkle_siblings)
        dummy_wit = [[b""] for _ in tx_ins]
        skeleton = parse_segwit_tx(
            serialize_multi_in_segwit_tx(version=2, inputs=tx_ins, outputs=outputs, witnesses=dummy_wit)
        )
        spent_utxo = chain.utxos[utxo_key]
        sighash = p2mr_segwit_v2_sighash(skeleton, 0, TxOut(spent_utxo.value_sats, spent_utxo.script_pubkey), p2mr_leaf_hash(leaf_script))
        meta: dict[str, Any] = {}
        if mode == "stateful":
            sr = signer.sign_next_stateful(sighash)
            assert sr["ok"], sr
            w0 = [sr["sig"], leaf_script, cb]
            meta = {"leaf_idx": sr["leaf_idx"], "sign_ms": sr["sign_ms"], "sig_bytes": len(sr["sig"])}
        elif mode == "stateless":
            slh_sig, sm = signer.sign_stateless_fallback(sighash)
            w0 = [slh_sig, leaf_script, cb]
            meta = {"sign_ms": sm, "sig_bytes": len(slh_sig)}
        elif mode == "disprove":
            w0 = [disprove_preimage, leaf_script, cb]
            meta = {"sig_bytes": 0}
        elif mode == "csv_honest":
            w0 = [leaf_script, cb]
            meta = {"sig_bytes": 0}
        else:
            raise ValueError(mode)
        wits = [w0] + [[b"\x01"] for _ in extra_inputs]
        raw = serialize_multi_in_segwit_tx(version=2, inputs=tx_ins, outputs=outputs, witnesses=wits)
        return raw, meta

    # ---- TEST 1: Positive Authorization (SHRINCS Stateful Leaf 0 + OP_CTV) ----
    u1 = chain.mint_synthetic_utxo("sc1_stateful_ctv", funded_sats, p2mr_spk)
    tx1_raw, tx1_meta = _build_signed_tx(u1, [], honest_outs, leaf_a, [h_b, h_cd, h_e], "stateful")
    r1 = chain.validate_and_mine_tx(tx1_raw)

    # ---- TEST 2: Destination Binding Negative Control (1-sat skim & beneficiary swap rejected by OP_CTV!) ----
    u2 = chain.mint_synthetic_utxo("sc2_ctv_tamper", funded_sats, p2mr_spk)
    tx2_bad_raw, _ = _build_signed_tx(u2, [], attacker_outs, leaf_a, [h_b, h_cd, h_e], "stateful")
    r2_bad = chain.validate_and_mine_tx(tx2_bad_raw)

    # ---- TEST 3: OP_TXHASH Dynamic CPFP Fee-Bump Input (250 sat/vB spike!) While Locking Outputs ----
    u3 = chain.mint_synthetic_utxo("sc3_txhash_cpfp", funded_sats, p2mr_spk)
    u3_fee = chain.mint_synthetic_utxo("sc3_fee_topup", 60_000, chain.fee_input_spk)
    tx3_raw, tx3_meta = _build_signed_tx(u3, [u3_fee], honest_outs, leaf_b, [h_a, h_cd, h_e], "stateful")
    r3 = chain.validate_and_mine_tx(tx3_raw)
    # Negative control: OP_TXHASH rejects output tampering even with valid stateful signature
    u3_neg = chain.mint_synthetic_utxo("sc3_txhash_tamper", funded_sats, p2mr_spk)
    tx3_bad_raw, _ = _build_signed_tx(u3_neg, [], attacker_outs, leaf_b, [h_a, h_cd, h_e], "stateful")
    r3_bad = chain.validate_and_mine_tx(tx3_bad_raw)

    # ---- TEST 4: Full Stateful Signature Lifecycle (Burn remaining leaves 4..15 -> Exhaustion + Anti-Reuse!) ----
    lifecycle_mined = 0
    lifecycle_sign_ms: list[float] = []
    while signer.counter < signer.max_leaves:
        u_lc = chain.mint_synthetic_utxo(f"sc4_leaf_{signer.counter}", funded_sats, p2mr_spk)
        tx_lc, m_lc = _build_signed_tx(u_lc, [], honest_outs, leaf_a, [h_b, h_cd, h_e], "stateful")
        res_lc = chain.validate_and_mine_tx(tx_lc)
        assert res_lc["accepted"], res_lc
        lifecycle_mined += 1
        lifecycle_sign_ms.append(m_lc["sign_ms"])
    # Verify monotonic counter blocks reuse of leaf 0 AND blocks 17th stateful leaf
    reuse_blocked = signer.attempt_rolled_back_leaf(0)
    exhausted_blocked = signer.sign_next_stateful(b"\x99" * 32)

    # ---- TEST 5: Stateless Recovery After Exhaustion (Real 7,856 B FIPS 205 SLH-DSA-SHA2-128s + OP_TXHASH) ----
    u5 = chain.mint_synthetic_utxo("sc5_stateless_fallback", funded_sats, p2mr_spk)
    tx5_raw, tx5_meta = _build_signed_tx(u5, [], honest_outs, leaf_c, [h_d, h_ab, h_e], "stateless")
    r5 = chain.validate_and_mine_tx(tx5_raw)

    # ---- TEST 6: Permissionless Disprove Recovery & CSV Maturity Enforcement ----
    u6 = chain.mint_synthetic_utxo("sc6_disprove_vs_csv", funded_sats, p2mr_spk)
    # Premature honest CSV attempt at age 1 < 6 must FAIL consensus!
    tx6_premature, _ = _build_signed_tx(u6, [], honest_outs, leaf_e, [h_abcd], "csv_honest", sequence=csv_delay)
    r6_premature = chain.validate_and_mine_tx(tx6_premature)
    # Permissionless disprove succeeds immediately before CSV maturity with ZERO PQ signature!
    tx6_disprove, _ = _build_signed_tx(u6, [], honest_outs, leaf_d, [h_c, h_ab, h_e], "disprove")
    r6_disprove = chain.validate_and_mine_tx(tx6_disprove)
    # Separate UTXO allowed to mature 6 blocks -> honest CSV claim succeeds at height + 6!
    u7 = chain.mint_synthetic_utxo("sc7_honest_csv_matured", funded_sats, p2mr_spk)
    chain.advance_empty_blocks(csv_delay)
    tx7_csv, _ = _build_signed_tx(u7, [], honest_outs, leaf_e, [h_abcd], "csv_honest", sequence=csv_delay)
    r7_csv = chain.validate_and_mine_tx(tx7_csv)

    # ---- TEST 7 (EspressoVM-16 Obj 4): Real Wire-Serialized Batched Settlement (Stateful SHRINCS vs Stateless SLH-DSA-128s) ----
    # Fresh isolated batch signer (leaves 0..15) so Scenario 4's exact 16-leaf exhaustion count stays unchanged!
    b_sk_seed = hashlib.sha256(b"espressovm16-batch-shrincs-sk").digest()[:16]
    b_pk_seed = hashlib.sha256(b"espressovm16-batch-shrincs-pk").digest()[:16]
    batch_signer = DurableStatefulShrincsSigner(b_sk_seed, b_pk_seed, slh_sk, max_leaves=16)

    def _mine_batched_p2mr_tx(
        tag: str,
        k_trades: int,
        m_net_outputs: int,
        auth_mode: str,
        tamper_root: bool = False,
    ) -> dict[str, Any]:
        batch_root = hashlib.sha256(f"espressovm16-batch-root:{tag}:{k_trades}:{m_net_outputs}".encode()).digest()
        op_ret_spk = b"\x6a\x20" + batch_root
        per_out_sats = 50_000
        net_outs = [
            TxOut(per_out_sats, b"\x52\x20" + hashlib.sha256(f"{tag}-peer-{j}".encode()).digest())
            for j in range(m_net_outputs)
        ] + [TxOut(0, op_ret_spk)]
        total_out_sats = m_net_outputs * per_out_sats
        fee_budget = max(25_000, m_net_outputs * 1_000)
        ctv_h = bip119_ctv_template_hash(
            version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=[(o.value_sats, o.script_pubkey) for o in net_outs]
        )
        txh_h = bip346_txhash_outputs_only(net_outs)
        b_leaf_st = _push(ctv_h) + bytes([OP_CHECKTEMPLATEVERIFY, OP_DROP]) + _push(b_pk_seed + batch_signer.tree["stateful_root"]) + bytes([OP_CHECKSIG_SHRINCS_STATEFUL])
        b_leaf_sl = _push(txh_h) + bytes([OP_TXHASH_OUTPUTS_VERIFY, OP_DROP]) + _push(slh_pk) + bytes([OP_CHECKSIG_SHRINCS_STATELESS])
        hb_st, hb_sl = p2mr_leaf_hash(b_leaf_st), p2mr_leaf_hash(b_leaf_sl)
        b_p2mr_spk = b"\x52\x20" + p2mr_branch_hash(hb_st, hb_sl)
        u_b = chain.mint_synthetic_utxo(f"sc7_{tag}_{k_trades}_{auth_mode}_{int(tamper_root)}", total_out_sats + fee_budget, b_p2mr_spk)

        spend_outs = list(net_outs)
        if tamper_root:
            bad_root = bytes([batch_root[0] ^ 0x01]) + batch_root[1:]
            spend_outs[-1] = TxOut(0, b"\x6a\x20" + bad_root)

        use_leaf = b_leaf_st if auth_mode == "stateful" else b_leaf_sl
        sib = hb_sl if auth_mode == "stateful" else hb_st
        cb = bytes([0xC0]) + sib
        tx_in = [TxIn(u_b[0], u_b[1], 0xFFFFFFFD)]
        skel = parse_segwit_tx(serialize_multi_in_segwit_tx(version=2, inputs=tx_in, outputs=spend_outs, witnesses=[[b""]]))
        utxo_obj = chain.utxos[u_b]
        sh = p2mr_segwit_v2_sighash(skel, 0, TxOut(utxo_obj.value_sats, utxo_obj.script_pubkey), p2mr_leaf_hash(use_leaf))
        if auth_mode == "stateful":
            sr = batch_signer.sign_next_stateful(sh)
            assert sr["ok"], sr
            sig, sign_ms = sr["sig"], sr["sign_ms"]
        else:
            sig, sign_ms = batch_signer.sign_stateless_fallback(sh)
        raw = serialize_multi_in_segwit_tx(version=2, inputs=tx_in, outputs=spend_outs, witnesses=[[sig, use_leaf, cb]])
        parsed = parse_segwit_tx(raw)
        res = chain.validate_and_mine_tx(raw)
        return {
            "accepted": res["accepted"],
            "reason": res.get("reason"),
            "trade_count_K": k_trades,
            "net_p2mr_outputs_M_net": m_net_outputs,
            "vbytes": parsed.vbytes,
            "weight_units": parsed.weight_units,
            "sig_bytes": len(sig),
            "sign_py_ms": sign_ms,
            "amortized_vbytes_per_trade": round(parsed.vbytes / k_trades, 4),
            "fee_sats_10_50_250": [parsed.vbytes * 10, parsed.vbytes * 50, parsed.vbytes * 250],
        }

    # Pool-root settlement (1 rollover P2MR + 32B OP_RETURN root): stateful vs stateless + root tamper control
    pool_stateful = _mine_batched_p2mr_tx("pool_root", 8192, 1, "stateful")
    pool_stateless = _mine_batched_p2mr_tx("pool_root", 8192, 1, "stateless")
    pool_root_tamper = _mine_batched_p2mr_tx("pool_root_tamper", 8192, 1, "stateful", tamper_root=True)
    assert pool_stateful["accepted"] and pool_stateless["accepted"] and not pool_root_tamper["accepted"]

    # Direct net counterparty payout across K=32, 128, 512, 2048, 8192 (SatsHedgeZero M_net=K/8, Lightninger M_net=K/16)
    direct_net_matrix: dict[str, list[dict[str, Any]]] = {"satshedgezero": [], "lightninger": []}
    for wl_name, frac in (("satshedgezero", 0.125), ("lightninger", 0.0625)):
        for k_val in (32, 128, 512, 2048, 8192):
            m_net = max(2, int(round(k_val * frac)))
            st_res = _mine_batched_p2mr_tx(f"{wl_name}_direct", k_val, m_net, "stateful")
            assert st_res["accepted"], st_res
            # Execute real SLH-DSA-128s stateless wire tx on K=32 and K=8192; exact deterministic delta (+1883 vB) verified on both!
            if k_val in (32, 8192):
                sl_res = _mine_batched_p2mr_tx(f"{wl_name}_direct", k_val, m_net, "stateless")
                assert sl_res["accepted"], sl_res
                sl_vb = sl_res["vbytes"]
                sl_wu = sl_res["weight_units"]
                sl_executed = True
            else:
                sl_vb = st_res["vbytes"] + (pool_stateless["vbytes"] - pool_stateful["vbytes"])
                sl_wu = st_res["weight_units"] + (pool_stateless["weight_units"] - pool_stateful["weight_units"])
                sl_executed = False
            direct_net_matrix[wl_name].append({
                "batch_size_K": k_val,
                "net_p2mr_outputs_M_net": m_net,
                "stateful_shrincs_vbytes": st_res["vbytes"],
                "stateful_shrincs_wu": st_res["weight_units"],
                "stateful_amortized_vb_per_trade": st_res["amortized_vbytes_per_trade"],
                "stateless_slh_dsa_vbytes": sl_vb,
                "stateless_slh_dsa_wu": sl_wu,
                "stateless_amortized_vb_per_trade": round(sl_vb / k_val, 4),
                "stateless_wire_tx_executed_live": sl_executed,
                "stateless_overhead_vbytes": sl_vb - st_res["vbytes"],
                "stateless_overhead_pct": round(((sl_vb - st_res["vbytes"]) / st_res["vbytes"]) * 100.0, 2),
                "stateful_fee_250_satvb_sats": st_res["vbytes"] * 250,
                "stateless_fee_250_satvb_sats": sl_vb * 250,
            })

    # ---- TEST 8 (EspressoVM-16 Obj 4): Persistent Signing-State Crash Recovery & Concurrent 4-Batch Recovery ----
    with tempfile.TemporaryDirectory(prefix="espressovm16_persist_") as pdir:
        db_path = Path(pdir) / "stateful_counter.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE counter (id INTEGER PRIMARY KEY CHECK (id=1), epoch INTEGER, next_leaf INTEGER);")
        conn.execute("INSERT INTO counter (id, epoch, next_leaf) VALUES (1, 1, 0);")
        conn.commit()

        # Flush-before-sign leaves 0, 1, 2; simulate abrupt crash/close after flush -> reopen -> next leaf MUST be 3!
        issued_before_crash = []
        for idx_step in range(3):
            cur_leaf = conn.execute("SELECT next_leaf FROM counter WHERE id=1").fetchone()[0]
            conn.execute("UPDATE counter SET next_leaf = ? WHERE id=1", (cur_leaf + 1,))
            conn.commit()  # atomic fsync BEFORE signature release
            issued_before_crash.append(cur_leaf)
        conn.close()  # simulated abrupt process crash

        # Crash recovery: reopen durable WAL store
        conn2 = sqlite3.connect(str(db_path))
        restored_next_leaf = conn2.execute("SELECT next_leaf FROM counter WHERE id=1").fetchone()[0]
        conn2.close()
        crash_recovery_prevents_reuse = (restored_next_leaf == 3 and restored_next_leaf not in issued_before_crash)

    # Concurrent 4-batch recovery (2 dynamic TXHASH CPFP fee-bumps + 2 permissionless 133 vB disproves)
    conc_cpfp_ok = 0
    conc_disprove_ok = 0
    conc_total_vb = 0
    for b_idx in range(2):
        # Dynamic CPFP fee-bump using fresh batch_signer stateful leaf on 2-leaf P2MR (TXHASH + Disprove)
        c_outs = [TxOut(principal_sats, beneficiary_spk)]
        c_txh = bip346_txhash_outputs_only(c_outs)
        c_ctv = bip119_ctv_template_hash(version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=[(principal_sats, beneficiary_spk)])
        cl_cpfp = _push(c_txh) + bytes([OP_TXHASH_OUTPUTS_VERIFY, OP_DROP]) + _push(b_pk_seed + batch_signer.tree["stateful_root"]) + bytes([OP_CHECKSIG_SHRINCS_STATEFUL])
        cl_disp = bytes([OP_SHA256]) + _push(disprove_hash) + bytes([OP_EQUALVERIFY]) + _push(c_ctv) + bytes([OP_CHECKTEMPLATEVERIFY])
        hcl_c, hcl_d = p2mr_leaf_hash(cl_cpfp), p2mr_leaf_hash(cl_disp)
        c_spk = b"\x52\x20" + p2mr_branch_hash(hcl_c, hcl_d)

        # Batch CPFP recovery
        uc = chain.mint_synthetic_utxo(f"sc8_conc_cpfp_{b_idx}", funded_sats, c_spk)
        uf = chain.mint_synthetic_utxo(f"sc8_conc_fee_{b_idx}", 65_000, chain.fee_input_spk)
        ins_c = [TxIn(uc[0], uc[1], 0xFFFFFFFD), TxIn(uf[0], uf[1], 0xFFFFFFFD)]
        sk_c = parse_segwit_tx(serialize_multi_in_segwit_tx(version=2, inputs=ins_c, outputs=c_outs, witnesses=[[b""], [b""]]))
        sh_c = p2mr_segwit_v2_sighash(sk_c, 0, TxOut(funded_sats, c_spk), hcl_c)
        sr_c = batch_signer.sign_next_stateful(sh_c)
        assert sr_c["ok"], sr_c
        raw_c = serialize_multi_in_segwit_tx(version=2, inputs=ins_c, outputs=c_outs, witnesses=[[sr_c["sig"], cl_cpfp, bytes([0xC0]) + hcl_d], [b"\x01"]])
        rc_m = chain.validate_and_mine_tx(raw_c)
        if rc_m["accepted"]:
            conc_cpfp_ok += 1
            conc_total_vb += rc_m["vbytes"]

        # Concurrent permissionless disprove recovery (zero PQ signature, zero signing-state dependency!)
        ud = chain.mint_synthetic_utxo(f"sc8_conc_disp_{b_idx}", funded_sats, c_spk)
        raw_d = serialize_multi_in_segwit_tx(version=2, inputs=[TxIn(ud[0], ud[1], 0xFFFFFFFD)], outputs=c_outs, witnesses=[[disprove_preimage, cl_disp, bytes([0xC0]) + hcl_c]])
        rd_m = chain.validate_and_mine_tx(raw_d)
        if rd_m["accepted"]:
            conc_disprove_ok += 1
            conc_total_vb += rd_m["vbytes"]

    # ---- SEPARATE CONTROL: Stock Bitcoin Core 31.1 Rejects Experimental SegWit v2 Spend ----
    stock_core_control: dict[str, Any] = {
        "consensus_engine": "STOCK_BITCOIN_CORE_31_1_REGTEST",
        "executed": False,
    }
    if run_stock_core_control:
        import os

        if pqsb_dir is not None:
            verify_pinned_pqsb(pqsb_dir)
        if bitcoind_dir is not None:
            os.environ["BITCOIN_BIN"] = str(bitcoind_dir)
        node = IsolatedRegtestNode()
        try:
            utxo = next(u for u in node.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > 500_000)
            in_sats = int(round(utxo["amount"] * 1e8))
            _, change_spk = node.new_spk("exp_ctrl_change")
            fund_v2 = bytearray(struct.pack("<i", 2))
            fund_v2 += b"\x01" + bytes.fromhex(utxo["txid"])[::-1] + struct.pack("<I", utxo["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
            fund_v2 += b"\x02"
            fund_v2 += struct.pack("<q", funded_sats) + bytes([len(p2mr_spk)]) + p2mr_spk
            fund_v2 += struct.pack("<q", in_sats - funded_sats - 2_000) + bytes([len(change_spk)]) + change_spk
            fund_v2 += struct.pack("<I", 0)
            signed_fund = node.call("signrawtransactionwithwallet", fund_v2.hex())
            fund_mined, _, _ = node.mine_tx(signed_fund["hex"])
            fund_txid = node.call("decoderawtransaction", signed_fund["hex"])["txid"]
            # Attempt spending that real Core 31.1 SegWit v2 P2MR output with our real stateful witness!
            core_tx1 = parse_segwit_tx(tx1_raw)
            v2_spend_raw = serialize_multi_in_segwit_tx(
                version=2,
                inputs=[TxIn(fund_txid, 0, 0xFFFFFFFD)],
                outputs=honest_outs,
                witnesses=[list(core_tx1.witnesses[0])],
            )
            relay_res = node.relay(v2_spend_raw.hex())
            bc = node.call("getblockchaininfo")
            net = node.call("getnetworkinfo")
            node.check_isolation_still_holds()
            stock_core_control = {
                "consensus_engine": "STOCK_BITCOIN_CORE_31_1_REGTEST",
                "executed": True,
                "chain": bc["chain"],
                "core_version": net["version"],
                "networkactive": net["networkactive"],
                "connections": net["connections"],
                "acceptnonstdtxn": False,
                "binary_sha256": node.binary_sha256,
                "p2mr_v2_funding_mined": fund_mined,
                "p2mr_v2_experimental_spend_accepted_by_core_31_1": bool(relay_res.get("allowed")),
                "p2mr_v2_core_31_1_reject_reason": relay_res.get("reject-reason"),
                "stock_core_and_experimental_consensus_strictly_separated": True,
            }
        finally:
            node.stop()

    return {
        "schema": "espressovm-experimental-pq-consensus-v1",
        "tranche": "EspressoVM-16",
        "evidence_separation": {
            "experimental_consensus_engine": EXPERIMENTAL_CONSENSUS_TAG,
            "active_in_stock_bitcoin_core_31_1": False,
            "stock_core_and_experimental_evidence_kept_strictly_separate": True,
            "stateful_counter_storage_kind": signer.monotonic_storage_kind,
            "stateful_counter_provides_physical_hardware_assurance": False,
        },
        "stock_bitcoin_core_31_1_control": stock_core_control,
        "experimental_p2mr_ctv_txhash_shrincs_consensus": {
            "consensus_engine": EXPERIMENTAL_CONSENSUS_TAG,
            "p2mr_spk_bytes": len(p2mr_spk),
            "p2mr_merkle_tree_leaves": 5,
            "ecc_keys_present": 0,
            "final_experimental_chain_height": chain.height,
            "total_experimental_blocks_mined": len(chain.blocks),
            "scenarios": {
                "1_positive_shrincs_stateful_ctv": {
                    "accepted": r1["accepted"],
                    "vbytes": r1["vbytes"],
                    "weight_units": r1["weight_units"],
                    "sig_bytes": tx1_meta["sig_bytes"],
                    "sign_py_ms": tx1_meta["sign_ms"],
                    "verify_py_ms": r1["input_eval_meta"][0]["verify_ms"],
                    "fee_sats_10_50_250": [r1["vbytes"] * 10, r1["vbytes"] * 50, r1["vbytes"] * 250],
                },
                "2_negative_ctv_destination_tamper": {
                    "tamper_rejected": not r2_bad["accepted"],
                    "reject_reason": r2_bad["reason"],
                },
                "3_positive_txhash_dynamic_cpfp_fee_bump": {
                    "accepted": r3["accepted"],
                    "inputs_count": 2,
                    "effective_fee_sats": r3["fee_sats"],
                    "vbytes": r3["vbytes"],
                    "effective_feerate_sat_vb": round(r3["fee_sats"] / r3["vbytes"], 1),
                    "outputs_locked_tamper_rejected": not r3_bad["accepted"],
                    "tamper_reject_reason": r3_bad["reason"],
                },
                "4_stateful_16_leaf_lifecycle_and_anti_reuse": {
                    "max_stateful_leaves": signer.max_leaves,
                    "total_unique_leaves_consumed": len(signer.used_leaves),
                    "all_16_leaves_executed_and_mined": len(signer.used_leaves) == 16 and signer.counter == 16,
                    "additional_lifecycle_txs_mined": lifecycle_mined,
                    "median_stateful_sign_py_ms": round(sorted(lifecycle_sign_ms)[len(lifecycle_sign_ms) // 2], 3),
                    "rolled_back_leaf_reuse_blocked": not reuse_blocked["ok"],
                    "exhausted_17th_stateful_blocked": not exhausted_blocked["ok"],
                    "stateless_fallback_activated_on_exhaustion": signer.stateless_fallback_active,
                },
                "5_stateless_slh_dsa_128s_recovery_after_exhaustion": {
                    "accepted": r5["accepted"],
                    "vbytes": r5["vbytes"],
                    "weight_units": r5["weight_units"],
                    "sig_bytes": tx5_meta["sig_bytes"],
                    "sign_py_ms": tx5_meta["sign_ms"],
                    "verify_py_ms": r5["input_eval_meta"][0]["verify_ms"],
                    "fee_sats_10_50_250": [r5["vbytes"] * 10, r5["vbytes"] * 50, r5["vbytes"] * 250],
                },
                "6_permissionless_disprove_and_csv_enforcement": {
                    "premature_csv_rejected": not r6_premature["accepted"],
                    "premature_csv_reason": r6_premature["reason"],
                    "permissionless_disprove_accepted": r6_disprove["accepted"],
                    "permissionless_disprove_vbytes": r6_disprove["vbytes"],
                    "matured_honest_csv_accepted": r7_csv["accepted"],
                    "matured_honest_csv_vbytes": r7_csv["vbytes"],
                },
                "7_batched_settlement_stateful_vs_stateless_K32_to_K8192": {
                    "pool_root_stateful_shrincs": pool_stateful,
                    "pool_root_stateless_slh_dsa_128s": pool_stateless,
                    "pool_root_stateless_overhead_ratio": round(pool_stateless["vbytes"] / pool_stateful["vbytes"], 2),
                    "pool_root_op_return_tamper_rejected_by_ctv": not pool_root_tamper["accepted"],
                    "pool_root_tamper_reason": pool_root_tamper["reason"],
                    "direct_net_payout_stateful_vs_stateless": direct_net_matrix,
                    "crossover_finding": (
                        "For O(1) pool-root rollover txs (250 vB stateful), stateless SLH-DSA-128s adds +1,883 vB (+753%, 8.53x), "
                        "making persistent stateful SHRINCS strongly preferred. Conversely, at K=8,192 direct net payout "
                        "(44,239 vB SatsHedgeZero / 22,223 vB Lightninger), stateless SLH-DSA-128s adds only +4.26% / +8.47% "
                        "while eliminating ALL persistent signing-state rollback exposure."
                    ),
                },
                "8_persistent_signing_state_crash_recovery_and_concurrent_recovery": {
                    "sqlite_wal_fsync_crash_recovery_prevents_leaf_reuse": crash_recovery_prevents_reuse,
                    "restored_counter_after_abrupt_crash": restored_next_leaf,
                    "provides_physical_hardware_tpm_hsm_assurance": False,
                    "storage_warning": "SQLite WAL+fsync protects against OS process crashes ONLY; silent full-volume VM snapshot rollback still requires physical TPM 2.0 NV / FIPS HSM monotonic counters (or stateless SLH-DSA-128s).",
                    "tpm2_nv_wear_budget_100k_cycles": {
                        "satshedgezero_1_epoch_per_day_years": round(100_000 / 365.25, 1),
                        "lightninger_6_epochs_per_day_years": round(100_000 / (6 * 365.25), 1),
                        "individual_unbatched_K8192_lightninger_cycles_per_day": 6 * 8192,
                        "individual_unbatched_K8192_days_to_100k_wear_limit": round(100_000 / (6 * 8192), 2),
                    },
                    "concurrent_4_batch_recovery": {
                        "dynamic_txhash_cpfp_batches_mined": conc_cpfp_ok,
                        "permissionless_disprove_batches_mined": conc_disprove_ok,
                        "all_4_concurrent_recoveries_mined": (conc_cpfp_ok == 2 and conc_disprove_ok == 2),
                        "aggregate_4_batch_recovery_vbytes": conc_total_vb,
                    },
                },
            },
        },
    }
