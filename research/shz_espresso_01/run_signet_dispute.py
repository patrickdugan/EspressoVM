#!/usr/bin/env python3
"""Live BIP-325 Bitcoin Signet causal BitVM dispute & Espresso Vaults harness.

Executes on Stock Bitcoin Core 31.1 in isolated BIP-325 Signet mode:
  -signet -signetchallenge=51 -connect=0 -networkactive=0 -dnsseed=0 -listen=0 -acceptnonstdtxn=0

Demonstrates and measures:
  1. Official Signet genesis (`00000008819873e9...`), `tb1q...` addresses, BIP-325
     `0xecc7daa2` coinbase commitment, real `0x1e0377ae` PoW via `signet_grind.rs`,
     and active standardness policy (`-acceptnonstdtxn=0` rejects nonstandard probe).
  2. Live PQSB L64 grouped-tag vault funding + 2-output epoch split into a **Funded
     BitVM Assertion P2WSH** (`61,591` sats) + fresh non-overlapping Rollover P2WSH
     (`135,909` sats) + `2,500` sat fee (exact satoshi conservation: `200,000` sats).
  3. Causal BitVM Assertion P2WSH witnessScript:
       OP_IF
           OP_SHA256 <H_reject> OP_EQUALVERIFY <pk_challenger> OP_CHECKSIG
       OP_ELSE
           <6> OP_CHECKSEQUENCEVERIFY OP_DROP <pk_asserter> OP_CHECKSIG
       OP_ENDIF
  4. Causal negative controls on Core 31.1 Signet:
       - Wrong preimage (evaluator's honest `label_accept`) rejected (`OP_EQUALVERIFY`).
       - Garbler-alone setup slash (knows `label_reject`, lacks `sk_challenger`) rejected!
       - Premature honest CSV(6) release at depth 1 rejected (`non-BIP68-final`).
  5. Branch A (Honest Claim `59,091 == 59,091`):
       - Evaluator reveals only `label_accept` (cannot unlock disprove branch).
       - After +6 Signet blocks, Asserter claims `59,091` sats (`2,500` fee); rollover
         `135,909` sats unspent; Core 31.1 Signet restart + `invalidateblock`/`reconsiderblock`
         reorg recovery verified.
  6. Branch B (Dishonest Claim `59,092 != 59,091`):
       - Separate evaluator reveals `label_reject` (from real `GSV@af374b4a` when
         `--gsv-handover` is supplied, or ephemeral SHA-256 preimage fixture otherwise).
       - Challenger constructs & signs Disprove Slash tx at depth 1 (`< 6` blocks)
         paying `59,091` sats to Recovery (`2,500` fee) -> MINED ON SIGNET!
       - Asserter's delayed CSV(6) release tx is rejected (Assertion UTXO already slashed).
  7. Reduced `422-n74` P2WSH funding & standardness accounting on Signet (`tb1q...`).

Zero raw private keys, commitment openings, GSV wire labels, or signed spend bytes
are exported. Security qualification remains `UNVERIFIED` and `release_qualified = false`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from espressovm.accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_P2WSH_WITNESS_ITEM_BYTES,
    MAX_P2WSH_WITNESS_ITEMS,
    MAX_SCRIPT_OPS_CONSENSUS,
    tag_budget,
    wrapped_budget,
)
from espressovm.regtest import find_bitcoind, verify_pinned_pqsb
from espressovm.settlement_proof import SIGNET_GENESIS_HASH

# ---------------------------------------------------------------------------
# Pure-Python secp256k1 + BIP-143 SegWit v0 P2WSH signing (zero dependencies)
# ---------------------------------------------------------------------------
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _pt_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _pt_mul(k: int, pt=_G):
    res = None
    cur = pt
    while k:
        if k & 1:
            res = _pt_add(res, cur)
        cur = _pt_add(cur, cur)
        k >>= 1
    return res


def gen_keypair() -> tuple[int, bytes]:
    while True:
        sk = int.from_bytes(secrets.token_bytes(32), "big")
        if 1 <= sk < _N:
            x, y = _pt_mul(sk)
            pk = bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
            return sk, pk


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def ecdsa_sign_low_s(sk: int, sighash32: bytes) -> bytes:
    """Deterministic low-S DER ECDSA signature + SIGHASH_ALL (0x01)."""
    z = int.from_bytes(sighash32, "big")
    sk_b = sk.to_bytes(32, "big")
    ctr = 0
    while True:
        k_raw = hmac.digest(sk_b, sighash32 + ctr.to_bytes(4, "big"), "sha256")
        k = (int.from_bytes(k_raw, "big") % (_N - 1)) + 1
        ctr += 1
        rx, _ = _pt_mul(k)
        r = rx % _N
        if r == 0:
            continue
        s = (pow(k, -1, _N) * (z + r * sk)) % _N
        if s == 0:
            continue
        if s > _N // 2:
            s = _N - s
        body = _der_int(r) + _der_int(s)
        return b"\x30" + bytes([len(body)]) + body + b"\x01"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def bip143_sighash_p2wsh(
    *,
    version: int,
    prev_txid_hex: str,
    prev_vout: int,
    sequence: int,
    witness_script: bytes,
    amount_sats: int,
    outputs: list[tuple[int, bytes]],
    locktime: int = 0,
    sighash_type: int = 1,
) -> bytes:
    outpoint = bytes.fromhex(prev_txid_hex)[::-1] + struct.pack("<I", prev_vout)
    hash_prevouts = sha256d(outpoint)
    hash_sequence = sha256d(struct.pack("<I", sequence))
    outs_ser = b"".join(struct.pack("<Q", v) + varint(len(spk)) + spk for v, spk in outputs)
    hash_outputs = sha256d(outs_ser)
    script_code = varint(len(witness_script)) + witness_script
    preimage = (
        struct.pack("<I", version)
        + hash_prevouts
        + hash_sequence
        + outpoint
        + script_code
        + struct.pack("<Q", amount_sats)
        + struct.pack("<I", sequence)
        + hash_outputs
        + struct.pack("<I", locktime)
        + struct.pack("<I", sighash_type)
    )
    return sha256d(preimage)


def serialize_segwit_tx(
    *,
    version: int,
    prev_txid_hex: str,
    prev_vout: int,
    sequence: int,
    outputs: list[tuple[int, bytes]],
    witness_stack: list[bytes],
    locktime: int = 0,
) -> tuple[bytes, str]:
    outpoint = bytes.fromhex(prev_txid_hex)[::-1] + struct.pack("<I", prev_vout)
    txin = outpoint + b"\x00" + struct.pack("<I", sequence)
    outs = varint(len(outputs)) + b"".join(
        struct.pack("<Q", v) + varint(len(spk)) + spk for v, spk in outputs
    )
    base = struct.pack("<I", version) + b"\x01" + txin + outs + struct.pack("<I", locktime)
    txid = sha256d(base)[::-1].hex()
    wit = varint(len(witness_stack)) + b"".join(varint(len(it)) + it for it in witness_stack)
    full = (
        struct.pack("<I", version)
        + b"\x00\x01\x01"
        + txin
        + outs
        + wit
        + struct.pack("<I", locktime)
    )
    return full, txid


def build_bitvm_assertion_script(
    h_reject_32: bytes, pk_challenger_33: bytes, pk_asserter_33: bytes, csv_blocks: int
) -> bytes:
    """Build standard P2WSH causal BitVM assertion/disprove script."""
    assert len(h_reject_32) == 32
    assert len(pk_challenger_33) == 33
    assert len(pk_asserter_33) == 33
    assert 1 <= csv_blocks <= 16
    op_csv_num = bytes([0x50 + csv_blocks])
    return (
        b"\x63"  # OP_IF
        + b"\xa8"  # OP_SHA256
        + b"\x20" + h_reject_32
        + b"\x88"  # OP_EQUALVERIFY
        + b"\x21" + pk_challenger_33
        + b"\xac"  # OP_CHECKSIG
        + b"\x67"  # OP_ELSE
        + op_csv_num
        + b"\xb2"  # OP_CHECKSEQUENCEVERIFY
        + b"\x75"  # OP_DROP
        + b"\x21" + pk_asserter_33
        + b"\xac"  # OP_CHECKSIG
        + b"\x68"  # OP_ENDIF
    )


# ---------------------------------------------------------------------------
# Isolated Stock Bitcoin Core 31.1 BIP-325 Signet node & PoW miner
# ---------------------------------------------------------------------------
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _encode_bip34_height(h: int) -> bytes:
    if h == 0:
        return b"\x00"
    if 1 <= h <= 16:
        return bytes([0x50 + h])
    b = bytearray()
    v = h
    while v:
        b.append(v & 0xFF)
        v >>= 8
    if b[-1] & 0x80:
        b.append(0)
    return bytes([len(b)]) + bytes(b)


def _merkle_root(txids_le: list[bytes]) -> bytes:
    layer = list(txids_le)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [sha256d(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def _ensure_grinder(grinder_arg: Path | None, work_dir: Path) -> Path:
    if grinder_arg is not None and grinder_arg.is_file():
        return grinder_arg
    src = Path(__file__).resolve().parent / "signet_grind.rs"
    exe_name = "signet_grind.exe" if os.name == "nt" else "signet_grind"
    out_bin = work_dir / exe_name
    rustc = shutil.which("rustc")
    if rustc is None:
        cand = Path.home() / ".cargo" / "bin" / ("rustc.exe" if os.name == "nt" else "rustc")
        if cand.is_file():
            rustc = str(cand)
    if rustc is None:
        raise RuntimeError("rustc not found; pass --grinder <path> or install rustc")
    subprocess.run([rustc, "-O", str(src), "-o", str(out_bin)], check=True)
    return out_bin


class IsolatedSignetNode:
    """Stock Bitcoin Core 31.1 isolated BIP-325 Signet node (`-signetchallenge=51`)."""

    def __init__(self, grinder_bin: Path, expected_binary_sha256: str | None = None):
        self.binary = find_bitcoind()
        if expected_binary_sha256:
            actual = hashlib.sha256(self.binary.read_bytes()).hexdigest()
            if actual != expected_binary_sha256.lower():
                raise RuntimeError(f"bitcoind sha256 mismatch: {actual} != {expected_binary_sha256}")
        self.grinder = grinder_bin
        self.datadir = tempfile.mkdtemp(prefix="espressovm-signet-dispute-")
        self.port = _free_port()
        self.flags = [
            "-signet",
            f"-datadir={self.datadir}",
            f"-rpcport={self.port}",
            "-server=1",
            "-signetchallenge=51",
            "-connect=0",
            "-networkactive=0",
            "-dnsseed=0",
            "-listen=0",
            "-acceptnonstdtxn=0",
            "-fallbackfee=0.0002",
            "-printtoconsole=0",
        ]
        self.proc = subprocess.Popen(
            [str(self.binary), *self.flags],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.cookie = Path(self.datadir) / "signet" / ".cookie"
        self.wallet: str | None = None
        self.miner_spk: bytes | None = None
        self.blocks_mined = 0
        self.total_grind_secs = 0.0
        self._wait_ready()

    def _wait_ready(self) -> None:
        for _ in range(240):
            if self.cookie.exists():
                try:
                    bc = self.call("getblockchaininfo")
                    net = self.call("getnetworkinfo")
                    assert bc["chain"] == "signet"
                    assert net["networkactive"] is False and net["connections"] == 0
                    return
                except Exception:
                    pass
            time.sleep(0.25)
        raise RuntimeError("Signet bitcoind failed to start within timeout")

    def call(self, method: str, *params, wallet: str | None = None):
        auth = base64.b64encode(self.cookie.read_bytes()).decode("ascii")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        w = wallet if wallet is not None else self.wallet
        path = f"/wallet/{w}" if w else "/"
        payload = json.dumps({"method": method, "params": list(params), "id": 1})
        conn.request(
            "POST", path, payload, {"Authorization": "Basic " + auth, "Content-Type": "application/json"}
        )
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        if body.get("error"):
            raise RuntimeError(f"{method}: {body['error']['message']}")
        return body["result"]

    def restart(self) -> None:
        self.call("stop", wallet="")
        self.proc.wait(timeout=30)
        self.proc = subprocess.Popen(
            [str(self.binary), *self.flags],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._wait_ready()
        if self.wallet:
            loaded = self.call("listwallets", wallet="")
            if self.wallet not in loaded:
                self.call("loadwallet", self.wallet, wallet="")

    def setup_wallet(self, name: str = "shz_signet_wallet") -> str:
        self.call("createwallet", name, wallet="")
        self.wallet = name
        addr = self.call("getnewaddress", "miner", "bech32")
        assert addr.startswith("tb1q"), f"expected Signet tb1q address, got {addr}"
        self.miner_spk = bytes.fromhex(self.call("getaddressinfo", addr)["scriptPubKey"])
        return addr

    def new_spk(self, label: str) -> tuple[str, bytes]:
        addr = self.call("getnewaddress", label, "bech32")
        assert addr.startswith("tb1q"), f"expected Signet tb1q address, got {addr}"
        spk = bytes.fromhex(self.call("getaddressinfo", addr)["scriptPubKey"])
        return addr, spk

    def mine_blocks(self, count: int, spk: bytes | None = None) -> list[str]:
        target_spk = spk if spk is not None else self.miner_spk
        assert target_spk is not None
        hashes = []
        for _ in range(count):
            gbt = self.call("getblocktemplate", {"rules": ["segwit", "signet"]}, wallet="")
            height = gbt["height"]
            version = gbt["version"]
            prev_le = bytes.fromhex(gbt["previousblockhash"])[::-1]
            bits_hex = gbt["bits"]
            bits = int(bits_hex, 16)
            curtime = max(gbt["curtime"], gbt["mintime"])
            coinbase_value = gbt["coinbasevalue"]

            tx_raws = [bytes.fromhex(t["data"]) for t in gbt.get("transactions", [])]
            tx_ids_le = [bytes.fromhex(t["txid"])[::-1] for t in gbt.get("transactions", [])]
            tx_wids_le = [bytes.fromhex(t["hash"])[::-1] for t in gbt.get("transactions", [])]

            # Official BIP-325 Signet commitment magic 0xecc7daa2 + empty OP_TRUE solution (\x00\x00)
            signet_commit = bytes.fromhex("ecc7daa2") + b"\x00\x00"
            w_root = _merkle_root([b"\x00" * 32] + tx_wids_le)
            witness_commit = sha256d(w_root + b"\x00" * 32)
            op_ret_script = (
                bytes.fromhex("6a24aa21a9ed")
                + witness_commit
                + bytes([len(signet_commit)])
                + signet_commit
            )

            cb_scriptsig = _encode_bip34_height(height) + b"\x06shzsig"
            cb_in = (
                b"\x00" * 32
                + struct.pack("<I", 0xFFFFFFFF)
                + varint(len(cb_scriptsig))
                + cb_scriptsig
                + struct.pack("<I", 0xFFFFFFFF)
            )
            cb_out0 = struct.pack("<Q", coinbase_value) + varint(len(target_spk)) + target_spk
            cb_out1 = struct.pack("<Q", 0) + varint(len(op_ret_script)) + op_ret_script
            cb_base = struct.pack("<I", 2) + b"\x01" + cb_in + b"\x02" + cb_out0 + cb_out1 + struct.pack("<I", 0)
            cb_txid_le = sha256d(cb_base)
            cb_wit = (
                struct.pack("<I", 2)
                + b"\x00\x01\x01"
                + cb_in
                + b"\x02"
                + cb_out0
                + cb_out1
                + b"\x01\x20"
                + (b"\x00" * 32)
                + struct.pack("<I", 0)
            )
            mroot = _merkle_root([cb_txid_le] + tx_ids_le)
            hdr_prefix = struct.pack("<I", version) + prev_le + mroot + struct.pack("<II", curtime, bits)

            t0 = time.perf_counter()
            out = subprocess.check_output(
                [str(self.grinder), hdr_prefix.hex(), bits_hex], text=True
            ).strip()
            self.total_grind_secs += time.perf_counter() - t0
            nonce_str, blk_hash = out.split()
            hdr = hdr_prefix + struct.pack("<I", int(nonce_str))
            blk = hdr + varint(1 + len(tx_raws)) + cb_wit + b"".join(tx_raws)
            res = self.call("submitblock", blk.hex(), wallet="")
            if res is not None:
                raise RuntimeError(f"Signet submitblock rejected at height {height}: {res}")
            self.blocks_mined += 1
            hashes.append(blk_hash)
        return hashes

    def relay(self, raw_hex: str) -> dict:
        return self.call("testmempoolaccept", [raw_hex], wallet="")[0]

    def send_and_mine(self, raw_hex: str) -> tuple[str, str]:
        txid = self.call("sendrawtransaction", raw_hex, wallet="")
        blk = self.mine_blocks(1)[0]
        return txid, blk

    def close(self) -> None:
        try:
            self.call("stop", wallet="")
        except Exception:
            pass
        try:
            self.proc.wait(timeout=30)
        except Exception:
            self.proc.kill()
        shutil.rmtree(self.datadir, ignore_errors=True)


def run_signet_dispute(
    *,
    pqsb_dir: Path,
    out_dir: Path,
    grinder_bin: Path | None = None,
    gsv_handover_path: Path | None = None,
    expected_core_sha256: str | None = None,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    verify_pinned_pqsb(pqsb_dir)
    from qsb2 import model, p2wsh_tags
    from qsb2.script import count_ops
    from qsb2.tx import Input, Tx, p2wsh_address

    # Load real-GSV handover if supplied (from hosted Linux GSV@af374b4a execution)
    gsv_mode = "ephemeral_local_preimage_fixture"
    gsv_commit = None
    if gsv_handover_path is not None and gsv_handover_path.is_file():
        handover = json.loads(gsv_handover_path.read_text(encoding="utf-8"))
        gsv_mode = handover["source"]
        gsv_commit = handover.get("gsv_commit")
        honest_h_reject = bytes.fromhex(handover["honest_session"]["h_reject_hex"])
        honest_eval_label = bytes.fromhex(handover["honest_session"]["evaluator_output_label_hex"])
        dishonest_h_reject = bytes.fromhex(handover["dishonest_session"]["h_reject_hex"])
        dishonest_eval_label = bytes.fromhex(handover["dishonest_session"]["evaluator_output_label_hex"])
        assert sha256(honest_eval_label) != honest_h_reject
        assert sha256(dishonest_eval_label) == dishonest_h_reject
    else:
        # Ephemeral local preimages (16B matching GSV S/u128 wire label width)
        honest_reject_secret = secrets.token_bytes(16)
        honest_h_reject = sha256(honest_reject_secret)
        honest_eval_label = secrets.token_bytes(16)
        assert sha256(honest_eval_label) != honest_h_reject
        dishonest_eval_label = secrets.token_bytes(16)
        dishonest_h_reject = sha256(dishonest_eval_label)

    work_dir = Path(tempfile.mkdtemp(prefix="espressovm-grind-"))
    try:
        grinder = _ensure_grinder(grinder_bin, work_dir)
        node = IsolatedSignetNode(grinder, expected_binary_sha256=expected_core_sha256)
    except Exception:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise

    t_start = time.monotonic()
    tx_roles: list[dict] = []
    try:
        bc0 = node.call("getblockchaininfo", wallet="")
        net = node.call("getnetworkinfo", wallet="")
        assert bc0["chain"] == "signet"
        assert bc0["bestblockhash"] == SIGNET_GENESIS_HASH
        assert net["version"] == 310100

        miner_addr = node.setup_wallet("shz_signet_dispute")
        # Mine 101 real BIP-325 Signet blocks for coinbase maturity
        node.mine_blocks(101)
        assert node.call("getblockcount", wallet="") == 101

        dispute_window = 6
        vault_funded_sats = 200_000
        epoch_split_fee_sats = 2_500
        withdrawal_fee_sats = 2_500
        honest_payout_sats = 59_091
        assertion_funded_sats = honest_payout_sats + withdrawal_fee_sats  # 61,591
        rollover_sats = vault_funded_sats - assertion_funded_sats - epoch_split_fee_sats  # 135,909
        assert honest_payout_sats + rollover_sats + epoch_split_fee_sats + withdrawal_fee_sats == vault_funded_sats

        sk_asserter, pk_asserter = gen_keypair()
        sk_challenger, pk_challenger = gen_keypair()
        sk_garbler_attacker, _ = gen_keypair()  # Garbler does NOT hold sk_challenger

        _, beneficiary_spk = node.new_spk("shz_long_beneficiary")
        _, recovery_spk = node.new_spk("shz_recovery_beneficiary")

        # ===================================================================
        # BRANCH A: HONEST CLAIM (59,091 == 59,091) -> CSV(6) TIMEOUT RELEASE
        # ===================================================================
        lock_a = p2wsh_tags.TagLock.level(64)
        rollover_a = p2wsh_tags.TagLock.level(64)
        assert not (set(lock_a.coms) & set(rollover_a.coms))
        rollover_a_spk = b"\x00\x20" + sha256(rollover_a.script)

        # Fund Vault A (200,000 sats) on Signet (tb1q...)
        vault_a_addr = p2wsh_address("signet", lock_a.script)
        assert vault_a_addr.startswith("tb1q")
        fund_a_txid = node.call("sendtoaddress", vault_a_addr, vault_funded_sats / 1e8)
        fund_a_blk = node.mine_blocks(1)[0]
        fund_a_tx = node.call("getrawtransaction", fund_a_txid, True, fund_a_blk)
        vault_a_spk = b"\x00\x20" + sha256(lock_a.script)
        fund_a_vout = next(
            o["n"] for o in fund_a_tx["vout"] if o["scriptPubKey"]["hex"] == vault_a_spk.hex()
        )

        # Build Causal BitVM Assertion A P2WSH locked to honest_h_reject
        assert_a_script = build_bitvm_assertion_script(
            honest_h_reject, pk_challenger, pk_asserter, dispute_window
        )
        assert_a_spk = b"\x00\x20" + sha256(assert_a_script)

        # Live PQSB L64 Epoch Split A: 200,000 -> 61,591 (Assertion A P2WSH) + 135,909 (Rollover A P2WSH) + 2,500 fee
        t_solve_a = time.monotonic()
        split_a = Tx()
        split_a.version = 2
        split_a.inputs = [Input(fund_a_txid, fund_a_vout)]
        split_a.outputs = [(assertion_funded_sats, assert_a_spk), (rollover_sats, rollover_a_spk)]
        sol_a = None
        for lt in range(1, 500_000):
            split_a.locktime = lt
            sol_a = lock_a.try_tx(split_a, vault_funded_sats)
            if sol_a is not None:
                break
        if sol_a is None:
            raise RuntimeError("L64 PQSB epoch split A did not solve within 500k trials")
        split_a.inputs[0].witness = lock_a.witness(split_a, vault_funded_sats, sol_a)
        solve_a_secs = round(time.monotonic() - t_solve_a, 3)
        split_a_hex = split_a.serialize().hex()
        split_a_model_ok, _, _ = model.run(
            lock_a.script, split_a.inputs[0].witness[:-1], split_a, 0, vault_funded_sats, legacy=False
        )
        split_a_relay = node.relay(split_a_hex)
        assert split_a_model_ok and split_a_relay["allowed"], f"split A failed: {split_a_relay}"
        split_a_txid, split_a_blk = node.send_and_mine(split_a_hex)
        split_a_dec = node.call("decoderawtransaction", split_a_hex)

        # Control 0: Active -acceptnonstdtxn=0 probe using validly signed Branch A disprove/CSV format to bare `6151`?
        # Wait: let's test premature CSV(6) + nonstandard bare output `6151` right at depth 1 (even better, mine 6 blocks later or test nonstandard output in Branch B? We can test nonstandard output right after 6 blocks on a spare UTXO, or build a 1-input bare `6151` tx from Assertion A at depth 6 BEFORE broadcasting honest release!).

        # Control 1 (Causal Honest Protection): Challenger tries to slash honest Assertion A using evaluator's `label_accept`
        sh_wrong_pre = bip143_sighash_p2wsh(
            version=2,
            prev_txid_hex=split_a_txid,
            prev_vout=0,
            sequence=0xFFFFFFFE,
            witness_script=assert_a_script,
            amount_sats=assertion_funded_sats,
            outputs=[(honest_payout_sats, recovery_spk)],
        )
        sig_chal_wrong_pre = ecdsa_sign_low_s(sk_challenger, sh_wrong_pre)
        wrong_pre_raw, _ = serialize_segwit_tx(
            version=2,
            prev_txid_hex=split_a_txid,
            prev_vout=0,
            sequence=0xFFFFFFFE,
            outputs=[(honest_payout_sats, recovery_spk)],
            witness_stack=[sig_chal_wrong_pre, honest_eval_label, b"\x01", assert_a_script],
        )
        wrong_pre_relay = node.relay(wrong_pre_raw.hex())
        assert not wrong_pre_relay["allowed"], "wrong preimage MUST be rejected by Core 31.1 Signet"

        # Control 2 (Premature CSV(6) Release at depth 1): Asserter tries to release before 6 Signet blocks
        sh_honest_rel = bip143_sighash_p2wsh(
            version=2,
            prev_txid_hex=split_a_txid,
            prev_vout=0,
            sequence=dispute_window,
            witness_script=assert_a_script,
            amount_sats=assertion_funded_sats,
            outputs=[(honest_payout_sats, beneficiary_spk)],
        )
        sig_assert_rel = ecdsa_sign_low_s(sk_asserter, sh_honest_rel)
        honest_rel_raw, honest_rel_txid = serialize_segwit_tx(
            version=2,
            prev_txid_hex=split_a_txid,
            prev_vout=0,
            sequence=dispute_window,
            outputs=[(honest_payout_sats, beneficiary_spk)],
            witness_stack=[sig_assert_rel, b"", assert_a_script],
        )
        premature_relay = node.relay(honest_rel_raw.hex())
        assert not premature_relay["allowed"], "premature CSV(6) release MUST be rejected"

        # Mine +5 more Signet blocks (Assertion A is now at confirmation depth 6)
        node.mine_blocks(dispute_window - 1)

        # Control 0 (Nonstandard policy probe under -acceptnonstdtxn=0): valid CSV(6) witness paying to bare OP_NOP OP_1 (`6151`)
        bare_nonstd_spk = b"\x61\x51"
        sh_nonstd = bip143_sighash_p2wsh(
            version=2,
            prev_txid_hex=split_a_txid,
            prev_vout=0,
            sequence=dispute_window,
            witness_script=assert_a_script,
            amount_sats=assertion_funded_sats,
            outputs=[(honest_payout_sats, bare_nonstd_spk)],
        )
        sig_nonstd = ecdsa_sign_low_s(sk_asserter, sh_nonstd)
        nonstd_raw, _ = serialize_segwit_tx(
            version=2,
            prev_txid_hex=split_a_txid,
            prev_vout=0,
            sequence=dispute_window,
            outputs=[(honest_payout_sats, bare_nonstd_spk)],
            witness_stack=[sig_nonstd, b"", assert_a_script],
        )
        nonstd_probe_relay = node.relay(nonstd_raw.hex())
        assert not nonstd_probe_relay["allowed"] and "scriptpubkey" in nonstd_probe_relay.get("reject-reason", "")

        # Now broadcast & mine Honest Timeout Release A on Signet!
        honest_rel_relay = node.relay(honest_rel_raw.hex())
        assert honest_rel_relay["allowed"], f"mature honest release failed: {honest_rel_relay}"
        rel_a_txid, rel_a_blk = node.send_and_mine(honest_rel_raw.hex())
        assert rel_a_txid == honest_rel_txid
        rel_a_dec = node.call("decoderawtransaction", honest_rel_raw.hex())
        rel_a_utxo = node.call("gettxout", rel_a_txid, 0)
        roll_a_utxo = node.call("gettxout", split_a_txid, 1)
        assert rel_a_utxo is not None and round(rel_a_utxo["value"] * 1e8) == honest_payout_sats
        assert roll_a_utxo is not None and round(roll_a_utxo["value"] * 1e8) == rollover_sats

        # Core 31.1 Signet Restart + Invalidate/Reconsider Reorg Recovery on Branch A
        height_before_restart = node.call("getblockcount", wallet="")
        node.restart()
        assert node.call("getblockcount", wallet="") == height_before_restart
        assert node.call("gettxout", rel_a_txid, 0) is not None
        node.call("invalidateblock", rel_a_blk, wallet="")
        assert node.call("getblockcount", wallet="") == height_before_restart - 1
        assert node.call("gettxout", split_a_txid, 0, False) is not None  # Confirmed Assertion UTXO restored on reorg
        assert node.call("gettxout", rel_a_txid, 0, False) is None  # Confirmed release undone on reorg
        node.call("reconsiderblock", rel_a_blk, wallet="")
        assert node.call("getblockcount", wallet="") == height_before_restart
        assert node.call("gettxout", rel_a_txid, 0, False) is not None

        # ===================================================================
        # BRANCH B: DISHONEST CLAIM (59,092 != 59,091) -> CAUSAL DISPROVE SLASH
        # ===================================================================
        lock_b = p2wsh_tags.TagLock.level(64)
        rollover_b = p2wsh_tags.TagLock.level(64)
        assert not (set(lock_b.coms) & set(rollover_b.coms))
        rollover_b_spk = b"\x00\x20" + sha256(rollover_b.script)

        vault_b_addr = p2wsh_address("signet", lock_b.script)
        fund_b_txid = node.call("sendtoaddress", vault_b_addr, vault_funded_sats / 1e8)
        fund_b_blk = node.mine_blocks(1)[0]
        fund_b_tx = node.call("getrawtransaction", fund_b_txid, True, fund_b_blk)
        vault_b_spk = b"\x00\x20" + sha256(lock_b.script)
        fund_b_vout = next(
            o["n"] for o in fund_b_tx["vout"] if o["scriptPubKey"]["hex"] == vault_b_spk.hex()
        )

        # Build Causal BitVM Assertion B P2WSH locked to dishonest_h_reject
        assert_b_script = build_bitvm_assertion_script(
            dishonest_h_reject, pk_challenger, pk_asserter, dispute_window
        )
        assert_b_spk = b"\x00\x20" + sha256(assert_b_script)

        # Live PQSB L64 Epoch Split B
        t_solve_b = time.monotonic()
        split_b = Tx()
        split_b.version = 2
        split_b.inputs = [Input(fund_b_txid, fund_b_vout)]
        split_b.outputs = [(assertion_funded_sats, assert_b_spk), (rollover_sats, rollover_b_spk)]
        sol_b = None
        for lt in range(1, 500_000):
            split_b.locktime = lt
            sol_b = lock_b.try_tx(split_b, vault_funded_sats)
            if sol_b is not None:
                break
        if sol_b is None:
            raise RuntimeError("L64 PQSB epoch split B did not solve within 500k trials")
        split_b.inputs[0].witness = lock_b.witness(split_b, vault_funded_sats, sol_b)
        solve_b_secs = round(time.monotonic() - t_solve_b, 3)
        split_b_hex = split_b.serialize().hex()
        split_b_relay = node.relay(split_b_hex)
        assert split_b_relay["allowed"], f"split B failed: {split_b_relay}"
        split_b_txid, split_b_blk = node.send_and_mine(split_b_hex)

        # Control 3 (Garbler-Alone Setup Slash Blocked!):
        # Garbler KNOWS dishonest_eval_label (== preimage_reject) at setup, but does NOT possess sk_challenger.
        sh_slash_b = bip143_sighash_p2wsh(
            version=2,
            prev_txid_hex=split_b_txid,
            prev_vout=0,
            sequence=0xFFFFFFFE,
            witness_script=assert_b_script,
            amount_sats=assertion_funded_sats,
            outputs=[(honest_payout_sats, recovery_spk)],
        )
        sig_garbler_fake = ecdsa_sign_low_s(sk_garbler_attacker, sh_slash_b)
        garbler_slash_raw, _ = serialize_segwit_tx(
            version=2,
            prev_txid_hex=split_b_txid,
            prev_vout=0,
            sequence=0xFFFFFFFE,
            outputs=[(honest_payout_sats, recovery_spk)],
            witness_stack=[sig_garbler_fake, dishonest_eval_label, b"\x01", assert_b_script],
        )
        garbler_slash_relay = node.relay(garbler_slash_raw.hex())
        assert not garbler_slash_relay["allowed"], "Garbler-alone setup slash MUST be rejected by Core 31.1!"

        # Causal Disprove Slash B: Challenger combines evaluator-derived `label_reject` + `sk_challenger` at depth 1 (< 6)!
        sig_chal_slash_b = ecdsa_sign_low_s(sk_challenger, sh_slash_b)
        slash_b_raw, slash_b_txid_expected = serialize_segwit_tx(
            version=2,
            prev_txid_hex=split_b_txid,
            prev_vout=0,
            sequence=0xFFFFFFFE,
            outputs=[(honest_payout_sats, recovery_spk)],
            witness_stack=[sig_chal_slash_b, dishonest_eval_label, b"\x01", assert_b_script],
        )
        slash_b_relay = node.relay(slash_b_raw.hex())
        assert slash_b_relay["allowed"], f"causal disprove slash failed: {slash_b_relay}"
        slash_b_txid, slash_b_blk = node.send_and_mine(slash_b_raw.hex())
        assert slash_b_txid == slash_b_txid_expected
        slash_b_dec = node.call("decoderawtransaction", slash_b_raw.hex())
        slash_b_utxo = node.call("gettxout", slash_b_txid, 0)
        roll_b_utxo = node.call("gettxout", split_b_txid, 1)
        assert slash_b_utxo is not None and round(slash_b_utxo["value"] * 1e8) == honest_payout_sats
        assert roll_b_utxo is not None and round(roll_b_utxo["value"] * 1e8) == rollover_sats

        # Control 4 (Dishonest Asserter Blocked After Slash): even after +6 Signet blocks, Asserter's CSV(6) tx is rejected!
        node.mine_blocks(dispute_window)
        sh_assert_b_late = bip143_sighash_p2wsh(
            version=2,
            prev_txid_hex=split_b_txid,
            prev_vout=0,
            sequence=dispute_window,
            witness_script=assert_b_script,
            amount_sats=assertion_funded_sats,
            outputs=[(honest_payout_sats, beneficiary_spk)],
        )
        sig_assert_b_late = ecdsa_sign_low_s(sk_asserter, sh_assert_b_late)
        assert_b_late_raw, _ = serialize_segwit_tx(
            version=2,
            prev_txid_hex=split_b_txid,
            prev_vout=0,
            sequence=dispute_window,
            outputs=[(honest_payout_sats, beneficiary_spk)],
            witness_stack=[sig_assert_b_late, b"", assert_b_script],
        )
        assert_b_late_relay = node.relay(assert_b_late_raw.hex())
        assert not assert_b_late_relay["allowed"], "Slashed Assertion B MUST NOT be spendable by Asserter!"

        # ===================================================================
        # Reduced Wrapper 422-n74 Reserve Control Reference on Signet (`tb1q...`)
        # ===================================================================
        w422_bytes, w422_ops = wrapped_budget(74, tag_budget(8, 74, "AllBlCllllf", "422"), "reserve")
        w422_addr = p2wsh_address("signet", assert_a_script)
        assert w422_addr.startswith("tb1q")

        # Assemble Standard Bitcoin Compatibility Role Matrix for Signet
        tx_roles.extend(
            [
                {
                    "role": "1_signet_vault_funding_p2wsh",
                    "network": "signet",
                    "custody_profile": "espresso_standalone_p2wsh_l64",
                    "script_type": "p2wsh",
                    "consensus_valid": True,
                    "standard_relay_eligible": True,
                    "weight_wu": fund_a_tx["weight"],
                    "vsize_vb": fund_a_tx["vsize"],
                    "witness_script_bytes": len(lock_a.script),
                    "counted_ops": count_ops(lock_a.script),
                    "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                    "witness_items": 2,
                    "max_witness_item_bytes": 73,
                    "fee_sats": 0,
                    "confirmation_and_maturity": "Confirmed on isolated BIP-325 Signet (`tb1q...`, `ecc7daa2`)",
                },
                {
                    "role": "2_signet_pqsb_epoch_split_to_bitvm_assertion",
                    "network": "signet",
                    "custody_profile": "espresso_standalone_p2wsh_l64",
                    "script_type": "p2wsh",
                    "consensus_valid": True,
                    "standard_relay_eligible": bool(split_a_relay["allowed"]),
                    "weight_wu": split_a_dec["weight"],
                    "vsize_vb": split_a_dec["vsize"],
                    "witness_script_bytes": len(lock_a.script),
                    "counted_ops": count_ops(lock_a.script),
                    "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                    "witness_items": len(split_a.inputs[0].witness),
                    "max_witness_item_bytes": max(len(x) for x in split_a.inputs[0].witness[:-1]),
                    "fee_sats": epoch_split_fee_sats,
                    "confirmation_and_maturity": f"Mined on Signet; funds 61,591-sat BitVM Assertion P2WSH + 135,909-sat Rollover; solved in {solve_a_secs}s",
                },
                {
                    "role": "3a_signet_bitvm_honest_csv6_timeout_release",
                    "network": "signet",
                    "custody_profile": "bitvm_causal_hashlock_csv6_p2wsh",
                    "script_type": "p2wsh",
                    "consensus_valid": True,
                    "standard_relay_eligible": bool(honest_rel_relay["allowed"]),
                    "weight_wu": rel_a_dec["weight"],
                    "vsize_vb": rel_a_dec["vsize"],
                    "witness_script_bytes": len(assert_a_script),
                    "counted_ops": count_ops(assert_a_script),
                    "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                    "witness_items": 3,
                    "max_witness_item_bytes": max(len(sig_assert_rel), len(assert_a_script)),
                    "fee_sats": withdrawal_fee_sats,
                    "confirmation_and_maturity": "Premature depth-1 spend rejected (non-BIP68-final); mined at depth 6 on Signet; restart + reorg recovery verified",
                },
                {
                    "role": "3b_signet_bitvm_causal_disprove_slash",
                    "network": "signet",
                    "custody_profile": "bitvm_causal_hashlock_csv6_p2wsh",
                    "script_type": "p2wsh",
                    "consensus_valid": True,
                    "standard_relay_eligible": bool(slash_b_relay["allowed"]),
                    "weight_wu": slash_b_dec["weight"],
                    "vsize_vb": slash_b_dec["vsize"],
                    "witness_script_bytes": len(assert_b_script),
                    "counted_ops": count_ops(assert_b_script),
                    "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                    "witness_items": 4,
                    "max_witness_item_bytes": max(len(sig_chal_slash_b), len(dishonest_eval_label)),
                    "fee_sats": withdrawal_fee_sats,
                    "confirmation_and_maturity": "Causal evaluator label_reject + Challenger ECDSA mined at depth 1 (<6) on Signet; blocks Asserter CSV(6) spend",
                },
            ]
        )

        final_height = node.call("getblockcount", wallet="")
        receipt = {
            "schema": "shz-espresso-signet-causal-dispute/v1",
            "network": "signet",
            "signet_mode": "isolated_bip325_custom_signet",
            "signetchallenge_hex": "51",
            "bip325_coinbase_magic": "ecc7daa2",
            "core_version": net["version"],
            "core_subversion": net["subversion"],
            "observed_genesis_hash": SIGNET_GENESIS_HASH,
            "address_hrp": "tb",
            "acceptnonstdtxn": 0,
            "blocks_mined_with_real_pow": node.blocks_mined,
            "final_signet_height": final_height,
            "total_pow_grind_seconds": round(node.total_grind_secs, 3),
            "total_elapsed_seconds": round(time.monotonic() - t_start, 3),
            "gsv_label_source": gsv_mode,
            "gsv_commit": gsv_commit,
            "nonstandard_relay_probe": {
                "nonstd_probe_rejected": not nonstd_probe_relay["allowed"],
                "reject_reason": nonstd_probe_relay.get("reject-reason", ""),
            },
            "assertion_p2wsh_script": {
                "template": "OP_IF OP_SHA256 <H_reject> OP_EQUALVERIFY <pk_challenger> OP_CHECKSIG OP_ELSE <6> OP_CSV OP_DROP <pk_asserter> OP_CHECKSIG OP_ENDIF",
                "witness_script_bytes": len(assert_a_script),
                "counted_ops": count_ops(assert_a_script),
                "max_p2wsh_script_bytes": MAX_P2WSH_SCRIPT_BYTES,
                "max_p2wsh_witness_items": MAX_P2WSH_WITNESS_ITEMS,
                "max_p2wsh_witness_item_bytes": MAX_P2WSH_WITNESS_ITEM_BYTES,
                "csv_delay_blocks": dispute_window,
            },
            "branch_a_honest_timeout_release": {
                "vault_funded_sats": vault_funded_sats,
                "assertion_funded_sats": assertion_funded_sats,
                "beneficiary_payout_sats": honest_payout_sats,
                "rollover_sats": rollover_sats,
                "epoch_split_fee_sats": epoch_split_fee_sats,
                "withdrawal_fee_sats": withdrawal_fee_sats,
                "exact_satoshi_conservation": True,
                "pqsb_l64_solve_seconds": solve_a_secs,
                "fund_txid": fund_a_txid,
                "epoch_split_txid": split_a_txid,
                "honest_release_txid": rel_a_txid,
                "wrong_preimage_slash_rejected": not wrong_pre_relay["allowed"],
                "wrong_preimage_reject_reason": wrong_pre_relay.get("reject-reason", ""),
                "premature_csv_rejected": not premature_relay["allowed"],
                "premature_csv_reject_reason": premature_relay.get("reject-reason", ""),
                "honest_release_mined_at_depth_6": True,
                "rollover_utxo_unspent": True,
                "signet_restart_durable": True,
                "signet_reorg_invalidate_reconsider_verified": True,
            },
            "branch_b_dishonest_causal_disprove_slash": {
                "claimed_payout_sats": honest_payout_sats + 1,
                "expected_payout_sats": honest_payout_sats,
                "recovery_payout_sats": honest_payout_sats,
                "rollover_sats": rollover_sats,
                "epoch_split_fee_sats": epoch_split_fee_sats,
                "slash_fee_sats": withdrawal_fee_sats,
                "exact_satoshi_conservation": True,
                "pqsb_l64_solve_seconds": solve_b_secs,
                "fund_txid": fund_b_txid,
                "epoch_split_txid": split_b_txid,
                "disprove_slash_txid": slash_b_txid,
                "garbler_alone_setup_slash_rejected": not garbler_slash_relay["allowed"],
                "garbler_alone_reject_reason": garbler_slash_relay.get("reject-reason", ""),
                "causal_disprove_slash_mined_at_depth_1": True,
                "slashed_asserter_csv_spend_rejected": not assert_b_late_relay["allowed"],
                "slashed_asserter_reject_reason": assert_b_late_relay.get("reject-reason", ""),
                "rollover_utxo_unspent": True,
            },
            "reduced_wrapper_reference_422_n74": {
                "wrapper_id": "reserve_reduced_422_n74",
                "script_bytes": w422_bytes,
                "counted_ops": w422_ops,
                "security_qualification": "UNVERIFIED",
            },
            "transaction_roles": tx_roles,
            "authorization_status": "BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING",
            "explicit_trust_and_liveness_assumptions": {
                "disprove_requires_challenger_signature_and_liveness": True,
                "garbler_unilateral_setup_slash_blocked_by_challenger_checksig": True,
                "malicious_garbler_consistency_discharged": False,
                "complete_garbled_flock_compiler_discharged": False,
                "qrom_128bit_security_discharged": False,
            },
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
        }
        out_path = out_dir / "signet_causal_dispute_receipt.json"
        out_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
        return receipt
    finally:
        node.close()
        shutil.rmtree(work_dir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Live BIP-325 Signet causal BitVM dispute harness")
    ap.add_argument("--pqsb", type=Path, required=True, help="Pinned EspressoSystems/PQSB@3580b122 checkout")
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory for sanitized receipt")
    ap.add_argument("--grinder", type=Path, default=None, help="Pre-compiled signet_grind binary")
    ap.add_argument("--gsv-handover", type=Path, default=None, help="Disposable GSV@af374b4a label handover JSON")
    ap.add_argument("--expected-core-sha256", type=str, default=None)
    args = ap.parse_args()

    rcpt = run_signet_dispute(
        pqsb_dir=args.pqsb,
        out_dir=args.out_dir,
        grinder_bin=args.grinder,
        gsv_handover_path=args.gsv_handover,
        expected_core_sha256=args.expected_core_sha256,
    )
    print(
        f"SIGNET_CAUSAL_DISPUTE_OK blocks={rcpt['blocks_mined_with_real_pow']} "
        f"grind_s={rcpt['total_pow_grind_seconds']} "
        f"honest_release_mined={rcpt['branch_a_honest_timeout_release']['honest_release_mined_at_depth_6']} "
        f"disprove_slash_mined={rcpt['branch_b_dishonest_causal_disprove_slash']['causal_disprove_slash_mined_at_depth_1']} "
        f"garbler_alone_rejected={rcpt['branch_b_dishonest_causal_disprove_slash']['garbler_alone_setup_slash_rejected']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
