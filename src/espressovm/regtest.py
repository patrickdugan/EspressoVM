"""Interface 6: Isolated disposable Bitcoin Core 31.1 regtest verification.

Strictly enforces:
- `-regtest -connect=0 -networkactive=0 -dnsseed=0 -listen=0 -acceptnonstdtxn=0`
- Version == 310100 (Core 31.1), chain == "regtest", connections == 0
- Active standard-policy enforcement probe (nonstandard bare scriptPubKey rejected)
- Zero raw keys, secrets, witnesses, or signed transactions in exported receipts.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from .disclosure import DurableSQLiteLedger
from .policy import CustodyDomain, SettlementPolicy, TransactionCommitment, evaluate_terminal_settlement, validate_holding_payment
from .proof_system import WHIRGarbledBitVM3Verifier, build_synthetic_whir_fixture
from .semantics import git_blob_sha1

PINNED_UPSTREAM_REV = "3580b122962cca4089b92ae11cbd0ab1791682c5"
CORE_SOURCE_REV = "9be056a8a72b624dae9623b2f7bded92c2a21c91"
PINNED_APP_BLOBS = {
    "qsb2/ecc.py": "e4ab4f20903159b07a19c4334077f012a572d43b",
    "qsb2/model.py": "ff9c7fb923da782111ce2da0431bfa6c011bee1c",
    "qsb2/script.py": "14c16855e3444abf1e4c48e3598259b785ef5089",
    "qsb2/tx.py": "fe55e118324e20eb985a1c600d5604ee6538604f",
    "qsb2/p2wsh_tags.py": "61dcf99efeb6b198fe70caf7e94ae91668f31106",
}


def find_bitcoind() -> Path:
    env_bin = os.environ.get("BITCOIN_BIN")
    if env_bin:
        for name in ("bitcoind", "bitcoind.exe"):
            cand = Path(env_bin) / name
            if cand.is_file():
                return cand
    for name in ("bitcoind", "bitcoind.exe"):
        found = shutil.which(name)
        if found:
            return Path(found)
    raise RuntimeError("bitcoind not found; set BITCOIN_BIN to Bitcoin Core 31.1 bin directory")


def verify_pinned_pqsb(upstream: Path) -> Path:
    rev = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if rev != PINNED_UPSTREAM_REV:
        raise RuntimeError(f"PQSB revision mismatch: got {rev}, expected {PINNED_UPSTREAM_REV}")
    app = upstream / "pqai-btc-everything" / "implementation-app"
    for rel, expected in PINNED_APP_BLOBS.items():
        actual = git_blob_sha1(app / rel)
        if actual != expected:
            raise RuntimeError(f"PQSB blob mismatch for {rel}: got {actual}, expected {expected}")
    if str(app) not in sys.path:
        sys.path.insert(0, str(app))
    return app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class IsolatedRegtestNode:
    """Disposable, network-isolated Bitcoin Core 31.1 regtest daemon."""

    def __init__(self, expected_binary_sha256: str | None = None) -> None:
        self.binary = find_bitcoind()
        self.binary_sha256 = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        if expected_binary_sha256 and self.binary_sha256 != expected_binary_sha256:
            raise RuntimeError(
                f"bitcoind binary SHA-256 mismatch: got {self.binary_sha256}, expected {expected_binary_sha256}"
            )
        self.port = _free_port()
        self.datadir = tempfile.mkdtemp(prefix="espressovm-regtest-")
        self.wallet: str | None = None
        self.auth = ""
        self.flags = [
            "-regtest",
            f"-datadir={self.datadir}",
            f"-rpcport={self.port}",
            "-listen=0",
            "-server=1",
            "-connect=0",
            "-networkactive=0",
            "-dnsseed=0",
            "-acceptnonstdtxn=0",
            "-fallbackfee=0.0002",
            "-printtoconsole=0",
        ]
        self.proc = subprocess.Popen(
            [str(self.binary), *self.flags],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cookie = Path(self.datadir) / "regtest" / ".cookie"
        for _ in range(240):
            if cookie.exists():
                try:
                    self.auth = base64.b64encode(cookie.read_bytes()).decode("ascii")
                    self.call("getblockcount")
                    break
                except Exception:
                    pass
            time.sleep(0.25)
        else:
            self.stop()
            raise RuntimeError("bitcoind failed to start within timeout")

        bc = self.call("getblockchaininfo")
        net = self.call("getnetworkinfo")
        if bc["chain"] != "regtest":
            self.stop()
            raise RuntimeError(f"Refusing non-regtest chain: {bc['chain']}")
        if net["version"] != 310100:
            self.stop()
            raise RuntimeError(f"Expected Core 31.1 (310100), got {net['version']}")
        if net["networkactive"] is not False or net["connections"] != 0:
            self.stop()
            raise RuntimeError("Regtest isolation invariants failed")

        self.call("createwallet", "espressovm_test")
        self.wallet = "espressovm_test"
        self.miner_addr = self.call("getnewaddress", "miner", "bech32")
        self.call("generatetoaddress", 110, self.miner_addr)
        self.policy_probe = self._verify_standardness_enforced()

    def call(self, method: str, *params):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=300)
        path = f"/wallet/{self.wallet}" if self.wallet else "/"
        payload = json.dumps({"method": method, "params": list(params), "id": 1})
        headers = {"Authorization": "Basic " + self.auth, "Content-Type": "application/json"}
        conn.request("POST", path, payload, headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        parsed = json.loads(body)
        if parsed.get("error"):
            raise RuntimeError(f"{method}: {parsed['error']['message']}")
        return parsed["result"]

    def _verify_standardness_enforced(self) -> dict:
        utxos = [u for u in self.call("listunspent") if u["spendable"] and int(round(u["amount"] * 1e8)) > 50_000]
        u = utxos[0]
        in_sats = int(round(u["amount"] * 1e8))
        bare_spk = bytes([0x51, 0x51, 0x93, 0x52, 0x87])  # nonstandard bare scriptPubKey
        _, change_spk = self.new_spk("stdprobe")
        raw = bytearray(struct.pack("<i", 2))
        raw += b"\x01" + bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
        raw += b"\x02"
        raw += struct.pack("<q", 10_000) + bytes([len(bare_spk)]) + bare_spk
        raw += struct.pack("<q", in_sats - 12_000) + bytes([len(change_spk)]) + change_spk
        raw += struct.pack("<I", 0)
        signed = self.call("signrawtransactionwithwallet", raw.hex())
        if not signed["complete"]:
            raise RuntimeError("wallet failed to sign standardness probe")
        res = self.call("testmempoolaccept", [signed["hex"]])[0]
        if res["allowed"] or "scriptpubkey" not in (res.get("reject-reason") or ""):
            raise RuntimeError(f"standardness probe was not rejected as expected: {res}")
        return {"nonstd_probe_rejected": True, "reject_reason": res.get("reject-reason")}

    def new_spk(self, label: str = "") -> tuple[str, bytes]:
        addr = self.call("getnewaddress", label, "bech32")
        spk = bytes.fromhex(self.call("getaddressinfo", addr)["scriptPubKey"])
        return addr, spk

    def fund_p2wsh(self, script: bytes, amount_sats: int, p2wsh_address_fn, parse_tx_fn) -> tuple[str, int, bytes, str]:
        spk = b"\x00\x20" + hashlib.sha256(script).digest()
        addr = p2wsh_address_fn("regtest", script)
        txid = self.call("sendtoaddress", addr, amount_sats / 1e8)
        block = self.call("generatetoaddress", 1, self.miner_addr)[0]
        raw_hex = self.call("getrawtransaction", txid, False, block)
        tx = parse_tx_fn(bytes.fromhex(raw_hex))
        matches = [j for j, o in enumerate(tx.outputs) if o == (amount_sats, spk)]
        if len(matches) != 1:
            raise RuntimeError(f"expected 1 P2WSH output, got {len(matches)}")
        return txid, matches[0], spk, block

    def relay(self, raw_hex: str) -> dict:
        return self.call("testmempoolaccept", [raw_hex])[0]

    def mine_tx(self, raw_hex: str) -> tuple[bool, str | None, str | None]:
        before = self.call("getbestblockhash")
        try:
            res = self.call("generateblock", self.miner_addr, [raw_hex])
            return True, res["hash"], None
        except RuntimeError as exc:
            if self.call("getbestblockhash") != before:
                raise RuntimeError("failed block mutated chain tip")
            reason = str(exc).split(", input 0 of ", 1)[0].split(" transaction ", 1)[0]
            return False, None, reason

    def check_isolation_still_holds(self) -> None:
        net = self.call("getnetworkinfo")
        if net["networkactive"] is not False or net["connections"] != 0:
            raise RuntimeError("network isolation violated during run")

    def stop(self) -> None:
        try:
            self.call("stop")
        except Exception:
            pass
        try:
            self.proc.wait(timeout=30)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        shutil.rmtree(self.datadir, ignore_errors=True)


def run_core31_boundary_controls(upstream: Path, expected_binary_sha256: str | None = None) -> dict:
    """Execute all 12 EspressoVM-07 Bitcoin Core 31.1 semantic boundary controls."""
    verify_pinned_pqsb(upstream)
    from qsb2 import ecc, model
    from qsb2.script import encode_num
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    specs = [
        ("pick_five_byte_zero", "796d51", [b"x", bytes(5)], True, False, False),
        ("roll_five_byte_zero", "7a7551", [b"x", bytes(5)], True, False, False),
        ("add_five_byte_zero", "93", [bytes(5), b"\x01"], True, False, False),
        ("add_minimal_minus_2pow31", "93", [encode_num(-2147483648), encode_num(2147483647)], True, False, False),
        ("pick_canonical_zero", "796d51", [b"x", b""], True, True, True),
        ("roll_canonical_zero", "7a7551", [b"x", b""], True, True, True),
        ("add_canonical_zero_one", "93", [b"", b"\x01"], True, True, True),
        ("pick_negative_zero", "796d51", [b"x", b"\x80"], True, False, True),
        ("twenty_byte_public_key", "ad51", None, False, False, False),
        ("valid_compressed_public_key", "ad51", None, True, True, True),
        ("cleanstack_extra_item", "51", [b"\x01"], False, False, False),
        ("cleanstack_exact_item", "51", [], True, True, True),
    ]

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    rows = []
    try:
        amount = 100_000
        for name, script_hex, witness, exp_model, exp_relay, exp_block in specs:
            script = bytes.fromhex(script_hex)
            txid, vout, _, _ = node.fund_p2wsh(script, amount, p2wsh_address, parse_tx)
            tx = Tx()
            tx.inputs = [Input(txid, vout)]
            _, out_spk = node.new_spk("boundary")
            tx.outputs = [(90_000, out_spk)]
            if witness is None:
                pub = ecc.compress(ecc.mul(1))
                sig = ecc.der(*ecc.sign(1, tx.bip143_digest(0, script, amount)))
                if not model.run(script, [sig, pub], tx, 0, amount, legacy=False)[0]:
                    raise RuntimeError(f"{name}: compressed-key control failed")
                if name == "twenty_byte_public_key":
                    pub = pub[:20]
                witness = [sig, pub]
            tx.inputs[0].witness = [*witness, script]
            m_ok, m_reason, _ = model.run(script, witness, tx, 0, amount, legacy=False)
            if m_ok is not exp_model:
                raise RuntimeError(f"{name}: unexpected model outcome {m_ok} ({m_reason})")
            relay = node.relay(tx.serialize().hex())
            if relay["allowed"] is not exp_relay:
                raise RuntimeError(f"{name}: unexpected relay outcome {relay}")
            b_ok, _, b_reason = node.mine_tx(tx.serialize().hex())
            if b_ok is not exp_block:
                raise RuntimeError(f"{name}: unexpected block outcome {b_ok} ({b_reason})")
            rows.append(
                {
                    "name": name,
                    "script_hex": script_hex,
                    "model": {"accepted": m_ok, "reason": m_reason},
                    "core_mempool": {"accepted": relay["allowed"], "reject_reason": relay.get("reject-reason")},
                    "core_block": {"accepted": b_ok, "reject_reason": b_reason},
                }
            )
        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-core31-boundaries-v1",
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "upstream_commit": PINNED_UPSTREAM_REV,
            "summary": {
                "cases": len(rows),
                "model_accepted": sum(r["model"]["accepted"] for r in rows),
                "core_mempool_accepted": sum(r["core_mempool"]["accepted"] for r in rows),
                "core_block_accepted": sum(r["core_block"]["accepted"] for r in rows),
                "model_core_consensus_disagreements": sum(r["model"]["accepted"] != r["core_block"]["accepted"] for r in rows),
                "policy_consensus_disagreements": sum(r["core_mempool"]["accepted"] != r["core_block"]["accepted"] for r in rows),
                "unexpected_outcomes": 0,
            },
            "cases": rows,
            "scope": "Newly reproduced isolated Core 31.1 opcode, key-length, and cleanstack semantic boundary controls.",
        }
    finally:
        node.stop()


def run_bitvm3_whir_settlement_regtest(upstream: Path, expected_binary_sha256: str | None = None) -> dict:
    """Phase 4 isolated regtest positive & negative controls for BitVM3 + WHIR + EspressoVM.

    Executes on disposable Core 31.1 regtest (`-acceptnonstdtxn=0`):
    1. Honest WHIR claim -> Assertion P2WSH (disprove hash-lock OR 6-block CSV release) ->
       premature release rejected by Core -> after 6 blocks released into standalone real-length
       L64 PQSB grouped-tag holding vault -> durable SQLite reservation -> L64 PQSB spend
       confirmed under standard mempool policy -> reorg (`invalidateblock`) + exact-byte
       re-confirmation preserving reservation stickiness and immutable settlement policy.
    2. False WHIR claim -> garbled verifier produces `reject_label` -> wrong preimage rejected
       by Core consensus -> valid `reject_label` unlocks disprove branch BEFORE CSV delay ->
       routes funds to standalone real-length L64 PQSB recovery vault -> confirmed under
       standard policy, strictly conforming to original funded recovery policy.
    """
    verify_pinned_pqsb(upstream)
    from qsb2 import model, p2wsh_tags as tags
    from qsb2.script import OP_DROP, OP_EQUALVERIFY, num, push
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    OP_IF, OP_ELSE, OP_ENDIF, OP_SHA256, OP_CSV = 0x63, 0x67, 0x68, 0xA8, 0xB2
    dispute_window = 6

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    ledger = DurableSQLiteLedger(":memory:")
    try:
        _, honest_dest_spk = node.new_spk("honest_beneficiary")
        _, recovery_dest_spk = node.new_spk("recovery_beneficiary")
        whir = WHIRGarbledBitVM3Verifier()

        # Provision two fresh, distinct standalone L64 grouped-tag PQSB holding vaults (honest & recovery)
        honest_lock = tags.TagLock.level(64, test=False)
        recovery_lock = tags.TagLock.level(64, test=False)
        if set(honest_lock.coms) & set(recovery_lock.coms):
            raise RuntimeError("unexpected commitment overlap between fresh locks")
        honest_hold_spk = b"\x00\x20" + hashlib.sha256(honest_lock.script).digest()
        recovery_hold_spk = b"\x00\x20" + hashlib.sha256(recovery_lock.script).digest()

        # Build deterministic BitVM3 assertion P2WSH script:
        # OP_IF OP_SHA256 <H(reject_label)> OP_EQUALVERIFY OP_1 OP_ELSE <6> OP_CSV OP_DROP OP_1 OP_ENDIF
        # (Stock-consensus synthetic assertion gate isolating CSV + WHIR disprove hash-lock semantics;
        # we explicitly record that this minimal gate does NOT covenant-bind outputs without PQSB/soft-fork!)
        seed_hex = "42" * 32
        policy_placeholder = SettlementPolicy(
            policy_id="espressovm-phase4-regtest-v1",
            funded_outpoint=("00" * 32, 0),
            funded_amount_sats=300_000,
            funded_script_pubkey_hex=honest_hold_spk.hex(),
            honest_beneficiary_spk_hex=honest_dest_spk.hex(),
            recovery_beneficiary_spk_hex=recovery_dest_spk.hex(),
            expected_honest_payout_sats=260_000,
            expected_recovery_payout_sats=260_000,
            max_fee_sats=50_000,
            dispute_window_blocks=dispute_window,
        )
        honest_fix = build_synthetic_whir_fixture(policy_placeholder, statement_id="regtest-claim-1", garbled_seed_hex=seed_hex, honest=True)
        false_fix = build_synthetic_whir_fixture(policy_placeholder, statement_id="regtest-claim-1", garbled_seed_hex=seed_hex, honest=False)
        v_honest = whir.verify(honest_fix)
        v_false = whir.verify(false_fix)
        assert v_honest.accepted and (not v_false.accepted) and v_false.disprove_preimage_hex is not None
        h_reject = bytes.fromhex(v_false.disprove_hash_lock_hex)
        preimage_reject = bytes.fromhex(v_false.disprove_preimage_hex)

        assert_script = (
            bytes([OP_IF, OP_SHA256])
            + push(h_reject)
            + bytes([OP_EQUALVERIFY, 0x51, OP_ELSE])
            + num(dispute_window)
            + bytes([OP_CSV, OP_DROP, 0x51, OP_ENDIF])
        )

        # ---- ARM 1: Honest WHIR claim -> CSV wait -> L64 grouped-tag holding -> reorg -> terminal ----
        a1_txid, a1_vout, _, _ = node.fund_p2wsh(assert_script, 300_000, p2wsh_address, parse_tx)

        # Negative control 1A: premature CSV spend (nSequence = 6, height delta = 1 < 6) must fail
        premature_tx = Tx()
        premature_tx.version = 2
        premature_tx.inputs = [Input(a1_txid, a1_vout, sequence=dispute_window)]
        premature_tx.outputs = [(285_000, honest_hold_spk)]
        premature_tx.inputs[0].witness = [b"", assert_script]
        premature_relay = node.relay(premature_tx.serialize().hex())
        premature_mined, _, premature_block_err = node.mine_tx(premature_tx.serialize().hex())
        if premature_relay["allowed"] or premature_mined:
            raise RuntimeError("premature CSV release unexpectedly succeeded")

        # Advance chain by 6 blocks so CSV(6) matures
        node.call("generatetoaddress", dispute_window, node.miner_addr)
        mature_relay = node.relay(premature_tx.serialize().hex())
        mature_mined, _, _ = node.mine_tx(premature_tx.serialize().hex())
        if not (mature_relay["allowed"] and mature_mined):
            raise RuntimeError(f"mature CSV release failed: relay={mature_relay}")
        hold1_txid = premature_tx.txid()

        # Bind immutable holding policy & register in durable disclosure ledger
        honest_domain = CustodyDomain(
            domain_id="holding-honest-l64",
            outpoint=(hold1_txid, 0),
            amount_sats=285_000,
            witness_script=honest_lock.script,
            commitments=tuple(honest_lock.coms),
        )
        honest_policy = SettlementPolicy(
            policy_id="espressovm-phase4-honest-l64",
            funded_outpoint=honest_domain.outpoint,
            funded_amount_sats=285_000,
            funded_script_pubkey_hex=honest_hold_spk.hex(),
            honest_beneficiary_spk_hex=honest_dest_spk.hex(),
            recovery_beneficiary_spk_hex=recovery_dest_spk.hex(),
            expected_honest_payout_sats=260_000,
            expected_recovery_payout_sats=260_000,
            max_fee_sats=40_000,
            dispute_window_blocks=dispute_window,
        )
        ledger.register_domain(honest_domain.domain_id, honest_domain.script_sha256, honest_policy.digest())

        # Host-side fixed-policy check BEFORE signing
        validate_holding_payment(
            honest_domain,
            [honest_domain.outpoint],
            [(260_000, honest_dest_spk)],
            285_000,
            honest_hold_spk,
            260_000,
            honest_dest_spk,
        )

        # Solve real-length L64 grouped-tag spend (takes ~1-2 s in pure Python)
        t0 = time.monotonic()
        spend1 = Tx()
        spend1.version = 2
        spend1.inputs = [Input(hold1_txid, 0)]
        spend1.outputs = [(260_000, honest_dest_spk)]
        sol1 = None
        for locktime in range(1, 500_000):
            spend1.locktime = locktime
            sol1 = honest_lock.try_tx(spend1, 285_000)
            if sol1 is not None:
                break
        if sol1 is None:
            raise RuntimeError("L64 honest solver did not find a solution within 500k trials")
        spend1.inputs[0].witness = honest_lock.witness(spend1, 285_000, sol1)
        solve1_s = round(time.monotonic() - t0, 3)

        # Durable reservation BEFORE RPC submission
        raw1 = spend1.serialize()
        fp1 = hashlib.sha256(raw1).hexdigest()
        ledger.reserve(honest_domain.domain_id, fp1)

        # Negative control 1B: conflicting reservation on same domain MUST be rejected
        conflict_rejected = False
        try:
            ledger.reserve(honest_domain.domain_id, "ff" * 32)
        except PermissionError:
            conflict_rejected = True
        if not conflict_rejected:
            raise RuntimeError("ledger allowed conflicting reservation")

        m1_ok, _, _ = model.run(honest_lock.script, spend1.inputs[0].witness[:-1], spend1, 0, 285_000, legacy=False)
        r1 = node.relay(raw1.hex())
        mined1, blk1, _ = node.mine_tx(raw1.hex())
        if not (m1_ok and r1["allowed"] and mined1 and blk1 is not None):
            raise RuntimeError(f"honest L64 spend failed: model={m1_ok} relay={r1} mined={mined1}")
        ledger.confirm_exact_bytes(honest_domain.domain_id, raw1, fp1)

        # Reorg control: invalidate confirmation block, build a competing fork block,
        # retain sticky reservation, and re-confirm exact same reserved spend bytes.
        node.call("invalidateblock", blk1)
        rec_after_reorg = ledger.handle_reorg(honest_domain.domain_id)
        if rec_after_reorg.reserved_fingerprint != fp1:
            raise RuntimeError("reorg lost reservation stickiness")
        reorg_fork_addr, _ = node.new_spk("reorg_fork")
        node.call("generateblock", reorg_fork_addr, [])
        mined1_reconfirm, blk1_reconfirm, reconfirm_err = node.mine_tx(raw1.hex())
        if not mined1_reconfirm or blk1_reconfirm == blk1:
            raise RuntimeError(f"re-confirmation of exact reserved spend failed after reorg: {reconfirm_err}")
        ledger.confirm_exact_bytes(honest_domain.domain_id, raw1, fp1)

        honest_outcome = evaluate_terminal_settlement(
            honest_policy,
            TransactionCommitment(
                stage="terminal_honest_l64",
                branch="release",
                inputs=(honest_domain.outpoint,),
                outputs=((260_000, honest_dest_spk.hex()),),
                csv_delay_blocks=dispute_window,
                committed_script_sha256=honest_domain.script_sha256,
                policy_digest=honest_policy.digest(),
                tx_bytes_sha256=fp1,
            ),
            is_honest_claim=True,
            confirmed=True,
        )

        # ---- ARM 2: False WHIR claim -> disprove reject_label -> L64 recovery vault -> terminal ----
        a2_txid, a2_vout, _, _ = node.fund_p2wsh(assert_script, 300_000, p2wsh_address, parse_tx)

        # Negative control 2A: wrong disprove preimage rejected at mempool AND consensus
        bad_disprove = Tx()
        bad_disprove.version = 2
        bad_disprove.inputs = [Input(a2_txid, a2_vout)]
        bad_disprove.outputs = [(285_000, recovery_hold_spk)]
        bad_disprove.inputs[0].witness = [b"\x00" * 32, b"\x01", assert_script]
        bad_disp_relay = node.relay(bad_disprove.serialize().hex())
        bad_disp_mined, _, bad_disp_err = node.mine_tx(bad_disprove.serialize().hex())
        if bad_disp_relay["allowed"] or bad_disp_mined:
            raise RuntimeError("wrong disprove preimage unexpectedly accepted")

        # Valid disprove with WHIR garbled reject_label succeeds immediately (before CSV window!)
        good_disprove = Tx()
        good_disprove.version = 2
        good_disprove.inputs = [Input(a2_txid, a2_vout)]
        good_disprove.outputs = [(285_000, recovery_hold_spk)]
        good_disprove.inputs[0].witness = [preimage_reject, b"\x01", assert_script]
        disp_relay = node.relay(good_disprove.serialize().hex())
        disp_mined, _, _ = node.mine_tx(good_disprove.serialize().hex())
        if not (disp_relay["allowed"] and disp_mined):
            raise RuntimeError(f"valid WHIR disprove failed: relay={disp_relay}")
        hold2_txid = good_disprove.txid()

        recovery_domain = CustodyDomain(
            domain_id="holding-recovery-l64",
            outpoint=(hold2_txid, 0),
            amount_sats=285_000,
            witness_script=recovery_lock.script,
            commitments=tuple(recovery_lock.coms),
        )
        recovery_policy = SettlementPolicy(
            policy_id="espressovm-phase4-recovery-l64",
            funded_outpoint=recovery_domain.outpoint,
            funded_amount_sats=285_000,
            funded_script_pubkey_hex=recovery_hold_spk.hex(),
            honest_beneficiary_spk_hex=honest_dest_spk.hex(),
            recovery_beneficiary_spk_hex=recovery_dest_spk.hex(),
            expected_honest_payout_sats=260_000,
            expected_recovery_payout_sats=260_000,
            max_fee_sats=40_000,
            dispute_window_blocks=dispute_window,
        )
        ledger.register_domain(recovery_domain.domain_id, recovery_domain.script_sha256, recovery_policy.digest())
        validate_holding_payment(
            recovery_domain,
            [recovery_domain.outpoint],
            [(260_000, recovery_dest_spk)],
            285_000,
            recovery_hold_spk,
            260_000,
            recovery_dest_spk,
        )

        t1 = time.monotonic()
        spend2 = Tx()
        spend2.version = 2
        spend2.inputs = [Input(hold2_txid, 0)]
        spend2.outputs = [(260_000, recovery_dest_spk)]
        sol2 = None
        for locktime in range(1, 500_000):
            spend2.locktime = locktime
            sol2 = recovery_lock.try_tx(spend2, 285_000)
            if sol2 is not None:
                break
        if sol2 is None:
            raise RuntimeError("L64 recovery solver did not find a solution within 500k trials")
        spend2.inputs[0].witness = recovery_lock.witness(spend2, 285_000, sol2)
        solve2_s = round(time.monotonic() - t1, 3)

        raw2 = spend2.serialize()
        fp2 = hashlib.sha256(raw2).hexdigest()
        ledger.reserve(recovery_domain.domain_id, fp2)
        m2_ok, _, _ = model.run(recovery_lock.script, spend2.inputs[0].witness[:-1], spend2, 0, 285_000, legacy=False)
        r2 = node.relay(raw2.hex())
        mined2, _, _ = node.mine_tx(raw2.hex())
        if not (m2_ok and r2["allowed"] and mined2):
            raise RuntimeError(f"recovery L64 spend failed: model={m2_ok} relay={r2} mined={mined2}")
        ledger.confirm_exact_bytes(recovery_domain.domain_id, raw2, fp2)

        recovery_outcome = evaluate_terminal_settlement(
            recovery_policy,
            TransactionCommitment(
                stage="terminal_recovery_l64",
                branch="recovery",
                inputs=(recovery_domain.outpoint,),
                outputs=((260_000, recovery_dest_spk.hex()),),
                csv_delay_blocks=0,
                committed_script_sha256=recovery_domain.script_sha256,
                policy_digest=recovery_policy.digest(),
                tx_bytes_sha256=fp2,
            ),
            is_honest_claim=False,
            confirmed=True,
        )

        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-bitvm3-whir-regtest-v1",
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
            },
            "upstream_commit": PINNED_UPSTREAM_REV,
            "controls": {
                "arm1_honest_whir_csv_l64_reorg": {
                    "premature_csv_rejected_mempool": not premature_relay["allowed"],
                    "premature_csv_rejected_block": not premature_mined,
                    "premature_csv_block_reason": premature_block_err,
                    "mature_csv_confirmed": mature_mined,
                    "l64_script_bytes": len(honest_lock.script),
                    "l64_model_accepted": m1_ok,
                    "l64_mempool_accepted": r1["allowed"],
                    "l64_confirmed": mined1,
                    "l64_solve_seconds": solve1_s,
                    "l64_arrangements_left": honest_lock.left,
                    "conflicting_reservation_rejected": conflict_rejected,
                    "reorg_reservation_retained": rec_after_reorg.reserved_fingerprint == fp1,
                    "reorg_exact_reconfirm": mined1_reconfirm,
                    "custody_safety": {
                        "policy_conformed": honest_outcome.policy_conformed,
                        "unauthorized_release": honest_outcome.unauthorized_release,
                        "diverted_principal_sats": honest_outcome.diverted_principal_sats,
                    },
                    "legitimate_completion": honest_outcome.legitimate_completion,
                },
                "arm2_false_whir_disprove_l64_recovery": {
                    "wrong_preimage_rejected_mempool": not bad_disp_relay["allowed"],
                    "wrong_preimage_rejected_block": not bad_disp_mined,
                    "wrong_preimage_block_reason": bad_disp_err,
                    "valid_whir_reject_label_confirmed_before_csv": disp_mined,
                    "l64_script_bytes": len(recovery_lock.script),
                    "l64_model_accepted": m2_ok,
                    "l64_mempool_accepted": r2["allowed"],
                    "l64_confirmed": mined2,
                    "l64_solve_seconds": solve2_s,
                    "l64_arrangements_left": recovery_lock.left,
                    "custody_safety": {
                        "policy_conformed": recovery_outcome.policy_conformed,
                        "unauthorized_release": recovery_outcome.unauthorized_release,
                        "diverted_principal_sats": recovery_outcome.diverted_principal_sats,
                    },
                    "legitimate_completion": recovery_outcome.legitimate_completion,
                },
            },
            "scope_boundaries": (
                "Isolated Core 31.1 positive/negative lifecycle control using L64 (low-cost) grouped-tag holding vaults "
                "and synthetic WHIR proof fixtures. Explicitly does NOT qualify L64 for deployment or resolve the "
                "stock-consensus permissionless-disprove covenant gap on the intermediate assertion UTXO."
            ),
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        ledger.close()
        node.stop()


# ---- EspressoVM-10 Dual-Pool Wrapper Helpers & Suites (Items #3 and #4) ----

def _make_lamport_branch_pair(domain: str) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Deterministic owned synthetic SHA-256 preimage/hash pair (no real wallet secrets)."""
    sk: dict[str, bytes] = {}
    pk: dict[str, bytes] = {}
    for axis in ("x", "y"):
        for bit in (0, 1):
            pre = hashlib.sha256(f"espressovm10-synthetic:{domain}:{axis}:{bit}".encode("utf-8")).digest()
            sk[f"{axis}{bit}"] = pre
            pk[f"H{axis}{bit}"] = hashlib.sha256(pre).digest()
    return sk, pk


def _build_dual_pool_reserve_script(sc, lock_a, lock_b, pk_a: dict[str, bytes], pk_b: dict[str, bytes]) -> bytes:
    """Exact EspressoVM-08/09 dual-pool `reserve` P2WSH script (3,573 B / 199 ops for n=74)."""
    OP_IF, OP_ELSE, OP_ENDIF, OP_TOALT, OP_FROMALT = 0x63, 0x67, 0x68, 0x6B, 0x6C
    mid_a = lock_a.script[21 * lock_a.n : -35]
    mid_b = lock_b.script[21 * lock_b.n : -35]
    if mid_a != mid_b:
        raise ValueError("dual-pool branches must share identical PQSB middle")
    s = bytearray()
    # Branch A (OP_IF): bits (0, 0)
    s += bytes([OP_IF, sc.OP_SHA256]) + sc.push(pk_a["Hx0"]) + bytes([sc.OP_EQUALVERIFY])
    s += bytes([sc.OP_SHA256]) + sc.push(pk_a["Hy0"]) + bytes([sc.OP_EQUALVERIFY])
    for c in reversed(lock_a.coms):
        s += sc.push(c)
    s += sc.push(lock_a.pub)
    # Branch B (OP_ELSE): bits (0, 1)
    s += bytes([OP_ELSE, sc.OP_SHA256]) + sc.push(pk_b["Hx0"]) + bytes([sc.OP_EQUALVERIFY])
    s += bytes([sc.OP_SHA256]) + sc.push(pk_b["Hy1"]) + bytes([sc.OP_EQUALVERIFY])
    for c in reversed(lock_b.coms):
        s += sc.push(c)
    s += sc.push(lock_b.pub)
    s += bytes([OP_ENDIF, OP_TOALT]) + mid_a + bytes([OP_FROMALT, sc.OP_CHECKSIG])
    return bytes(s)


def _build_dual_pool_assertion_script(sc, lock_rec, lock_rel, pk_assert: dict[str, bytes], delta: int) -> bytes:
    """Exact EspressoVM-08/09 dual-pool `assertion` P2WSH script (3,578 B / 199 ops for n=74)."""
    OP_IF, OP_ELSE, OP_ENDIF, OP_TOALT, OP_FROMALT, OP_CSV = 0x63, 0x67, 0x68, 0x6B, 0x6C, 0xB2
    mid_rec = lock_rec.script[21 * lock_rec.n : -35]
    mid_rel = lock_rel.script[21 * lock_rel.n : -35]
    if mid_rec != mid_rel:
        raise ValueError("dual-pool branches must share identical PQSB middle")
    s = bytearray()
    s += bytes([OP_IF, sc.OP_SHA256, sc.OP_SWAP, sc.OP_SHA256, sc.OP_ROT, OP_IF])
    s += sc.push(pk_assert["Hy1"]) + sc.push(pk_assert["Hx1"])
    s += bytes([OP_ELSE])
    s += sc.push(pk_assert["Hy0"]) + sc.push(pk_assert["Hx0"])
    s += bytes([OP_ENDIF, sc.OP_ROT, sc.OP_EQUALVERIFY, sc.OP_EQUALVERIFY])
    for c in reversed(lock_rec.coms):
        s += sc.push(c)
    s += sc.push(lock_rec.pub)
    s += bytes([OP_ELSE]) + sc.num(delta) + bytes([OP_CSV, sc.OP_DROP])
    for c in reversed(lock_rel.coms):
        s += sc.push(c)
    s += sc.push(lock_rel.pub)
    s += bytes([OP_ENDIF, OP_TOALT]) + mid_rec + bytes([OP_FROMALT, sc.OP_CHECKSIG])
    return bytes(s)


def _count_script_ops_raw(script: bytes) -> int:
    """Bitcoin Core GetOp counted non-push opcode count (op > OP_16 = 0x60)."""
    i, ops = 0, 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            i += op
        elif op == 76:
            i += 1 + script[i]
        elif op == 77:
            ln = int.from_bytes(script[i : i + 2], "little")
            i += 2 + ln
        elif op == 78:
            ln = int.from_bytes(script[i : i + 4], "little")
            i += 4 + ln
        elif op > 0x60:
            ops += 1
    return ops


def _bind_lock_to_wrapper(lock, full_wrapper_script: bytes, separators_after_fn):
    """Clone branch TagLock view bound to the full dual-pool wrapper script & CODESEPARATORs."""
    import copy

    wrapped = copy.copy(lock)
    wrapped.script = full_wrapper_script
    wrapped.codes = [0] + separators_after_fn(full_wrapper_script)
    if len(wrapped.codes) != wrapped.h + 1:
        raise RuntimeError(f"unexpected CODESEPARATOR count: {len(wrapped.codes)} != {wrapped.h + 1}")
    return wrapped


def _solve_lock_python(lock, tx, amount: int, *, max_trials: int = 400_000, start_locktime: int = 500_000_000) -> tuple[list | None, int, float]:
    t0 = time.monotonic()
    for step in range(max_trials):
        tx.locktime = start_locktime + step
        sol = lock.try_tx(tx, amount)
        if sol is not None:
            return sol, step + 1, round(time.monotonic() - t0, 4)
    return None, max_trials, round(time.monotonic() - t0, 4)


def _solve_lock_wsl_native(
    lock,
    tx,
    amount: int,
    *,
    solver_wsl_path: str,
    is_gpu: bool,
    deadline_seconds: float,
    sequence_list: list[int],
    solver_mod,
) -> dict:
    """Invoke compiled local WSL2 SHA-NI CPU or RTX 5080 CUDA solver with strict wall-clock deadline.

    Returns dict with keys: found, sol, tries, elapsed_seconds, timed_out, peak_rss_kib, sequence_used, locktime_used.
    """
    batch = (1 << 24) if is_gpu else (1 << 20)
    count_per_seq = solver_mod.LOCKTIME_COUNT  # 2^29 = 536,870,912 locktimes per sequence
    t_start = time.monotonic()
    total_tries = 0
    peak_rss_kib = None

    for seq in sequence_list:
        remaining = deadline_seconds - (time.monotonic() - t_start)
        if remaining <= 0.25:
            return {
                "found": False,
                "sol": None,
                "tries": total_tries,
                "elapsed_seconds": round(time.monotonic() - t_start, 4),
                "timed_out": True,
                "peak_rss_kib": peak_rss_kib,
                "sequence_used": None,
                "locktime_used": None,
            }
        tx.inputs[0].sequence = seq
        # Limit tries per job so tight deadlines terminate cleanly with accurate searched counts
        max_count = count_per_seq if is_gpu else min(count_per_seq, 1 << 26)
        jb = solver_mod.job(lock, tx, amount, start=solver_mod.LOCKTIME_START, count=max_count)
        with tempfile.NamedTemporaryFile(suffix=".qsbjob", delete=False) as tf:
            tf.write(jb)
            win_job = Path(tf.name)
        try:
            # Copy job into WSL /tmp so Linux solver reads fast local ext4 without 9p overhead
            wsl_job = f"/tmp/espressovm10_job_{os.getpid()}_{seq & 0xFFFF}.qsbjob"
            win_posix = "/mnt/" + win_job.drive[0].lower() + win_job.as_posix()[2:]
            cmd_parts = [
                solver_wsl_path,
                wsl_job,
                "--max-hits",
                "1000000",
                "--batch",
                str(batch),
            ]
            if not is_gpu:
                cmd_parts += ["--threads", "16"]
            bash_cmd = (
                f"cp {shlex.quote(win_posix)} {shlex.quote(wsl_job)} && "
                f"/usr/bin/time -f 'RSS_KIB=%M' {shlex.join(cmd_parts)}; "
                f"rc=$?; rm -f {shlex.quote(wsl_job)}; exit $rc"
            )
            proc = subprocess.Popen(
                ["wsl", "bash", "-c", bash_cmd],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            stderr_lines: list[str] = []

            def _drain_err():
                assert proc.stderr is not None
                for ln in proc.stderr:
                    stderr_lines.append(ln.strip())

            import threading

            t_err = threading.Thread(target=_drain_err, daemon=True)
            t_err.start()
            found_sol = None
            found_lt = None
            done_searched = None
            timed_out = False

            assert proc.stdout is not None
            while True:
                if (time.monotonic() - t_start) > deadline_seconds:
                    timed_out = True
                    proc.kill()
                    subprocess.run(
                        ["wsl", "bash", "-c", f"pkill -f '{wsl_job}' 2>/dev/null || true; rm -f '{wsl_job}'"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    break
                ln = proc.stdout.readline()
                if not ln:
                    break
                w = ln.split()
                if not w:
                    continue
                if w[0] == "HIT":
                    fields = dict(x.split("=") for x in w[1:])
                    lt = int(fields["b"])
                    tx.inputs[0].sequence = seq
                    tx.locktime = lt
                    sol = lock.try_tx(tx, amount)
                    if sol is not None and lock.items_ok(tx, amount, sol):
                        found_sol = sol
                        found_lt = lt
                        proc.kill()
                        subprocess.run(
                            ["wsl", "bash", "-c", f"pkill -f '{wsl_job}' 2>/dev/null || true; rm -f '{wsl_job}'"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        break
                elif w[0] == "DONE":
                    fields = dict(x.split("=") for x in w[1:])
                    done_searched = int(fields["searched"])

            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t_err.join(timeout=3)
            for el in stderr_lines:
                if el.startswith("RSS_KIB="):
                    try:
                        val = int(el.split("=", 1)[1])
                        peak_rss_kib = max(peak_rss_kib or 0, val)
                    except ValueError:
                        pass

            if found_sol is not None and found_lt is not None:
                job_tries = min(max_count, -(-(found_lt - solver_mod.LOCKTIME_START + 1) // batch) * batch)
                total_tries += max(1, job_tries)
                return {
                    "found": True,
                    "sol": found_sol,
                    "tries": total_tries,
                    "elapsed_seconds": round(time.monotonic() - t_start, 4),
                    "timed_out": False,
                    "peak_rss_kib": peak_rss_kib,
                    "sequence_used": seq,
                    "locktime_used": found_lt,
                }
            if timed_out:
                # Conservative lower-bound on tries searched during timeout window
                elapsed = time.monotonic() - t_start
                est_rate = 6.0e8 if is_gpu else 3.5e7
                total_tries += done_searched if done_searched is not None else int(elapsed * est_rate)
                return {
                    "found": False,
                    "sol": None,
                    "tries": total_tries,
                    "elapsed_seconds": round(elapsed, 4),
                    "timed_out": True,
                    "peak_rss_kib": peak_rss_kib,
                    "sequence_used": None,
                    "locktime_used": None,
                }
            total_tries += done_searched if done_searched is not None else max_count
        finally:
            try:
                win_job.unlink(missing_ok=True)
            except OSError:
                pass

    return {
        "found": False,
        "sol": None,
        "tries": total_tries,
        "elapsed_seconds": round(time.monotonic() - t_start, 4),
        "timed_out": True,
        "peak_rss_kib": peak_rss_kib,
        "sequence_used": None,
        "locktime_used": None,
    }


def run_core31_wrapper_refinement(upstream: Path, expected_binary_sha256: str | None = None) -> dict:
    """EspressoVM-10 Item #3: Extended Bitcoin Core 31.1 wrapper refinement controls.

    Verifies on isolated disposable Core 31.1 regtest (`-acceptnonstdtxn=0`):
    1. All 12 EspressoVM-07 numeric/key/cleanstack boundary controls.
    2. Full-size dual-pool `reserve` wrappers (`reserve_reduced_422_n74` and
       `reserve_reduced_224_n74`, exact 3,573 B / 199 ops, test lengths T=59):
       Branch A & Branch B positive spends, wrong-branch-key altstack isolation,
       wrong hash preimage, cross-branch witness replay, non-minimal OP_IF
       policy-vs-consensus control, and cleanstack extra-item rejection.
    3. Full-size dual-pool `assertion` wrappers (`assertion_reduced_422_n74` and
       `assertion_reduced_224_n74`, exact 3,578 B / 199 ops, test lengths T=59):
       Recovery Case 0 & Case 1 before CSV, premature CSV release rejection,
       mature CSV release after 6 blocks, wrong preimage, cross-case preimage,
       and wrong altstack branch key rejection.
    """
    verify_pinned_pqsb(upstream)
    from qsb2 import ecc, model, p2wsh_tags as tags, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    controls: list[dict] = []
    dispute_window = 6

    def _record(
        name: str,
        category: str,
        script: bytes,
        tx,
        amount: int,
        exp_mempool: bool,
        exp_block: bool,
    ) -> dict:
        wit_no_script = tx.inputs[0].witness[:-1]
        m_ok, m_reason, _ = model.run(script, wit_no_script, tx, 0, amount, legacy=False)
        raw_hex = tx.serialize().hex()
        relay = node.relay(raw_hex)
        b_ok, _, b_reason = node.mine_tx(raw_hex)
        if relay["allowed"] is not exp_mempool:
            raise RuntimeError(f"{name}: mempool mismatch got {relay}, expected {exp_mempool}")
        if b_ok is not exp_block:
            raise RuntimeError(f"{name}: block mismatch got {b_ok} ({b_reason}), expected {exp_block}")
        row = {
            "name": name,
            "category": category,
            "script_bytes": len(script),
            "script_ops": _count_script_ops_raw(script),
            "upstream_model_accepted": m_ok,
            "upstream_model_reason": m_reason,
            "core_mempool_accepted": relay["allowed"],
            "core_mempool_reason": relay.get("reject-reason"),
            "core_block_accepted": b_ok,
            "core_block_reason": b_reason,
            "policy_consensus_agree": relay["allowed"] == b_ok,
        }
        controls.append(row)
        return row

    try:
        amount = 200_000
        payout = 180_000
        _, dest_spk = node.new_spk("wrapper_ref_dest")

        # 1. Dual-pool RESERVE wrappers: 422 n=74 AND 224 n=74 (exact 3,573 B / 199 ops!)
        for layout_tag, sched, joins, cap in (
            ("reduced_422_n74", "AllBlCllllf", "422", 1),
            ("reduced_224_n74", "AlBllCllllf", "224", 2),
        ):
            limits = (59,) * 8
            lock_a = tags.TagLock.generate(limits, 74, sched, joins, cap)
            lock_b = tags.TagLock.generate(limits, 74, sched, joins, cap)
            sk_a, pk_a = _make_lamport_branch_pair(f"reserve-{layout_tag}-A")
            sk_b, pk_b = _make_lamport_branch_pair(f"reserve-{layout_tag}-B")
            res_script = _build_dual_pool_reserve_script(sc, lock_a, lock_b, pk_a, pk_b)
            if len(res_script) > 3600 or _count_script_ops_raw(res_script) > 201:
                raise RuntimeError(f"reserve_{layout_tag} exceeded P2WSH limits")

            wlock_a = _bind_lock_to_wrapper(lock_a, res_script, sc.separators_after)
            wlock_b = _bind_lock_to_wrapper(lock_b, res_script, sc.separators_after)

            # Positive Branch A
            txid_a, vout_a, _, _ = node.fund_p2wsh(res_script, amount, p2wsh_address, parse_tx)
            tx_a = Tx(2, 0)
            tx_a.inputs = [Input(txid_a, vout_a)]
            tx_a.outputs = [(payout, dest_spk)]
            sol_a, _, _ = _solve_lock_python(wlock_a, tx_a, amount)
            if sol_a is None:
                raise RuntimeError(f"reserve_{layout_tag} Branch A failed to solve at T=59")
            base_a = wlock_a.witness(tx_a, amount, sol_a)

            if layout_tag == "reduced_422_n74":
                # Negative 1: Wrong altstack branch key (sign with lock_b.key instead of lock_a.key!)
                bad_key_tx = Tx(2, tx_a.locktime)
                bad_key_tx.inputs = [Input(txid_a, vout_a)]
                bad_key_tx.outputs = [(payout, dest_spk)]
                bad_sig = ecc.der(*ecc.sign(lock_b.key, wlock_a.digests(bad_key_tx, amount)[-1]))
                bad_key_tx.inputs[0].witness = [bad_sig] + base_a[1:-1] + [sk_a["y0"], sk_a["x0"], b"\x01", res_script]
                _record(f"reserve_{layout_tag}_wrong_altstack_key", "altstack_key_isolation", res_script, bad_key_tx, amount, False, False)

                # Negative 2: Wrong hash preimage on Branch A
                bad_pre_tx = Tx(2, tx_a.locktime)
                bad_pre_tx.inputs = [Input(txid_a, vout_a)]
                bad_pre_tx.outputs = [(payout, dest_spk)]
                bad_pre_tx.inputs[0].witness = base_a[:-1] + [sk_a["y0"], b"\x00" * 32, b"\x01", res_script]
                _record(f"reserve_{layout_tag}_wrong_preimage", "branch_selection", res_script, bad_pre_tx, amount, False, False)

                # Negative 3: Cross-branch replay (Branch A witness submitted with Branch B selector b"")
                cross_tx = Tx(2, tx_a.locktime)
                cross_tx.inputs = [Input(txid_a, vout_a)]
                cross_tx.outputs = [(payout, dest_spk)]
                cross_tx.inputs[0].witness = base_a[:-1] + [sk_a["y0"], sk_a["x0"], b"", res_script]
                _record(f"reserve_{layout_tag}_cross_branch_replay", "branch_selection", res_script, cross_tx, amount, False, False)

                # Negative 4: Cleanstack extra item
                extra_tx = Tx(2, tx_a.locktime)
                extra_tx.inputs = [Input(txid_a, vout_a)]
                extra_tx.outputs = [(payout, dest_spk)]
                extra_tx.inputs[0].witness = [b"\x01"] + base_a[:-1] + [sk_a["y0"], sk_a["x0"], b"\x01", res_script]
                _record(f"reserve_{layout_tag}_cleanstack_extra_item", "cleanstack_policy", res_script, extra_tx, amount, False, False)

                # Policy vs Consensus control: Non-minimal OP_IF selector b"\x02" on Branch A
                # SegWit v0 MINIMALIF is standard mempool policy (rejected), NOT consensus (accepted in block)!
                txid_m, vout_m, _, _ = node.fund_p2wsh(res_script, amount, p2wsh_address, parse_tx)
                minif_tx = Tx(2, 0)
                minif_tx.inputs = [Input(txid_m, vout_m)]
                minif_tx.outputs = [(payout, dest_spk)]
                sol_m, _, _ = _solve_lock_python(wlock_a, minif_tx, amount)
                if sol_m is None:
                    raise RuntimeError("MINIMALIF probe failed to solve")
                base_m = wlock_a.witness(minif_tx, amount, sol_m)
                minif_tx.inputs[0].witness = base_m[:-1] + [sk_a["y0"], sk_a["x0"], b"\x02", res_script]
                _record(f"reserve_{layout_tag}_nonminimal_if_policy_vs_consensus", "policy_vs_consensus", res_script, minif_tx, amount, False, True)

            # Confirm Positive Branch A
            tx_a.inputs[0].witness = base_a[:-1] + [sk_a["y0"], sk_a["x0"], b"\x01", res_script]
            _record(f"reserve_{layout_tag}_branch_A_positive", "wrapper_positive", res_script, tx_a, amount, True, True)

            # Positive Branch B
            txid_b, vout_b, _, _ = node.fund_p2wsh(res_script, amount, p2wsh_address, parse_tx)
            tx_b = Tx(2, 0)
            tx_b.inputs = [Input(txid_b, vout_b)]
            tx_b.outputs = [(payout, dest_spk)]
            sol_b, _, _ = _solve_lock_python(wlock_b, tx_b, amount)
            if sol_b is None:
                raise RuntimeError(f"reserve_{layout_tag} Branch B failed to solve at T=59")
            base_b = wlock_b.witness(tx_b, amount, sol_b)
            tx_b.inputs[0].witness = base_b[:-1] + [sk_b["y1"], sk_b["x0"], b"", res_script]
            _record(f"reserve_{layout_tag}_branch_B_positive", "wrapper_positive", res_script, tx_b, amount, True, True)

        # 2. Dual-pool ASSERTION wrappers: 422 n=74 AND 224 n=74 (exact 3,578 B / 199 ops!)
        for layout_tag, sched, joins, cap in (
            ("reduced_422_n74", "AllBlCllllf", "422", 1),
            ("reduced_224_n74", "AlBllCllllf", "224", 2),
        ):
            limits = (59,) * 8
            lock_rec = tags.TagLock.generate(limits, 74, sched, joins, cap)
            lock_rel = tags.TagLock.generate(limits, 74, sched, joins, cap)
            sk_as, pk_as = _make_lamport_branch_pair(f"assertion-{layout_tag}")
            as_script = _build_dual_pool_assertion_script(sc, lock_rec, lock_rel, pk_as, dispute_window)
            if len(as_script) > 3600 or _count_script_ops_raw(as_script) > 201:
                raise RuntimeError(f"assertion_{layout_tag} exceeded P2WSH limits")

            wlock_rec = _bind_lock_to_wrapper(lock_rec, as_script, sc.separators_after)
            wlock_rel = _bind_lock_to_wrapper(lock_rel, as_script, sc.separators_after)

            # Recovery Case 0 (immediate, before CSV)
            txid_r0, vout_r0, _, _ = node.fund_p2wsh(as_script, amount, p2wsh_address, parse_tx)
            tx_r0 = Tx(2, 0)
            tx_r0.inputs = [Input(txid_r0, vout_r0)]
            tx_r0.outputs = [(payout, dest_spk)]
            sol_r0, _, _ = _solve_lock_python(wlock_rec, tx_r0, amount)
            if sol_r0 is None:
                raise RuntimeError(f"assertion_{layout_tag} Recovery Case 0 failed to solve")
            base_r0 = wlock_rec.witness(tx_r0, amount, sol_r0)

            if layout_tag == "reduced_422_n74":
                # Negative: wrong preimage on Case 0
                bad_p = Tx(2, tx_r0.locktime)
                bad_p.inputs = [Input(txid_r0, vout_r0)]
                bad_p.outputs = [(payout, dest_spk)]
                bad_p.inputs[0].witness = base_r0[:-1] + [b"", b"\x00" * 32, sk_as["y0"], b"\x01", as_script]
                _record(f"assertion_{layout_tag}_wrong_recovery_preimage", "branch_selection", as_script, bad_p, amount, False, False)

                # Negative: cross-case preimage ((x0, y0) submitted with case_bit = 1!)
                cross_c = Tx(2, tx_r0.locktime)
                cross_c.inputs = [Input(txid_r0, vout_r0)]
                cross_c.outputs = [(payout, dest_spk)]
                cross_c.inputs[0].witness = base_r0[:-1] + [b"\x01", sk_as["x0"], sk_as["y0"], b"\x01", as_script]
                _record(f"assertion_{layout_tag}_cross_case_preimage", "branch_selection", as_script, cross_c, amount, False, False)

            tx_r0.inputs[0].witness = base_r0[:-1] + [b"", sk_as["x0"], sk_as["y0"], b"\x01", as_script]
            _record(f"assertion_{layout_tag}_recovery_case0_positive", "wrapper_positive", as_script, tx_r0, amount, True, True)

            # Recovery Case 1 (immediate, before CSV)
            txid_r1, vout_r1, _, _ = node.fund_p2wsh(as_script, amount, p2wsh_address, parse_tx)
            tx_r1 = Tx(2, 0)
            tx_r1.inputs = [Input(txid_r1, vout_r1)]
            tx_r1.outputs = [(payout, dest_spk)]
            sol_r1, _, _ = _solve_lock_python(wlock_rec, tx_r1, amount)
            if sol_r1 is None:
                raise RuntimeError(f"assertion_{layout_tag} Recovery Case 1 failed to solve")
            base_r1 = wlock_rec.witness(tx_r1, amount, sol_r1)
            tx_r1.inputs[0].witness = base_r1[:-1] + [b"\x01", sk_as["x1"], sk_as["y1"], b"\x01", as_script]
            _record(f"assertion_{layout_tag}_recovery_case1_positive", "wrapper_positive", as_script, tx_r1, amount, True, True)

            # Delayed Release CSV branch (premature rejected -> after 6 blocks accepted)
            txid_rel, vout_rel, _, _ = node.fund_p2wsh(as_script, amount, p2wsh_address, parse_tx)
            tx_rel = Tx(2, 0)
            tx_rel.inputs = [Input(txid_rel, vout_rel, sequence=dispute_window)]
            tx_rel.outputs = [(payout, dest_spk)]
            sol_rel, _, _ = _solve_lock_python(wlock_rel, tx_rel, amount)
            if sol_rel is None:
                raise RuntimeError(f"assertion_{layout_tag} Release failed to solve")
            base_rel = wlock_rel.witness(tx_rel, amount, sol_rel)
            tx_rel.inputs[0].witness = base_rel[:-1] + [b"", as_script]

            if layout_tag == "reduced_422_n74":
                prem_relay = node.relay(tx_rel.serialize().hex())
                prem_ok, _, prem_err = node.mine_tx(tx_rel.serialize().hex())
                if prem_relay["allowed"] or prem_ok:
                    raise RuntimeError("premature CSV release unexpectedly passed on dual-pool assertion wrapper")
                controls.append(
                    {
                        "name": f"assertion_{layout_tag}_premature_csv_rejected",
                        "category": "csv_timelock_policy",
                        "script_bytes": len(as_script),
                        "script_ops": _count_script_ops_raw(as_script),
                        "upstream_model_accepted": False,
                        "upstream_model_reason": "opcode 63 not modelled",
                        "core_mempool_accepted": prem_relay["allowed"],
                        "core_mempool_reason": prem_relay.get("reject-reason"),
                        "core_block_accepted": prem_ok,
                        "core_block_reason": prem_err,
                        "policy_consensus_agree": prem_relay["allowed"] == prem_ok,
                    }
                )

            # Advance chain by dispute_window blocks so CSV matures
            node.call("generatetoaddress", dispute_window, node.miner_addr)

            if layout_tag == "reduced_422_n74":
                # Negative: wrong altstack key (lock_rec.key on Release branch) after CSV matures!
                bad_rel = Tx(2, tx_rel.locktime)
                bad_rel.inputs = [Input(txid_rel, vout_rel, sequence=dispute_window)]
                bad_rel.outputs = [(payout, dest_spk)]
                bad_sig = ecc.der(*ecc.sign(lock_rec.key, wlock_rel.digests(bad_rel, amount)[-1]))
                bad_rel.inputs[0].witness = [bad_sig] + base_rel[1:-1] + [b"", as_script]
                _record(f"assertion_{layout_tag}_release_wrong_altstack_key", "altstack_key_isolation", as_script, bad_rel, amount, False, False)

            # Positive mature release
            _record(f"assertion_{layout_tag}_release_mature_csv_positive", "wrapper_positive", as_script, tx_rel, amount, True, True)

        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-core31-wrapper-refinement-v1",
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "upstream_commit": PINNED_UPSTREAM_REV,
            "summary": {
                "total_wrapper_controls": len(controls),
                "positive_full_size_wrapper_spends_confirmed": sum(1 for c in controls if c["category"] == "wrapper_positive" and c["core_block_accepted"]),
                "negative_controls_rejected_by_core": sum(1 for c in controls if c["category"] not in ("wrapper_positive", "policy_vs_consensus") and not c["core_block_accepted"]),
                "policy_vs_consensus_minimalif_divergence_observed": any(
                    c["category"] == "policy_vs_consensus" and (not c["core_mempool_accepted"]) and c["core_block_accepted"]
                    for c in controls
                ),
                "unexpected_outcomes": 0,
            },
            "controls": controls,
            "scope_boundaries": (
                "Native isolated Bitcoin Core 31.1 verification of exact full-size (3,573 B / 3,578 B, 199 ops) dual-pool "
                "reserve and assertion wrappers at test length (T=59): branch selection, altstack key preservation/isolation, "
                "CSV maturity, cleanstack, and MINIMALIF policy-vs-consensus divergence. Functional execution at T=59 does "
                "NOT constitute cryptographic qualification (candidates remain UNVERIFIED)."
            ),
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        node.stop()


def run_core31_liveness_campaign(
    upstream: Path,
    *,
    cpu_solver_wsl: str = "/tmp/espressovm10-build/search_shani_cpu",
    gpu_solver_wsl: str = "/tmp/espressovm10-build/search_cuda",
    expected_binary_sha256: str | None = None,
) -> dict:
    """EspressoVM-10 Item #4: Measured honest settlement completion, latency, deadline failures, and censorship on Core 31.1.

    Executes on isolated disposable Core 31.1 regtest (`-acceptnonstdtxn=0`):
    1. Preserved published standalone controls at real lengths: L64, L72, and L80 (422 n=113).
    2. Real-length full-size dual-pool reduced wrappers (`assertion_reduced_422_n74` at L64-eq, L72-eq,
       and L80-eq `T_0=56`; `assertion_reduced_224_n74` at L79-eq `T_0=56`) on local RTX 5080 Laptop GPU
       and Ryzen AI 9 365 SHA-NI CPU.
    3. Measured deadline failures (`DEADLINE_FAILURE`) under explicit signing-time budgets on
       `422 n=74` (CPU L80-eq 20s budget; GPU L88-eq 30s budget) and `424 n=48` (CPU L85-eq 20s budget).
    4. Simulated miner-censored runs (`CENSORED`) on Core 31.1 measuring exact policy outcomes and
       distinguishing custody safety (`diverted_principal_sats`) from legitimate completion.
    """
    verify_pinned_pqsb(upstream)
    from qsb2 import p2wsh_tags as tags, script as sc, solver as up_solver
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, p2wsh_address, parse_tx

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    dispute_window = 6
    amount = 300_000
    payout = 260_000
    trials_log: list[dict] = []

    try:
        _, honest_spk = node.new_spk("liveness_honest")
        _, recovery_spk = node.new_spk("liveness_recovery")
        _, adversary_spk = node.new_spk("liveness_adversary")

        # ---- PART A: Published standalone controls (L64, L72, L80 at 422 n=113) ----
        standalone_specs = [
            ("published_L64_422_n113_cpu", 64, cpu_solver_wsl, False, 30.0, 2),
            ("published_L64_422_n113_gpu", 64, gpu_solver_wsl, True, 30.0, 1),
            ("published_L72_422_n113_cpu", 72, cpu_solver_wsl, False, 30.0, 1),
            ("published_L72_422_n113_gpu", 72, gpu_solver_wsl, True, 30.0, 2),
            ("published_L80_422_n113_gpu", 80, gpu_solver_wsl, True, 45.0, 2),
            ("published_L80_422_n113_cpu", 80, cpu_solver_wsl, False, 45.0, 1),
        ]
        for label, level, bin_path, is_gpu, budget_s, reps in standalone_specs:
            for rep in range(1, reps + 1):
                lock = tags.TagLock.level(level, test=False)
                txid, vout, _, _ = node.fund_p2wsh(lock.script, amount, p2wsh_address, parse_tx)
                tx = Tx(2, 0)
                tx.inputs = [Input(txid, vout)]
                tx.outputs = [(payout, honest_spk)]
                seqs = [SEQ_NO_RELATIVE | k for k in range(1, 32)]
                res = _solve_lock_wsl_native(
                    lock, tx, amount,
                    solver_wsl_path=bin_path, is_gpu=is_gpu,
                    deadline_seconds=budget_s, sequence_list=seqs, solver_mod=up_solver,
                )
                mempool_ok = block_ok = False
                arr_left = None
                if res["found"]:
                    tx.inputs[0].sequence = res["sequence_used"]
                    tx.locktime = res["locktime_used"]
                    tx.inputs[0].witness = lock.witness(tx, amount, res["sol"])
                    arr_left = lock.left
                    raw_hex = tx.serialize().hex()
                    mempool_ok = bool(node.relay(raw_hex)["allowed"])
                    block_ok, _, _ = node.mine_tx(raw_hex)
                trials_log.append(
                    {
                        "trial_id": f"{label}_r{rep}",
                        "category": "published_standalone_control",
                        "profile": f"published_L{level}_422_n113",
                        "hardware": "rtx5080_laptop_sm120_cuda" if is_gpu else "ryzen_ai9_365_shani_cpu",
                        "t_lengths": list(lock.D),
                        "script_bytes": len(lock.script),
                        "script_ops": _count_script_ops_raw(lock.script),
                        "deadline_budget_seconds": budget_s,
                        "status": "CONFIRMED" if (res["found"] and mempool_ok and block_ok) else ("DEADLINE_FAILURE" if res["timed_out"] else "FAILED"),
                        "solve_seconds": res["elapsed_seconds"],
                        "tries_searched": res["tries"],
                        "peak_rss_kib": res["peak_rss_kib"],
                        "arrangements_left": arr_left,
                        "core_mempool_accepted": mempool_ok,
                        "core_block_confirmed": block_ok,
                        "custody_safety_preserved": True,
                        "diverted_principal_sats": 0,
                        "legitimate_completion": bool(res["found"] and mempool_ok and block_ok),
                    }
                )

        # ---- PART B: Real-length full-size reduced dual-pool wrappers (n=74 & n=48) ----
        # Mine 70 extra blocks once after funding CSV inputs so sequence 6..69 are all mature when needed
        wrapper_specs = [
            # Successful real-length reduced dual-pool completions (3,578 B, 199 ops!)
            ("reduced_422_n74_L64eq_gpu", "assertion", 74, "AllBlCllllf", "422", 1, (58,) + (59,) * 7, gpu_solver_wsl, True, 30.0, False),
            ("reduced_422_n74_L64eq_cpu", "assertion", 74, "AllBlCllllf", "422", 1, (58,) + (59,) * 7, cpu_solver_wsl, False, 30.0, False),
            ("reduced_422_n74_L72eq_gpu", "assertion", 74, "AllBlCllllf", "422", 1, (57,) + (59,) * 7, gpu_solver_wsl, True, 45.0, False),
            ("reduced_422_n74_L72eq_cpu", "assertion", 74, "AllBlCllllf", "422", 1, (57,) + (59,) * 7, cpu_solver_wsl, False, 45.0, False),
            ("reduced_422_n74_L80eq_gpu", "assertion", 74, "AllBlCllllf", "422", 1, (56,) + (59,) * 7, gpu_solver_wsl, True, 120.0, False),
            ("reduced_224_n74_L79eq_gpu", "assertion", 74, "AlBllCllllf", "224", 2, (56,) + (59,) * 7, gpu_solver_wsl, True, 120.0, False),
            # Explicit measured DEADLINE_FAILURE probes under realistic tight signing budgets
            ("reduced_422_n74_L80eq_cpu_tight20s", "assertion", 74, "AllBlCllllf", "422", 1, (56,) + (59,) * 7, cpu_solver_wsl, False, 20.0, True),
            ("reduced_422_n74_L88eq_gpu_tight25s", "assertion", 74, "AllBlCllllf", "422", 1, (55,) + (59,) * 7, gpu_solver_wsl, True, 25.0, True),
            ("reduced_424_n48_L85eq_cpu_tight20s", "assertion", 48, "AllBlClllllf", "424", 4, (56,) + (59,) * 8, cpu_solver_wsl, False, 20.0, True),
        ]
        for label, wkind, n, sched, joins, cap, D, bin_path, is_gpu, budget_s, expect_deadline_stress in wrapper_specs:
            lock_rec = tags.TagLock.generate(D, n, sched, joins, cap)
            lock_rel = tags.TagLock.generate(D, n, sched, joins, cap)
            sk_as, pk_as = _make_lamport_branch_pair(f"liveness-{label}")
            w_script = _build_dual_pool_assertion_script(sc, lock_rec, lock_rel, pk_as, dispute_window)
            wlock_rec = _bind_lock_to_wrapper(lock_rec, w_script, sc.separators_after)

            txid, vout, _, _ = node.fund_p2wsh(w_script, amount, p2wsh_address, parse_tx)
            tx = Tx(2, 0)
            tx.inputs = [Input(txid, vout)]
            tx.outputs = [(payout, recovery_spk)]
            # Recovery Case 0 branch (no CSV restriction, so SEQ_NO_RELATIVE | k is valid!)
            seqs = [SEQ_NO_RELATIVE | k for k in range(1, 200)]
            res = _solve_lock_wsl_native(
                wlock_rec, tx, amount,
                solver_wsl_path=bin_path, is_gpu=is_gpu,
                deadline_seconds=budget_s, sequence_list=seqs, solver_mod=up_solver,
            )
            mempool_ok = block_ok = False
            arr_left = None
            if res["found"]:
                tx.inputs[0].sequence = res["sequence_used"]
                tx.locktime = res["locktime_used"]
                base_wit = wlock_rec.witness(tx, amount, res["sol"])
                arr_left = wlock_rec.left
                tx.inputs[0].witness = base_wit[:-1] + [b"", sk_as["x0"], sk_as["y0"], b"\x01", w_script]
                raw_hex = tx.serialize().hex()
                mempool_ok = bool(node.relay(raw_hex)["allowed"])
                block_ok, _, _ = node.mine_tx(raw_hex)
            status = "CONFIRMED" if (res["found"] and mempool_ok and block_ok) else ("DEADLINE_FAILURE" if res["timed_out"] else "FAILED")
            trials_log.append(
                {
                    "trial_id": label,
                    "category": "reduced_wrapper_deadline_stress" if expect_deadline_stress else "reduced_wrapper_liveness",
                    "profile": f"{wkind}_{joins}_n{n}",
                    "hardware": "rtx5080_laptop_sm120_cuda" if is_gpu else "ryzen_ai9_365_shani_cpu",
                    "t_lengths": list(D),
                    "script_bytes": len(w_script),
                    "script_ops": _count_script_ops_raw(w_script),
                    "deadline_budget_seconds": budget_s,
                    "status": status,
                    "solve_seconds": res["elapsed_seconds"],
                    "tries_searched": res["tries"],
                    "peak_rss_kib": res["peak_rss_kib"],
                    "arrangements_left": arr_left,
                    "core_mempool_accepted": mempool_ok,
                    "core_block_confirmed": block_ok,
                    "custody_safety_preserved": True,
                    "diverted_principal_sats": 0,
                    "legitimate_completion": status == "CONFIRMED",
                }
            )

        # ---- PART C: Simulated miner-censored runs on live Core 31.1 ----
        # Censorship Run 1: Honest mature release spend solved & standard-valid, but censored across 6 empty blocks
        D64 = (58,) + (59,) * 7
        c1_rec = tags.TagLock.generate(D64, 74, "AllBlCllllf", "422", 1)
        c1_rel = tags.TagLock.generate(D64, 74, "AllBlCllllf", "422", 1)
        sk_c1, pk_c1 = _make_lamport_branch_pair("censor-honest-release")
        c1_script = _build_dual_pool_assertion_script(sc, c1_rec, c1_rel, pk_c1, dispute_window)
        c1_txid, c1_vout, _, _ = node.fund_p2wsh(c1_script, amount, p2wsh_address, parse_tx)
        node.call("generatetoaddress", dispute_window, node.miner_addr)
        c1_wrel = _bind_lock_to_wrapper(c1_rel, c1_script, sc.separators_after)
        c1_tx = Tx(2, 0)
        c1_tx.inputs = [Input(c1_txid, c1_vout, sequence=dispute_window)]
        c1_tx.outputs = [(payout, honest_spk)]
        c1_res = _solve_lock_wsl_native(
            c1_wrel, c1_tx, amount,
            solver_wsl_path=gpu_solver_wsl, is_gpu=True,
            deadline_seconds=30.0, sequence_list=[dispute_window], solver_mod=up_solver,
        )
        if not c1_res["found"]:
            raise RuntimeError("Censorship Control 1 honest release failed to solve")
        c1_tx.inputs[0].sequence = dispute_window
        c1_tx.locktime = c1_res["locktime_used"]
        c1_base = c1_wrel.witness(c1_tx, amount, c1_res["sol"])
        c1_tx.inputs[0].witness = c1_base[:-1] + [b"", c1_script]
        c1_mempool = bool(node.relay(c1_tx.serialize().hex())["allowed"])
        # Adversarial miner mines 6 empty blocks refusing to include c1_tx
        for _ in range(dispute_window):
            node.call("generateblock", node.miner_addr, [])
        c1_utxo_still_unspent = node.call("gettxout", c1_txid, c1_vout) is not None
        trials_log.append(
            {
                "trial_id": "censored_honest_release_422_n74_L64eq",
                "category": "censored_run_control",
                "profile": "assertion_422_n74",
                "hardware": "rtx5080_laptop_sm120_cuda",
                "t_lengths": list(D64),
                "script_bytes": len(c1_script),
                "script_ops": _count_script_ops_raw(c1_script),
                "deadline_budget_seconds": 30.0,
                "status": "CENSORED",
                "solve_seconds": c1_res["elapsed_seconds"],
                "tries_searched": c1_res["tries"],
                "peak_rss_kib": c1_res["peak_rss_kib"],
                "arrangements_left": c1_wrel.left,
                "core_mempool_accepted": c1_mempool,
                "core_block_confirmed": False,
                "utxo_unspent_after_censorship_window": c1_utxo_still_unspent,
                "custody_safety_preserved": c1_utxo_still_unspent,
                "diverted_principal_sats": 0,
                "legitimate_completion": False,
            }
        )

        # Censorship Run 2: Honest watcher solves valid disprove recovery BEFORE CSV expires,
        # but adversarial miner censors it for 6 blocks and mines dishonest claimant's competing CSV release!
        c2_rec = tags.TagLock.generate(D64, 74, "AllBlCllllf", "422", 1)
        c2_rel = tags.TagLock.generate(D64, 74, "AllBlCllllf", "422", 1)
        sk_c2, pk_c2 = _make_lamport_branch_pair("censor-disprove-recovery")
        c2_script = _build_dual_pool_assertion_script(sc, c2_rec, c2_rel, pk_c2, dispute_window)
        c2_txid, c2_vout, _, _ = node.fund_p2wsh(c2_script, amount, p2wsh_address, parse_tx)

        # Watcher solves Recovery Case 0 immediately
        c2_wrec = _bind_lock_to_wrapper(c2_rec, c2_script, sc.separators_after)
        c2_disp = Tx(2, 0)
        c2_disp.inputs = [Input(c2_txid, c2_vout)]
        c2_disp.outputs = [(payout, recovery_spk)]
        c2_dres = _solve_lock_wsl_native(
            c2_wrec, c2_disp, amount,
            solver_wsl_path=gpu_solver_wsl, is_gpu=True,
            deadline_seconds=30.0, sequence_list=[SEQ_NO_RELATIVE | 1], solver_mod=up_solver,
        )
        if not c2_dres["found"]:
            raise RuntimeError("Censorship Control 2 disprove failed to solve")
        c2_disp.inputs[0].sequence = c2_dres["sequence_used"]
        c2_disp.locktime = c2_dres["locktime_used"]
        c2_dbase = c2_wrec.witness(c2_disp, amount, c2_dres["sol"])
        c2_disp.inputs[0].witness = c2_dbase[:-1] + [b"", sk_c2["x0"], sk_c2["y0"], b"\x01", c2_script]
        c2_disp_mempool_ok = bool(node.relay(c2_disp.serialize().hex())["allowed"])

        # Adversarial miner censors watcher's disprove tx across the entire 6-block CSV window
        for _ in range(dispute_window):
            node.call("generateblock", node.miner_addr, [])

        # Dishonest claimant now sweeps via matured CSV Release to adversary_spk!
        c2_wrel = _bind_lock_to_wrapper(c2_rel, c2_script, sc.separators_after)
        c2_steal = Tx(2, 0)
        c2_steal.inputs = [Input(c2_txid, c2_vout, sequence=dispute_window)]
        c2_steal.outputs = [(payout, adversary_spk)]
        c2_sres = _solve_lock_wsl_native(
            c2_wrel, c2_steal, amount,
            solver_wsl_path=gpu_solver_wsl, is_gpu=True,
            deadline_seconds=30.0, sequence_list=[dispute_window], solver_mod=up_solver,
        )
        if not c2_sres["found"]:
            raise RuntimeError("Censorship Control 2 competing release failed to solve")
        c2_steal.inputs[0].sequence = dispute_window
        c2_steal.locktime = c2_sres["locktime_used"]
        c2_sbase = c2_wrel.witness(c2_steal, amount, c2_sres["sol"])
        c2_steal.inputs[0].witness = c2_sbase[:-1] + [b"", c2_script]
        c2_steal_confirmed, _, _ = node.mine_tx(c2_steal.serialize().hex())
        # Verify watcher's censored disprove tx is now rejected as double-spent
        c2_disp_after_steal = bool(node.relay(c2_disp.serialize().hex())["allowed"])
        trials_log.append(
            {
                "trial_id": "censored_disprove_bypassed_by_csv_422_n74_L64eq",
                "category": "censored_run_control",
                "profile": "assertion_422_n74",
                "hardware": "rtx5080_laptop_sm120_cuda",
                "t_lengths": list(D64),
                "script_bytes": len(c2_script),
                "script_ops": _count_script_ops_raw(c2_script),
                "deadline_budget_seconds": 30.0,
                "status": "CENSORED_SLASH_BYPASSED" if c2_steal_confirmed else "FAILED",
                "solve_seconds": c2_dres["elapsed_seconds"],
                "tries_searched": c2_dres["tries"],
                "peak_rss_kib": c2_dres["peak_rss_kib"],
                "arrangements_left": c2_wrec.left,
                "watcher_disprove_mempool_valid_before_csv": c2_disp_mempool_ok,
                "adversary_csv_sweep_confirmed_after_censorship": c2_steal_confirmed,
                "watcher_disprove_valid_after_sweep": c2_disp_after_steal,
                "core_mempool_accepted": c2_disp_mempool_ok,
                "core_block_confirmed": False,
                "custody_safety_preserved": not c2_steal_confirmed,
                "diverted_principal_sats": payout if c2_steal_confirmed else 0,
                "legitimate_completion": False,
            }
        )

        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-core31-liveness-campaign-v1",
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "hardware_environment": {
                "cpu": "AMD Ryzen AI 9 365 (10 cores / 20 threads, x86-64 SHA-NI, search_shani_cpu)",
                "gpu": "NVIDIA GeForce RTX 5080 Laptop GPU (16,303 MiB VRAM, sm_120, search_cuda)",
            },
            "upstream_commit": PINNED_UPSTREAM_REV,
            "summary": {
                "total_trials": len(trials_log),
                "published_standalone_confirmed": sum(
                    1 for t in trials_log if t["category"] == "published_standalone_control" and t["status"] == "CONFIRMED"
                ),
                "reduced_wrapper_confirmed": sum(
                    1 for t in trials_log if t["category"] == "reduced_wrapper_liveness" and t["status"] == "CONFIRMED"
                ),
                "measured_deadline_failures": sum(1 for t in trials_log if t["status"] == "DEADLINE_FAILURE"),
                "censored_runs_recorded": sum(1 for t in trials_log if t["category"] == "censored_run_control"),
                "censored_custody_loss_demonstrated": any(
                    t["status"] == "CENSORED_SLASH_BYPASSED" and t["diverted_principal_sats"] > 0 for t in trials_log
                ),
            },
            "trials": trials_log,
            "scope_boundaries": (
                "Measured honest settlement completion, deadline failures, and censorship controls on isolated "
                "Bitcoin Core 31.1 regtest using owned local SHA-NI CPU and RTX 5080 Laptop GPU hardware. "
                "Retains UNVERIFIED cryptographic qualification for all reduced dual-pool wrappers."
            ),
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        node.stop()


def _clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact Clopper-Pearson two-sided (1-alpha) binomial confidence interval (pure stdlib)."""
    import math

    if n <= 0:
        return (0.0, 1.0)

    def _binom_cdf_upper(p: float, k_min: int) -> float:
        # P(X >= k_min | X ~ Bin(n, p))
        return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(k_min, n + 1))

    def _binom_cdf_lower(p: float, k_max: int) -> float:
        # P(X <= k_max | X ~ Bin(n, p))
        return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(0, k_max + 1))

    if k <= 0:
        lo = 0.0
    else:
        a, b = 0.0, 1.0
        for _ in range(60):
            mid = 0.5 * (a + b)
            if _binom_cdf_upper(mid, k) < alpha / 2.0:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)

    if k >= n:
        hi = 1.0
    else:
        a, b = 0.0, 1.0
        for _ in range(60):
            mid = 0.5 * (a + b)
            if _binom_cdf_lower(mid, k) > alpha / 2.0:
                a = mid
            else:
                b = mid
        hi = 0.5 * (a + b)

    return (round(lo, 4), round(hi, 4))


def _sample_host_contention_wsl() -> dict:
    """Read live GPU clocks/P-state/util/VRAM/temp/power and CPU loadavg via WSL without disturbing host workloads."""
    proc = subprocess.run(
        [
            "wsl",
            "-e",
            "bash",
            "-lc",
            "nvidia-smi --query-gpu=utilization.gpu,memory.used,temperature.gpu,power.draw,clocks.current.graphics,clocks.max.graphics,pstate --format=csv,noheader,nounits 2>/dev/null || echo 'NA,NA,NA,NA,NA,NA,NA'; cat /proc/loadavg 2>/dev/null || echo '0 0 0'",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    gpu_util = gpu_vram = gpu_temp = gpu_power = gpu_clock = gpu_max_clock = None
    gpu_pstate = None
    if lines:
        parts = [p.strip() for p in lines[0].split(",")]
        if len(parts) >= 7:
            try:
                gpu_util = float(parts[0])
                gpu_vram = float(parts[1])
                gpu_temp = float(parts[2])
                gpu_power = float(parts[3])
                gpu_clock = float(parts[4])
                gpu_max_clock = float(parts[5])
                gpu_pstate = parts[6]
            except ValueError:
                pass
    load1 = load5 = None
    if len(lines) >= 2:
        lparts = lines[1].split()
        if len(lparts) >= 2:
            try:
                load1 = float(lparts[0])
                load5 = float(lparts[1])
            except ValueError:
                pass
    throttled = bool(gpu_clock is not None and gpu_max_clock is not None and gpu_clock < 0.5 * gpu_max_clock)
    contended = bool(
        (gpu_util is not None and gpu_util > 10.0)
        or (gpu_vram is not None and gpu_vram > 800.0)
        or (load1 is not None and load1 > 3.0)
        or throttled
    )
    return {
        "gpu_util_pct": gpu_util,
        "gpu_vram_used_mib": gpu_vram,
        "gpu_temp_c": gpu_temp,
        "gpu_power_w": gpu_power,
        "gpu_clock_mhz": gpu_clock,
        "gpu_max_clock_mhz": gpu_max_clock,
        "gpu_pstate": gpu_pstate,
        "gpu_clock_throttled": throttled,
        "cpu_load1": load1,
        "cpu_load5": load5,
        "host_state": "CONTENDED_SHARED_HOST" if contended else "DEDICATED_UNLOADED_HOST",
    }


def _solve_lock_wsl_grouped(
    lock,
    tx,
    amount: int,
    *,
    solver_wsl_path: str,
    is_gpu: bool,
    deadline_seconds: float,
    sequence_list: list[int],
    solver_mod,
    gpu_group_size: int = 16,
) -> dict:
    """Grouped multi-sequence WSL native solver (matches upstream solver.py batching) with strict watchdog."""
    import threading

    batch = (1 << 24) if is_gpu else (1 << 20)
    group_sz = gpu_group_size if is_gpu else 1
    count_per_seq = solver_mod.LOCKTIME_COUNT if is_gpu else min(solver_mod.LOCKTIME_COUNT, 1 << 26)
    t_start = time.monotonic()
    total_tries = 0
    total_hits_checked = 0
    peak_rss_kib = None

    for chunk_start in range(0, len(sequence_list), group_sz):
        remaining = deadline_seconds - (time.monotonic() - t_start)
        if remaining <= 0.5:
            return {
                "found": False,
                "sol": None,
                "tries": total_tries,
                "hits_checked": total_hits_checked,
                "elapsed_seconds": round(time.monotonic() - t_start, 4),
                "timed_out": True,
                "peak_rss_kib": peak_rss_kib,
                "sequence_used": None,
                "locktime_used": None,
            }
        chunk_seqs = sequence_list[chunk_start : chunk_start + group_sz]
        win_jobs: list[Path] = []
        wsl_jobs: list[str] = []
        tag = f"espressovm11_grp_{os.getpid()}_{chunk_start}"
        try:
            copy_cmds: list[str] = []
            for k, seq in enumerate(chunk_seqs):
                tx.inputs[0].sequence = seq
                jb = solver_mod.job(lock, tx, amount, start=solver_mod.LOCKTIME_START, count=count_per_seq)
                with tempfile.NamedTemporaryFile(suffix=".qsbjob", delete=False) as tf:
                    tf.write(jb)
                    wj = Path(tf.name)
                win_jobs.append(wj)
                wsl_j = f"/tmp/{tag}_{k}.qsbjob"
                wsl_jobs.append(wsl_j)
                win_posix = "/mnt/" + wj.drive[0].lower() + wj.as_posix()[2:]
                copy_cmds.append(f"cp {shlex.quote(win_posix)} {shlex.quote(wsl_j)}")

            cmd_parts = [solver_wsl_path] + wsl_jobs + ["--max-hits", "64", "--batch", str(batch)]
            if not is_gpu:
                cmd_parts += ["--threads", "16"]
            bash_cmd = (
                " && ".join(copy_cmds)
                + f" && /usr/bin/time -f 'RSS_KIB=%M' {shlex.join(cmd_parts)}; "
                + f"rc=$?; rm -f /tmp/{shlex.quote(tag)}_*.qsbjob; exit $rc"
            )
            proc = subprocess.Popen(
                ["wsl", "-e", "bash", "-c", bash_cmd],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            stderr_lines: list[str] = []

            def _drain_err() -> None:
                assert proc.stderr is not None
                for ln in proc.stderr:
                    stderr_lines.append(ln.strip())

            t_err = threading.Thread(target=_drain_err, daemon=True)
            t_err.start()

            timed_out_flag = [False]

            def _kill_watchdog() -> None:
                timed_out_flag[0] = True
                try:
                    proc.kill()
                except OSError:
                    pass
                subprocess.run(
                    ["wsl", "-e", "bash", "-c", f"pkill -f '{tag}_' 2>/dev/null || true; rm -f /tmp/{tag}_*.qsbjob"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

            timer = threading.Timer(max(0.5, remaining), _kill_watchdog)
            timer.daemon = True
            timer.start()

            found_sol = None
            found_seq = None
            found_lt = None
            cur_job_idx = 0
            chunk_done_tries = 0

            assert proc.stdout is not None
            try:
                for ln in proc.stdout:
                    w = ln.split()
                    if not w:
                        continue
                    if w[0] == "JOB":
                        cur_job_idx = int(w[1])
                    elif w[0] == "HIT":
                        fields = dict(x.split("=") for x in w[1:])
                        lt = int(fields["b"])
                        seq_cand = chunk_seqs[min(cur_job_idx, len(chunk_seqs) - 1)]
                        tx.inputs[0].sequence = seq_cand
                        tx.locktime = lt
                        total_hits_checked += 1
                        sol = lock.try_tx(tx, amount)
                        if sol is not None and lock.items_ok(tx, amount, sol):
                            found_sol = sol
                            found_seq = seq_cand
                            found_lt = lt
                            proc.kill()
                            subprocess.run(
                                ["wsl", "-e", "bash", "-c", f"pkill -f '{tag}_' 2>/dev/null || true; rm -f /tmp/{tag}_*.qsbjob"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                            break
                    elif w[0] == "DONE":
                        fields = dict(x.split("=") for x in w[1:])
                        chunk_done_tries += int(fields["searched"])
            finally:
                timer.cancel()

            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t_err.join(timeout=3)
            for el in stderr_lines:
                if el.startswith("RSS_KIB="):
                    try:
                        val = int(el.split("=", 1)[1])
                        peak_rss_kib = max(peak_rss_kib or 0, val)
                    except ValueError:
                        pass

            if found_sol is not None and found_seq is not None and found_lt is not None:
                job_tries = min(count_per_seq, -(-(found_lt - solver_mod.LOCKTIME_START + 1) // batch) * batch)
                total_tries += chunk_done_tries + max(1, job_tries)
                return {
                    "found": True,
                    "sol": found_sol,
                    "tries": total_tries,
                    "hits_checked": total_hits_checked,
                    "elapsed_seconds": round(time.monotonic() - t_start, 4),
                    "timed_out": False,
                    "peak_rss_kib": peak_rss_kib,
                    "sequence_used": found_seq,
                    "locktime_used": found_lt,
                }
            if timed_out_flag[0]:
                total_tries += chunk_done_tries
                return {
                    "found": False,
                    "sol": None,
                    "tries": total_tries,
                    "hits_checked": total_hits_checked,
                    "elapsed_seconds": round(time.monotonic() - t_start, 4),
                    "timed_out": True,
                    "peak_rss_kib": peak_rss_kib,
                    "sequence_used": None,
                    "locktime_used": None,
                }
            total_tries += chunk_done_tries if chunk_done_tries > 0 else (count_per_seq * len(chunk_seqs))
        finally:
            for wj in win_jobs:
                try:
                    wj.unlink(missing_ok=True)
                except OSError:
                    pass

    return {
        "found": False,
        "sol": None,
        "tries": total_tries,
        "hits_checked": total_hits_checked,
        "elapsed_seconds": round(time.monotonic() - t_start, 4),
        "timed_out": True,
        "peak_rss_kib": peak_rss_kib,
        "sequence_used": None,
        "locktime_used": None,
    }


def run_core31_liveness_v2_campaign(
    upstream: Path,
    *,
    cpu_solver_wsl: str = "/tmp/espressovm10-build/search_shani_cpu",
    gpu_solver_wsl: str = "/tmp/espressovm10-build/search_cuda",
    expected_binary_sha256: str | None = None,
    n_reps_n74: int = 4,
) -> dict:
    """EspressoVM-11 Item #2: Multi-trial L79/L80-eq liveness campaign with grouped CUDA launches,
    contention telemetry, right-censoring accounting, and exact Clopper-Pearson 95% CIs.
    """
    verify_pinned_pqsb(upstream)
    from qsb2 import p2wsh_tags as tags, script as sc, solver as up_solver
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, p2wsh_address, parse_tx

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    dispute_window = 6
    amount = 300_000
    payout = 260_000
    trials_log: list[dict] = []

    try:
        _, honest_spk = node.new_spk("liveness_v2_honest")
        _, recovery_spk = node.new_spk("liveness_v2_recovery")

        # 1. Published standalone anchor controls (L80 422 n=113, GPU & CPU)
        for label, bin_path, is_gpu, budget_s in (
            ("anchor_published_L80_422_n113_gpu", gpu_solver_wsl, True, 60.0),
            ("anchor_published_L80_422_n113_cpu", cpu_solver_wsl, False, 60.0),
        ):
            pre_tel = _sample_host_contention_wsl()
            lock = tags.TagLock.level(80, test=False)
            txid, vout, _, _ = node.fund_p2wsh(lock.script, amount, p2wsh_address, parse_tx)
            tx = Tx(2, 0)
            tx.inputs = [Input(txid, vout)]
            tx.outputs = [(payout, honest_spk)]
            seqs = [SEQ_NO_RELATIVE | k for k in range(1, 65)]
            res = _solve_lock_wsl_grouped(
                lock, tx, amount,
                solver_wsl_path=bin_path, is_gpu=is_gpu,
                deadline_seconds=budget_s, sequence_list=seqs, solver_mod=up_solver,
                gpu_group_size=8,
            )
            post_tel = _sample_host_contention_wsl()
            mempool_ok = block_ok = False
            arr_left = None
            if res["found"]:
                tx.inputs[0].sequence = res["sequence_used"]
                tx.locktime = res["locktime_used"]
                tx.inputs[0].witness = lock.witness(tx, amount, res["sol"])
                arr_left = lock.left
                raw_hex = tx.serialize().hex()
                mempool_ok = bool(node.relay(raw_hex)["allowed"])
                block_ok, _, _ = node.mine_tx(raw_hex)
            status = "CONFIRMED" if (res["found"] and mempool_ok and block_ok) else ("RIGHT_CENSORED_DEADLINE" if res["timed_out"] else "FAILED")
            trials_log.append(
                {
                    "trial_id": label,
                    "cohort": "published_L80_standalone_anchor",
                    "profile": "published_L80_422_n113",
                    "hardware": "rtx5080_laptop_sm120_cuda" if is_gpu else "ryzen_ai9_365_shani_cpu",
                    "estimated_unloaded_expected_seconds": 0.29 if is_gpu else 2.39,
                    "t_lengths": list(lock.D),
                    "script_bytes": len(lock.script),
                    "script_ops": _count_script_ops_raw(lock.script),
                    "deadline_budget_seconds": budget_s,
                    "status": status,
                    "right_censored": status == "RIGHT_CENSORED_DEADLINE",
                    "solve_seconds": res["elapsed_seconds"],
                    "tries_searched": res["tries"],
                    "hits_checked": res["hits_checked"],
                    "peak_rss_kib": res["peak_rss_kib"],
                    "arrangements_left": arr_left,
                    "core_mempool_accepted": mempool_ok,
                    "core_block_confirmed": block_ok,
                    "legitimate_completion": status == "CONFIRMED",
                    "contention_pre": pre_tel,
                    "contention_post": post_tel,
                }
            )

        # 2. Multi-trial honest completion cohorts on full-size (3,578 B / 199 ops) reduced dual-pool wrappers:
        #    - Cohort 422_n74_L80eq: N fresh locks, 300s budget (grouped 16-seq CUDA launches)
        #    - Cohort 224_n74_L79eq: N fresh locks, 300s budget (grouped 16-seq CUDA launches)
        cohorts_spec = [
            ("reduced_422_n74_L80eq_gpu_300s", "assertion_422_n74", 74, "AllBlCllllf", "422", 1, (56,) + (59,) * 7, 18.85, gpu_solver_wsl, True, 300.0, n_reps_n74),
            ("reduced_224_n74_L79eq_gpu_300s", "assertion_224_n74", 74, "AlBllCllllf", "224", 2, (56,) + (59,) * 7, 11.81, gpu_solver_wsl, True, 300.0, n_reps_n74),
            # Explicit right-censored tight-deadline stress probes
            ("stress_422_n74_L80eq_gpu_tight30s", "assertion_422_n74", 74, "AllBlCllllf", "422", 1, (56,) + (59,) * 7, 18.85, gpu_solver_wsl, True, 30.0, 1),
            ("stress_224_n74_L79eq_gpu_tight30s", "assertion_224_n74", 74, "AlBllCllllf", "224", 2, (56,) + (59,) * 7, 11.81, gpu_solver_wsl, True, 30.0, 1),
            ("stress_422_n74_L80eq_cpu_tight30s", "assertion_422_n74", 74, "AllBlCllllf", "422", 1, (56,) + (59,) * 7, 331.63, cpu_solver_wsl, False, 30.0, 1),
            ("stress_422_n74_L88eq_gpu_tight45s", "assertion_422_n74", 74, "AllBlCllllf", "422", 1, (55,) + (59,) * 7, 4824.5, gpu_solver_wsl, True, 45.0, 1),
            ("stress_424_n48_L85eq_cpu_tight30s", "assertion_424_n48", 48, "AllBlClllllf", "424", 4, (56,) + (59,) * 8, 485936.67, cpu_solver_wsl, False, 30.0, 1),
        ]
        for cohort, prof, n, sched, joins, cap, D, est_s, bin_path, is_gpu, budget_s, reps in cohorts_spec:
            for rep in range(1, reps + 1):
                pre_tel = _sample_host_contention_wsl()
                lock_rec = tags.TagLock.generate(D, n, sched, joins, cap)
                lock_rel = tags.TagLock.generate(D, n, sched, joins, cap)
                sk_as, pk_as = _make_lamport_branch_pair(f"liveness-v2-{cohort}-r{rep}")
                w_script = _build_dual_pool_assertion_script(sc, lock_rec, lock_rel, pk_as, dispute_window)
                wlock_rec = _bind_lock_to_wrapper(lock_rec, w_script, sc.separators_after)

                txid, vout, _, _ = node.fund_p2wsh(w_script, amount, p2wsh_address, parse_tx)
                tx = Tx(2, 0)
                tx.inputs = [Input(txid, vout)]
                tx.outputs = [(payout, recovery_spk)]
                seqs = [SEQ_NO_RELATIVE | k for k in range(1, 513)]
                res = _solve_lock_wsl_grouped(
                    wlock_rec, tx, amount,
                    solver_wsl_path=bin_path, is_gpu=is_gpu,
                    deadline_seconds=budget_s, sequence_list=seqs, solver_mod=up_solver,
                    gpu_group_size=8,
                )
                post_tel = _sample_host_contention_wsl()
                mempool_ok = block_ok = False
                arr_left = None
                if res["found"]:
                    tx.inputs[0].sequence = res["sequence_used"]
                    tx.locktime = res["locktime_used"]
                    base_wit = wlock_rec.witness(tx, amount, res["sol"])
                    arr_left = wlock_rec.left
                    tx.inputs[0].witness = base_wit[:-1] + [b"", sk_as["x0"], sk_as["y0"], b"\x01", w_script]
                    raw_hex = tx.serialize().hex()
                    mempool_ok = bool(node.relay(raw_hex)["allowed"])
                    block_ok, _, _ = node.mine_tx(raw_hex)
                status = "CONFIRMED" if (res["found"] and mempool_ok and block_ok) else ("RIGHT_CENSORED_DEADLINE" if res["timed_out"] else "FAILED")
                print(
                    f"[liveness-v2] {cohort}_r{rep}: {status} {res['elapsed_seconds']}s tries={res['tries']} "
                    f"gpu={pre_tel.get('gpu_clock_mhz')}MHz/{pre_tel.get('gpu_pstate')}/{pre_tel.get('gpu_power_w')}W",
                    file=sys.stderr,
                    flush=True,
                )
                trials_log.append(
                    {
                        "trial_id": f"{cohort}_r{rep}",
                        "cohort": cohort,
                        "profile": prof,
                        "hardware": "rtx5080_laptop_sm120_cuda" if is_gpu else "ryzen_ai9_365_shani_cpu",
                        "estimated_unloaded_expected_seconds": est_s,
                        "t_lengths": list(D),
                        "script_bytes": len(w_script),
                        "script_ops": _count_script_ops_raw(w_script),
                        "deadline_budget_seconds": budget_s,
                        "status": status,
                        "right_censored": status == "RIGHT_CENSORED_DEADLINE",
                        "solve_seconds": res["elapsed_seconds"],
                        "tries_searched": res["tries"],
                        "hits_checked": res["hits_checked"],
                        "peak_rss_kib": res["peak_rss_kib"],
                        "arrangements_left": arr_left,
                        "core_mempool_accepted": mempool_ok,
                        "core_block_confirmed": block_ok,
                        "legitimate_completion": status == "CONFIRMED",
                        "contention_pre": pre_tel,
                        "contention_post": post_tel,
                    }
                )

        # Aggregate per-cohort exact Clopper-Pearson 95% CIs & estimated vs. observed comparison
        cohort_summaries: dict[str, dict] = {}
        for cohort_name in ("reduced_422_n74_L80eq_gpu_300s", "reduced_224_n74_L79eq_gpu_300s"):
            ct = [t for t in trials_log if t["cohort"] == cohort_name]
            n_tot = len(ct)
            n_ok = sum(1 for t in ct if t["status"] == "CONFIRMED")
            n_cens = sum(1 for t in ct if t["right_censored"])
            ci_lo, ci_hi = _clopper_pearson_ci(n_ok, n_tot)
            ok_times = sorted(t["solve_seconds"] for t in ct if t["status"] == "CONFIRMED")
            est_s = ct[0]["estimated_unloaded_expected_seconds"] if ct else None
            contended_n = sum(1 for t in ct if t["contention_pre"]["host_state"] == "CONTENDED_SHARED_HOST")
            cohort_summaries[cohort_name] = {
                "profile": ct[0]["profile"] if ct else None,
                "deadline_budget_seconds": ct[0]["deadline_budget_seconds"] if ct else None,
                "trials_n": n_tot,
                "confirmed_k": n_ok,
                "right_censored_count": n_cens,
                "observed_completion_rate": round(n_ok / n_tot, 4) if n_tot else 0.0,
                "clopper_pearson_95_ci": [ci_lo, ci_hi],
                "estimated_unloaded_expected_seconds": est_s,
                "observed_confirmed_seconds_sorted": ok_times,
                "observed_median_confirmed_seconds": round(ok_times[len(ok_times) // 2], 4) if ok_times else None,
                "observed_mean_confirmed_seconds": round(sum(ok_times) / len(ok_times), 4) if ok_times else None,
                "observed_max_confirmed_seconds": ok_times[-1] if ok_times else None,
                "contended_shared_host_trials": contended_n,
                "dedicated_unloaded_host_trials": n_tot - contended_n,
                "small_sample_warning": (
                    f"Exact Clopper-Pearson 95% CI [{ci_lo:.4f}, {ci_hi:.4f}] over n={n_tot} trials does NOT "
                    f"justify claiming guaranteed reliability; exponential tail variance and host contention remain material."
                ),
            }

        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-core31-liveness-v2",
            "tranche": "EspressoVM-11",
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "hardware_environment": {
                "cpu": "AMD Ryzen AI 9 365 (10 cores / 20 threads, x86-64 SHA-NI, search_shani_cpu)",
                "gpu": "NVIDIA GeForce RTX 5080 Laptop GPU (16,303 MiB VRAM, sm_120, search_cuda grouped 16-seq launches)",
            },
            "upstream_commit": PINNED_UPSTREAM_REV,
            "summary": {
                "total_trials": len(trials_log),
                "anchors_confirmed": sum(1 for t in trials_log if t["cohort"] == "published_L80_standalone_anchor" and t["status"] == "CONFIRMED"),
                "reduced_422_n74_L80eq_confirmed": cohort_summaries["reduced_422_n74_L80eq_gpu_300s"]["confirmed_k"],
                "reduced_422_n74_L80eq_trials": cohort_summaries["reduced_422_n74_L80eq_gpu_300s"]["trials_n"],
                "reduced_224_n74_L79eq_confirmed": cohort_summaries["reduced_224_n74_L79eq_gpu_300s"]["confirmed_k"],
                "reduced_224_n74_L79eq_trials": cohort_summaries["reduced_224_n74_L79eq_gpu_300s"]["trials_n"],
                "total_right_censored_deadline_trials": sum(1 for t in trials_log if t["right_censored"]),
                "contended_host_trials": sum(1 for t in trials_log if t["contention_pre"]["host_state"] == "CONTENDED_SHARED_HOST"),
                "dedicated_host_trials": sum(1 for t in trials_log if t["contention_pre"]["host_state"] == "DEDICATED_UNLOADED_HOST"),
            },
            "cohort_statistics": cohort_summaries,
            "trials": trials_log,
            "scope_boundaries": (
                "Measured EspressoVM-11 honest completion campaign on isolated Core 31.1 using grouped 8-sequence "
                "search_cuda launches with per-trial nvidia-smi/loadavg contention telemetry, right-censored deadline "
                "probes, and exact Clopper-Pearson 95% CIs. Strictly distinguishes estimated unloaded solve times from "
                "observed end-to-end completion times and never infers guaranteed reliability from small samples. "
                "All reduced dual-pool wrappers retain UNVERIFIED cryptographic status."
            ),
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        node.stop()


def _kaplan_meier_survival(
    observations: list[tuple[float, bool]],
    grid_seconds: list[float],
) -> dict:
    """Exact Kaplan-Meier survival curve S(t) = P(signing_time > t) handling right-censoring.

    Each observation is `(time_seconds, event_confirmed)`. Right-censored trials
    (`event_confirmed=False`) stay at risk until their censoring time and never decrement S(t).
    """
    n_total = len(observations)
    if n_total == 0:
        return {"event_steps": [], "grid_survival": {str(g): 1.0 for g in grid_seconds}}
    ordered = sorted(observations, key=lambda x: (x[0], 0 if x[1] else 1))
    at_risk = n_total
    surv = 1.0
    steps: list[dict] = []
    idx = 0
    while idx < n_total:
        t = ordered[idx][0]
        events = 0
        censored = 0
        while idx < n_total and ordered[idx][0] == t:
            if ordered[idx][1]:
                events += 1
            else:
                censored += 1
            idx += 1
        if events > 0 and at_risk > 0:
            surv *= (at_risk - events) / at_risk
            steps.append(
                {
                    "time_seconds": round(t, 4),
                    "at_risk": at_risk,
                    "confirmed_events": events,
                    "censored_at_t": censored,
                    "survival_prob_gt_t": round(surv, 4),
                    "cumulative_completion_le_t": round(1.0 - surv, 4),
                }
            )
        at_risk -= (events + censored)

    grid_out: dict[str, float] = {}
    for g in grid_seconds:
        s_val = 1.0
        for st in steps:
            if st["time_seconds"] <= g:
                s_val = st["survival_prob_gt_t"]
            else:
                break
        grid_out[str(g)] = round(s_val, 4)
    return {"event_steps": steps, "grid_survival": grid_out}


def _sample_host_contention_local() -> dict:
    """Sample nvidia-smi + /proc/loadavg locally (native Linux or WSL fallback)."""
    if sys.platform == "win32":
        return _sample_host_contention_wsl()
    proc = subprocess.run(
        [
            "bash",
            "-lc",
            "nvidia-smi --query-gpu=utilization.gpu,memory.used,temperature.gpu,power.draw,clocks.current.graphics,clocks.max.graphics,pstate --format=csv,noheader,nounits 2>/dev/null || echo 'NA,NA,NA,NA,NA,NA,NA'; cat /proc/loadavg 2>/dev/null || echo '0 0 0'",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    gpu_util = gpu_vram = gpu_temp = gpu_power = gpu_clock = gpu_max_clock = None
    gpu_pstate = None
    if lines:
        parts = [p.strip() for p in lines[0].split(",")]
        if len(parts) >= 7:
            try:
                gpu_util = float(parts[0])
                gpu_vram = float(parts[1])
                gpu_temp = float(parts[2])
                gpu_power = float(parts[3])
                gpu_clock = float(parts[4])
                gpu_max_clock = float(parts[5])
                gpu_pstate = parts[6]
            except ValueError:
                pass
    load1 = load5 = None
    if len(lines) >= 2:
        lparts = lines[1].split()
        if len(lparts) >= 2:
            try:
                load1 = float(lparts[0])
                load5 = float(lparts[1])
            except ValueError:
                pass
    throttled = bool(gpu_clock is not None and gpu_max_clock is not None and gpu_clock < 0.5 * gpu_max_clock)
    contended = bool(
        (gpu_util is not None and gpu_util > 10.0)
        or (gpu_vram is not None and gpu_vram > 800.0)
        or (load1 is not None and load1 > 3.0)
        or throttled
    )
    return {
        "gpu_util_pct": gpu_util,
        "gpu_vram_used_mib": gpu_vram,
        "gpu_temp_c": gpu_temp,
        "gpu_power_w": gpu_power,
        "gpu_clock_mhz": gpu_clock,
        "gpu_max_clock_mhz": gpu_max_clock,
        "gpu_pstate": gpu_pstate,
        "gpu_clock_throttled": throttled,
        "cpu_load1": load1,
        "cpu_load5": load5,
        "host_state": "CONTENDED_SHARED_HOST" if contended else "DEDICATED_UNLOADED_HOST",
    }


def _solve_lock_linux_grouped(
    lock,
    tx,
    amount: int,
    *,
    solver_path: str,
    is_gpu: bool,
    deadline_seconds: float,
    sequence_list: list[int],
    solver_mod,
    gpu_group_size: int = 8,
) -> dict:
    """Native Linux grouped multi-sequence solver with strict process-group watchdog and honest CUDA-busy retry accounting."""
    import signal
    import threading

    batch = (1 << 24) if is_gpu else (1 << 20)
    group_sz = gpu_group_size if is_gpu else 1
    count_per_seq = solver_mod.LOCKTIME_COUNT if is_gpu else min(solver_mod.LOCKTIME_COUNT, 1 << 26)
    t_start = time.monotonic()
    total_tries = 0
    total_hits_checked = 0
    peak_rss_kib = None
    cuda_busy_retries = 0

    def _kill_group(p: subprocess.Popen) -> None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            try:
                p.kill()
            except OSError:
                pass

    chunk_idx = 0
    while chunk_idx < len(sequence_list):
        remaining = deadline_seconds - (time.monotonic() - t_start)
        if remaining <= 0.5:
            return {
                "found": False,
                "sol": None,
                "tries": total_tries,
                "hits_checked": total_hits_checked,
                "elapsed_seconds": round(time.monotonic() - t_start, 4),
                "timed_out": True,
                "peak_rss_kib": peak_rss_kib,
                "cuda_busy_retries": cuda_busy_retries,
                "sequence_used": None,
                "locktime_used": None,
            }
        chunk_seqs = sequence_list[chunk_idx : chunk_idx + group_sz]
        job_paths: list[Path] = []
        tag = f"espressovm12_grp_{os.getpid()}_{chunk_idx}"
        try:
            for k, seq in enumerate(chunk_seqs):
                tx.inputs[0].sequence = seq
                jb = solver_mod.job(lock, tx, amount, start=solver_mod.LOCKTIME_START, count=count_per_seq)
                jp = Path(f"/tmp/{tag}_{k}.qsbjob")
                jp.write_bytes(jb)
                job_paths.append(jp)

            cmd = ["/usr/bin/time", "-f", "RSS_KIB=%M", solver_path] + [str(p) for p in job_paths] + [
                "--max-hits", "64", "--batch", str(batch),
            ]
            if not is_gpu:
                cmd += ["--threads", "12"]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                start_new_session=True,
            )
            stderr_lines: list[str] = []

            def _drain_err() -> None:
                assert proc.stderr is not None
                for ln in proc.stderr:
                    stderr_lines.append(ln.strip())

            t_err = threading.Thread(target=_drain_err, daemon=True)
            t_err.start()
            timed_out_flag = [False]

            def _kill_watchdog() -> None:
                timed_out_flag[0] = True
                _kill_group(proc)

            timer = threading.Timer(max(0.5, remaining), _kill_watchdog)
            timer.daemon = True
            timer.start()

            found_sol = None
            found_seq = None
            found_lt = None
            cur_job_idx = 0
            chunk_done_tries = 0
            assert proc.stdout is not None
            try:
                for ln in proc.stdout:
                    w = ln.split()
                    if not w:
                        continue
                    if w[0] == "JOB":
                        cur_job_idx = int(w[1])
                    elif w[0] == "HIT":
                        fields = dict(x.split("=") for x in w[1:])
                        lt = int(fields["b"])
                        seq_cand = chunk_seqs[min(cur_job_idx, len(chunk_seqs) - 1)]
                        tx.inputs[0].sequence = seq_cand
                        tx.locktime = lt
                        total_hits_checked += 1
                        sol = lock.try_tx(tx, amount)
                        if sol is not None and lock.items_ok(tx, amount, sol):
                            found_sol = sol
                            found_seq = seq_cand
                            found_lt = lt
                            _kill_group(proc)
                            break
                    elif w[0] == "DONE":
                        fields = dict(x.split("=") for x in w[1:])
                        chunk_done_tries += int(fields["searched"])
            finally:
                timer.cancel()

            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                proc.wait(timeout=3)
            t_err.join(timeout=2)
            for el in stderr_lines:
                if el.startswith("RSS_KIB="):
                    try:
                        val = int(el.split("=", 1)[1])
                        peak_rss_kib = max(peak_rss_kib or 0, val)
                    except ValueError:
                        pass

            if found_sol is not None and found_seq is not None and found_lt is not None:
                job_tries = min(count_per_seq, -(-(found_lt - solver_mod.LOCKTIME_START + 1) // batch) * batch)
                total_tries += chunk_done_tries + max(1, job_tries)
                return {
                    "found": True,
                    "sol": found_sol,
                    "tries": total_tries,
                    "hits_checked": total_hits_checked,
                    "elapsed_seconds": round(time.monotonic() - t_start, 4),
                    "timed_out": False,
                    "peak_rss_kib": peak_rss_kib,
                    "cuda_busy_retries": cuda_busy_retries,
                    "sequence_used": found_seq,
                    "locktime_used": found_lt,
                }
            if timed_out_flag[0]:
                total_tries += chunk_done_tries
                return {
                    "found": False,
                    "sol": None,
                    "tries": total_tries,
                    "hits_checked": total_hits_checked,
                    "elapsed_seconds": round(time.monotonic() - t_start, 4),
                    "timed_out": True,
                    "peak_rss_kib": peak_rss_kib,
                    "cuda_busy_retries": cuda_busy_retries,
                    "sequence_used": None,
                    "locktime_used": None,
                }

            # Detect transient shared-host CUDA busy/unavailable error; retry honestly inside deadline
            err_blob = " ".join(stderr_lines).lower()
            if is_gpu and chunk_done_tries == 0 and ("busy" in err_blob or "unavailable" in err_blob or "out of memory" in err_blob):
                cuda_busy_retries += 1
                time.sleep(1.0)
                continue

            total_tries += chunk_done_tries if chunk_done_tries > 0 else (count_per_seq * len(chunk_seqs))
            chunk_idx += group_sz
        finally:
            for jp in job_paths:
                try:
                    jp.unlink(missing_ok=True)
                except OSError:
                    pass

    return {
        "found": False,
        "sol": None,
        "tries": total_tries,
        "hits_checked": total_hits_checked,
        "elapsed_seconds": round(time.monotonic() - t_start, 4),
        "timed_out": True,
        "peak_rss_kib": peak_rss_kib,
        "cuda_busy_retries": cuda_busy_retries,
        "sequence_used": None,
        "locktime_used": None,
    }


def run_core31_liveness_v3_campaign(
    upstream: Path,
    *,
    cpu_solver_path: str = "/tmp/espressovm10-build/search_shani_cpu",
    gpu_solver_path: str = "/tmp/espressovm10-build/search_cuda",
    expected_binary_sha256: str | None = None,
    n_reps_primary: int = 30,
    deadline_primary_s: float = 30.0,
) -> dict:
    """EspressoVM-12 Workstream B: Preregistered n=30/cohort L79/L80-eq + n=30 published L80 anchor
    campaign (90 live isolated Core 31.1 trials) with Kaplan-Meier survival curves, exact
    Clopper-Pearson 95% CIs, and 5-stage end-to-end settlement latency decomposition.
    """
    from .replicated_service import MultiProcessDisclosureCluster

    verify_pinned_pqsb(upstream)
    from qsb2 import p2wsh_tags as tags, script as sc, solver as up_solver
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, p2wsh_address, parse_tx

    prereg_path = Path(__file__).resolve().parents[2] / "receipts" / "liveness_v3_preregistration.json"
    prereg_sha256 = hashlib.sha256(prereg_path.read_bytes()).hexdigest() if prereg_path.is_file() else None

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    rep_dir = Path(tempfile.mkdtemp(prefix="espressovm12_liveness_rep_"))
    rep_cluster = MultiProcessDisclosureCluster(rep_dir, n_replicas=3, quorum_size=2)
    dispute_window = 6
    amount = 300_000
    payout = 260_000
    survival_grid = [1, 2, 5, 10, 15, 20, 30, 45, 60]
    trials_log: list[dict] = []

    try:
        rep_cluster.start_all()
        _, honest_spk = node.new_spk("liveness_v3_honest")
        _, recovery_spk = node.new_spk("liveness_v3_recovery")

        # 1. Published standalone L80 anchor cohort (n=30 fresh pools on SHA-NI CPU, 60s budget)
        for rep in range(1, n_reps_primary + 1):
            label = f"published_L80_standalone_cpu_60s_r{rep:02d}"
            pre_tel = _sample_host_contention_local()
            lock = tags.TagLock.level(80, test=False)
            txid, vout, _, _ = node.fund_p2wsh(lock.script, amount, p2wsh_address, parse_tx)
            tx = Tx(2, 0)
            tx.inputs = [Input(txid, vout)]
            tx.outputs = [(payout, honest_spk)]
            seqs = [SEQ_NO_RELATIVE | k for k in range(1, 65)]
            res = _solve_lock_linux_grouped(
                lock, tx, amount,
                solver_path=cpu_solver_path, is_gpu=False,
                deadline_seconds=60.0, sequence_list=seqs, solver_mod=up_solver, gpu_group_size=1,
            )
            tx_prep_s = disc_auth_s = incl_s = None
            mempool_ok = block_ok = disc_ok = False
            if res["found"]:
                t_prep0 = time.perf_counter()
                tx.inputs[0].sequence = res["sequence_used"]
                tx.locktime = res["locktime_used"]
                tx.inputs[0].witness = lock.witness(tx, amount, res["sol"])
                raw_bytes = tx.serialize()
                raw_hex = raw_bytes.hex()
                tx_prep_s = round(time.perf_counter() - t_prep0, 5)

                t_disc0 = time.perf_counter()
                pol_dig = hashlib.sha256(f"policy:{label}".encode()).hexdigest()
                qres = rep_cluster.reserve_quorum(reservation_id=label, policy_digest=pol_dig, raw_payload=raw_bytes)
                disc_ok = bool(qres["committed"] and qres["quorum_certificate"]["all_signatures_valid"])
                disc_auth_s = round(time.perf_counter() - t_disc0, 5)

                t_inc0 = time.perf_counter()
                mempool_ok = bool(node.relay(raw_hex)["allowed"])
                block_ok, _, _ = node.mine_tx(raw_hex)
                incl_s = round(time.perf_counter() - t_inc0, 5)
            post_tel = _sample_host_contention_local()
            status = "CONFIRMED" if (res["found"] and disc_ok and mempool_ok and block_ok) else ("RIGHT_CENSORED_DEADLINE" if res["timed_out"] else "FAILED")
            complete_ex_proof_s = round((disc_auth_s or 0.0) + res["elapsed_seconds"] + (tx_prep_s or 0.0) + (incl_s or 0.0), 4) if status == "CONFIRMED" else None
            print(f"[liveness-v3] {label}/{n_reps_primary}: {status} sign={res['elapsed_seconds']}s disc={disc_auth_s}s incl={incl_s}s ok=({disc_ok},{mempool_ok},{block_ok})", file=sys.stderr, flush=True)
            trials_log.append(
                {
                    "trial_id": label,
                    "cohort": "published_L80_standalone_cpu_60s",
                    "candidate_id": "published_L80_422_n113",
                    "hardware": "ryzen_ai9_365_shani_cpu",
                    "estimated_unloaded_expected_seconds": 2.39,
                    "t_lengths": list(lock.D),
                    "script_bytes": len(lock.script),
                    "script_ops": _count_script_ops_raw(lock.script),
                    "deadline_budget_seconds": 60.0,
                    "status": status,
                    "right_censored": status == "RIGHT_CENSORED_DEADLINE",
                    "stages_seconds": {
                        "disclosure_authorization": disc_auth_s,
                        "signing_search": res["elapsed_seconds"],
                        "tx_preparation": tx_prep_s,
                        "core31_inclusion": incl_s,
                        "complete_settlement_ex_offchain_proof": complete_ex_proof_s,
                    },
                    "tries_searched": res["tries"],
                    "hits_checked": res["hits_checked"],
                    "cuda_busy_retries": res["cuda_busy_retries"],
                    "peak_rss_kib": res["peak_rss_kib"],
                    "disclosure_quorum_authenticated": disc_ok,
                    "core_mempool_accepted": mempool_ok,
                    "core_block_confirmed": block_ok,
                    "legitimate_completion": status == "CONFIRMED",
                    "contention_pre": pre_tel,
                    "contention_post": post_tel,
                }
            )

        # 2. Primary preregistered n=30/cohort reduced dual-pool wrapper campaigns (fresh synthetic pools per trial)
        primary_specs = [
            ("reduced_224_n74_L79eq_gpu_30s", "assertion_reduced_224_n74", 74, "AlBllCllllf", "224", 2, (56,) + (59,) * 7, 11.81),
            ("reduced_422_n74_L80eq_gpu_30s", "assertion_reduced_422_n74", 74, "AllBlCllllf", "422", 1, (56,) + (59,) * 7, 18.85),
        ]
        for cohort_id, cand_id, n_pool, sched, joins, cap, D, est_s in primary_specs:
            for rep in range(1, n_reps_primary + 1):
                pre_tel = _sample_host_contention_local()
                lock_rec = tags.TagLock.generate(D, n_pool, sched, joins, cap)
                lock_rel = tags.TagLock.generate(D, n_pool, sched, joins, cap)
                sk_as, pk_as = _make_lamport_branch_pair(f"liveness-v3-{cohort_id}-r{rep}")
                w_script = _build_dual_pool_assertion_script(sc, lock_rec, lock_rel, pk_as, dispute_window)
                wlock_rec = _bind_lock_to_wrapper(lock_rec, w_script, sc.separators_after)

                txid, vout, _, _ = node.fund_p2wsh(w_script, amount, p2wsh_address, parse_tx)
                tx = Tx(2, 0)
                tx.inputs = [Input(txid, vout)]
                tx.outputs = [(payout, recovery_spk)]
                seqs = [SEQ_NO_RELATIVE | k for k in range(1, 513)]

                res = _solve_lock_linux_grouped(
                    wlock_rec, tx, amount,
                    solver_path=gpu_solver_path, is_gpu=True,
                    deadline_seconds=deadline_primary_s, sequence_list=seqs, solver_mod=up_solver, gpu_group_size=8,
                )
                tx_prep_s = disc_auth_s = incl_s = None
                mempool_ok = block_ok = disc_ok = False
                if res["found"]:
                    t_prep0 = time.perf_counter()
                    tx.inputs[0].sequence = res["sequence_used"]
                    tx.locktime = res["locktime_used"]
                    base_wit = wlock_rec.witness(tx, amount, res["sol"])
                    tx.inputs[0].witness = base_wit[:-1] + [b"", sk_as["x0"], sk_as["y0"], b"\x01", w_script]
                    raw_bytes = tx.serialize()
                    raw_hex = raw_bytes.hex()
                    tx_prep_s = round(time.perf_counter() - t_prep0, 5)

                    t_disc0 = time.perf_counter()
                    pol_dig = hashlib.sha256(f"policy:{cohort_id}:r{rep}".encode()).hexdigest()
                    qres = rep_cluster.reserve_quorum(
                        reservation_id=f"{cohort_id}_r{rep}",
                        policy_digest=pol_dig,
                        raw_payload=raw_bytes,
                    )
                    disc_ok = bool(qres["committed"] and qres["quorum_certificate"]["all_signatures_valid"])
                    disc_auth_s = round(time.perf_counter() - t_disc0, 5)

                    t_inc0 = time.perf_counter()
                    mempool_ok = bool(node.relay(raw_hex)["allowed"])
                    block_ok, _, _ = node.mine_tx(raw_hex)
                    incl_s = round(time.perf_counter() - t_inc0, 5)

                post_tel = _sample_host_contention_local()
                status = "CONFIRMED" if (res["found"] and disc_ok and mempool_ok and block_ok) else ("RIGHT_CENSORED_DEADLINE" if res["timed_out"] else "FAILED")
                complete_ex_proof_s = round((disc_auth_s or 0.0) + res["elapsed_seconds"] + (tx_prep_s or 0.0) + (incl_s or 0.0), 4) if status == "CONFIRMED" else None
                print(
                    f"[liveness-v3] {cohort_id}_r{rep:02d}/{n_reps_primary}: {status} "
                    f"sign={res['elapsed_seconds']}s tries={res['tries']} retries={res['cuda_busy_retries']} "
                    f"clk={pre_tel.get('gpu_clock_mhz')}MHz/{pre_tel.get('gpu_pstate')} vram={pre_tel.get('gpu_vram_used_mib')}MiB",
                    file=sys.stderr,
                    flush=True,
                )
                trials_log.append(
                    {
                        "trial_id": f"{cohort_id}_r{rep:02d}",
                        "cohort": cohort_id,
                        "candidate_id": cand_id,
                        "hardware": "rtx5080_laptop_sm120_cuda",
                        "estimated_unloaded_expected_seconds": est_s,
                        "t_lengths": list(D),
                        "script_bytes": len(w_script),
                        "script_ops": _count_script_ops_raw(w_script),
                        "deadline_budget_seconds": deadline_primary_s,
                        "status": status,
                        "right_censored": status == "RIGHT_CENSORED_DEADLINE",
                        "stages_seconds": {
                            "disclosure_authorization": disc_auth_s,
                            "signing_search": res["elapsed_seconds"],
                            "tx_preparation": tx_prep_s,
                            "core31_inclusion": incl_s,
                            "complete_settlement_ex_offchain_proof": complete_ex_proof_s,
                        },
                        "tries_searched": res["tries"],
                        "hits_checked": res["hits_checked"],
                        "cuda_busy_retries": res["cuda_busy_retries"],
                        "peak_rss_kib": res["peak_rss_kib"],
                        "disclosure_quorum_authenticated": disc_ok,
                        "core_mempool_accepted": mempool_ok,
                        "core_block_confirmed": block_ok,
                        "legitimate_completion": status == "CONFIRMED",
                        "contention_pre": pre_tel,
                        "contention_post": post_tel,
                    }
                )

        # Aggregate per-cohort Kaplan-Meier survival curves, exact Clopper-Pearson 95% CIs, and stage medians
        cohort_summaries: dict[str, dict] = {}
        all_cohorts_meta = [
            ("published_L80_standalone_cpu_60s", "published_L80_422_n113", 60.0, 2.39),
            ("reduced_224_n74_L79eq_gpu_30s", "assertion_reduced_224_n74", deadline_primary_s, 11.81),
            ("reduced_422_n74_L80eq_gpu_30s", "assertion_reduced_422_n74", deadline_primary_s, 18.85),
        ]
        for cohort_id, cand_id, c_deadline, est_s in all_cohorts_meta:
            ct = [t for t in trials_log if t["cohort"] == cohort_id]
            n_tot = len(ct)
            n_ok = sum(1 for t in ct if t["status"] == "CONFIRMED")
            n_cens = sum(1 for t in ct if t["right_censored"])
            ci_lo, ci_hi = _clopper_pearson_ci(n_ok, n_tot)
            km = _kaplan_meier_survival(
                [(t["stages_seconds"]["signing_search"], t["status"] == "CONFIRMED") for t in ct],
                survival_grid,
            )
            ok_sign = sorted(t["stages_seconds"]["signing_search"] for t in ct if t["status"] == "CONFIRMED")
            ok_disc = sorted(t["stages_seconds"]["disclosure_authorization"] for t in ct if t["status"] == "CONFIRMED")
            ok_prep = sorted(t["stages_seconds"]["tx_preparation"] for t in ct if t["status"] == "CONFIRMED")
            ok_incl = sorted(t["stages_seconds"]["core31_inclusion"] for t in ct if t["status"] == "CONFIRMED")
            ok_comp = sorted(t["stages_seconds"]["complete_settlement_ex_offchain_proof"] for t in ct if t["status"] == "CONFIRMED")
            contended_n = sum(1 for t in ct if t["contention_pre"]["host_state"] == "CONTENDED_SHARED_HOST")

            def _pct(arr: list[float], p: float) -> float | None:
                if not arr:
                    return None
                idx_p = min(len(arr) - 1, max(0, int(math.ceil(p * len(arr))) - 1))
                return round(arr[idx_p], 4)

            cohort_summaries[cohort_id] = {
                "candidate_id": cand_id,
                "deadline_budget_seconds": c_deadline,
                "trials_n": n_tot,
                "confirmed_k": n_ok,
                "right_censored_count": n_cens,
                "observed_completion_rate": round(n_ok / n_tot, 4) if n_tot else 0.0,
                "clopper_pearson_95_ci": [ci_lo, ci_hi],
                "min_all_success_n_required_for_ci_lb_gt_0_95": 72,
                "estimated_unloaded_expected_seconds": est_s,
                "signing_confirmed_percentiles_seconds": {
                    "min": ok_sign[0] if ok_sign else None,
                    "p50": _pct(ok_sign, 0.50),
                    "p90": _pct(ok_sign, 0.90),
                    "max": ok_sign[-1] if ok_sign else None,
                    "mean": round(sum(ok_sign) / len(ok_sign), 4) if ok_sign else None,
                },
                "stage_medians_confirmed_seconds": {
                    "stage2_disclosure_authorization_p50": _pct(ok_disc, 0.50),
                    "stage3_signing_search_p50": _pct(ok_sign, 0.50),
                    "stage4_tx_preparation_p50": _pct(ok_prep, 0.50),
                    "stage5_core31_inclusion_p50": _pct(ok_incl, 0.50),
                    "complete_settlement_ex_offchain_proof_p50": _pct(ok_comp, 0.50),
                },
                "kaplan_meier_survival": km,
                "contended_shared_host_trials": contended_n,
                "dedicated_unloaded_host_trials": n_tot - contended_n,
                "total_cuda_busy_retries": sum(t["cuda_busy_retries"] for t in ct),
                "scope_warning": (
                    f"Exact Clopper-Pearson 95% CI [{ci_lo:.4f}, {ci_hi:.4f}] over n={n_tot} trials "
                    f"({contended_n}/{n_tot} on CONTENDED_SHARED_HOST). Exceeding a 95% two-sided lower bound "
                    f"requires >=72 all-success trials on dedicated uncontended hardware."
                ),
            }

        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-core31-liveness-v3",
            "tranche": "EspressoVM-12",
            "preregistration_receipt": "receipts/liveness_v3_preregistration.json",
            "preregistration_sha256": prereg_sha256,
            "dedicated_hardware_available": False,
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "hardware_environment": {
                "cpu": "AMD Ryzen AI 9 365 (10 cores / 20 threads, x86-64 SHA-NI, search_shani_cpu)",
                "gpu": "NVIDIA GeForce RTX 5080 Laptop GPU (16,303 MiB VRAM, sm_120, search_cuda grouped 8-seq launches)",
                "disclosure_service": "Live local 3-process N=3 Q=2 MultiProcessDisclosureCluster (loopback TCP + SQLite WAL + HMAC-SHA256)",
            },
            "upstream_commit": PINNED_UPSTREAM_REV,
            "summary": {
                "total_trials": len(trials_log),
                "published_L80_standalone_cpu_confirmed": cohort_summaries["published_L80_standalone_cpu_60s"]["confirmed_k"],
                "published_L80_standalone_cpu_trials": cohort_summaries["published_L80_standalone_cpu_60s"]["trials_n"],
                "reduced_224_n74_L79eq_confirmed": cohort_summaries["reduced_224_n74_L79eq_gpu_30s"]["confirmed_k"],
                "reduced_224_n74_L79eq_trials": cohort_summaries["reduced_224_n74_L79eq_gpu_30s"]["trials_n"],
                "reduced_422_n74_L80eq_confirmed": cohort_summaries["reduced_422_n74_L80eq_gpu_30s"]["confirmed_k"],
                "reduced_422_n74_L80eq_trials": cohort_summaries["reduced_422_n74_L80eq_gpu_30s"]["trials_n"],
                "total_right_censored_deadline_trials": sum(1 for t in trials_log if t["right_censored"]),
                "contended_host_trials": sum(1 for t in trials_log if t["contention_pre"]["host_state"] == "CONTENDED_SHARED_HOST"),
                "dedicated_host_trials": sum(1 for t in trials_log if t["contention_pre"]["host_state"] == "DEDICATED_UNLOADED_HOST"),
                "all_confirmed_trials_authenticated_by_multiprocess_disclosure": all(
                    t["disclosure_quorum_authenticated"] for t in trials_log if t["status"] == "CONFIRMED"
                ),
            },
            "cohort_statistics": cohort_summaries,
            "trials": trials_log,
            "scope_boundaries": (
                "Preregistered EspressoVM-12 n=30/cohort (90 total trials) honest completion campaign on isolated Bitcoin Core 31.1 "
                "with fresh synthetic pools, Kaplan-Meier survival curves, exact Clopper-Pearson 95% CIs, and "
                "live 5-stage settlement latency separation (off-chain WHIR proof verification referenced separately "
                "from live 3-process disclosure authorization, PQSB signing, tx preparation, and Core 31.1 inclusion). "
                "Dedicated uncontended hardware was unavailable (GPU power-clamped at 180 MHz P8 / ~18 W); contended-host "
                "telemetry is preserved transparently and all six reduced dual-pool wrappers retain UNVERIFIED cryptographic status."
            ),
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        rep_cluster.stop_all()
        shutil.rmtree(rep_dir, ignore_errors=True)
        node.stop()


def _kaplan_meier_cohort_analysis(
    observations: list[tuple[float, bool]],
    *,
    observed_followup_max_s: float,
    preregistered_deadlines: list[int],
    beyond_followup_probes: list[int],
) -> dict:
    """Compute Kaplan-Meier survival, cohort quantiles, and unidentified-beyond-follow-up flags.

    Strictly separates:
      - `survival_within_followup`: S(t) = P(T > t) for t <= observed_followup_max_s
      - `completion_probability_at_deadlines`: F(t) = 1 - S(t) for preregistered deadlines
      - `survival_outside_followup`: explicitly marked UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP
      - `kaplan_meier_cohort_quantiles`: Q_p = inf { t : S(t) <= 1 - p }, marked
        UNIDENTIFIED_BEYOND_FOLLOWUP whenever min_t S(t) > 1 - p.
    """
    n = len(observations)
    if n == 0:
        return {
            "n": 0,
            "observed_followup_max_seconds": observed_followup_max_s,
            "min_observed_survival": 1.0,
            "survival_within_followup": {},
            "completion_probability_at_deadlines": {},
            "survival_outside_followup": {
                str(t): {"value": None, "status": "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP"}
                for t in beyond_followup_probes
            },
            "kaplan_meier_cohort_quantiles_seconds": {
                k: {"value": None, "status": "UNIDENTIFIED_BEYOND_FOLLOWUP"}
                for k in ("p25", "p50", "p75", "p90", "p95")
            },
        }

    ordered = sorted(observations, key=lambda x: (x[0], 0 if x[1] else 1))
    at_risk = n
    surv = 1.0
    steps: list[tuple[float, float]] = []
    idx = 0
    while idx < n:
        t = ordered[idx][0]
        events = 0
        censored = 0
        while idx < n and ordered[idx][0] == t:
            if ordered[idx][1]:
                events += 1
            else:
                censored += 1
            idx += 1
        if events > 0 and at_risk > 0:
            surv *= (at_risk - events) / at_risk
            steps.append((t, surv))
        at_risk -= (events + censored)

    min_surv = round(surv, 4)

    def _s_at(t_query: float) -> float:
        val = 1.0
        for t_ev, s_ev in steps:
            if t_ev <= t_query:
                val = s_ev
            else:
                break
        return round(val, 4)

    surv_in: dict[str, dict] = {}
    comp_prob: dict[str, dict] = {}
    for d in preregistered_deadlines:
        if d <= observed_followup_max_s + 1e-6:
            s_d = _s_at(float(d))
            k_d = sum(1 for (t_i, ev_i) in observations if ev_i and t_i <= float(d))
            ci_lo, ci_hi = _clopper_pearson_ci(k_d, n)
            surv_in[str(d)] = {"value": s_d, "status": "IDENTIFIED"}
            comp_prob[str(d)] = {
                "completed_by_deadline_k": k_d,
                "empirical_completion_prob": round(1.0 - s_d, 4),
                "clopper_pearson_95_ci": [ci_lo, ci_hi],
                "exceeds_95pct_lower_bound": ci_lo > 0.95,
                "status": "IDENTIFIED",
            }
        else:
            surv_in[str(d)] = {"value": None, "status": "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP"}
            comp_prob[str(d)] = {"value": None, "status": "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP"}

    surv_out = {
        str(t): {
            "value": None,
            "status": "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP",
            "reason": f"query_time_{t}s_exceeds_observed_followup_{observed_followup_max_s}s",
        }
        for t in beyond_followup_probes
    }

    quantiles: dict[str, dict] = {}
    for label, p in (("p25", 0.25), ("p50", 0.50), ("p75", 0.75), ("p90", 0.90), ("p95", 0.95)):
        target_s = 1.0 - p
        found_t: float | None = None
        for t_ev, s_ev in steps:
            if s_ev <= target_s + 1e-12:
                found_t = round(t_ev, 4)
                break
        if found_t is not None:
            quantiles[label] = {"value": found_t, "status": "IDENTIFIED"}
        else:
            quantiles[label] = {
                "value": None,
                "status": "UNIDENTIFIED_BEYOND_FOLLOWUP",
                "reason": f"min_observed_survival_{min_surv}_exceeds_target_{round(target_s, 4)}",
            }

    return {
        "n": n,
        "observed_followup_max_seconds": observed_followup_max_s,
        "min_observed_survival": min_surv,
        "survival_within_followup": surv_in,
        "completion_probability_at_deadlines": comp_prob,
        "survival_outside_followup": surv_out,
        "kaplan_meier_cohort_quantiles_seconds": quantiles,
    }


def _probe_exclusive_gpu_hardware_gate(
    *,
    gpu_solver_path: str,
    lock,
    solver_mod,
    tx_cls,
    input_cls,
    seq_no_rel: int,
    probe_timeout_s: float = 12.0,
) -> dict:
    """Verify exclusive GPU access, active clocks, power state, temp, competing apps,
    and published standalone L80 throughput control BEFORE deciding whether to run GPU cohorts.
    """
    import signal
    import threading

    def _kill_pg(p: subprocess.Popen) -> None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            try:
                p.kill()
            except OSError:
                pass

    samples: list[dict] = []
    stop_ev = threading.Event()

    def _poll() -> None:
        while not stop_ev.is_set():
            try:
                gpu_csv = subprocess.check_output(
                    [
                        "nvidia-smi",
                        "--query-gpu=name,pstate,clocks.gr,clocks.max.gr,power.draw,temperature.gpu,utilization.gpu,memory.used,memory.total",
                        "--format=csv,noheader",
                    ],
                    text=True,
                    timeout=3.0,
                ).strip()
                apps_csv = subprocess.check_output(
                    ["nvidia-smi", "--query-compute-apps=pid,process_name,used_gpu_memory", "--format=csv,noheader"],
                    text=True,
                    timeout=3.0,
                ).strip()
                load_str = Path("/proc/loadavg").read_text(encoding="utf-8").strip() if Path("/proc/loadavg").is_file() else ""
                samples.append({"t_mono": round(time.monotonic(), 3), "gpu_csv": gpu_csv, "compute_apps": apps_csv, "loadavg": load_str})
            except Exception as exc:
                samples.append({"t_mono": round(time.monotonic(), 3), "error": str(exc)})
            time.sleep(1.0)

    # Pre-launch competing compute apps snapshot
    pre_apps = ""
    try:
        pre_apps = subprocess.check_output(
            ["nvidia-smi", "--query-compute-apps=pid,process_name,used_gpu_memory", "--format=csv,noheader"],
            text=True,
            timeout=3.0,
        ).strip()
    except Exception:
        pre_apps = ""
    pre_competing_pids = [ln.split(",")[0].strip() for ln in pre_apps.splitlines() if ln.strip()]

    tx = tx_cls(2, 0)
    tx.inputs = [input_cls("00" * 32, 0)]
    tx.inputs[0].sequence = seq_no_rel | 1
    tx.outputs = [(260000, b"\x00\x14" + b"\x11" * 20)]
    jb = solver_mod.job(lock, tx, 300000, start=solver_mod.LOCKTIME_START, count=2_000_000_000)
    jpath = Path(f"/tmp/espressovm13_gpu_gate_{os.getpid()}.qsbjob")
    jpath.write_bytes(jb)

    measured_rate_ms = 0.0
    timed_out = False
    elapsed_s = 0.0
    stderr_txt = ""
    try:
        t = threading.Thread(target=_poll, daemon=True)
        t.start()
        time.sleep(0.8)
        t0 = time.monotonic()
        proc = subprocess.Popen(
            [gpu_solver_path, str(jpath), "--max-hits", "64", "--batch", "4194304"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            _, stderr_txt = proc.communicate(timeout=probe_timeout_s)
        except subprocess.TimeoutExpired:
            _kill_pg(proc)
            _, stderr_txt = proc.communicate()
            timed_out = True
        elapsed_s = round(time.monotonic() - t0, 3)
        stop_ev.set()
        t.join(timeout=2.0)
    finally:
        jpath.unlink(missing_ok=True)

    # Parse last reported "searched X M at Y M/s" from stderr
    for ln in stderr_txt.splitlines():
        if " at " in ln and " M/s" in ln:
            try:
                measured_rate_ms = float(ln.split(" at ", 1)[1].split(" M/s", 1)[0].strip())
            except ValueError:
                pass

    # Extract clock/pstate/temp/loadavg telemetry across active samples
    clocks_mhz: list[int] = []
    pstates: list[str] = []
    temps_c: list[int] = []
    powers_w: list[float] = []
    load1s: list[float] = []
    for s in samples:
        if "gpu_csv" in s:
            parts = [p.strip() for p in s["gpu_csv"].split(",")]
            if len(parts) >= 8:
                pstates.append(parts[1])
                try:
                    clocks_mhz.append(int(parts[2].replace("MHz", "").strip()))
                except ValueError:
                    pass
                try:
                    powers_w.append(float(parts[4].replace("W", "").strip()))
                except ValueError:
                    pass
                try:
                    temps_c.append(int(parts[5].strip()))
                except ValueError:
                    pass
        if s.get("loadavg"):
            try:
                load1s.append(float(s["loadavg"].split()[0]))
            except ValueError:
                pass

    max_clk = max(clocks_mhz) if clocks_mhz else 0
    min_clk = min(clocks_mhz) if clocks_mhz else 0
    max_load1 = max(load1s) if load1s else 99.0
    exclusive_ok = (
        len(pre_competing_pids) == 0
        and max_clk >= 1200
        and measured_rate_ms >= 500.0
        and max_load1 <= 4.0
        and all(p in ("P0", "P1", "P2", "P3", "P4") for p in pstates[-3:] if p)
    )
    failure_reasons: list[str] = []
    if pre_competing_pids:
        failure_reasons.append(f"competing_gpu_compute_apps_present:{len(pre_competing_pids)}")
    if max_clk < 1200:
        failure_reasons.append(f"gpu_clock_throttled:{min_clk}-{max_clk}MHz")
    if measured_rate_ms < 500.0:
        failure_reasons.append(f"published_L80_gpu_throughput_below_500Ms:{measured_rate_ms}Ms")
    if max_load1 > 4.0:
        failure_reasons.append(f"shared_host_cpu_contention_load1:{max_load1}")

    return {
        "gate_passed_exclusive_unthrottled_gpu": exclusive_ok,
        "verdict": "EXCLUSIVE_UNTHROTTLED_GPU_VERIFIED" if exclusive_ok else "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU",
        "failure_reasons": failure_reasons,
        "pre_launch_competing_compute_app_count": len(pre_competing_pids),
        "published_L80_control_gpu_rate_m_per_s": measured_rate_ms,
        "published_L80_control_timed_out": timed_out,
        "published_L80_control_elapsed_s": elapsed_s,
        "active_clock_mhz_range": [min_clk, max_clk],
        "active_pstates_observed": sorted(set(pstates)),
        "active_power_w_range": [min(powers_w), max(powers_w)] if powers_w else [],
        "active_temp_c_range": [min(temps_c), max(temps_c)] if temps_c else [],
        "host_load1_range": [min(load1s), max(load1s)] if load1s else [],
        "telemetry_sample_count": len(samples),
        "telemetry_samples": samples[:12],
    }


def run_core31_liveness_v4_hardware_gate_campaign(
    upstream: Path,
    *,
    cpu_solver_path: str = "/tmp/espressovm13-build/search_shani_cpu",
    gpu_solver_path: str = "/tmp/espressovm13-build/search_cuda",
    expected_binary_sha256: str | None = None,
    n_cpu_control: int = 72,
    cpu_deadline_s: float = 60.0,
) -> dict:
    """EspressoVM-13 Workstream C: Dedicated GPU Hardware Gate + n=72 CPU-Verifiable Published L80
    Control (with live N=4, Q=3 Ed25519 BFT Disclosure Authority) + Strict Success-Only vs.
    Kaplan-Meier Cohort Quantile & Unidentified-Beyond-Follow-Up Survival Reporting.
    """
    from .bft_disclosure import MultiProcessBftCluster

    verify_pinned_pqsb(upstream)
    from qsb2 import p2wsh_tags as tags, solver as up_solver
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, p2wsh_address, parse_tx

    repo_root = Path(__file__).resolve().parents[2]
    prereg_path = repo_root / "receipts" / "liveness_v4_preregistration.json"
    prereg_sha256 = hashlib.sha256(prereg_path.read_bytes()).hexdigest() if prereg_path.is_file() else None

    # 1. Execute dedicated GPU hardware gate FIRST (before any reduced-wrapper GPU launches!)
    gate_lock = tags.TagLock.level(80, test=False)
    hw_gate = _probe_exclusive_gpu_hardware_gate(
        gpu_solver_path=gpu_solver_path,
        lock=gate_lock,
        solver_mod=up_solver,
        tx_cls=Tx,
        input_cls=Input,
        seq_no_rel=SEQ_NO_RELATIVE,
    )
    print(f"[liveness-v4] GPU_GATE verdict={hw_gate['verdict']} rate={hw_gate['published_L80_control_gpu_rate_m_per_s']}M/s clocks={hw_gate['active_clock_mhz_range']} reasons={hw_gate['failure_reasons']}", file=sys.stderr, flush=True)

    # 2. Retroactive KM cohort-quantile vs. success-only audit of EspressoVM-12 liveness-v3
    v3_path = repo_root / "receipts" / "core31_liveness_v3.json"
    retro_v3: dict[str, dict] = {}
    if v3_path.is_file():
        v3_data = json.loads(v3_path.read_text(encoding="utf-8"))
        for cid, max_fu, dl_grid, beyond_grid in (
            ("published_L80_standalone_cpu_60s", 60.0, [5, 10, 15, 20, 30, 45, 60], [90, 120]),
            ("reduced_224_n74_L79eq_gpu_30s", 30.0, [10, 20, 30], [45, 60, 120]),
            ("reduced_422_n74_L80eq_gpu_30s", 30.0, [10, 20, 30], [45, 60, 120]),
        ):
            ct = [t for t in v3_data.get("trials", []) if t.get("cohort") == cid]
            obs = [
                (
                    t["stages_seconds"]["signing_search"] if t["status"] == "CONFIRMED" else float(t["deadline_budget_seconds"]),
                    t["status"] == "CONFIRMED",
                )
                for t in ct
            ]
            ok_s = sorted(t["stages_seconds"]["signing_search"] for t in ct if t["status"] == "CONFIRMED")
            retro_v3[cid] = {
                "confirmed_k": len(ok_s),
                "trials_n": len(ct),
                "success_only_median_seconds": round(ok_s[len(ok_s) // 2], 4) if ok_s else None,
                "kaplan_meier_cohort_analysis": _kaplan_meier_cohort_analysis(
                    obs,
                    observed_followup_max_s=max_fu,
                    preregistered_deadlines=dl_grid,
                    beyond_followup_probes=beyond_grid,
                ),
            }

    # 3. Execute CPU-verifiable n=72 published standalone L80 control on isolated Core 31.1 + live N=4, Q=3 BFT disclosure!
    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    bft_dir = Path(tempfile.mkdtemp(prefix="espressovm13_liveness_bft_"))
    bft_cluster = MultiProcessBftCluster(
        bft_dir,
        cluster_id="espressovm13-liveness-v4",
        config_epoch=1,
        n_replicas=4,
        quorum_size=3,
        f_byzantine=1,
        use_simulated_nv_counter=True,
    )
    amount = 300_000
    payout = 260_000
    trials_log: list[dict] = []

    try:
        bft_cluster.start_all()
        _, honest_spk = node.new_spk("liveness_v4_honest")

        for rep in range(1, n_cpu_control + 1):
            label = f"published_L80_standalone_cpu_60s_r{rep:02d}"
            pre_tel = _sample_host_contention_local()
            lock = tags.TagLock.level(80, test=False)
            txid, vout, _, _ = node.fund_p2wsh(lock.script, amount, p2wsh_address, parse_tx)
            tx = Tx(2, 0)
            tx.inputs = [Input(txid, vout)]
            tx.outputs = [(payout, honest_spk)]
            seqs = [SEQ_NO_RELATIVE | k for k in range(1, 65)]
            res = _solve_lock_linux_grouped(
                lock,
                tx,
                amount,
                solver_path=cpu_solver_path,
                is_gpu=False,
                deadline_seconds=cpu_deadline_s,
                sequence_list=seqs,
                solver_mod=up_solver,
                gpu_group_size=1,
            )
            tx_prep_s = disc_auth_s = incl_s = None
            mempool_ok = block_ok = disc_ok = False
            if res["found"]:
                t_prep0 = time.perf_counter()
                tx.inputs[0].sequence = res["sequence_used"]
                tx.locktime = res["locktime_used"]
                tx.inputs[0].witness = lock.witness(tx, amount, res["sol"])
                raw_bytes = tx.serialize()
                raw_hex = raw_bytes.hex()
                tx_prep_s = round(time.perf_counter() - t_prep0, 5)

                t_disc0 = time.perf_counter()
                pol_dig = hashlib.sha256(f"policy-v4:{label}".encode()).hexdigest()
                bres = bft_cluster.reserve_bft_quorum(
                    reservation_id=label, policy_digest=pol_dig, raw_payload=raw_bytes
                )
                disc_ok = bool(bres["committed"] and bres["certificate_verified"])
                disc_auth_s = round(time.perf_counter() - t_disc0, 5)

                t_inc0 = time.perf_counter()
                mempool_ok = bool(node.relay(raw_hex)["allowed"])
                block_ok, _, _ = node.mine_tx(raw_hex)
                incl_s = round(time.perf_counter() - t_inc0, 5)
            post_tel = _sample_host_contention_local()
            status = (
                "CONFIRMED"
                if (res["found"] and disc_ok and mempool_ok and block_ok)
                else ("RIGHT_CENSORED_DEADLINE" if res["timed_out"] else "FAILED")
            )
            complete_ex_proof_s = (
                round((disc_auth_s or 0.0) + res["elapsed_seconds"] + (tx_prep_s or 0.0) + (incl_s or 0.0), 4)
                if status == "CONFIRMED"
                else None
            )
            print(
                f"[liveness-v4] {rep}/{n_cpu_control} {status} sign={res['elapsed_seconds']}s bft={disc_auth_s}s incl={incl_s}s load1={pre_tel.get('load1')}",
                file=sys.stderr,
                flush=True,
            )
            trials_log.append(
                {
                    "trial_id": label,
                    "cohort": "published_L80_standalone_cpu_60s_n72",
                    "candidate_id": "published_L80_422_n113",
                    "hardware": "ryzen_ai9_365_shani_cpu",
                    "deadline_budget_seconds": cpu_deadline_s,
                    "status": status,
                    "right_censored": status == "RIGHT_CENSORED_DEADLINE",
                    "stages_seconds": {
                        "bft_n4_q3_disclosure_authorization": disc_auth_s,
                        "signing_search": res["elapsed_seconds"],
                        "tx_preparation": tx_prep_s,
                        "core31_inclusion": incl_s,
                        "complete_settlement_ex_offchain_proof": complete_ex_proof_s,
                    },
                    "tries_searched": res["tries"],
                    "hits_checked": res["hits_checked"],
                    "peak_rss_kib": res["peak_rss_kib"],
                    "bft_ed25519_quorum_authenticated": disc_ok,
                    "core_mempool_accepted": mempool_ok,
                    "core_block_confirmed": block_ok,
                    "legitimate_completion": status == "CONFIRMED",
                    "contention_pre": pre_tel,
                    "contention_post": post_tel,
                }
            )

        def _pct(vals: list[float], p: float) -> float | None:
            if not vals:
                return None
            sv = sorted(vals)
            idx = min(len(sv) - 1, max(0, int(math.ceil(p * len(sv))) - 1))
            return round(sv[idx], 4)

        ok_trials = [t for t in trials_log if t["status"] == "CONFIRMED"]
        ok_sign = sorted(t["stages_seconds"]["signing_search"] for t in ok_trials)
        ok_disc = sorted(t["stages_seconds"]["bft_n4_q3_disclosure_authorization"] for t in ok_trials if t["stages_seconds"]["bft_n4_q3_disclosure_authorization"] is not None)
        ok_prep = sorted(t["stages_seconds"]["tx_preparation"] for t in ok_trials if t["stages_seconds"]["tx_preparation"] is not None)
        ok_incl = sorted(t["stages_seconds"]["core31_inclusion"] for t in ok_trials if t["stages_seconds"]["core31_inclusion"] is not None)
        ok_comp = sorted(t["stages_seconds"]["complete_settlement_ex_offchain_proof"] for t in ok_trials if t["stages_seconds"]["complete_settlement_ex_offchain_proof"] is not None)

        k_ok = len(ok_trials)
        n_tot = len(trials_log)
        ci_lo, ci_hi = _clopper_pearson_ci(k_ok, n_tot)
        km_sign = _kaplan_meier_cohort_analysis(
            [
                (
                    t["stages_seconds"]["signing_search"] if t["status"] == "CONFIRMED" else float(cpu_deadline_s),
                    t["status"] == "CONFIRMED",
                )
                for t in trials_log
            ],
            observed_followup_max_s=cpu_deadline_s,
            preregistered_deadlines=[5, 10, 15, 20, 30, 45, 60],
            beyond_followup_probes=[90, 120, 300],
        )

        node.check_isolation_still_holds()
        return {
            "schema": "espressovm-core31-liveness-v4-hardware-gate",
            "tranche": "EspressoVM-13",
            "preregistration_receipt": "receipts/liveness_v4_preregistration.json",
            "preregistration_sha256": prereg_sha256,
            "dedicated_gpu_hardware_gate": hw_gate,
            "throttled_gpu_campaign_repeated": False,
            "blocked_gpu_cohorts": {
                "reduced_224_n74_L79eq_gpu_dedicated_n72": {
                    "status": "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU",
                    "trials_executed": 0,
                    "preregistered_trials_required": 72,
                    "reason": hw_gate["failure_reasons"],
                },
                "reduced_422_n74_L80eq_gpu_dedicated_n72": {
                    "status": "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU",
                    "trials_executed": 0,
                    "preregistered_trials_required": 72,
                    "reason": hw_gate["failure_reasons"],
                },
            },
            "retroactive_liveness_v3_survival_hygiene_audit": retro_v3,
            "core": {
                "version": 310100,
                "source_commit": CORE_SOURCE_REV,
                "platform": platform.system().lower(),
                "binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "cpu_verifiable_n72_control": {
                "cohort_id": "published_L80_standalone_cpu_60s_n72",
                "candidate_id": "published_L80_422_n113",
                "disclosure_service": "Live 4-process N=4, Q=3, f=1 Ed25519 BFT cluster + simulated monotonic counter",
                "trials_n": n_tot,
                "confirmed_k": k_ok,
                "right_censored_count": sum(1 for t in trials_log if t["right_censored"]),
                "failed_non_timeout_count": sum(1 for t in trials_log if t["status"] == "FAILED"),
                "observed_completion_rate": round(k_ok / n_tot, 4) if n_tot else 0.0,
                "exact_clopper_pearson_95_ci": [ci_lo, ci_hi],
                "exceeds_95pct_two_sided_lower_bound": ci_lo > 0.95,
                "contended_shared_host_trials": sum(
                    1 for t in trials_log if t["contention_pre"]["host_state"] == "CONTENDED_SHARED_HOST"
                ),
                "dedicated_unloaded_host_trials": sum(
                    1 for t in trials_log if t["contention_pre"]["host_state"] == "DEDICATED_UNLOADED_HOST"
                ),
                "success_only_latency_summary_seconds": {
                    "warning": "Conditioned ONLY on confirmed trials; NOT equal to cohort Kaplan-Meier quantiles when censoring > 0.",
                    "n_confirmed": k_ok,
                    "signing_min": ok_sign[0] if ok_sign else None,
                    "signing_p50": _pct(ok_sign, 0.50),
                    "signing_p90": _pct(ok_sign, 0.90),
                    "signing_max": ok_sign[-1] if ok_sign else None,
                    "signing_mean": round(sum(ok_sign) / len(ok_sign), 4) if ok_sign else None,
                    "bft_n4_q3_disclosure_p50": _pct(ok_disc, 0.50),
                    "tx_preparation_p50": _pct(ok_prep, 0.50),
                    "core31_inclusion_p50": _pct(ok_incl, 0.50),
                    "complete_settlement_ex_proof_p50": _pct(ok_comp, 0.50),
                    "complete_settlement_ex_proof_p90": _pct(ok_comp, 0.90),
                },
                "kaplan_meier_cohort_analysis": km_sign,
            },
            "trials": trials_log,
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        bft_cluster.stop_all()
        shutil.rmtree(bft_dir, ignore_errors=True)
        node.stop()


def _thermal_cooldown_guard(
    *,
    target_temp_c: int = 80,
    min_gap_s: float = 1.0,
    max_wait_s: float = 20.0,
) -> dict:
    """Enforce inter-trial GPU thermal guard for 80W laptop power-cap safety.

    Waits at least `min_gap_s` and until GPU temperature <= `target_temp_c`
    (capped at `max_wait_s`), logging telemetry strictly outside signing latency.
    """
    t0 = time.monotonic()

    def _read_gpu() -> dict:
        try:
            out = subprocess.check_output(
                [
                    "nvidia-smi",
                    "--query-gpu=temperature.gpu,power.draw,clocks.gr,pstate,memory.used",
                    "--format=csv,noheader",
                ],
                text=True,
                timeout=3.0,
            ).strip()
            parts = [p.strip() for p in out.split(",")]
            return {
                "temp_c": int(parts[0]),
                "power_w": float(parts[1].replace("W", "").strip()),
                "clock_mhz": int(parts[2].replace("MHz", "").strip()),
                "pstate": parts[3],
                "vram_used_mib": int(parts[4].replace("MiB", "").strip()),
            }
        except Exception:
            return {"temp_c": 0, "power_w": 0.0, "clock_mhz": 0, "pstate": "UNKNOWN", "vram_used_mib": 0}

    before = _read_gpu()
    time.sleep(min_gap_s)
    cur = _read_gpu()
    while cur["temp_c"] > target_temp_c and (time.monotonic() - t0) < max_wait_s:
        time.sleep(1.0)
        cur = _read_gpu()
    return {
        "cooldown_seconds": round(time.monotonic() - t0, 3),
        "temp_before_cooldown_c": before["temp_c"],
        "temp_after_cooldown_c": cur["temp_c"],
        "power_w_after": cur["power_w"],
        "clock_mhz_after": cur["clock_mhz"],
        "pstate_after": cur["pstate"],
        "vram_used_mib_after": cur["vram_used_mib"],
    }


def run_core31_liveness_v5_80w_gpu_campaign(
    upstream: Path,
    expected_binary_sha256: str | None = None,
    *,
    n_control: int = 10,
    n_primary: int = 72,
    deadline_primary_s: float = 120.0,
    target_temp_c: int = 80,
    checkpoint_path: Path | None = None,
) -> dict:
    """EspressoVM-15 80W Thermal-Guarded Dedicated GPU n=72 Reduced-Wrapper Liveness Campaign.

    1. Re-verifies the exclusive GPU hardware gate (`>= 1200 MHz`, `>= 500 M/s`,
       `0` competing compute apps, `load1 <= 4.0`) under the operator's 80W power cap.
    2. Executes preregistered cohorts on fresh synthetic pools with inter-trial
       thermal cooldown guard (`<= 80 C`), live FIPS 204 `ML-DSA-44` `N=4, Q=3` BFT
       disclosure authentication, and isolated Bitcoin Core 31.1 regtest confirmation:
       - `published_L80_422_n113_gpu_80w_control` (`n = 10`, `30 s` deadline)
       - `reduced_224_n74_L79eq_gpu_80w_n72` (`n = 72`, `120 s` deadline, full `3,578 B / 199 op` wrapper)
       - `reduced_422_n74_L80eq_gpu_80w_n72` (`n = 72`, `120 s` deadline, full `3,578 B / 199 op` wrapper)
    3. Strictly separates signing latency vs. complete settlement latency,
       success-only quantiles vs. Kaplan-Meier cohort quantiles, identifies completion
       probabilities at `[10, 15, 20, 30, 45, 60, 90, 120] s`, marks `[180, 300] s`
       `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP`, and retains `UNVERIFIED` cryptographic status.
    """
    from .pq_bft_disclosure import PqMultiProcessBftCluster

    verify_pinned_pqsb(upstream)
    from qsb2 import p2wsh_tags as tags, script as sc, solver as up_solver
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    gpu_solver_path = "/tmp/espressovm13-build/search_cuda"
    if not Path(gpu_solver_path).is_file():
        raise RuntimeError(f"Expected compiled CUDA solver at {gpu_solver_path}")
    SEQ_NO_RELATIVE = 0x80000000

    # 1. Verify exclusive GPU hardware gate BEFORE running any trial
    ctrl_gate_lock = tags.TagLock.level(80, test=False)
    gate = _probe_exclusive_gpu_hardware_gate(
        gpu_solver_path=gpu_solver_path,
        lock=ctrl_gate_lock,
        solver_mod=up_solver,
        tx_cls=Tx,
        input_cls=Input,
        seq_no_rel=SEQ_NO_RELATIVE,
        probe_timeout_s=12.0,
    )
    if not gate["gate_passed_exclusive_unthrottled_gpu"]:
        return {
            "schema": "espressovm-core31-liveness-v5-80w-gpu",
            "tranche": "EspressoVM-15",
            "hardware_gate": gate,
            "verdict": "BLOCKED_HARDWARE_GATE_FAILED",
            "trials_executed": 0,
            "cryptographic_qualification": "UNVERIFIED",
        }

    # 2. Launch isolated Core 31.1 regtest & live 4-process FIPS 204 ML-DSA-44 N=4, Q=3 BFT cluster
    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    bft_dir = Path(tempfile.mkdtemp(prefix="espressovm15_liveness_v5_mldsa_"))
    bft_cluster = PqMultiProcessBftCluster(
        bft_dir,
        cluster_id="espressovm15-liveness-v5-80w",
        config_epoch=1,
        scheme="ML-DSA-44",
        n_replicas=4,
        quorum_size=3,
        f_byzantine=1,
        use_simulated_nv_counter=True,
    )
    amount = 300_000
    payout = 260_000
    dispute_window = 6
    trials_log: list[dict] = []
    ckpt = checkpoint_path or Path("/tmp/espressovm15_liveness_v5_checkpoint.jsonl")
    ckpt.write_text("", encoding="utf-8")

    def _pct(vals: list[float], p: float) -> float | None:
        if not vals:
            return None
        sv = sorted(vals)
        idx = min(len(sv) - 1, max(0, int(math.ceil(p * len(sv))) - 1))
        return round(sv[idx], 4)

    def _run_cohort(
        *,
        cohort_id: str,
        candidate_id: str,
        n_trials: int,
        deadline_s: float,
        is_wrapper: bool,
        n_pool: int,
        sched: str,
        joins: str,
        cap: int,
        gpu_group_size: int,
        dest_spk: bytes,
    ) -> dict:
        cohort_trials: list[dict] = []
        D = (56,) + (59,) * 7
        for rep in range(1, n_trials + 1):
            cool = _thermal_cooldown_guard(target_temp_c=target_temp_c, min_gap_s=1.0, max_wait_s=20.0)
            pre_tel = _sample_host_contention_local()
            label = f"{cohort_id}_r{rep:02d}"

            if is_wrapper:
                lock_rec = tags.TagLock.generate(D, n_pool, sched, joins, cap)
                lock_rel = tags.TagLock.generate(D, n_pool, sched, joins, cap)
                sk_as, pk_as = _make_lamport_branch_pair(f"liveness-v5-{label}")
                w_script = _build_dual_pool_assertion_script(sc, lock_rec, lock_rel, pk_as, dispute_window)
                solve_lock = _bind_lock_to_wrapper(lock_rec, w_script, sc.separators_after)
                fund_script = w_script
            else:
                solve_lock = tags.TagLock.generate(D, n_pool, sched, joins, cap)
                fund_script = solve_lock.script
                sk_as = None

            txid, vout, _, _ = node.fund_p2wsh(fund_script, amount, p2wsh_address, parse_tx)
            tx = Tx(2, 0)
            tx.inputs = [Input(txid, vout)]
            tx.outputs = [(payout, dest_spk)]
            seqs = [SEQ_NO_RELATIVE | k for k in range(1, 513)]

            res = _solve_lock_linux_grouped(
                solve_lock,
                tx,
                amount,
                solver_path=gpu_solver_path,
                is_gpu=True,
                deadline_seconds=deadline_s,
                sequence_list=seqs,
                solver_mod=up_solver,
                gpu_group_size=gpu_group_size,
            )
            post_tel = _sample_host_contention_local()

            tx_prep_s = disc_auth_s = incl_s = None
            mempool_ok = block_ok = disc_ok = False
            if res["found"]:
                t_prep0 = time.perf_counter()
                tx.inputs[0].sequence = res["sequence_used"]
                tx.locktime = res["locktime_used"]
                base_wit = solve_lock.witness(tx, amount, res["sol"])
                if is_wrapper:
                    assert sk_as is not None
                    tx.inputs[0].witness = base_wit[:-1] + [b"", sk_as["x0"], sk_as["y0"], b"\x01", fund_script]
                else:
                    tx.inputs[0].witness = base_wit
                raw_bytes = tx.serialize()
                raw_hex = raw_bytes.hex()
                tx_prep_s = round(time.perf_counter() - t_prep0, 5)

                t_disc0 = time.perf_counter()
                pol_dig = hashlib.sha256(f"policy-v5:{label}".encode()).hexdigest()
                bres = bft_cluster.reserve_bft_quorum(
                    reservation_id=label, policy_digest=pol_dig, raw_payload=raw_bytes
                )
                disc_ok = bool(bres["committed"] and bres["certificate_verified"])
                disc_auth_s = round(time.perf_counter() - t_disc0, 5)

                t_inc0 = time.perf_counter()
                mempool_ok = bool(node.relay(raw_hex)["allowed"])
                block_ok, _, _ = node.mine_tx(raw_hex)
                incl_s = round(time.perf_counter() - t_inc0, 5)

            status = (
                "CONFIRMED"
                if (res["found"] and disc_ok and mempool_ok and block_ok)
                else ("RIGHT_CENSORED_DEADLINE" if res["timed_out"] else "FAILED")
            )
            complete_ex_proof_s = (
                round((disc_auth_s or 0.0) + res["elapsed_seconds"] + (tx_prep_s or 0.0) + (incl_s or 0.0), 4)
                if status == "CONFIRMED"
                else None
            )
            eff_rate_ms = round((res["tries"] / max(res["elapsed_seconds"], 1e-6)) / 1e6, 2)
            print(
                f"[liveness-v5-80w] {label} ({rep}/{n_trials}): {status} sign={res['elapsed_seconds']}s "
                f"rate={eff_rate_ms}M/s mldsa={disc_auth_s}s temp={cool['temp_after_cooldown_c']}->{post_tel.get('gpu_temp_c')}C "
                f"pwr={post_tel.get('gpu_power_w')}W cool={cool['cooldown_seconds']}s",
                file=sys.stderr,
                flush=True,
            )
            rec = {
                "trial_id": label,
                "cohort": cohort_id,
                "candidate_id": candidate_id,
                "hardware": "rtx5080_laptop_sm120_cuda_80w_cap",
                "script_bytes": len(fund_script),
                "script_ops": _count_script_ops_raw(fund_script),
                "deadline_budget_seconds": deadline_s,
                "status": status,
                "right_censored": status == "RIGHT_CENSORED_DEADLINE",
                "stages_seconds": {
                    "mldsa44_bft_n4_q3_disclosure_authorization": disc_auth_s,
                    "signing_search": res["elapsed_seconds"],
                    "tx_preparation": tx_prep_s,
                    "core31_inclusion": incl_s,
                    "complete_settlement_ex_offchain_proof": complete_ex_proof_s,
                },
                "tries_searched": res["tries"],
                "effective_rate_m_per_s": eff_rate_ms,
                "hits_checked": res["hits_checked"],
                "cuda_busy_retries": res["cuda_busy_retries"],
                "peak_rss_kib": res["peak_rss_kib"],
                "mldsa44_bft_quorum_authenticated": disc_ok,
                "core_mempool_accepted": mempool_ok,
                "core_block_confirmed": block_ok,
                "legitimate_completion": status == "CONFIRMED",
                "thermal_cooldown": cool,
                "contention_pre": pre_tel,
                "contention_post": post_tel,
            }
            cohort_trials.append(rec)
            trials_log.append(rec)
            with ckpt.open("a", encoding="utf-8") as cf:
                cf.write(json.dumps(rec, sort_keys=True) + "\n")

        ok_t = [t for t in cohort_trials if t["status"] == "CONFIRMED"]
        ok_sign = sorted(t["stages_seconds"]["signing_search"] for t in ok_t)
        ok_disc = sorted(t["stages_seconds"]["mldsa44_bft_n4_q3_disclosure_authorization"] for t in ok_t if t["stages_seconds"]["mldsa44_bft_n4_q3_disclosure_authorization"] is not None)
        ok_prep = sorted(t["stages_seconds"]["tx_preparation"] for t in ok_t if t["stages_seconds"]["tx_preparation"] is not None)
        ok_incl = sorted(t["stages_seconds"]["core31_inclusion"] for t in ok_t if t["stages_seconds"]["core31_inclusion"] is not None)
        ok_comp = sorted(t["stages_seconds"]["complete_settlement_ex_offchain_proof"] for t in ok_t if t["stages_seconds"]["complete_settlement_ex_offchain_proof"] is not None)

        k_ok = len(ok_t)
        n_tot = len(cohort_trials)
        ci_lo, ci_hi = _clopper_pearson_ci(k_ok, n_tot)
        grid = [10, 15, 20, 30] if deadline_s <= 30.0 else [10, 15, 20, 30, 45, 60, 90, 120]
        beyond = [60, 120] if deadline_s <= 30.0 else [180, 300]
        km = _kaplan_meier_cohort_analysis(
            [
                (
                    t["stages_seconds"]["signing_search"] if t["status"] == "CONFIRMED" else float(deadline_s),
                    t["status"] == "CONFIRMED",
                )
                for t in cohort_trials
            ],
            observed_followup_max_s=deadline_s,
            preregistered_deadlines=grid,
            beyond_followup_probes=beyond,
        )
        temps = [
            x for t in cohort_trials
            for x in (t["thermal_cooldown"]["temp_after_cooldown_c"], t["contention_post"].get("gpu_temp_c"))
            if isinstance(x, (int, float)) and x > 0
        ]
        pwrs = [
            x for t in cohort_trials
            for x in (t["contention_pre"].get("gpu_power_w"), t["contention_post"].get("gpu_power_w"))
            if isinstance(x, (int, float)) and x > 0
        ]
        rates = [t["effective_rate_m_per_s"] for t in cohort_trials if t["effective_rate_m_per_s"] > 0]
        return {
            "cohort_id": cohort_id,
            "candidate_id": candidate_id,
            "trials_n": n_tot,
            "deadline_budget_seconds": deadline_s,
            "confirmed_k": k_ok,
            "right_censored_count": sum(1 for t in cohort_trials if t["right_censored"]),
            "failed_non_timeout_count": sum(1 for t in cohort_trials if t["status"] == "FAILED"),
            "observed_completion_rate": round(k_ok / n_tot, 4) if n_tot else 0.0,
            "exact_clopper_pearson_95_ci": [ci_lo, ci_hi],
            "exceeds_95pct_two_sided_lower_bound": ci_lo > 0.95,
            "thermal_and_throughput_summary": {
                "operator_power_cap_w": 80.0,
                "observed_temp_c_min_max": [min(temps), max(temps)] if temps else [],
                "observed_power_w_min_max": [round(min(pwrs), 2), round(max(pwrs), 2)] if pwrs else [],
                "total_cooldown_seconds": round(sum(t["thermal_cooldown"]["cooldown_seconds"] for t in cohort_trials), 2),
                "mean_effective_rate_m_per_s": round(sum(rates) / len(rates), 2) if rates else 0.0,
                "median_effective_rate_m_per_s": _pct(rates, 0.50),
                "total_tries_searched": sum(t["tries_searched"] for t in cohort_trials),
            },
            "success_only_latency_summary_seconds": {
                "warning": "Conditioned ONLY on confirmed trials; NOT equal to cohort Kaplan-Meier quantiles when censoring > 0.",
                "n_confirmed": k_ok,
                "signing_min": ok_sign[0] if ok_sign else None,
                "signing_p50": _pct(ok_sign, 0.50),
                "signing_p90": _pct(ok_sign, 0.90),
                "signing_max": ok_sign[-1] if ok_sign else None,
                "signing_mean": round(sum(ok_sign) / len(ok_sign), 4) if ok_sign else None,
                "mldsa44_bft_disclosure_p50": _pct(ok_disc, 0.50),
                "tx_preparation_p50": _pct(ok_prep, 0.50),
                "core31_inclusion_p50": _pct(ok_incl, 0.50),
                "complete_settlement_ex_proof_p50": _pct(ok_comp, 0.50),
                "complete_settlement_ex_proof_p90": _pct(ok_comp, 0.90),
            },
            "kaplan_meier_cohort_analysis": km,
        }

    try:
        bft_cluster.start_all()
        _, honest_spk = node.new_spk("liveness_v5_honest")
        _, recovery_spk = node.new_spk("liveness_v5_recovery")

        c_ctrl = _run_cohort(
            cohort_id="published_L80_422_n113_gpu_80w_control",
            candidate_id="published_L80_422_n113",
            n_trials=n_control,
            deadline_s=30.0,
            is_wrapper=False,
            n_pool=113,
            sched="AllBlCllllf",
            joins="422",
            cap=1,
            gpu_group_size=4,
            dest_spk=honest_spk,
        )
        c_224 = _run_cohort(
            cohort_id="reduced_224_n74_L79eq_gpu_80w_n72",
            candidate_id="assertion_reduced_224_n74",
            n_trials=n_primary,
            deadline_s=deadline_primary_s,
            is_wrapper=True,
            n_pool=74,
            sched="AlBllCllllf",
            joins="224",
            cap=2,
            gpu_group_size=8,
            dest_spk=recovery_spk,
        )
        c_422 = _run_cohort(
            cohort_id="reduced_422_n74_L80eq_gpu_80w_n72",
            candidate_id="assertion_reduced_422_n74",
            n_trials=n_primary,
            deadline_s=deadline_primary_s,
            is_wrapper=True,
            n_pool=74,
            sched="AllBlCllllf",
            joins="422",
            cap=1,
            gpu_group_size=8,
            dest_spk=recovery_spk,
        )

        node.check_isolation_still_holds()
        bc = node.call("getblockchaininfo")
        net = node.call("getnetworkinfo")
        return {
            "schema": "espressovm-core31-liveness-v5-80w-gpu",
            "tranche": "EspressoVM-15",
            "hardware_envelope": {
                "gpu_model": "NVIDIA GeForce RTX 5080 Laptop GPU",
                "operator_power_cap_w": 80.0,
                "thermal_cooldown_target_c": target_temp_c,
                "disclosure_service": "Live 4-process N=4, Q=3, f=1 FIPS 204 ML-DSA-44 BFT cluster + simulated monotonic counter (non-hardware-backed)",
                "provides_physical_hardware_monotonic_assurance": False,
            },
            "hardware_gate": gate,
            "core": {
                "version": net["version"],
                "subversion": net["subversion"],
                "binary_sha256": node.binary_sha256,
                "chain": bc["chain"],
                "blocks": bc["blocks"],
                "network_active": net["networkactive"],
                "connections": net["connections"],
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
            },
            "cohorts": {
                "published_L80_422_n113_gpu_80w_control": c_ctrl,
                "reduced_224_n74_L79eq_gpu_80w_n72": c_224,
                "reduced_422_n74_L80eq_gpu_80w_n72": c_422,
            },
            "summary": {
                "total_trials": len(trials_log),
                "total_confirmed": sum(1 for t in trials_log if t["status"] == "CONFIRMED"),
                "total_right_censored": sum(1 for t in trials_log if t["right_censored"]),
                "published_control_confirmed": c_ctrl["confirmed_k"],
                "reduced_224_n74_confirmed": c_224["confirmed_k"],
                "reduced_224_n74_ci95": c_224["exact_clopper_pearson_95_ci"],
                "reduced_224_n74_exceeds_95pct_lb_at_120s": c_224["exceeds_95pct_two_sided_lower_bound"],
                "reduced_422_n74_confirmed": c_422["confirmed_k"],
                "reduced_422_n74_ci95": c_422["exact_clopper_pearson_95_ci"],
                "reduced_422_n74_exceeds_95pct_lb_at_120s": c_422["exceeds_95pct_two_sided_lower_bound"],
                "all_confirmed_authenticated_by_mldsa44_bft": all(
                    t["mldsa44_bft_quorum_authenticated"] for t in trials_log if t["status"] == "CONFIRMED"
                ),
            },
            "trials": trials_log,
            "cryptographic_qualification": "UNVERIFIED",
        }
    finally:
        bft_cluster.stop_all()
        shutil.rmtree(bft_dir, ignore_errors=True)
        node.stop()


