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
import os
from pathlib import Path
import platform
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
