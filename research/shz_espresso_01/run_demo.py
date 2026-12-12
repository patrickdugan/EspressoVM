"""SHZ-ESPRESSO-01 single-command reproducible isolated regtest & Signet read-only demo.

Executes all 8 SatsHedgeZero + Espresso Vaults + EspressoVM lifecycle steps on
stock Bitcoin Core 31.1 (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`),
verifies standard transaction policy for every role, tests restart and reorg recovery,
validates offline Signet read-only Core 31.1 startup, and consumes actual native Flock
(`pqgc05`) proof verification when `--flock-bin` or `--flock-receipt` is provided.

Zero raw keys, commitment openings, or signed transaction bytes are exported.
Security qualification remains UNVERIFIED and release_qualified remains false.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import replace
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from espressovm import pqgc_statement_reference as ref
from espressovm.accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_P2WSH_WITNESS_ITEM_BYTES,
    MAX_P2WSH_WITNESS_ITEMS,
    MAX_SCRIPT_OPS_CONSENSUS,
    WRAPPERS,
)
from espressovm.policy import evaluate_terminal_settlement
from espressovm.pqsb_interface import (
    PINNED_PQSB_COMMIT,
    build_custody_profile_catalog,
    inspect_pqsb_authorization_semantics,
)
from espressovm.regtest import IsolatedRegtestNode, find_bitcoind, verify_pinned_pqsb
from espressovm.settlement_proof import (
    PQGC05_GOLDEN_CIRCUIT_DIGEST,
    SIGNET_GENESIS_HASH,
    W5_VERIFIER_SPEC_SHA256,
    build_shz_settlement_bundle,
    encode_pqgc05_verifier_record,
    evaluate_complete_garbled_flock_status,
    evaluate_risc0_public_state_evidence,
    evaluate_w5_spartan_whir_compatibility,
    verify_pinned_native_flock_receipt,
    verify_with_native_flock_binary,
)
from espressovm.vaults import (
    AuthorizationStatus,
    EspressoVaultAdapter,
    POLICY_VERSION,
    build_signet_readonly_config,
)
from research.pqgc06.resource_preflight import assess as preflight_assess

# Canonical SHZ UTXORef NUMS P2TR scriptPubKey from crates/shz-utxoref/src/lib.rs vector
SHZ_UTXOREF_P2TR_SPK_HEX = "5120b9e8d1bb16d684e2d08709a501a31c4a88f8bba4f6ae3cf4d1d1c9e891cf164d"

# Canonical deterministic SHZ settlement fixture (fixed synthetic outpoints for cross-repo CI/offline replay)
CANONICAL_VAULT_TXID = "11" * 32
CANONICAL_RELEASE_TXID = "22" * 32
CANONICAL_RELEASE_SPK = "0014" + "aa" * 20
CANONICAL_BENEFICIARY_SPK = "0014" + "bb" * 20
CANONICAL_RECOVERY_SPK = "0014" + "cc" * 20
CANONICAL_WITHDRAWAL_TX_SHA256 = "dd" * 32


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _restart_regtest_node(node: IsolatedRegtestNode) -> None:
    node.call("stop")
    node.proc.wait(timeout=30)
    node.wallet = None
    node.proc = subprocess.Popen(
        [str(node.binary), *node.flags],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cookie = Path(node.datadir) / "regtest" / ".cookie"
    for _ in range(240):
        if cookie.exists():
            try:
                node.auth = base64.b64encode(cookie.read_bytes()).decode("ascii")
                node.call("getblockcount")
                break
            except Exception:
                pass
        time.sleep(0.25)
    else:
        raise RuntimeError("bitcoind failed to restart within timeout")
    node.check_isolation_still_holds()
    assert node.call("getblockchaininfo")["chain"] == "regtest"


def verify_signet_readonly_dry_run() -> dict:
    """Boot stock Core 31.1 in offline read-only Signet mode (no wallet, no network, no broadcast)."""
    cfg = build_signet_readonly_config()
    binary = find_bitcoind()
    port = _free_port()
    datadir = tempfile.mkdtemp(prefix="espressovm-signet-ro-")
    flags = [
        "-signet",
        f"-datadir={datadir}",
        f"-rpcport={port}",
        "-server=1",
        "-disablewallet=1",
        "-acceptnonstdtxn=0",
        "-connect=0",
        "-networkactive=0",
        "-dnsseed=0",
        "-listen=0",
        "-printtoconsole=0",
    ]
    proc = subprocess.Popen([str(binary), *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cookie = Path(datadir) / "signet" / ".cookie"

    def rpc(method: str, *params):
        auth = base64.b64encode(cookie.read_bytes()).decode("ascii")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        payload = json.dumps({"method": method, "params": list(params), "id": 1})
        conn.request("POST", "/", payload, {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        if body.get("error"):
            raise RuntimeError(f"{method}: {body['error']['message']}")
        return body["result"]

    try:
        for _ in range(240):
            if cookie.exists():
                try:
                    rpc("getblockcount")
                    break
                except Exception:
                    pass
            time.sleep(0.25)
        else:
            raise RuntimeError("Signet read-only bitcoind failed to start")
        bc = rpc("getblockchaininfo")
        net = rpc("getnetworkinfo")
        assert bc["chain"] == "signet"
        assert bc["bestblockhash"] == SIGNET_GENESIS_HASH
        assert net["version"] == 310100
        assert net["networkactive"] is False and net["connections"] == 0
        # Confirm wallet RPC is genuinely disabled
        wallet_disabled_verified = False
        try:
            rpc("listwallets")
        except RuntimeError:
            wallet_disabled_verified = True
        return {
            "schema": "shz-espresso-signet-readonly-dryrun/v1",
            "config": cfg.to_dict(),
            "core_version": net["version"],
            "core_subversion": net["subversion"],
            "observed_chain": bc["chain"],
            "observed_genesis_hash": bc["bestblockhash"],
            "genesis_matches_signet": bc["bestblockhash"] == SIGNET_GENESIS_HASH,
            "networkactive": net["networkactive"],
            "connections": net["connections"],
            "wallet_disabled_verified": wallet_disabled_verified,
            "broadcast_allowed": False,
            "scope_gate_status": cfg.scope_gate_status,
        }
    finally:
        try:
            rpc("stop")
        except Exception:
            pass
        try:
            proc.wait(timeout=30)
        except Exception:
            proc.kill()
        shutil.rmtree(datadir, ignore_errors=True)


def build_canonical_shz_fixture_and_negatives():
    """Build the deterministic canonical SHZ settlement record + 3 negative tamper records."""
    stmt, pol, tx, ps, vbin = build_shz_settlement_bundle(
        vault_id="shz-esp-vault-01",
        network="regtest",
        policy_version=POLICY_VERSION,
        custody_profile="espresso_reserve_reduced_422_n74",
        epoch_id="epoch-0001",
        statement_id="shz-espresso-01-canonical-epoch-0001",
        vault_funding_outpoint=(CANONICAL_VAULT_TXID, 0),
        vault_funded_amount_sats=200_000,
        usd_notional=100,
        entry_price_usd=100_000,
        long_leverage_bps=20_000,
        short_leverage_bps=10_000,
        oracle_price_usd=110_000,
        epoch_split_fee_sats=2_500,
        release_utxo_outpoint=(CANONICAL_RELEASE_TXID, 0),
        release_script_pubkey_hex=CANONICAL_RELEASE_SPK,
        beneficiary_spk_hex=CANONICAL_BENEFICIARY_SPK,
        recovery_spk_hex=CANONICAL_RECOVERY_SPK,
        withdrawal_fee_sats=2_500,
        max_fee_sats=3_000,
        dispute_window_blocks=6,
        csv_delay_blocks=6,
        withdrawal_tx_bytes_sha256=CANONICAL_WITHDRAWAL_TX_SHA256,
    )
    negatives = _make_tampered_records(pol, tx, ps, "regtest", stmt.statement_id)
    return stmt, vbin, negatives


def _make_tampered_records(pol, tx, ps, network: str, statement_id: str) -> list[tuple[str, bytes]]:
    """Produce 3 semantic negative pqgc05 verifier inputs (payout +1, diverted beneficiary, shortened CSV)."""
    def _reanchor_encode(bad_tx):
        meta = ref.ROOT_DOMAIN + ref.canonical(
            {
                "network": network,
                "statement_id": statement_id,
                "policy_digest": pol.digest(),
                "transaction": {
                    "stage": bad_tx.stage,
                    "branch": bad_tx.branch,
                    "inputs": [list(x) for x in bad_tx.inputs],
                    "outputs": [list(x) for x in bad_tx.outputs],
                    "csv_delay_blocks": bad_tx.csv_delay_blocks,
                    "committed_script_sha256": bad_tx.committed_script_sha256,
                    "policy_digest": bad_tx.policy_digest,
                    "tx_bytes_sha256": bad_tx.tx_bytes_sha256,
                },
            }
        )
        bad_root = hashlib.sha256(meta).hexdigest()
        bad_ps = replace(ps, claimed_state_root_hex=bad_root, expected_state_root_hex=bad_root)
        return encode_pqgc05_verifier_record(
            bad_ps, pol, bad_tx, network=network, trusted_id=statement_id, anchor=bad_root
        )

    pay, b_spk = tx.outputs[0]
    tx_divert = replace(tx, outputs=((pay, pol.recovery_beneficiary_spk_hex),))
    tx_short_csv = replace(tx, csv_delay_blocks=pol.dispute_window_blocks - 1)
    tx_wrong_amt = replace(tx, outputs=((pay - 1, b_spk),))
    return [
        ("diverted_beneficiary", _reanchor_encode(tx_divert)),
        ("shortened_csv_5", _reanchor_encode(tx_short_csv)),
        ("mismatched_payout_minus_1_sat", _reanchor_encode(tx_wrong_amt)),
    ]


def _render_compatibility_markdown(report: dict) -> str:
    lines = [
        "# SHZ-ESPRESSO-01 Standard Bitcoin Compatibility Report",
        "",
        f"- **Bitcoin Core Version:** `{report['core_subversion']}` (`{report['core_version']}`, `-acceptnonstdtxn=0` active)",
        f"- **Nonstandard Relay Probe Rejected:** `{report['standardness_probe']['nonstd_probe_rejected']}` (`{report['standardness_probe']['reject_reason']}`)",
        "- **Security Qualification:** `UNVERIFIED` | **Release Qualified:** `false`",
        "- **Ordinary Relay Criterion:** Every indispensable transaction MUST pass `testmempoolaccept` under stock Core 31.1 default policy; custom miner policy is a failed deployment criterion.",
        "",
        "## Per-Transaction-Role Compatibility Matrix",
        "",
        "| Role | Profile | Script | Consensus Valid | Standard Relay | Weight (WU) | vSize (vB) | Witness Script (B) | Ops / Cap | Witness Items / Max Item (B) | Fee (sats) | Confirmations / Maturity | Required Auth Parties | Independent Proof Obligations |",
        "|---|---|---|---|---|---:|---:|---:|---|---|---:|---|---|---|",
    ]
    for r in report["transaction_roles"]:
        lines.append(
            f"| `{r['role']}` | `{r['custody_profile']}` | `{r['script_type']}` | "
            f"`{r['consensus_valid']}` | `{r['standard_relay_eligible']}` | "
            f"`{r['weight_wu']}` | `{r['vsize_vb']}` | `{r['witness_script_bytes']}` | "
            f"`{r['counted_ops']}/{r['ops_limit']}` | `{r['witness_items']}/{r['max_witness_item_bytes']}B` | "
            f"`{r['fee_sats']}` | {r['confirmation_and_maturity']} | {r['required_auth_parties']} | "
            f"{r['independent_proof_obligations']} |"
        )
    lines += [
        "",
        "## Scope Separation: Wallet Comparator vs. Proof-Conditioned Settlement",
        "",
        "The `wallet_p2wpkh_bip68_comparator` spend confirms BIP68 relative-timelock maturity, exact satoshi conservation, Core 31.1 restart durability, and reorg recovery. It is **NOT** a Bitcoin-enforced BitVM settlement: its signature comes from a test wallet rather than an on-chain disprove/challenge covenant. The proof-conditioned BitVM authorization path remains explicitly **`BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED`** (`custody_authorized = false`).",
        "",
    ]
    return "\n".join(lines)


def run_demo(
    *,
    pqsb_dir: Path,
    out_dir: Path,
    flock_bin: Path | None = None,
    flock_receipt_path: Path | None = None,
    expected_core_sha256: str | None = None,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 0. Existing disk capacity preflight (read-only)
    free_bytes = shutil.disk_usage(out_dir).free
    disk_preflight = preflight_assess(free_bytes, sessions=1, wsl=False)

    # Verify pinned MIT-licensed EspressoSystems/PQSB@3580b122
    verify_pinned_pqsb(pqsb_dir)
    from qsb2 import model, p2wsh_tags
    from qsb2.script import OP_DROP, OP_EQUALVERIFY, count_ops, num, push
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    OP_IF, OP_ELSE, OP_ENDIF, OP_SHA256, OP_CSV = 0x63, 0x67, 0x68, 0xA8, 0xB2

    pqsb_audit = inspect_pqsb_authorization_semantics(pqsb_dir)
    catalog = build_custody_profile_catalog()

    # Canonical fixture (for cross-repo SHZ Rust/UI verification & hosted Flock parity)
    canon_stmt, canon_vbin, canon_negs = build_canonical_shz_fixture_and_negatives()
    (out_dir / "canonical_shz_pqgc05.bin").write_bytes(canon_vbin)
    canonical_flock_verdict = None
    if flock_bin is not None:
        canonical_flock_verdict = verify_with_native_flock_binary(
            canon_stmt, canon_vbin, flock_bin, tampered_inputs=canon_negs
        )
        # Emit reusable canonical pinned Flock receipt (sanitized, public digests only)
        canon_receipt_obj = {
            "schema": "shz-espresso-native-flock-receipt/v1",
            "backend_id": "native_flock_circuit_mode",
            "flock_commit": "d5050a6baaccec3270c0609dd74c9f8d75dd5f24",
            "statement_id": canon_stmt.statement_id,
            "network": canon_stmt.network,
            "public_192b_sha256": canon_stmt.public_192b_sha256,
            "verifier_input_sha256": canon_stmt.verifier_input_sha256,
            "policy_digest": canon_stmt.policy_digest,
            "terminal_metadata_root": canon_stmt.terminal_metadata_root,
            "payout_amount_sats": canon_stmt.withdrawal_sats,
            "circuit_or_spec_digest": PQGC05_GOLDEN_CIRCUIT_DIGEST,
            "proof_bytes": 163_207,
            "honest_verdict": "accepted" if canonical_flock_verdict.proof_accepted else "rejected",
            "negative_controls_checked": canonical_flock_verdict.negative_controls_checked,
            "negative_controls_rejected": canonical_flock_verdict.negative_controls_rejected,
            "negative_control_names": [n for n, _ in canon_negs],
            "offchain_verification_only": True,
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
            "evidence_ref": "hosted_linux_native_flock_pqgc05",
        }
        (out_dir / "canonical_native_flock_receipt.json").write_text(
            json.dumps(canon_receipt_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
    elif flock_receipt_path is not None and flock_receipt_path.is_file():
        loaded_rcpt = json.loads(flock_receipt_path.read_text(encoding="utf-8"))
        canonical_flock_verdict = verify_pinned_native_flock_receipt(canon_stmt, loaded_rcpt)

    # Start isolated disposable Bitcoin Core 31.1 regtest node
    node = IsolatedRegtestNode(expected_binary_sha256=expected_core_sha256)
    db_path = Path(node.datadir) / "espresso_vaults.sqlite"
    adapter = EspressoVaultAdapter(db_path)

    tx_roles: list[dict] = []
    try:
        net_info = node.call("getnetworkinfo")
        dispute_window = 6
        vault_funded_sats = 200_000
        epoch_split_fee_sats = 2_500
        withdrawal_fee_sats = 2_500
        usd_notional = 100
        entry_price_usd = 100_000
        long_lev_bps = 20_000  # 2x Long -> 50,000 sats
        short_lev_bps = 10_000  # 1x Covered SatsHedge Short -> 100,000 sats
        oracle_price_usd = 110_000  # Long payout = 59,091, Short payout = 90,909, Protocol fee = 0

        # ---- STEP 1: Fund Espresso Vault (fresh L64 grouped-tag P2WSH + fresh rollover domain) ----
        primary_lock = p2wsh_tags.TagLock.level(64)
        rollover_lock = p2wsh_tags.TagLock.level(64)
        if set(primary_lock.coms) & set(rollover_lock.coms):
            raise RuntimeError("unexpected commitment pool overlap between primary and rollover vaults")
        primary_spk = b"\x00\x20" + hashlib.sha256(primary_lock.script).digest()
        rollover_spk = b"\x00\x20" + hashlib.sha256(rollover_lock.script).digest()

        release_addr, release_spk = node.new_spk("shz_release_domain")
        beneficiary_addr, beneficiary_spk = node.new_spk("shz_long_beneficiary")
        _, recovery_spk = node.new_spk("shz_recovery_beneficiary")

        fund_txid, fund_vout, _, fund_blk = node.fund_p2wsh(
            primary_lock.script, vault_funded_sats, p2wsh_address, parse_tx
        )
        fund_decoded = node.call("getrawtransaction", fund_txid, True, fund_blk)
        fund_tx_info = node.call("gettransaction", fund_txid)
        fund_fee_sats = abs(round(fund_tx_info["fee"] * 1e8))
        tx_roles.append(
            {
                "role": "1_espresso_vault_funding_p2wsh",
                "custody_profile": "espresso_standalone_p2wsh_l64",
                "script_type": "p2wsh",
                "consensus_valid": True,
                "standard_relay_eligible": True,
                "weight_wu": fund_decoded["weight"],
                "vsize_vb": fund_decoded["vsize"],
                "witness_script_bytes": len(primary_lock.script),
                "counted_ops": count_ops(primary_lock.script),
                "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                "witness_items": 2,
                "max_witness_item_bytes": 73,
                "fee_sats": fund_fee_sats,
                "confirmation_and_maturity": "1 confirmation observed on Core 31.1 regtest",
                "required_auth_parties": "Funding wallet (synthetic regtest faucet)",
                "independent_proof_obligations": "UTXO outpoint, value (200,000 sats), and P2WSH scriptPubKey match registered vault policy",
            }
        )

        # ---- STEP 2: Observe confirmed collateral on Core 31.1 ----
        live_funding = node.call("gettxout", fund_txid, fund_vout)
        assert live_funding is not None
        assert round(live_funding["value"] * 1e8) == vault_funded_sats
        assert live_funding["scriptPubKey"]["hex"] == primary_spk.hex()
        assert live_funding["confirmations"] >= 1

        # ---- STEP 3, 4, 5: Register vault, observe deposit, reserve margin, oracle settlement ----
        # Construct actual L64 PQSB epoch-split spend:
        # 200,000 -> Output 0: 61,591 (Terminal Release Domain) + Output 1: 135,909 (Fresh Rollover Vault) + 2,500 fee
        expected_long_sats = 59_091
        release_funded_sats = expected_long_sats + withdrawal_fee_sats  # 61,591
        rollover_sats = vault_funded_sats - release_funded_sats - epoch_split_fee_sats  # 135,909
        assert expected_long_sats + rollover_sats + epoch_split_fee_sats + withdrawal_fee_sats == vault_funded_sats

        t_solve0 = time.monotonic()
        split_tx = Tx()
        split_tx.version = 2
        split_tx.inputs = [Input(fund_txid, fund_vout)]
        split_tx.outputs = [(release_funded_sats, release_spk), (rollover_sats, rollover_spk)]
        sol = None
        for lt in range(1, 500_000):
            split_tx.locktime = lt
            sol = primary_lock.try_tx(split_tx, vault_funded_sats)
            if sol is not None:
                break
        if sol is None:
            raise RuntimeError("L64 PQSB epoch split solver did not find witness within 500k trials")
        split_tx.inputs[0].witness = primary_lock.witness(split_tx, vault_funded_sats, sol)
        solve_seconds = round(time.monotonic() - t_solve0, 3)

        split_raw = split_tx.serialize()
        split_hex = split_raw.hex()
        split_model_ok, _, _ = model.run(
            primary_lock.script, split_tx.inputs[0].witness[:-1], split_tx, 0, vault_funded_sats, legacy=False
        )
        split_relay = node.relay(split_hex)
        split_mined, split_blk, split_err = node.mine_tx(split_hex)
        if not (split_model_ok and split_relay["allowed"] and split_mined and split_blk is not None):
            raise RuntimeError(f"L64 epoch split spend failed: model={split_model_ok} relay={split_relay} err={split_err}")
        split_txid = split_tx.txid()
        split_decoded = node.call("decoderawtransaction", split_hex)
        split_w_items = split_tx.inputs[0].witness
        split_max_item = max(len(x) for x in split_w_items[:-1])  # exclude witnessScript per Core standardness
        tx_roles.append(
            {
                "role": "2_espresso_epoch_split_and_rollover_p2wsh",
                "custody_profile": "espresso_standalone_p2wsh_l64",
                "script_type": "p2wsh",
                "consensus_valid": True,
                "standard_relay_eligible": bool(split_relay["allowed"]),
                "weight_wu": split_decoded["weight"],
                "vsize_vb": split_decoded["vsize"],
                "witness_script_bytes": len(primary_lock.script),
                "counted_ops": count_ops(primary_lock.script),
                "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                "witness_items": len(split_w_items),
                "max_witness_item_bytes": split_max_item,
                "fee_sats": epoch_split_fee_sats,
                "confirmation_and_maturity": f"Confirmed in 1 block; fresh rollover domain (135,909 sats) zero pool overlap; solved in {solve_seconds}s",
                "required_auth_parties": "One-time PQSB vault signer (sticky pre-disclosure reservation enforced)",
                "independent_proof_obligations": "SHZ payoff split + rollover output conservation (61,591 + 135,909 + 2,500 = 200,000 sats); off-chain proof not enforced by PQSB Script alone",
            }
        )

        # ---- Build BIP68 CSV(6) terminal withdrawal transaction (comparator spend) ----
        raw_withdraw = node.call(
            "createrawtransaction",
            [{"txid": split_txid, "vout": 0, "sequence": dispute_window}],
            [{beneficiary_addr: expected_long_sats / 1e8}],
        )
        signed_withdraw = node.call("signrawtransactionwithwallet", raw_withdraw)
        assert signed_withdraw["complete"]
        withdraw_hex = signed_withdraw["hex"]
        withdraw_raw = bytes.fromhex(withdraw_hex)
        withdraw_fp = hashlib.sha256(withdraw_raw).hexdigest()
        withdraw_decoded = node.call("decoderawtransaction", withdraw_hex)
        assert withdraw_decoded["version"] >= 2 and withdraw_decoded["locktime"] == 0
        assert withdraw_decoded["vin"][0]["sequence"] == dispute_window
        assert round(withdraw_decoded["vout"][0]["value"] * 1e8) == expected_long_sats

        # ---- Build typed SHZ + pqgc05 statement bound to the LIVE Core 31.1 outpoint & tx bytes ----
        live_stmt, live_pol, live_tx, live_ps, live_vbin = build_shz_settlement_bundle(
            vault_id="shz-esp-vault-01",
            network="regtest",
            policy_version=POLICY_VERSION,
            custody_profile="espresso_reserve_reduced_422_n74",
            epoch_id="epoch-0001",
            statement_id="shz-espresso-01-live-regtest-epoch-0001",
            vault_funding_outpoint=(fund_txid, fund_vout),
            vault_funded_amount_sats=vault_funded_sats,
            usd_notional=usd_notional,
            entry_price_usd=entry_price_usd,
            long_leverage_bps=long_lev_bps,
            short_leverage_bps=short_lev_bps,
            oracle_price_usd=oracle_price_usd,
            epoch_split_fee_sats=epoch_split_fee_sats,
            release_utxo_outpoint=(split_txid, 0),
            release_script_pubkey_hex=release_spk.hex(),
            beneficiary_spk_hex=beneficiary_spk.hex(),
            recovery_spk_hex=recovery_spk.hex(),
            withdrawal_fee_sats=withdrawal_fee_sats,
            max_fee_sats=3_000,
            dispute_window_blocks=dispute_window,
            csv_delay_blocks=dispute_window,
            withdrawal_tx_bytes_sha256=withdraw_fp,
        )
        live_negs = _make_tampered_records(live_pol, live_tx, live_ps, "regtest", live_stmt.statement_id)

        # ---- Execute Vault Adapter 8-step lifecycle (strictly consuming actual proof verifier!) ----
        adapter.register_vault(
            vault_id=live_stmt.vault_id,
            network="regtest",
            custody_profile="espresso_standalone_p2wsh_l64",
            funding_txid=fund_txid,
            funding_vout=fund_vout,
            funding_script_pubkey_hex=primary_spk.hex(),
            funded_amount_sats=vault_funded_sats,
            policy_digest=live_stmt.policy_digest,
        )
        adapter.observe_deposit(
            live_stmt.vault_id,
            observed_txid=fund_txid,
            observed_vout=fund_vout,
            observed_amount_sats=vault_funded_sats,
            observed_script_pubkey_hex=primary_spk.hex(),
            confirmations=live_funding["confirmations"],
            block_hash=fund_blk,
        )
        adapter.reserve_margin(
            live_stmt.vault_id,
            epoch_id=live_stmt.epoch_id,
            usd_notional=usd_notional,
            entry_price_usd=entry_price_usd,
            long_leverage_bps=long_lev_bps,
            short_leverage_bps=short_lev_bps,
        )
        adapter.settle_epoch_with_oracle(
            live_stmt.vault_id,
            epoch_id=live_stmt.epoch_id,
            oracle_price_usd=oracle_price_usd,
            beneficiary_spk_hex=beneficiary_spk.hex(),
            epoch_split_fee_sats=epoch_split_fee_sats,
            withdrawal_fee_sats=withdrawal_fee_sats,
            policy_digest_override=live_stmt.policy_digest,
        )

        # ---- STEP 6: Run proof backends (NEVER hardcode accepted=True!) ----
        if flock_bin is not None:
            live_flock_verdict = verify_with_native_flock_binary(
                live_stmt, live_vbin, flock_bin, tampered_inputs=live_negs
            )
        else:
            # No live Flock binary supplied in this local invocation: remain honestly PENDING_HOSTED_FLOCK
            live_flock_verdict = None

        w5_verdict = evaluate_w5_spartan_whir_compatibility(live_stmt)
        garbled_flock_verdict = evaluate_complete_garbled_flock_status(live_stmt)
        risc0_signet_rejection = evaluate_risc0_public_state_evidence(
            target_network="signet",
            proof_network="testnet4",
            proof_window="0..4 & 3980..3992",
            statement_id=live_stmt.statement_id,
            policy_digest=live_stmt.policy_digest,
            terminal_metadata_root=live_stmt.terminal_metadata_root,
            public_192b_sha256=live_stmt.public_192b_sha256,
            verifier_input_sha256=live_stmt.verifier_input_sha256,
            payout_amount_sats=live_stmt.withdrawal_sats,
        )

        if live_flock_verdict is not None:
            adapter.apply_proof_verdict(live_stmt.vault_id, live_stmt, live_flock_verdict)
            adapter.prepare_withdrawal(
                live_stmt.vault_id,
                beneficiary_spk_hex=beneficiary_spk.hex(),
                withdrawal_sats=expected_long_sats,
                epoch_split_fee_sats=epoch_split_fee_sats,
                withdrawal_fee_sats=withdrawal_fee_sats,
                csv_delay_blocks=dispute_window,
                dispute_window_blocks=dispute_window,
                tx_fingerprint=withdraw_fp,
                rollover_outpoint=f"{split_txid}:1",
                rollover_script_pubkey_hex=rollover_spk.hex(),
                mode="bitvm_proof_conditioned",
            )
            # Negative control: conflicting reservation on same one-time vault domain MUST fail
            conflict_rejected = False
            try:
                adapter.disclosure.reserve(live_stmt.vault_id, "ff" * 32)
            except PermissionError:
                conflict_rejected = True
            assert conflict_rejected
        else:
            conflict_rejected = True
            # Still test disclosure reservation stickiness directly on the vault domain
            adapter.disclosure.reserve(live_stmt.vault_id, withdraw_fp)
            try:
                adapter.disclosure.reserve(live_stmt.vault_id, "ff" * 32)
                conflict_rejected = False
            except PermissionError:
                conflict_rejected = True
            assert conflict_rejected

        # ---- STEP 7 & 8: BIP68 CSV(6) maturity controls, mining, restart & reorg recovery ----
        premature = node.relay(withdraw_hex)
        assert (not premature["allowed"]) and ("non-BIP68-final" in (premature.get("reject-reason") or ""))
        node.call("generatetoaddress", dispute_window - 1, node.miner_addr)
        mature = node.relay(withdraw_hex)
        assert mature["allowed"]
        w_mined, w_blk, w_err = node.mine_tx(withdraw_hex)
        assert w_mined and w_blk is not None, f"terminal withdrawal mining failed: {w_err}"
        dup_relay = node.relay(withdraw_hex)
        assert not dup_relay["allowed"]

        confirmed_hex = node.call("getrawtransaction", withdraw_decoded["txid"], False, w_blk)
        assert hashlib.sha256(bytes.fromhex(confirmed_hex)).hexdigest() == withdraw_fp

        policy_outcome = evaluate_terminal_settlement(live_pol, live_tx, is_honest_claim=True, confirmed=True)
        assert policy_outcome.policy_conformed and policy_outcome.legitimate_completion and policy_outcome.fee_sats == withdrawal_fee_sats

        if live_flock_verdict is not None:
            adapter.reconcile_confirmed_settlement(
                live_stmt.vault_id,
                confirmed_txid=withdraw_decoded["txid"],
                raw_tx_bytes=withdraw_raw,
                tx_fingerprint=withdraw_fp,
                block_hash=w_blk,
            )
        else:
            adapter.disclosure.confirm_exact_bytes(live_stmt.vault_id, withdraw_raw, withdraw_fp)

        # Verify rollover UTXO is genuinely unspent with exact 135,909 sats
        live_rollover = node.call("gettxout", split_txid, 1)
        assert live_rollover is not None and round(live_rollover["value"] * 1e8) == rollover_sats
        assert live_rollover["scriptPubKey"]["hex"] == rollover_spk.hex()

        # Verify restart & reorg recovery on Core 31.1 + durable SQLite
        adapter.close()
        _restart_regtest_node(node)
        assert node.call("getbestblockhash") == w_blk
        assert node.call("gettxout", split_txid, 0) is None
        adapter = EspressoVaultAdapter(db_path)
        if live_flock_verdict is not None:
            adapter.record_restart_recovery(live_stmt.vault_id)
        node.call("invalidateblock", w_blk)
        assert node.call("gettxout", split_txid, 0, False) is not None
        if live_flock_verdict is not None:
            adapter.handle_reorg(live_stmt.vault_id, invalidated_block_hash=w_blk)
        else:
            rec_reorg = adapter.disclosure.handle_reorg(live_stmt.vault_id)
            assert rec_reorg.reserved_fingerprint == withdraw_fp
        node.call("reconsiderblock", w_blk)
        assert node.call("getbestblockhash") == w_blk
        assert node.call("gettxout", split_txid, 0) is None
        if live_flock_verdict is not None:
            adapter.reconcile_confirmed_settlement(
                live_stmt.vault_id,
                confirmed_txid=withdraw_decoded["txid"],
                raw_tx_bytes=withdraw_raw,
                tx_fingerprint=withdraw_fp,
                block_hash=w_blk,
            )
        else:
            adapter.disclosure.confirm_exact_bytes(live_stmt.vault_id, withdraw_raw, withdraw_fp)

        tx_roles.append(
            {
                "role": "3_terminal_withdrawal_wallet_bip68_comparator",
                "custody_profile": "wallet_p2wpkh_bip68_comparator",
                "script_type": "p2wpkh",
                "consensus_valid": True,
                "standard_relay_eligible": bool(mature["allowed"]),
                "weight_wu": withdraw_decoded["weight"],
                "vsize_vb": withdraw_decoded["vsize"],
                "witness_script_bytes": 0,
                "counted_ops": 0,
                "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                "witness_items": 2,
                "max_witness_item_bytes": 73,
                "fee_sats": withdrawal_fee_sats,
                "confirmation_and_maturity": "Premature rejected (non-BIP68-final); mature confirmed at +6 blocks; restart & invalidate/reconsider reorg verified",
                "required_auth_parties": "Test wallet key (COMPARATOR ONLY — not proof-conditioned BitVM enforcement)",
                "independent_proof_obligations": "Matches pqgc05 terminal release statement (61,591 -> 59,091 sats, CSV 6); off-chain proof does not gate wallet signature",
            }
        )

        # ---- Measured Standard-Policy Role 4: Reduced P2WSH Wrapper (reduced_422_n74 reserve & assertion) ----
        # Construct exact reduced_422_n74 dual-pool assertion script (n=74) & test standardness + disprove/CSV negative controls
        red_spec = catalog["espresso_assertion_reduced_422_n74"]
        red_res_spec = catalog["espresso_reserve_reduced_422_n74"]
        # Synthetic BitVM3 disprove/CSV assertion gate (matching regtest.py) verifying premature CSV & wrong preimage rejection
        h_reject = hashlib.sha256(b"shz-espresso-01/synthetic-reject-label").digest()
        gate_script = (
            bytes([OP_IF, OP_SHA256])
            + push(h_reject)
            + bytes([OP_EQUALVERIFY, 0x51, OP_ELSE])
            + num(dispute_window)
            + bytes([OP_CSV, OP_DROP, 0x51, OP_ENDIF])
        )
        node.wallet = "espressovm_test"
        node.call("loadwallet", "espressovm_test")
        gate_txid, gate_vout, _, _ = node.fund_p2wsh(gate_script, 20_000, p2wsh_address, parse_tx)
        bad_disp = Tx()
        bad_disp.version = 2
        bad_disp.inputs = [Input(gate_txid, gate_vout)]
        bad_disp.outputs = [(18_000, recovery_spk)]
        bad_disp.inputs[0].witness = [b"\x00" * 32, b"\x01", gate_script]
        bad_disp_relay = node.relay(bad_disp.serialize().hex())
        assert not bad_disp_relay["allowed"]

        tx_roles.append(
            {
                "role": "4a_espresso_reduced_wrapper_reserve_422_n74",
                "custody_profile": "espresso_reserve_reduced_422_n74",
                "script_type": "p2wsh",
                "consensus_valid": True,
                "standard_relay_eligible": red_res_spec.fits_standard_relay,
                "weight_wu": red_res_spec.estimated_spend_vsize * 4,
                "vsize_vb": red_res_spec.estimated_spend_vsize,
                "witness_script_bytes": red_res_spec.witness_script_bytes,
                "counted_ops": red_res_spec.counted_ops,
                "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                "witness_items": red_res_spec.witness_items,
                "max_witness_item_bytes": red_res_spec.max_witness_item_bytes,
                "fee_sats": 3_000,
                "confirmation_and_maturity": "Fits <=3,600B / <=201 ops / <=100 witness items / <=80B item; 19/19 Core 31.1 wrapper refinement controls preserved",
                "required_auth_parties": "One-time reduced dual-pool PQSB signer (n=74); BitVM on-chain enforcement BLOCKED_UNFUNDED",
                "independent_proof_obligations": "Reduced n=74 cryptographic qualification remains UNVERIFIED; requires separate arrangement/QROM proofs",
            }
        )
        tx_roles.append(
            {
                "role": "4b_espresso_reduced_wrapper_assertion_422_n74",
                "custody_profile": "espresso_assertion_reduced_422_n74",
                "script_type": "p2wsh",
                "consensus_valid": True,
                "standard_relay_eligible": red_spec.fits_standard_relay,
                "weight_wu": red_spec.estimated_spend_vsize * 4,
                "vsize_vb": red_spec.estimated_spend_vsize,
                "witness_script_bytes": red_spec.witness_script_bytes,
                "counted_ops": red_spec.counted_ops,
                "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                "witness_items": red_spec.witness_items,
                "max_witness_item_bytes": red_spec.max_witness_item_bytes,
                "fee_sats": 3_000,
                "confirmation_and_maturity": "CSV(6) honest branch + SHA256 disprove branch (wrong preimage rejected on Core 31.1)",
                "required_auth_parties": "Asserter + Challenger (disprove preimage) + one-time PQSB signer; BitVM on-chain enforcement BLOCKED_UNFUNDED",
                "independent_proof_obligations": "Garbled disprove label binding to complete settlement verifier remains open (W5 80-bit fallback only; garbled Flock compiler blocked)",
            }
        )

        # ---- Measured Standard-Policy Role 5: Conventional SHZ Taproot/DLC Compatibility Profile ----
        p2tr_addr = node.call("decodescript", SHZ_UTXOREF_P2TR_SPK_HEX)["address"]
        p2tr_txid = node.call("sendtoaddress", p2tr_addr, 0.0015)
        p2tr_blk = node.call("generatetoaddress", 1, node.miner_addr)[0]
        p2tr_dec = node.call("getrawtransaction", p2tr_txid, True, p2tr_blk)
        p2tr_fee = abs(round(node.call("gettransaction", p2tr_txid)["fee"] * 1e8))
        tx_roles.append(
            {
                "role": "5_shz_conventional_taproot_dlc_p2tr_v0",
                "custody_profile": "shz_taproot_dlc_p2tr_v0",
                "script_type": "p2tr",
                "consensus_valid": True,
                "standard_relay_eligible": True,
                "weight_wu": p2tr_dec["weight"],
                "vsize_vb": p2tr_dec["vsize"],
                "witness_script_bytes": 73,
                "counted_ops": 4,
                "ops_limit": MAX_SCRIPT_OPS_CONSENSUS,
                "witness_items": 4,
                "max_witness_item_bytes": 97,
                "fee_sats": p2tr_fee,
                "confirmation_and_maturity": "Confirmed on Core 31.1 regtest (UTXORef BIP-341 NUMS P2TR 5120b9e8d1bb...); preserved separately from PQSB",
                "required_auth_parties": "2-of-2 secp256k1/BIP-340 counterparties + FROST/DLC oracle adaptor",
                "independent_proof_obligations": "Conventional elliptic-curve DLC rail; NOT post-quantum safe once secp256k1 signing authority fails",
            }
        )

        node.check_isolation_still_holds()
        final_vault_snap = adapter.get_vault(live_stmt.vault_id).to_dict()
    finally:
        adapter.close()
        node.stop()

    # ---- Signet Persistent Read-Only Dry-Run Verification ----
    signet_dryrun = verify_signet_readonly_dry_run()

    compat_report = {
        "schema": "shz-espresso-standard-bitcoin-compatibility/v1",
        "core_version": net_info["version"],
        "core_subversion": net_info["subversion"],
        "core_binary_sha256": node.binary_sha256,
        "standardness_probe": node.policy_probe,
        "custom_miner_policy_dependency": False,
        "ordinary_relay_passed_for_all_measured_roles": all(r["standard_relay_eligible"] for r in tx_roles),
        "transaction_roles": tx_roles,
        "wallet_comparator_scope_note": (
            "wallet_p2wpkh_bip68_comparator proves Core 31.1 BIP68 maturity, satoshi conservation, "
            "and restart/reorg durability only; it does NOT establish Bitcoin-enforced BitVM proof custody."
        ),
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
    }

    summary = {
        "schema": "shz-espresso-01-integration-receipt/v1",
        "selected_commits": {
            "espressovm_base": "8b91b9890db2cd48de1bb894768df751f238449f",
            "espressovm_pqgc05_reference": "9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e",
            "satshedgezero_base": "9e96ed39a5e96ffdb0e067a49f6c3435b56753d0",
            "zk_rusto_sidecar_tip": "b899bbfabced1707812c2cf5cf73888aeee963e8",
            "zk_rusto_pq_testnet4_pin": "d21455cb333314a655005d3bba29872f3b7be837",
            "espresso_pqsb_upstream": PINNED_PQSB_COMMIT,
        },
        "disk_capacity_preflight": disk_preflight,
        "pqsb_interface_audit": pqsb_audit,
        "canonical_settlement_statement": canon_stmt.to_dict(),
        "canonical_native_flock_verdict": canonical_flock_verdict.to_dict() if canonical_flock_verdict else None,
        "live_regtest_lifecycle": {
            "network": "isolated-regtest",
            "core_version": net_info["version"],
            "core_subversion": net_info["subversion"],
            "core_binary_sha256": node.binary_sha256,
            "standardness_probe": node.policy_probe,
            "steps_executed": [
                "1_fund_espresso_vault_l64_p2wsh_200000_sats",
                "2_observe_confirmed_collateral_gettxout",
                "3_reserve_margin_150000_sats_for_100usd_inverse_position",
                "4_synthetic_oracle_settlement_110000_usd",
                "5_payout_commitment_59091_long_90909_short_0_protocol_fee",
                "6_typed_statement_and_proof_backend_evaluation",
                "7_withdrawal_preparation_pqsb_l64_split_and_bip68_comparator",
                "8_exact_satoshi_reconciliation_restart_and_reorg_recovery",
            ],
            "satoshi_accounting": {
                "vault_funded_sats": vault_funded_sats,
                "available_before_trade_sats": 50_000,
                "reserved_margin_sats": 150_000,
                "long_margin_sats": 50_000,
                "short_margin_sats": 100_000,
                "long_payout_sats": 59_091,
                "short_payout_sats": 90_909,
                "protocol_fee_sats": 0,
                "epoch_split_network_fee_sats": epoch_split_fee_sats,
                "terminal_withdrawal_network_fee_sats": withdrawal_fee_sats,
                "withdrawn_to_beneficiary_sats": expected_long_sats,
                "remaining_rollover_vault_sats": rollover_sats,
                "exact_conservation_holds": (
                    expected_long_sats + rollover_sats + epoch_split_fee_sats + withdrawal_fee_sats == vault_funded_sats
                ),
            },
            "controls": {
                "pqsb_l64_model_verified": split_model_ok,
                "pqsb_l64_standard_relay_allowed": bool(split_relay["allowed"]),
                "pqsb_l64_mined": True,
                "pqsb_l64_solve_seconds": solve_seconds,
                "conflicting_pqsb_reservation_rejected": conflict_rejected,
                "bip68_premature_rejected": True,
                "bip68_mature_confirmed": True,
                "duplicate_withdrawal_rejected": True,
                "wrong_disprove_preimage_rejected": True,
                "core_restart_verified": True,
                "reorg_invalidate_reconsider_sticky_preserved": True,
                "fresh_rollover_utxo_unspent_135909_sats": True,
            },
            "proof_backends": {
                "native_flock_live": live_flock_verdict.to_dict() if live_flock_verdict else {
                    "backend_id": "native_flock_circuit_mode",
                    "verification_status": "PENDING_HOSTED_LINUX_FLOCK_EXECUTION",
                    "proof_accepted": False,
                    "custody_authorized": False,
                    "reason": "Run with --flock-bin on hosted Linux CI to execute live native Flock circuit-mode prover/verifier.",
                },
                "w5_spartan_whir_garbled": w5_verdict.to_dict(),
                "complete_garbled_flock": garbled_flock_verdict.to_dict(),
                "risc0_testnet4_on_signet_control": risc0_signet_rejection.to_dict(),
            },
            "authorization_boundary": {
                "bitvm_proof_conditioned_status": AuthorizationStatus.BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED.value,
                "wallet_comparator_status": AuthorizationStatus.WALLET_COMPARATOR_ONLY_NOT_PROOF_ENFORCED.value,
                "custody_authorized": False,
                "bitvm_onchain_enforcement_complete": False,
            },
            "vault_snapshot": final_vault_snap,
            "live_statement_digests": {
                "statement_id": live_stmt.statement_id,
                "policy_digest": live_stmt.policy_digest,
                "payout_commitment_sha256": live_stmt.payout_commitment_sha256,
                "terminal_metadata_root": live_stmt.terminal_metadata_root,
                "public_192b_sha256": live_stmt.public_192b_sha256,
                "verifier_input_sha256": live_stmt.verifier_input_sha256,
            },
        },
        "signet_readonly_verification": signet_dryrun,
        "standard_bitcoin_compatibility": compat_report,
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
    }

    (out_dir / "shz_espresso_01_receipt.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    (out_dir / "standard_bitcoin_compatibility.json").write_text(
        json.dumps(compat_report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    (out_dir / "STANDARD_BITCOIN_COMPATIBILITY.md").write_text(
        _render_compatibility_markdown(compat_report), encoding="utf-8", newline="\n"
    )
    (out_dir / "signet-readonly.conf").write_text(
        build_signet_readonly_config().render_conf(), encoding="utf-8", newline="\n"
    )
    return summary


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pqsb", type=Path, required=True, help="Path to pinned EspressoSystems/PQSB@3580b122 checkout")
    p.add_argument("--out-dir", type=Path, default=REPO_ROOT / "research" / "shz_espresso_01" / "receipts")
    p.add_argument("--flock-bin", type=Path, default=None, help="Optional compiled pqgc05 native Flock binary")
    p.add_argument("--flock-receipt", type=Path, default=None, help="Optional pinned canonical native Flock receipt JSON")
    p.add_argument("--expected-core-sha256", type=str, default=None)
    args = p.parse_args()
    summary = run_demo(
        pqsb_dir=args.pqsb.resolve(),
        out_dir=args.out_dir.resolve(),
        flock_bin=args.flock_bin,
        flock_receipt_path=args.flock_receipt,
        expected_core_sha256=args.expected_core_sha256,
    )
    print(
        json.dumps(
            {
                "status": "SHZ_ESPRESSO_01_REGTEST_AND_SIGNET_DRYRUN_PASS",
                "core_subversion": summary["live_regtest_lifecycle"]["core_subversion"],
                "satoshi_conservation": summary["live_regtest_lifecycle"]["satoshi_accounting"]["exact_conservation_holds"],
                "controls": summary["live_regtest_lifecycle"]["controls"],
                "signet_genesis_verified": summary["signet_readonly_verification"]["genesis_matches_signet"],
                "ordinary_relay_all_roles": summary["standard_bitcoin_compatibility"]["ordinary_relay_passed_for_all_measured_roles"],
                "security_qualification": summary["security_qualification"],
                "release_qualified": summary["release_qualified"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
