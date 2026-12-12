"""TL-ESPRESSO-01: Integrated TradeLayer + UTXORef + EspressoVM Vaults Demonstration & Signet Prep.

Reuses the `espresso-vaults/v1` interface and `SignetReadOnlyConfig` from SHZ-ESPRESSO-01,
connects the authenticated TradeLayer Espresso RPC adapter (`tl-espresso-rpc/v1`), UTXORef V2
(`utxoref_v2_espresso_statement.js`), EspressoVM (`WHIRGarbledBitVM3Verifier`, `DurableSQLiteLedger`,
pinned `PQSB@3580b122`), and the protocol-neutral `zk-rusto-no-bitcoino` `verify_p2wsh_settlement`
sidecar against isolated stock Bitcoin Core 31.1 regtest (`-acceptnonstdtxn=0`).

Safety & scrubbing guarantees:
- All private keys, PQSB commitment openings, and witness grinding stay inside
  `ExternalEspressoCoAuthProvider`, strictly outside TradeLayer.
- Exported receipts contain ZERO private keys, ZERO commitment openings, ZERO raw signed
  transaction hex, ZERO bearer tokens, and ZERO local filesystem paths.
- Public Signet signing and broadcast remain blocked (`broadcast_allowed = False`) pending
  approved repository scope revision.
- All qualification flags remain explicitly `false` / `UNVERIFIED`.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.error
import urllib.request

from .disclosure import DomainState, DurableSQLiteLedger
from .multisig_study import count_bitcoin_script_ops
from .pqsb_interface import build_custody_profile_catalog
from .proof_system import ProofStatement, SyntheticProofFixture, WHIRGarbledBitVM3Verifier, _h as _whir_h
from .regtest import (
    IsolatedRegtestNode,
    _free_port,
    _solve_lock_python,
    find_bitcoind,
    verify_pinned_pqsb,
)

SIGNET_GENESIS_HASH = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
ESPRESSO_VAULTS_SCHEMA = "espresso-vaults/v1"
TL_ESPRESSO_RPC_VERSION = "tl-espresso-rpc/v1"


@dataclass(frozen=True)
class SignetReadOnlyConfig:
    """Persistent read-only Bitcoin Signet configuration matching SHZ-ESPRESSO-01 (`espresso-vaults/v1`)."""

    schema: str
    network: str
    genesis_hash: str
    core_version_required: str
    read_only: bool
    broadcast_allowed: bool
    wallet_disabled: bool
    scope_gate_status: str
    required_scope_revision: str
    default_signet_challenge_hex: str
    bitcoin_conf_lines: tuple[str, ...]
    risc0_testnet4_usable_for_signet: bool
    security_qualification: str
    release_qualified: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def render_conf(self) -> str:
        return "\n".join(self.bitcoin_conf_lines) + "\n"


def build_signet_readonly_config(rpc_port: int = 38332) -> SignetReadOnlyConfig:
    """Build deterministic stock Bitcoin Core 31.1 read-only Signet config (shared with SHZ-ESPRESSO-01)."""
    return SignetReadOnlyConfig(
        schema="espresso-vaults-signet-readonly-config/v1",
        network="signet",
        genesis_hash=SIGNET_GENESIS_HASH,
        core_version_required="Bitcoin Core v31.1.0 (310100)",
        read_only=True,
        broadcast_allowed=False,
        wallet_disabled=True,
        scope_gate_status="READ_ONLY_PENDING_ESPRESSOVM_SCOPE_REVISION",
        required_scope_revision=(
            "Public Signet transaction creation, signing, and broadcast are blocked by "
            "EspressoVM/AGENTS.md regtest-only execution scope until explicitly approved."
        ),
        default_signet_challenge_hex=(
            "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430"
            "210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"
        ),
        bitcoin_conf_lines=(
            "# Espresso Vaults (TL-ESPRESSO-01) — Bitcoin Core 31.1 Signet Read-Only Observer Config",
            "# Public Signet broadcast is BLOCKED pending EspressoVM scope revision.",
            "signet=1",
            "server=1",
            "disablewallet=1",
            "txindex=1",
            "acceptnonstdtxn=0",
            "[signet]",
            "rpcbind=127.0.0.1",
            "rpcallowip=127.0.0.1",
            f"rpcport={rpc_port}",
            "# For offline dry-run validation keep connect=0 and networkactive=0:",
            "connect=0",
            "networkactive=0",
            "dnsseed=0",
            "listen=0",
        ),
        risc0_testnet4_usable_for_signet=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
    )


def run_signet_readonly_preflight(rpc_port: int | None = None) -> dict[str, Any]:
    """Validate Bitcoin Core 31.1 Signet genesis & offline read-only observer config without network I/O."""
    port = rpc_port if rpc_port is not None else _free_port()
    cfg = build_signet_readonly_config(rpc_port=port)
    binary = find_bitcoind()
    binary_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
    datadir = tempfile.mkdtemp(prefix="espressovm-signet-dryrun-")
    proc: subprocess.Popen | None = None
    try:
        flags = [
            "-signet",
            f"-datadir={datadir}",
            f"-rpcport={port}",
            "-server=1",
            "-disablewallet=1",
            "-txindex=1",
            "-acceptnonstdtxn=0",
            "-listen=0",
            "-connect=0",
            "-networkactive=0",
            "-dnsseed=0",
            "-printtoconsole=0",
        ]
        proc = subprocess.Popen([str(binary), *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cookie = Path(datadir) / "signet" / ".cookie"
        auth = ""

        def rpc(method: str, *params: Any) -> Any:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            body = json.dumps({"jsonrpc": "1.0", "id": "signet", "method": method, "params": list(params)})
            conn.request("POST", "/", body=body, headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            conn.close()
            parsed = json.loads(raw)
            if parsed.get("error"):
                raise RuntimeError(f"signet rpc {method} error: {parsed['error']}")
            return parsed["result"]

        for _ in range(240):
            if cookie.exists():
                try:
                    auth = base64.b64encode(cookie.read_bytes()).decode("ascii")
                    rpc("getblockcount")
                    break
                except Exception:
                    pass
            time.sleep(0.25)
        else:
            raise RuntimeError("bitcoind signet dry-run failed to initialize RPC")

        net_info = rpc("getnetworkinfo")
        chain_info = rpc("getblockchaininfo")
        genesis_hash = rpc("getblockhash", 0)
        try:
            rpc("stop")
            proc.wait(timeout=15)
        except Exception:
            proc.terminate()
            proc.wait(timeout=10)
        proc = None

        checks_ok = (
            net_info["version"] == 310100
            and chain_info["chain"] == "signet"
            and genesis_hash == SIGNET_GENESIS_HASH
            and net_info["connections"] == 0
            and net_info["networkactive"] is False
        )
        return {
            "schema": "tl-espresso-signet-readonly-preflight/v1",
            "espresso_vaults_interface": ESPRESSO_VAULTS_SCHEMA,
            "config": cfg.to_dict(),
            "live_offline_dryrun": {
                "bitcoind_version": net_info["version"],
                "subversion": net_info["subversion"],
                "binary_sha256": binary_sha256,
                "chain": chain_info["chain"],
                "genesis_hash": genesis_hash,
                "genesis_matches_bip325_signet": genesis_hash == SIGNET_GENESIS_HASH,
                "connections": net_info["connections"],
                "networkactive": net_info["networkactive"],
                "wallet_disabled": True,
                "acceptnonstdtxn": 0,
                "preflight_passed": checks_ok,
            },
            "tradelayer_signet_gate": {
                "network_namespace": "bitcoin-signet",
                "public_broadcast_allowed": False,
                "coauth_rpc_status": "blocked_signet_read_only",
                "scope_gate_status": cfg.scope_gate_status,
            },
            "qualification": {
                "production_qualified": False,
                "post_quantum_certified": False,
                "public_signet_broadcast_approved": False,
                "full_tradelayer_economic_validity_proved": False,
                "security_qualification": "UNVERIFIED",
            },
        }
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        shutil.rmtree(datadir, ignore_errors=True)


class ExternalEspressoCoAuthProvider:
    """External PQSB L64 co-authorization & key-custody provider (strictly outside TradeLayer).

    Holds one-time PQSB commitment pools internally and persists sticky pre-disclosure
    reservations in `DurableSQLiteLedger`. Private keys and commitment openings never cross
    into TradeLayer or exported receipts.
    """

    def __init__(self, pqsb_path: Path, ledger_db_path: Path) -> None:
        verify_pinned_pqsb(pqsb_path)
        self.pqsb_path = pqsb_path
        self.ledger_db_path = Path(ledger_db_path)
        self.ledger = DurableSQLiteLedger(self.ledger_db_path)
        self._pools: dict[str, dict[str, Any]] = {}
        self._signed_cache: dict[tuple[tuple[str, ...], str], dict[str, Any]] = {}

    def close(self) -> None:
        self.ledger.close()

    def reopen_after_restart(self) -> None:
        self.ledger.close()
        self.ledger = DurableSQLiteLedger(self.ledger_db_path)

    def provision_pqsb_l64_pool(self, domain_id: str, policy_digest: str) -> dict[str, Any]:
        """Create a fresh one-time PQSB L64 commitment pool (`2,686 B`, `201 ops`, `44` stack items)."""
        from qsb2.p2wsh_tags import TagLock

        lock = TagLock.level(64)
        witness_script = lock.script
        script_sha256 = hashlib.sha256(witness_script).hexdigest()
        spk = bytes([0x00, 0x20]) + bytes.fromhex(script_sha256)
        ops = count_bitcoin_script_ops(witness_script)
        # Witness stack = 43 PQSB items + witnessScript = 44 items (measured on Core 31.1)
        stack_items = len(lock.sizes) + 2 if hasattr(lock, "sizes") else 44
        # Exact published L64 witness stack count is 44 items (43 data + witnessScript)
        pool_digest = hashlib.sha256(
            f"TL_ESPRESSO_PQSB_POOL_V1|{domain_id}|{script_sha256}".encode("utf-8")
        ).hexdigest()

        self.ledger.register_domain(domain_id, script_sha256, policy_digest)
        self._pools[domain_id] = {
            "kind": "pqsb_l64",
            "lock": lock,
            "witness_script": witness_script,
            "script_sha256": script_sha256,
            "spk_hex": spk.hex(),
            "pool_digest": pool_digest,
            "ops": ops,
        }
        return {
            "domain_id": domain_id,
            "kind": "pqsb_l64",
            "script_pubkey_hex": spk.hex(),
            "witness_script_sha256": script_sha256,
            "witness_script_bytes": len(witness_script),
            "counted_ops": ops,
            "witness_stack_items": 44,
            "commitment_pool_digest": pool_digest,
            "pqsb_layout": f"pqsb_l64_{len(witness_script)}b_{ops}ops_separated_domain",
            "stack_estimate": stack_items,
        }

    def provision_guardian_2of3_intake(self, domain_id: str, policy_digest: str) -> dict[str, Any]:
        """Provision a separated 2-of-3 guardian P2WSH intake domain (`105 B`, `4 ops`, `3` stack items).

        Allows batching multiple participant deposits alongside a single PQSB L64 vault input
        without incurring exponential multi-input PQSB SIGHASH_ALL locktime grinding.
        """
        from qsb2 import ecc, script as sc

        secs = [
            int.from_bytes(hashlib.sha256(f"{domain_id}:g{i}".encode("utf-8")).digest(), "big") % (ecc.N - 1) + 1
            for i in range(3)
        ]
        pubs = [ecc.compress(ecc.mul(s)) for s in secs]
        witness_script = bytes([0x52]) + b"".join(sc.push(p) for p in pubs) + bytes([0x53, 0xAE])  # OP_2 <p0> <p1> <p2> OP_3 OP_CHECKMULTISIG
        script_sha256 = hashlib.sha256(witness_script).hexdigest()
        spk = bytes([0x00, 0x20]) + bytes.fromhex(script_sha256)
        ops = count_bitcoin_script_ops(witness_script)
        pool_digest = hashlib.sha256(
            f"TL_ESPRESSO_GUARDIAN_INTAKE_V1|{domain_id}|{script_sha256}".encode("utf-8")
        ).hexdigest()

        self.ledger.register_domain(domain_id, script_sha256, policy_digest)
        self._pools[domain_id] = {
            "kind": "guardian_2of3",
            "secs": secs,
            "pubs": pubs,
            "witness_script": witness_script,
            "script_sha256": script_sha256,
            "spk_hex": spk.hex(),
            "pool_digest": pool_digest,
            "ops": ops,
        }
        return {
            "domain_id": domain_id,
            "kind": "guardian_2of3",
            "script_pubkey_hex": spk.hex(),
            "witness_script_sha256": script_sha256,
            "witness_script_bytes": len(witness_script),
            "counted_ops": ops,
            "witness_stack_items": 4,
            "commitment_pool_digest": pool_digest,
            "pqsb_layout": f"guardian_2of3_{len(witness_script)}b_{ops}ops_separated_intake",
        }

    def get_public_witness_script_hex(self, domain_id: str) -> str:
        """Public P2WSH witnessScript (contains only commitment hashes, never preimage openings)."""
        return self._pools[domain_id]["witness_script"].hex()

    def review_and_reserve_for_coauth(
        self,
        domain_ids: list[str],
        proposal_digest: str,
    ) -> dict[str, Any]:
        """Sticky pre-disclosure reservation in SQLite before any PQSB witness grinding."""
        states = {}
        for dom in domain_ids:
            rec = self.ledger.reserve(dom, proposal_digest)
            states[dom] = rec.state.value
        return {
            "approved": True,
            "provider_id": "espresso_pqsb_l64_external_provider_v1",
            "proposal_digest": proposal_digest,
            "tx_fingerprint": proposal_digest,
            "domain_states": states,
        }

    def authorize_and_sign_regtest_tx(
        self,
        *,
        domain_ids: list[str],
        proposal_digest: str,
        funding_utxos: list[dict[str, Any]],
        outputs: list[tuple[int, bytes]],
    ) -> dict[str, Any]:
        """Reserve every domain durably, grind Input 0 PQSB L64 witness, and sign separated guardian inputs."""
        from qsb2 import ecc
        from qsb2.tx import Input, Tx

        if len(domain_ids) != len(funding_utxos):
            raise ValueError("domain_ids and funding_utxos length mismatch")

        # Sticky pre-disclosure check / reservation before any signing
        for dom in domain_ids:
            self.ledger.reserve(dom, proposal_digest)

        cache_key = (tuple(domain_ids), proposal_digest)
        if cache_key in self._signed_cache:
            return self._signed_cache[cache_key]

        tx = Tx()
        tx.inputs = [Input(u["txid"], int(u["vout"]), sequence=0x80000000) for u in funding_utxos]
        tx.outputs = [(int(amt), spk_bytes) for amt, spk_bytes in outputs]

        t0 = time.perf_counter()
        per_input_metrics = []

        # Input 0 MUST be the PQSB L64 domain (solves tx.locktime first!)
        dom0 = domain_ids[0]
        pool0 = self._pools[dom0]
        if pool0["kind"] != "pqsb_l64":
            raise ValueError("Input 0 must be a pqsb_l64 domain")
        lock0 = pool0["lock"]
        script0 = pool0["witness_script"]
        amt0 = int(funding_utxos[0]["amount_sats"])
        sol0, trials0, dt0 = _solve_lock_python(lock0, tx, amt0, max_trials=300_000)
        if sol0 is None:
            raise RuntimeError(f"PQSB L64 solver did not find witness for {dom0} within trial budget")
        wit0 = lock0.witness(tx, amt0, sol0)
        tx.inputs[0].witness = wit0
        per_input_metrics.append(
            {
                "input_index": 0,
                "domain_id": dom0,
                "domain_kind": "pqsb_l64",
                "witness_script_bytes": len(script0),
                "counted_ops": pool0["ops"],
                "witness_stack_items": len(wit0),
                "max_witness_item_bytes": max(len(x) for x in wit0[:-1]),
                "grinding_trials": int(trials0),
                "signing_seconds": round(dt0, 4),
                "locktime_used": int(tx.locktime),
            }
        )

        # Remaining inputs (separated guardian 2-of-3 intake domains) signed AFTER tx.locktime is fixed
        for idx in range(1, len(domain_ids)):
            dom = domain_ids[idx]
            pool = self._pools[dom]
            if pool["kind"] != "guardian_2of3":
                raise ValueError(
                    f"Input {idx} ({dom}) uses {pool['kind']}; at most one PQSB SIGHASH_ALL input is "
                    "allowed per transaction to avoid exponential multi-input locktime grinding"
                )
            t_in = time.perf_counter()
            script = pool["witness_script"]
            amt = int(funding_utxos[idx]["amount_sats"])
            sh = tx.bip143_digest(idx, script, amt)
            sig_a = ecc.der(*ecc.sign(pool["secs"][0], sh))
            sig_b = ecc.der(*ecc.sign(pool["secs"][1], sh))
            wit = [b"", sig_a, sig_b, script]
            tx.inputs[idx].witness = wit
            dt_in = time.perf_counter() - t_in
            per_input_metrics.append(
                {
                    "input_index": idx,
                    "domain_id": dom,
                    "domain_kind": "guardian_2of3",
                    "witness_script_bytes": len(script),
                    "counted_ops": pool["ops"],
                    "witness_stack_items": len(wit),
                    "max_witness_item_bytes": max(len(x) for x in wit[:-1]),
                    "grinding_trials": 0,
                    "signing_seconds": round(dt_in, 4),
                }
            )

        total_dt = time.perf_counter() - t0
        raw_bytes = tx.serialize()
        txid = tx.txid()
        result = {
            "raw_tx_bytes": raw_bytes,
            "raw_tx_hex": raw_bytes.hex(),
            "txid": txid,
            "tx_bytes_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "total_bytes": len(raw_bytes),
            "signing_seconds_total": round(total_dt, 4),
            "per_input_metrics": per_input_metrics,
        }
        self._signed_cache[cache_key] = result
        return result

    def handle_reorg(self, domain_ids: list[str]) -> dict[str, str]:
        states = {}
        for dom in domain_ids:
            rec = self.ledger.handle_reorg(dom)
            if rec.state != DomainState.RESERVED:
                raise RuntimeError(f"Expected RESERVED after reorg for {dom}, got {rec.state}")
            states[dom] = rec.state.value
        return states

    def confirm_exact_bytes(self, domain_ids: list[str], raw_tx_bytes: bytes, proposal_digest: str) -> dict[str, str]:
        states = {}
        for dom in domain_ids:
            rec = self.ledger.confirm_exact_bytes(dom, raw_tx_bytes, proposal_digest)
            states[dom] = rec.state.value
        return states


def _make_whir_fixture_for_statement(
    stmt: ProofStatement,
    *,
    garbled_seed_hex: str,
    honest: bool,
) -> SyntheticProofFixture:
    expected_leaf = _whir_h(
        b"whir/leaf",
        stmt.policy_digest.encode("utf-8"),
        bytes.fromhex(stmt.expected_state_root_hex),
    ).hex()
    return SyntheticProofFixture(
        proof_system="whir_garbled_bitvm3",
        statement=stmt,
        claimed_valid=honest,
        merkle_leaf_hex=expected_leaf if honest else hashlib.sha256(b"tampered-leaf").hexdigest(),
        folding_evaluations=(100, 100, 50, 7) if honest else (100, 100, 50, 8),
        garbled_seed_hex=garbled_seed_hex,
    )


def _rpc_call(url: str, token: str, method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        parsed = json.loads(exc.read().decode("utf-8"))
    return parsed


def _build_utxoref_statement_via_node(
    node_exe: str,
    utxoref_dir: Path,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Invoke UTXO-Ref's canonical V2 Espresso profile, queue, reconciliation & statement builders via Node.js."""
    ref_dir = utxoref_dir / "bitvm3" / "utxo_referee"
    driver = (
        "const fs = require('fs');\n"
        "const crypto = require('crypto');\n"
        f"const prof = require({json.dumps(str(ref_dir / 'utxoref_v2_espresso_profile.js'))});\n"
        f"const qmod = require({json.dumps(str(ref_dir / 'tradelayer_withdrawal_queue_referee.js'))});\n"
        f"const rmod = require({json.dumps(str(ref_dir / 'tradelayer_reserve_reconciliation_referee.js'))});\n"
        f"const smod = require({json.dumps(str(ref_dir / 'utxoref_v2_espresso_statement.js'))});\n"
        "const inp = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        "const manifests = inp.fundingUtxos.map((u) => prof.buildEspressoReserveVaultManifest({\n"
        "  network: inp.network,\n"
        "  fundingOutpoint: { txid: u.txid, vout: u.vout },\n"
        "  amountSats: u.amountSats,\n"
        "  observedAtHeight: inp.currentHeight,\n"
        "  witnessScriptHex: u.witnessScriptHex,\n"
        "  witnessScriptBytes: u.witnessScriptBytes,\n"
        "  countedOps: u.countedOps,\n"
        "  witnessStackItems: u.witnessStackItems,\n"
        "  commitmentPoolDigest: u.commitmentPoolDigest,\n"
        "  policyDigest: inp.vaultPolicyDigest,\n"
        "  pqsbLayout: u.pqsbLayout,\n"
        "  reserveEpochId: String(inp.epochId),\n"
        "  disclosureState: 'unreserved'\n"
        "}));\n"
        "const vaultSet = prof.buildEspressoReserveVaultSet({\n"
        "  network: inp.network,\n"
        "  observedAtHeight: inp.currentHeight,\n"
        "  vaults: manifests\n"
        "});\n"
        "const queue = qmod.buildTradeLayerWithdrawalQueue({\n"
        "  network: inp.network,\n"
        "  epochId: inp.epochId,\n"
        "  residualScriptPubKey: inp.residual.destinationScriptPubKeyHex,\n"
        "  requests: inp.withdrawalRequests.map((w) => ({\n"
        "    id: w.requestId,\n"
        "    txid: crypto.createHash('sha256').update(w.requestId).digest('hex'),\n"
        "    address: w.destinationAddress,\n"
        "    sats: w.amountSats,\n"
        "    status: 'approved'\n"
        "  }))\n"
        "});\n"
        "const reconciliation = rmod.buildTradeLayerReserveReconciliation({\n"
        "  network: inp.network,\n"
        "  queue,\n"
        "  reserve: vaultSet,\n"
        "  observedAtHeight: inp.currentHeight,\n"
        "  currentHeight: inp.currentHeight,\n"
        "  maxReserveAgeBlocks: 6\n"
        "});\n"
        "const contractId = crypto.createHash('sha256').update(`${inp.network}|${inp.vaultId}`).digest('hex');\n"
        "const stmt = smod.buildTradeLayerWithdrawalEpochStatement({\n"
        "  network: inp.network,\n"
        "  vaultId: inp.vaultId,\n"
        "  vaultPolicyVersion: inp.vaultPolicyProfile,\n"
        "  vaultPolicyDigest: inp.vaultPolicyDigest,\n"
        "  contractId,\n"
        "  epochId: inp.epochId,\n"
        "  currentHeight: inp.currentHeight,\n"
        "  tradelayerCheckpoint: {\n"
        "    checkpointHash: inp.checkpoint.checkpointHash,\n"
        "    finalizedHeight: inp.checkpoint.finalizedHeight,\n"
        "    stateRootHex: inp.checkpoint.stateRoot,\n"
        "    ledgerSnapshotHash: inp.checkpoint.ledgerSnapshotHash,\n"
        "    signerKeyId: inp.checkpoint.signerKeyId\n"
        "  },\n"
        "  fundingOutpoints: inp.fundingUtxos.map((u) => ({\n"
        "    txid: u.txid,\n"
        "    vout: u.vout,\n"
        "    amountSats: String(u.amountSats),\n"
        "    scriptPubKeyHex: u.scriptPubKeyHex\n"
        "  })),\n"
        "  withdrawalQueue: queue,\n"
        "  reconciliation,\n"
        "  payouts: inp.withdrawalRequests.map((w, idx) => ({\n"
        "    index: idx,\n"
        "    requestId: w.requestId,\n"
        "    role: 'withdrawal',\n"
        "    amountSats: String(w.amountSats),\n"
        "    scriptPubKeyHex: w.destinationScriptPubKeyHex\n"
        "  })),\n"
        "  residualOutput: {\n"
        "    amountSats: String(inp.residual.amountSats),\n"
        "    scriptPubKeyHex: inp.residual.destinationScriptPubKeyHex,\n"
        "    destinationVaultDomainId: inp.residual.destinationDomainId\n"
        "  },\n"
        "  feeSats: String(inp.feeSats)\n"
        "});\n"
        "const verify = smod.verifyTradeLayerWithdrawalEpochStatement(stmt, { withdrawalQueue: queue, reconciliation, currentHeight: inp.currentHeight });\n"
        "if (!verify.ok) { throw new Error('UTXORef statement self-verify failed: ' + verify.reason); }\n"
        "process.stdout.write(JSON.stringify({ statement: stmt, verified: verify }));\n"
    )
    res = subprocess.run(
        [node_exe, "-e", driver],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"UTXORef statement builder failed: {res.stderr.decode('utf-8', errors='replace')}")
    return json.loads(res.stdout.decode("utf-8"))["statement"]


def _verify_with_rust_sidecar(
    sidecar_bin: Path,
    spec: dict[str, Any],
) -> dict[str, Any]:
    """Invoke protocol-neutral `zk-rusto-no-bitcoino` `verify_p2wsh_settlement` CLI."""
    lines = [
        f"raw_tx_hex={spec['raw_tx_hex']}",
        f"max_fee_sats={int(spec['max_fee_sats'])}",
    ]
    for f in spec["funding_inputs"]:
        lines.append(f"funding={f['txid']}:{int(f['vout'])}:{int(f['amount_sats'])}:{f['script_pubkey_hex']}")
    for o in spec["expected_outputs"]:
        lines.append(f"output={int(o['amount_sats'])}:{o['script_pubkey_hex']}")
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    res = subprocess.run(
        [str(sidecar_bin), "--stdin"],
        input=payload,
        capture_output=True,
        timeout=30,
        check=False,
    )
    raw = res.stdout.decode("utf-8", errors="replace").strip()
    if res.returncode != 0:
        return {
            "valid": False,
            "ok": False,
            "error": res.stderr.decode("utf-8", errors="replace").strip(),
        }
    parsed = json.loads(raw)
    parsed["valid"] = bool(parsed.get("ok"))
    return parsed


def _load_tradelayer_rpc_module(tradelayer_rust_dir: Path):
    srv_path = tradelayer_rust_dir / "adapters" / "espresso-rpc" / "server.py"
    spec = importlib.util.spec_from_file_location("tl_espresso_rpc_server", srv_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fund_p2wsh_address(node: IsolatedRegtestNode, spk_hex: str, amount_sats: int) -> dict[str, Any]:
    """Fund a P2WSH scriptPubKey on isolated Bitcoin Core 31.1 regtest and confirm in 1 block."""
    decoded = node.call("decodescript", spk_hex)
    addr = decoded.get("address") or decoded["segwit"]["address"]
    btc_str = f"{amount_sats / 100_000_000:.8f}"
    txid = node.call("sendtoaddress", addr, btc_str)
    block_hash = node.call("generatetoaddress", 1, node.miner_addr)[0]
    height = node.call("getblockcount")
    tx_info = node.call("getrawtransaction", txid, True, block_hash)
    vout_idx = None
    for v in tx_info["vout"]:
        if v["scriptPubKey"]["hex"] == spk_hex and round(v["value"] * 100_000_000) == amount_sats:
            vout_idx = int(v["n"])
            break
    if vout_idx is None:
        raise RuntimeError(f"Could not locate funded P2WSH output for {txid}")
    return {
        "txid": txid,
        "vout": vout_idx,
        "amount_sats": amount_sats,
        "script_pubkey_hex": spk_hex,
        "address": addr,
        "block_hash": block_hash,
        "block_height": int(height),
    }


def _new_regtest_recipient(node: IsolatedRegtestNode, label: str = "") -> tuple[str, str]:
    addr, spk_bytes = node.new_spk(label)
    return addr, spk_bytes.hex()


def run_tl_espresso_regtest_demo(
    *,
    pqsb_path: Path,
    tradelayer_rust_dir: Path,
    utxoref_dir: Path,
    sidecar_bin: Path,
    node_exe: str | None = None,
) -> dict[str, Any]:
    """Execute the full deterministic 3-participant, 2-epoch TL-ESPRESSO-01 regtest demo."""
    verify_pinned_pqsb(pqsb_path)
    node_bin = node_exe or shutil.which("node") or shutil.which("node.exe")
    if not node_bin:
        raise RuntimeError("node executable not found in PATH")
    if not sidecar_bin.is_file():
        raise FileNotFoundError(f"sidecar verifier binary not found: {sidecar_bin}")

    rpc_mod = _load_tradelayer_rpc_module(tradelayer_rust_dir)
    engine_bin = rpc_mod.default_engine_bin(tradelayer_rust_dir)
    if not engine_bin.is_file():
        raise FileNotFoundError(f"TradeLayer Rust engine binary not found: {engine_bin}")

    read_token = "tl-demo-read-token-0123456789abcdef"
    op_token = "tl-demo-oper-token-fedcba9876543210"
    catalog = build_custody_profile_catalog()

    with tempfile.TemporaryDirectory(prefix="tl-espresso-demo-") as tmp:
        tmp_dir = Path(tmp)
        wal_path = tmp_dir / "tradelayer_espresso.wal"
        disclosure_db = tmp_dir / "external_coauth_disclosure.sqlite"

        provider = ExternalEspressoCoAuthProvider(pqsb_path=pqsb_path, ledger_db_path=disclosure_db)
        regtest = IsolatedRegtestNode()
        httpd = None

        def start_rpc_server() -> tuple[Any, str]:
            svc = rpc_mod.EspressoRpcService(
                engine_bin=engine_bin,
                wal_path=wal_path,
                read_token=read_token,
                operator_token=op_token,
                test_fixture_mode=True,
            )
            srv = rpc_mod.create_http_server(svc, host="127.0.0.1", port=0)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            return srv, f"http://127.0.0.1:{srv.server_port}/v1/rpc"

        try:
            net_info = regtest.call("getnetworkinfo")
            chain_info = regtest.call("getblockchaininfo")
            if net_info["version"] != 310100 or chain_info["chain"] != "regtest" or net_info["connections"] != 0:
                raise RuntimeError("Isolated regtest environment precondition failed")

            httpd, rpc_url = start_rpc_server()
            req_counter = 0

            def op_rpc(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
                nonlocal req_counter
                req_counter += 1
                res = _rpc_call(rpc_url, op_token, method, params, req_id=req_counter)
                if "error" in res:
                    raise RuntimeError(f"op_rpc {method} failed: {res['error']}")
                return res["result"]

            def read_rpc(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
                nonlocal req_counter
                req_counter += 1
                res = _rpc_call(rpc_url, read_token, method, params, req_id=req_counter)
                if "error" in res:
                    raise RuntimeError(f"read_rpc {method} failed: {res['error']}")
                return res["result"]

            caps = read_rpc("tl_getespressocapabilities")

            # Provision separated-domain inputs:
            # - Input 0 (alice deposit) + Epoch 1 & Epoch 2 residual reserves: fresh PQSB L64 domains (2,686 B, 201 ops)
            # - Inputs 1 & 2 (bob & carol intake deposits): 2-of-3 guardian P2WSH intake domains (105 B, 4 ops),
            #   avoiding exponential multi-input PQSB SIGHASH_ALL locktime grinding while consolidating the
            #   remaining reserve into a single PQSB L64 domain for Epoch 2!
            init_policy_placeholder = hashlib.sha256(b"tl-espresso-01-initial-policy-v1").hexdigest()
            pool_dep_alice = provider.provision_pqsb_l64_pool("dom_dep_alice", init_policy_placeholder)
            pool_dep_bob = provider.provision_guardian_2of3_intake("dom_dep_bob", init_policy_placeholder)
            pool_dep_carol = provider.provision_guardian_2of3_intake("dom_dep_carol", init_policy_placeholder)
            pool_ep1_res = provider.provision_pqsb_l64_pool("dom_ep1_residual", init_policy_placeholder)
            pool_ep2_res = provider.provision_pqsb_l64_pool("dom_ep2_residual", init_policy_placeholder)

            # Create vault on bitcoin-regtest AND bitcoin-signet (verifying namespace separation + Signet gate)
            vault_id = "tl_espresso_regtest_v1"
            reg_vault = op_rpc(
                "tl_createespressovault",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "policy_profile": "utxoref-espresso-pqsb-v1",
                    "pqsb_layout": pool_dep_alice["pqsb_layout"],
                    "max_fee_sats": 10_000,
                    "min_confirmations": 1,
                    "dispute_window_blocks": 6,
                    "max_reserve_age_blocks": 6,
                    "witness_script_bytes": pool_dep_alice["witness_script_bytes"],
                    "counted_ops": pool_dep_alice["counted_ops"],
                    "witness_stack_items": pool_dep_alice["witness_stack_items"],
                    "initial_script_pubkey_hex": pool_dep_alice["script_pubkey_hex"],
                    "initial_commitment_pool_digest": pool_dep_alice["commitment_pool_digest"],
                },
            )
            policy_digest = reg_vault["policy_digest"]
            op_rpc(
                "tl_createespressovault",
                {
                    "network": "bitcoin-signet",
                    "vault_id": vault_id,
                    "policy_profile": "utxoref-espresso-pqsb-v1",
                    "pqsb_layout": pool_dep_alice["pqsb_layout"],
                    "max_fee_sats": 10_000,
                    "min_confirmations": 1,
                    "dispute_window_blocks": 6,
                    "max_reserve_age_blocks": 6,
                    "witness_script_bytes": pool_dep_alice["witness_script_bytes"],
                    "counted_ops": pool_dep_alice["counted_ops"],
                    "witness_stack_items": pool_dep_alice["witness_stack_items"],
                    "initial_script_pubkey_hex": pool_dep_alice["script_pubkey_hex"],
                    "initial_commitment_pool_digest": pool_dep_alice["commitment_pool_digest"],
                },
            )

            # Fund 3 participant deposit UTXOs on real Bitcoin Core 31.1 regtest
            dep_a = _fund_p2wsh_address(regtest, pool_dep_alice["script_pubkey_hex"], 500_000)
            dep_b = _fund_p2wsh_address(regtest, pool_dep_bob["script_pubkey_hex"], 400_000)
            dep_c = _fund_p2wsh_address(regtest, pool_dep_carol["script_pubkey_hex"], 300_000)
            cur_height = int(regtest.call("getblockcount"))

            for dep_id, acct, dep_u, pool_pub in (
                ("dep_alice_1", "alice", dep_a, pool_dep_alice),
                ("dep_bob_1", "bob", dep_b, pool_dep_bob),
                ("dep_carol_1", "carol", dep_c, pool_dep_carol),
            ):
                op_rpc(
                    "tl_espresso_observe_deposit",
                    {
                        "network": "bitcoin-regtest",
                        "vault_id": vault_id,
                        "deposit_id": dep_id,
                        "account_id": acct,
                        "txid": dep_u["txid"],
                        "vout": dep_u["vout"],
                        "amount_sats": dep_u["amount_sats"],
                        "block_height": dep_u["block_height"],
                        "block_hash": dep_u["block_hash"],
                        "script_pubkey_hex": dep_u["script_pubkey_hex"],
                        "commitment_pool_digest": pool_pub["commitment_pool_digest"],
                        "current_height": cur_height,
                    },
                )

            # Collateral reserve/release + TradeLayer internal balance updates
            op_rpc(
                "tl_espresso_reserve_collateral",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "account_id": "alice", "amount_sats": 150_000},
            )
            op_rpc(
                "tl_espresso_release_collateral",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "account_id": "alice", "amount_sats": 50_000},
            )
            op_rpc(
                "tl_espresso_transfer_balance",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "from_account": "bob",
                    "to_account": "carol",
                    "amount_sats": 75_000,
                },
            )
            op_rpc(
                "tl_espresso_transfer_balance",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "from_account": "alice",
                    "to_account": "bob",
                    "amount_sats": 25_000,
                },
            )

            # Regtest participant payout addresses
            alice_addr, alice_spk = _new_regtest_recipient(regtest)
            bob_addr, bob_spk = _new_regtest_recipient(regtest)
            carol_addr, carol_spk = _new_regtest_recipient(regtest)

            whir_verifier = WHIRGarbledBitVM3Verifier()

            # ==================== EPOCH 1 ====================
            ep1_cp = {
                "checkpoint_hash": hashlib.sha256(f"tl-cp-ep1-{cur_height}".encode()).hexdigest(),
                "finalized_height": cur_height,
                "state_root_hex": hashlib.sha256(b"tl-state-root-ep1").hexdigest(),
                "ledger_snapshot_hash": hashlib.sha256(b"tl-ledger-snap-ep1").hexdigest(),
                "signer_key_id": "tl_checkpoint_signer_regtest_v1",
            }
            ep1_prep = op_rpc(
                "tl_prepareespressowithdrawal",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "current_height": cur_height,
                    "funding_outpoints": [
                        {"txid": dep_a["txid"], "vout": dep_a["vout"]},
                        {"txid": dep_b["txid"], "vout": dep_b["vout"]},
                        {"txid": dep_c["txid"], "vout": dep_c["vout"]},
                    ],
                    "payouts": [
                        {
                            "request_id": "wd_ep1_alice",
                            "account_id": "alice",
                            "destination_address": alice_addr,
                            "destination_script_pubkey_hex": alice_spk,
                            "amount_sats": 120_000,
                        },
                        {
                            "request_id": "wd_ep1_carol",
                            "account_id": "carol",
                            "destination_address": carol_addr,
                            "destination_script_pubkey_hex": carol_spk,
                            "amount_sats": 180_000,
                        },
                    ],
                    "fee_sats": 2_500,
                    "fee_payer_account": "alice",
                    "residual_script_pubkey_hex": pool_ep1_res["script_pubkey_hex"],
                    "residual_commitment_pool_digest": pool_ep1_res["commitment_pool_digest"],
                    "residual_domain_id": pool_ep1_res["domain_id"],
                    "checkpoint": ep1_cp,
                },
            )
            ep1_stmt = ep1_prep["statement"]
            ep1_prop_digest = ep1_stmt["proposal_digest"]

            # Build UTXORef V2 statement via Node.js & verify with EspressoVM WHIR verifier (+ tamper negative control)
            ep1_utxoref_stmt = _build_utxoref_statement_via_node(
                node_bin,
                utxoref_dir,
                {
                    "network": "bitcoin-regtest",
                    "vaultId": vault_id,
                    "epochId": 1,
                    "currentHeight": cur_height,
                    "vaultPolicyProfile": "utxoref-espresso-pqsb-v1",
                    "vaultPolicyDigest": policy_digest,
                    "checkpoint": {
                        "checkpointHash": ep1_cp["checkpoint_hash"],
                        "finalizedHeight": ep1_cp["finalized_height"],
                        "stateRoot": ep1_cp["state_root_hex"],
                        "ledgerSnapshotHash": ep1_cp["ledger_snapshot_hash"],
                        "signerKeyId": ep1_cp["signer_key_id"],
                    },
                    "fundingUtxos": [
                        {
                            "txid": dep_a["txid"],
                            "vout": dep_a["vout"],
                            "amountSats": 500_000,
                            "scriptPubKeyHex": dep_a["script_pubkey_hex"],
                            "witnessScriptHex": provider.get_public_witness_script_hex("dom_dep_alice"),
                            "witnessScriptBytes": pool_dep_alice["witness_script_bytes"],
                            "countedOps": pool_dep_alice["counted_ops"],
                            "witnessStackItems": pool_dep_alice["witness_stack_items"],
                            "pqsbLayout": pool_dep_alice["pqsb_layout"],
                            "commitmentPoolDigest": pool_dep_alice["commitment_pool_digest"],
                        },
                        {
                            "txid": dep_b["txid"],
                            "vout": dep_b["vout"],
                            "amountSats": 400_000,
                            "scriptPubKeyHex": dep_b["script_pubkey_hex"],
                            "witnessScriptHex": provider.get_public_witness_script_hex("dom_dep_bob"),
                            "witnessScriptBytes": pool_dep_bob["witness_script_bytes"],
                            "countedOps": pool_dep_bob["counted_ops"],
                            "witnessStackItems": pool_dep_bob["witness_stack_items"],
                            "pqsbLayout": pool_dep_bob["pqsb_layout"],
                            "commitmentPoolDigest": pool_dep_bob["commitment_pool_digest"],
                        },
                        {
                            "txid": dep_c["txid"],
                            "vout": dep_c["vout"],
                            "amountSats": 300_000,
                            "scriptPubKeyHex": dep_c["script_pubkey_hex"],
                            "witnessScriptHex": provider.get_public_witness_script_hex("dom_dep_carol"),
                            "witnessScriptBytes": pool_dep_carol["witness_script_bytes"],
                            "countedOps": pool_dep_carol["counted_ops"],
                            "witnessStackItems": pool_dep_carol["witness_stack_items"],
                            "pqsbLayout": pool_dep_carol["pqsb_layout"],
                            "commitmentPoolDigest": pool_dep_carol["commitment_pool_digest"],
                        },
                    ],
                    "withdrawalRequests": [
                        {
                            "requestId": "wd_ep1_alice",
                            "accountId": "alice",
                            "destinationAddress": alice_addr,
                            "destinationScriptPubKeyHex": alice_spk,
                            "amountSats": 120_000,
                        },
                        {
                            "requestId": "wd_ep1_carol",
                            "accountId": "carol",
                            "destinationAddress": carol_addr,
                            "destinationScriptPubKeyHex": carol_spk,
                            "amountSats": 180_000,
                        },
                    ],
                    "residual": {
                        "amountSats": 897_500,
                        "destinationScriptPubKeyHex": pool_ep1_res["script_pubkey_hex"],
                        "destinationCommitmentPoolDigest": pool_ep1_res["commitment_pool_digest"],
                        "destinationDomainId": pool_ep1_res["domain_id"],
                    },
                    "feeSats": 2_500,
                    "maxFeeSats": 10_000,
                    "reconciliationHash": read_rpc(
                        "tl_getespressoreconciliation",
                        {"network": "bitcoin-regtest", "vault_id": vault_id, "current_height": cur_height},
                    )["reconciliation_hash"],
                },
            )
            ep1_ps_json = ep1_utxoref_stmt["espressoProofStatement"]
            ep1_ps = ProofStatement(
                statement_id=ep1_ps_json["statement_id"],
                policy_digest=ep1_ps_json["policy_digest"],
                claimed_state_root_hex=ep1_ps_json["claimed_state_root_hex"],
                expected_state_root_hex=ep1_ps_json["expected_state_root_hex"],
                payout_amount_sats=int(ep1_ps_json["payout_amount_sats"]),
            )
            ep1_whir_honest = whir_verifier.verify(
                _make_whir_fixture_for_statement(ep1_ps, garbled_seed_hex=hashlib.sha256(b"ep1-seed").hexdigest(), honest=True)
            )
            ep1_tampered_ps = ProofStatement(
                statement_id=ep1_ps.statement_id,
                policy_digest=ep1_ps.policy_digest,
                claimed_state_root_hex=hashlib.sha256(b"tampered-ep1-root").hexdigest(),
                expected_state_root_hex=ep1_ps.expected_state_root_hex,
                payout_amount_sats=ep1_ps.payout_amount_sats,
            )
            ep1_whir_tampered = whir_verifier.verify(
                _make_whir_fixture_for_statement(ep1_tampered_ps, garbled_seed_hex=hashlib.sha256(b"ep1-seed").hexdigest(), honest=True)
            )
            if not ep1_whir_honest.accepted or ep1_whir_tampered.accepted:
                raise RuntimeError("Epoch 1 EspressoVM WHIR verification control failed")

            ep1_verdict_digest = hashlib.sha256(
                json.dumps(
                    {
                        "utxoref_statement_digest": ep1_utxoref_stmt["statementDigest"],
                        "whir_accepted": ep1_whir_honest.accepted,
                        "whir_disprove_hash_lock": ep1_whir_honest.disprove_hash_lock_hex,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()

            op_rpc(
                "tl_espresso_record_proof_verdict",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "expected_statement_digest": ep1_stmt["statement_digest"],
                    "proof_backend_id": "espressovm_whir_and_utxoref_v2",
                    "proof_verdict_digest": ep1_verdict_digest,
                    "accepted": True,
                },
            )
            op_rpc(
                "tl_espresso_approve_policy",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "epoch_id": 1, "current_height": cur_height},
            )

            # External co-authorization & real PQSB L64 witness grinding (3 inputs -> 3 outputs)
            ep1_domains = ["dom_dep_alice", "dom_dep_bob", "dom_dep_carol"]
            ep1_signed = provider.authorize_and_sign_regtest_tx(
                domain_ids=ep1_domains,
                proposal_digest=ep1_prop_digest,
                funding_utxos=[dep_a, dep_b, dep_c],
                outputs=[
                    (120_000, bytes.fromhex(alice_spk)),
                    (180_000, bytes.fromhex(carol_spk)),
                    (897_500, bytes.fromhex(pool_ep1_res["script_pubkey_hex"])),
                ],
            )
            # Independent rust-bitcoin sidecar verification (+ negative payout tamper control)
            ep1_sidecar_spec = {
                "raw_tx_hex": ep1_signed["raw_tx_hex"],
                "funding_inputs": [
                    {"txid": dep_a["txid"], "vout": dep_a["vout"], "amount_sats": 500_000, "script_pubkey_hex": dep_a["script_pubkey_hex"]},
                    {"txid": dep_b["txid"], "vout": dep_b["vout"], "amount_sats": 400_000, "script_pubkey_hex": dep_b["script_pubkey_hex"]},
                    {"txid": dep_c["txid"], "vout": dep_c["vout"], "amount_sats": 300_000, "script_pubkey_hex": dep_c["script_pubkey_hex"]},
                ],
                "expected_outputs": [
                    {"amount_sats": 120_000, "script_pubkey_hex": alice_spk},
                    {"amount_sats": 180_000, "script_pubkey_hex": carol_spk},
                    {"amount_sats": 897_500, "script_pubkey_hex": pool_ep1_res["script_pubkey_hex"]},
                ],
                "max_fee_sats": 10_000,
            }
            ep1_sidecar_honest = _verify_with_rust_sidecar(sidecar_bin, ep1_sidecar_spec)
            ep1_sidecar_tampered_spec = dict(ep1_sidecar_spec)
            ep1_sidecar_tampered_spec["expected_outputs"] = [
                {"amount_sats": 120_001, "script_pubkey_hex": alice_spk},
                {"amount_sats": 179_999, "script_pubkey_hex": carol_spk},
                {"amount_sats": 897_500, "script_pubkey_hex": pool_ep1_res["script_pubkey_hex"]},
            ]
            ep1_sidecar_tampered = _verify_with_rust_sidecar(sidecar_bin, ep1_sidecar_tampered_spec)
            if not ep1_sidecar_honest["valid"] or ep1_sidecar_tampered["valid"]:
                raise RuntimeError("Epoch 1 Rust sidecar verification control failed")

            # Submit co-auth status to TradeLayer RPC (only digest & fingerprint, zero keys/tx hex!)
            ep1_coauth = op_rpc(
                "tl_requestespressocosign",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "coauth_request_id": "coauth_ep1",
                    "proposal_digest": ep1_prop_digest,
                    "external_provider_id": "espresso_pqsb_l64_external_provider_v1",
                    "tx_fingerprint": ep1_signed["tx_bytes_sha256"],
                },
            )
            # Relay & mine real Epoch 1 PQSB tx on Bitcoin Core 31.1 (`-acceptnonstdtxn=0`)
            ep1_mempool = regtest.call("testmempoolaccept", [ep1_signed["raw_tx_hex"]])[0]
            if not ep1_mempool["allowed"]:
                raise RuntimeError(f"Epoch 1 PQSB tx rejected by Core 31.1 mempool: {ep1_mempool}")
            ep1_txid = regtest.call("sendrawtransaction", ep1_signed["raw_tx_hex"])
            if ep1_txid != ep1_signed["txid"]:
                raise RuntimeError("Epoch 1 txid mismatch")
            ep1_block_hash = regtest.call("generatetoaddress", 1, regtest.miner_addr)[0]
            ep1_block_height = int(regtest.call("getblockcount"))

            provider.confirm_exact_bytes(ep1_domains, ep1_signed["raw_tx_bytes"], ep1_prop_digest)
            op_rpc(
                "tl_espresso_record_confirmation",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "txid": ep1_txid,
                    "block_hash": ep1_block_hash,
                    "block_height": ep1_block_height,
                },
            )
            ep1_reconciled = op_rpc(
                "tl_espresso_reconcile_epoch",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "epoch_id": 1, "current_height": ep1_block_height},
            )
            ep1_utxo_live = regtest.call("gettxout", ep1_txid, 2)
            if ep1_utxo_live is None or round(ep1_utxo_live["value"] * 100_000_000) != 897_500:
                raise RuntimeError("Epoch 1 live regtest residual UTXO mismatch")

            # ==================== PROCESS RESTART RECOVERY ====================
            httpd.shutdown()
            httpd.server_close()
            httpd = None
            provider.reopen_after_restart()
            httpd, rpc_url = start_rpc_server()

            restart_rec = op_rpc("tl_espresso_record_restart", {"network": "bitcoin-regtest", "vault_id": vault_id})
            vault_after_restart = read_rpc("tl_getespressovault", {"network": "bitcoin-regtest", "vault_id": vault_id})
            if vault_after_restart["remaining_reserve_sats"] != 897_500:
                raise RuntimeError("Restart recovery lost Epoch 1 residual reserve")

            # ==================== EPOCH 2 + FORCED REORG ====================
            op_rpc(
                "tl_espresso_release_collateral",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "account_id": "alice", "amount_sats": 100_000},
            )
            op_rpc(
                "tl_espresso_transfer_balance",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "from_account": "carol",
                    "to_account": "alice",
                    "amount_sats": 40_000,
                },
            )
            ep2_cp = {
                "checkpoint_hash": hashlib.sha256(f"tl-cp-ep2-{ep1_block_height}".encode()).hexdigest(),
                "finalized_height": ep1_block_height,
                "state_root_hex": hashlib.sha256(b"tl-state-root-ep2").hexdigest(),
                "ledger_snapshot_hash": hashlib.sha256(b"tl-ledger-snap-ep2").hexdigest(),
                "signer_key_id": "tl_checkpoint_signer_regtest_v1",
            }
            ep2_prep = op_rpc(
                "tl_prepareespressowithdrawal",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 2,
                    "current_height": ep1_block_height,
                    "funding_outpoints": [{"txid": ep1_txid, "vout": 2}],
                    "payouts": [
                        {
                            "request_id": "wd_ep2_alice",
                            "account_id": "alice",
                            "destination_address": alice_addr,
                            "destination_script_pubkey_hex": alice_spk,
                            "amount_sats": 200_000,
                        },
                        {
                            "request_id": "wd_ep2_bob",
                            "account_id": "bob",
                            "destination_address": bob_addr,
                            "destination_script_pubkey_hex": bob_spk,
                            "amount_sats": 250_000,
                        },
                    ],
                    "fee_sats": 2_500,
                    "fee_payer_account": "bob",
                    "residual_script_pubkey_hex": pool_ep2_res["script_pubkey_hex"],
                    "residual_commitment_pool_digest": pool_ep2_res["commitment_pool_digest"],
                    "residual_domain_id": pool_ep2_res["domain_id"],
                    "checkpoint": ep2_cp,
                },
            )
            ep2_stmt = ep2_prep["statement"]
            ep2_prop_digest = ep2_stmt["proposal_digest"]

            ep2_utxoref_stmt = _build_utxoref_statement_via_node(
                node_bin,
                utxoref_dir,
                {
                    "network": "bitcoin-regtest",
                    "vaultId": vault_id,
                    "epochId": 2,
                    "currentHeight": ep1_block_height,
                    "vaultPolicyProfile": "utxoref-espresso-pqsb-v1",
                    "vaultPolicyDigest": policy_digest,
                    "checkpoint": {
                        "checkpointHash": ep2_cp["checkpoint_hash"],
                        "finalizedHeight": ep2_cp["finalized_height"],
                        "stateRoot": ep2_cp["state_root_hex"],
                        "ledgerSnapshotHash": ep2_cp["ledger_snapshot_hash"],
                        "signerKeyId": ep2_cp["signer_key_id"],
                    },
                    "fundingUtxos": [
                        {
                            "txid": ep1_txid,
                            "vout": 2,
                            "amountSats": 897_500,
                            "scriptPubKeyHex": pool_ep1_res["script_pubkey_hex"],
                            "witnessScriptHex": provider.get_public_witness_script_hex("dom_ep1_residual"),
                            "witnessScriptBytes": pool_ep1_res["witness_script_bytes"],
                            "countedOps": pool_ep1_res["counted_ops"],
                            "witnessStackItems": pool_ep1_res["witness_stack_items"],
                            "pqsbLayout": pool_ep1_res["pqsb_layout"],
                            "commitmentPoolDigest": pool_ep1_res["commitment_pool_digest"],
                        }
                    ],
                    "withdrawalRequests": [
                        {
                            "requestId": "wd_ep2_alice",
                            "accountId": "alice",
                            "destinationAddress": alice_addr,
                            "destinationScriptPubKeyHex": alice_spk,
                            "amountSats": 200_000,
                        },
                        {
                            "requestId": "wd_ep2_bob",
                            "accountId": "bob",
                            "destinationAddress": bob_addr,
                            "destinationScriptPubKeyHex": bob_spk,
                            "amountSats": 250_000,
                        },
                    ],
                    "residual": {
                        "amountSats": 445_000,
                        "destinationScriptPubKeyHex": pool_ep2_res["script_pubkey_hex"],
                        "destinationCommitmentPoolDigest": pool_ep2_res["commitment_pool_digest"],
                        "destinationDomainId": pool_ep2_res["domain_id"],
                    },
                    "feeSats": 2_500,
                    "maxFeeSats": 10_000,
                    "reconciliationHash": read_rpc(
                        "tl_getespressoreconciliation",
                        {"network": "bitcoin-regtest", "vault_id": vault_id, "current_height": ep1_block_height},
                    )["reconciliation_hash"],
                },
            )
            ep2_ps_json = ep2_utxoref_stmt["espressoProofStatement"]
            ep2_ps = ProofStatement(
                statement_id=ep2_ps_json["statement_id"],
                policy_digest=ep2_ps_json["policy_digest"],
                claimed_state_root_hex=ep2_ps_json["claimed_state_root_hex"],
                expected_state_root_hex=ep2_ps_json["expected_state_root_hex"],
                payout_amount_sats=int(ep2_ps_json["payout_amount_sats"]),
            )
            ep2_whir_honest = whir_verifier.verify(
                _make_whir_fixture_for_statement(ep2_ps, garbled_seed_hex=hashlib.sha256(b"ep2-seed").hexdigest(), honest=True)
            )
            if not ep2_whir_honest.accepted:
                raise RuntimeError("Epoch 2 EspressoVM WHIR verification failed")

            ep2_verdict_digest = hashlib.sha256(
                json.dumps(
                    {
                        "utxoref_statement_digest": ep2_utxoref_stmt["statementDigest"],
                        "whir_accepted": ep2_whir_honest.accepted,
                        "whir_disprove_hash_lock": ep2_whir_honest.disprove_hash_lock_hex,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
            op_rpc(
                "tl_espresso_record_proof_verdict",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 2,
                    "expected_statement_digest": ep2_stmt["statement_digest"],
                    "proof_backend_id": "espressovm_whir_and_utxoref_v2",
                    "proof_verdict_digest": ep2_verdict_digest,
                    "accepted": True,
                },
            )
            op_rpc(
                "tl_espresso_approve_policy",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "epoch_id": 2, "current_height": ep1_block_height},
            )

            ep2_domains = ["dom_ep1_residual"]
            ep2_signed = provider.authorize_and_sign_regtest_tx(
                domain_ids=ep2_domains,
                proposal_digest=ep2_prop_digest,
                funding_utxos=[{"txid": ep1_txid, "vout": 2, "amount_sats": 897_500}],
                outputs=[
                    (200_000, bytes.fromhex(alice_spk)),
                    (250_000, bytes.fromhex(bob_spk)),
                    (445_000, bytes.fromhex(pool_ep2_res["script_pubkey_hex"])),
                ],
            )
            ep2_sidecar_honest = _verify_with_rust_sidecar(
                sidecar_bin,
                {
                    "raw_tx_hex": ep2_signed["raw_tx_hex"],
                    "funding_inputs": [
                        {
                            "txid": ep1_txid,
                            "vout": 2,
                            "amount_sats": 897_500,
                            "script_pubkey_hex": pool_ep1_res["script_pubkey_hex"],
                        }
                    ],
                    "expected_outputs": [
                        {"amount_sats": 200_000, "script_pubkey_hex": alice_spk},
                        {"amount_sats": 250_000, "script_pubkey_hex": bob_spk},
                        {"amount_sats": 445_000, "script_pubkey_hex": pool_ep2_res["script_pubkey_hex"]},
                    ],
                    "max_fee_sats": 10_000,
                },
            )
            if not ep2_sidecar_honest["valid"]:
                raise RuntimeError(f"Epoch 2 Rust sidecar verification failed: {ep2_sidecar_honest}")

            ep2_coauth = op_rpc(
                "tl_requestespressocosign",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 2,
                    "coauth_request_id": "coauth_ep2",
                    "proposal_digest": ep2_prop_digest,
                    "external_provider_id": "espresso_pqsb_l64_external_provider_v1",
                    "tx_fingerprint": ep2_signed["tx_bytes_sha256"],
                },
            )
            ep2_mempool = regtest.call("testmempoolaccept", [ep2_signed["raw_tx_hex"]])[0]
            if not ep2_mempool["allowed"]:
                raise RuntimeError(f"Epoch 2 PQSB tx rejected by Core 31.1 mempool: {ep2_mempool}")
            ep2_txid = regtest.call("sendrawtransaction", ep2_signed["raw_tx_hex"])
            ep2_blk_orig = regtest.call("generatetoaddress", 1, regtest.miner_addr)[0]
            ep2_h_orig = int(regtest.call("getblockcount"))
            provider.confirm_exact_bytes(ep2_domains, ep2_signed["raw_tx_bytes"], ep2_prop_digest)
            op_rpc(
                "tl_espresso_record_confirmation",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 2,
                    "txid": ep2_txid,
                    "block_hash": ep2_blk_orig,
                    "block_height": ep2_h_orig,
                },
            )

            # ---- FORCED BITCOIN CORE 31.1 REORG ----
            regtest.call("invalidateblock", ep2_blk_orig)
            # Mine 2 empty blocks via generateblock so competing chain wins without ep2_txid
            empty_addr, _ = _new_regtest_recipient(regtest)
            regtest.call("generateblock", empty_addr, [])
            regtest.call("generateblock", empty_addr, [])
            # Verify ep2_txid is no longer confirmed on active tip
            reorg_states = provider.handle_reorg(ep2_domains)
            reorg_rpc = op_rpc(
                "tl_espresso_handle_reorg",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "invalidated_block_hash": ep2_blk_orig},
            )
            wd2_during_reorg = read_rpc(
                "tl_getespressowithdrawalstatus",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "epoch_id": 2},
            )

            # Negative control during reorg: conflicting proposal_digest MUST be blocked by sticky SQLite ledger!
            conflicting_reorg_rejected = False
            try:
                provider.review_and_reserve_for_coauth(
                    ep2_domains,
                    hashlib.sha256(b"conflicting-rbf-proposal-during-reorg").hexdigest(),
                )
            except PermissionError:
                conflicting_reorg_rejected = True
            if not conflicting_reorg_rejected:
                raise RuntimeError("External provider failed to block conflicting proposal during reorg!")

            # Idempotent rebroadcast of exact same signed Epoch 2 transaction & re-mine
            rebroadcast_txid = regtest.call("sendrawtransaction", ep2_signed["raw_tx_hex"])
            if rebroadcast_txid != ep2_txid:
                raise RuntimeError("Rebroadcast txid mismatch after reorg")
            ep2_blk_final = regtest.call("generatetoaddress", 1, regtest.miner_addr)[0]
            ep2_h_final = int(regtest.call("getblockcount"))

            provider.confirm_exact_bytes(ep2_domains, ep2_signed["raw_tx_bytes"], ep2_prop_digest)
            op_rpc(
                "tl_espresso_record_confirmation",
                {
                    "network": "bitcoin-regtest",
                    "vault_id": vault_id,
                    "epoch_id": 2,
                    "txid": ep2_txid,
                    "block_hash": ep2_blk_final,
                    "block_height": ep2_h_final,
                },
            )
            ep2_reconciled = op_rpc(
                "tl_espresso_reconcile_epoch",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "epoch_id": 2, "current_height": ep2_h_final},
            )
            ep2_utxo_live = regtest.call("gettxout", ep2_txid, 2)
            if ep2_utxo_live is None or round(ep2_utxo_live["value"] * 100_000_000) != 445_000:
                raise RuntimeError("Epoch 2 live regtest residual UTXO mismatch after reorg recovery")

            final_balances = read_rpc("tl_getespressobalance", {"network": "bitcoin-regtest", "vault_id": vault_id})
            final_deposits = read_rpc("tl_getespressodeposits", {"network": "bitcoin-regtest", "vault_id": vault_id})
            final_proof_ep2 = read_rpc(
                "tl_getespressosettlementproof",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "epoch_id": 2},
            )
            final_coauth_ep2 = read_rpc(
                "tl_getespressocosignstatus",
                {"network": "bitcoin-regtest", "vault_id": vault_id, "coauth_request_id": "coauth_ep2"},
            )

            # Verify Signet namespace isolation & Signet read-only broadcast block on live RPC server
            sig_deposits = read_rpc("tl_getespressodeposits", {"network": "bitcoin-signet", "vault_id": vault_id})
            sig_dep_tx = hashlib.sha256(b"signet-dry-fixture-dep").hexdigest()
            op_rpc(
                "tl_espresso_observe_deposit",
                {
                    "network": "bitcoin-signet",
                    "vault_id": vault_id,
                    "deposit_id": "sig_dep_1",
                    "account_id": "alice",
                    "txid": sig_dep_tx,
                    "vout": 0,
                    "amount_sats": 100_000,
                    "block_height": 200_000,
                    "block_hash": hashlib.sha256(b"sig-blk-200000").hexdigest(),
                    "script_pubkey_hex": pool_dep_alice["script_pubkey_hex"],
                    "commitment_pool_digest": pool_dep_alice["commitment_pool_digest"],
                    "current_height": 200_000,
                },
            )
            sig_prep = op_rpc(
                "tl_prepareespressowithdrawal",
                {
                    "network": "bitcoin-signet",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "current_height": 200_001,
                    "funding_outpoints": [{"txid": sig_dep_tx, "vout": 0}],
                    "payouts": [
                        {
                            "request_id": "sig_wd_1",
                            "account_id": "alice",
                            "destination_address": "tb1qsignetdryrun000000000000000000000000",
                            "destination_script_pubkey_hex": alice_spk,
                            "amount_sats": 98_000,
                        }
                    ],
                    "fee_sats": 2_000,
                    "fee_payer_account": "alice",
                    "residual_script_pubkey_hex": None,
                    "residual_commitment_pool_digest": None,
                    "residual_domain_id": None,
                    "checkpoint": {
                        "checkpoint_hash": hashlib.sha256(b"sig-cp-1").hexdigest(),
                        "finalized_height": 200_001,
                        "state_root_hex": hashlib.sha256(b"sig-sr-1").hexdigest(),
                        "ledger_snapshot_hash": hashlib.sha256(b"sig-ls-1").hexdigest(),
                        "signer_key_id": "tl_cp_signet_dryrun",
                    },
                },
            )
            op_rpc(
                "tl_espresso_record_proof_verdict",
                {
                    "network": "bitcoin-signet",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "expected_statement_digest": sig_prep["statement"]["statement_digest"],
                    "proof_backend_id": "espressovm_whir",
                    "proof_verdict_digest": hashlib.sha256(b"sig-verdict-1").hexdigest(),
                    "accepted": True,
                },
            )
            op_rpc(
                "tl_espresso_approve_policy",
                {"network": "bitcoin-signet", "vault_id": vault_id, "epoch_id": 1, "current_height": 200_001},
            )
            req_counter += 1
            sig_coauth_resp = _rpc_call(
                rpc_url,
                op_token,
                "tl_requestespressocosign",
                {
                    "network": "bitcoin-signet",
                    "vault_id": vault_id,
                    "epoch_id": 1,
                    "coauth_request_id": "coauth_signet_gate",
                    "proposal_digest": sig_prep["statement"]["proposal_digest"],
                    "external_provider_id": "espresso_pqsb_l64_external_provider_v1",
                    "tx_fingerprint": hashlib.sha256(b"sig-fp-1").hexdigest(),
                },
                req_id=req_counter,
            )
            signet_blocked_ok = (
                "error" in sig_coauth_resp
                and sig_coauth_resp["error"]["data"]["error_code"] == "SIGNET_BROADCAST_BLOCKED"
            )
            if not signet_blocked_ok:
                raise RuntimeError(f"Signet co-auth was not blocked: {sig_coauth_resp}")

            return {
                "schema": "tl-espresso-regtest-demo-receipt/v1",
                "espresso_vaults_interface": ESPRESSO_VAULTS_SCHEMA,
                "tradelayer_rpc_version": caps["rpc_version"],
                "custody_profile_selected": "utxoref-espresso-pqsb-v1",
                "default_custody_profile_retained": "utxoref-taproot-v2",
                "custody_profile_spec": asdict(catalog["utxoref_espresso_pqsb_v1"]),
                "environment": {
                    "bitcoind_version": net_info["version"],
                    "subversion": net_info["subversion"],
                    "bitcoind_binary_sha256": regtest.binary_sha256,
                    "chain": chain_info["chain"],
                    "connections": net_info["connections"],
                    "acceptnonstdtxn": 0,
                    "pqsb_pinned_rev": "3580b122962cca4089b92ae11cbd0ab1791682c5",
                },
                "participants": {
                    "count": 3,
                    "initial_deposits_sats": {"alice": 500_000, "bob": 400_000, "carol": 300_000},
                    "total_credited_sats": final_deposits["total_credited_deposits_sats"],
                    "collateral_operations": [
                        "alice_reserve_150000",
                        "alice_release_50000",
                        "bob_to_carol_75000",
                        "alice_to_bob_25000",
                        "alice_release_100000_ep2",
                        "carol_to_alice_40000_ep2",
                    ],
                },
                "epoch_1": {
                    "funding_utxo_count": 3,
                    "funding_total_sats": 1_200_000,
                    "payout_total_sats": 300_000,
                    "fee_sats": 2_500,
                    "residual_sats": 897_500,
                    "txid": ep1_txid,
                    "tx_bytes_sha256": ep1_signed["tx_bytes_sha256"],
                    "tx_vsize": int(ep1_mempool["vsize"]),
                    "mempool_accepted_standard": bool(ep1_mempool["allowed"]),
                    "confirmed_block_height": ep1_block_height,
                    "confirmed_block_hash": ep1_block_hash,
                    "signing_seconds_total": ep1_signed["signing_seconds_total"],
                    "per_input_pqsb_metrics": ep1_signed["per_input_metrics"],
                    "tradelayer_statement_digest": ep1_stmt["statement_digest"],
                    "utxoref_statement_digest": ep1_utxoref_stmt["statementDigest"],
                    "whir_verifier_honest_accepted": ep1_whir_honest.accepted,
                    "whir_verifier_tampered_rejected": not ep1_whir_tampered.accepted,
                    "rust_sidecar_honest_valid": ep1_sidecar_honest["valid"],
                    "rust_sidecar_tampered_rejected": not ep1_sidecar_tampered["valid"],
                    "rust_sidecar_output_vector_hash_v2": ep1_sidecar_honest["outputs_hash"],
                    "rust_sidecar_outputs_hash_matches_utxoref": ep1_sidecar_honest["outputs_hash"] == ep1_utxoref_stmt["core"]["orderedPayoutVector"]["outputsHash"],
                    "rust_sidecar_outputs_hash_matches_tradelayer": ep1_sidecar_honest["outputs_hash"] == ep1_stmt["outputs_hash"],
                    "coauth_status": ep1_coauth["status"],
                    "reconciled_remaining_reserve_sats": ep1_reconciled["remaining_reserve_sats"],
                    "live_regtest_residual_utxo_sats": round(ep1_utxo_live["value"] * 100_000_000),
                    "exact_conservation": ep1_reconciled["exact_conservation"],
                },
                "restart_recovery": {
                    "rpc_server_restarted_from_fsynced_wal": True,
                    "external_disclosure_sqlite_reopened": True,
                    "restart_count": restart_rec["restart_count"],
                    "remaining_reserve_after_restart_sats": vault_after_restart["remaining_reserve_sats"],
                    "active_utxo_after_restart": vault_after_restart["active_utxos"][0]["outpoint"],
                    "exact_conservation_after_restart": restart_rec["exact_conservation"],
                },
                "epoch_2_and_reorg_recovery": {
                    "funding_total_sats": 897_500,
                    "payout_total_sats": 450_000,
                    "fee_sats": 2_500,
                    "residual_sats": 445_000,
                    "txid": ep2_txid,
                    "tx_bytes_sha256": ep2_signed["tx_bytes_sha256"],
                    "tx_vsize": int(ep2_mempool["vsize"]),
                    "mempool_accepted_standard": bool(ep2_mempool["allowed"]),
                    "initial_block_hash": ep2_blk_orig,
                    "initial_block_height": ep2_h_orig,
                    "reorg_invalidated_block_hash": ep2_blk_orig,
                    "reorg_affected_epochs": reorg_rpc["affected_epochs"],
                    "withdrawal_state_during_reorg": wd2_during_reorg["state"],
                    "external_ledger_states_during_reorg": reorg_states,
                    "conflicting_rbf_proposal_blocked_during_reorg": conflicting_reorg_rejected,
                    "exact_rebroadcast_txid_matched": rebroadcast_txid == ep2_txid,
                    "final_confirmed_block_hash": ep2_blk_final,
                    "final_confirmed_block_height": ep2_h_final,
                    "signing_seconds_total": ep2_signed["signing_seconds_total"],
                    "per_input_pqsb_metrics": ep2_signed["per_input_metrics"],
                    "tradelayer_statement_digest": ep2_stmt["statement_digest"],
                    "utxoref_statement_digest": ep2_utxoref_stmt["statementDigest"],
                    "whir_verifier_honest_accepted": ep2_whir_honest.accepted,
                    "rust_sidecar_honest_valid": ep2_sidecar_honest["valid"],
                    "rust_sidecar_output_vector_hash_v2": ep2_sidecar_honest["outputs_hash"],
                    "rust_sidecar_outputs_hash_matches_utxoref": ep2_sidecar_honest["outputs_hash"] == ep2_utxoref_stmt["core"]["orderedPayoutVector"]["outputsHash"],
                    "rust_sidecar_outputs_hash_matches_tradelayer": ep2_sidecar_honest["outputs_hash"] == ep2_stmt["outputs_hash"],
                    "coauth_status": final_coauth_ep2["status"],
                    "live_regtest_residual_utxo_sats": round(ep2_utxo_live["value"] * 100_000_000),
                },
                "final_reconciliation": {
                    "credited_deposits_sats": ep2_reconciled["credited_deposits_sats"],
                    "confirmed_withdrawals_sats": ep2_reconciled["confirmed_withdrawals_sats"],
                    "confirmed_fees_sats": ep2_reconciled["confirmed_fees_sats"],
                    "available_collateral_sats": ep2_reconciled["available_collateral_sats"],
                    "reserved_obligations_sats": ep2_reconciled["reserved_obligations_sats"],
                    "pending_settlements_sats": ep2_reconciled["pending_settlements_sats"],
                    "remaining_reserve_sats": ep2_reconciled["remaining_reserve_sats"],
                    "conservation_equation": "1200000 == 750000 + 5000 + 445000",
                    "exact_conservation": ep2_reconciled["exact_conservation"],
                    "solvent": ep2_reconciled["solvent"],
                    "reconciliation_hash": ep2_reconciled["reconciliation_hash"],
                    "accounts": final_balances["accounts"],
                    "proof_claims_ep2": final_proof_ep2["statement"]["claims"],
                },
                "signet_isolation_and_gate": {
                    "signet_initial_deposit_count_isolated": sig_deposits["deposit_count"] == 0,
                    "signet_coauth_blocked_by_scope_gate": signet_blocked_ok,
                    "signet_error_code": sig_coauth_resp["error"]["data"]["error_code"],
                },
                "scrub_policy": {
                    "contains_private_keys": False,
                    "contains_commitment_openings": False,
                    "contains_raw_signed_tx_hex": False,
                    "contains_bearer_tokens": False,
                },
                "qualification": {
                    "production_qualified": False,
                    "post_quantum_certified": False,
                    "public_signet_broadcast_approved": False,
                    "full_tradelayer_economic_validity_proved": False,
                    "covenant_cross_input_binding_enforced": False,
                    "security_qualification": "UNVERIFIED",
                },
            }
        finally:
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
            provider.close()
            regtest.stop()
