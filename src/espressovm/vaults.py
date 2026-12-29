"""Reusable versioned Espresso Vaults adapter (`espresso-vaults/v1`).

Provides a durable, restart- and reorg-safe vault interface consumable by
SatsHedgeZero and downstream Bitcoin applications:
1. Vault registration and policy identification (network, custody profile,
   funding outpoint, policy version, policy digest).
2. Deposit observation and confirmation.
3. Available and reserved collateral accounting (exact integer satoshi conservation).
4. Settlement epoch identification and synthetic/attested oracle settlement.
5. Withdrawal requests, preparation, and sticky one-time PQSB reservation.
6. Proof verification status (consuming independent `ProofBackendVerdict`,
   strictly separated from custody authorization).
7. Authorization status (explicitly modeling blocked BitVM on-chain enforcement,
   one-time PQSB disclosure reservation, and wallet-controlled comparator scope).
8. Confirmed settlement reconciliation (every satoshi accounted for, including fees
   and fresh rollover vault collateral).
9. Process restart and chain reorganization recovery.

Signet execution boundary: Signet is configured strictly read-only
(`broadcast_allowed = False`) until EspressoVM's regtest-only scope is formally revised.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3

from .disclosure import DomainState, DurableSQLiteLedger
from .pqsb_interface import build_custody_profile_catalog
from .settlement_proof import (
    ProofBackendVerdict,
    SIGNET_GENESIS_HASH,
    ShzEspressoSettlementStatement,
    compute_payout_commitment_sha256,
    shz_inverse_payout_sats,
    shz_margin_for_leverage_bps,
)

VAULT_SCHEMA = "espresso-vaults/v1"
POLICY_VERSION = "espresso-vaults/v1"
SUPPORTED_NETWORKS = ("regtest", "signet")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_exact_int(val: object) -> bool:
    return type(val) is int


def _is_strict_hex(val: object, exact_bytes: int | None = None) -> bool:
    if not isinstance(val, str) or not val:
        return False
    if exact_bytes is not None:
        if len(val) != exact_bytes * 2:
            return False
    elif len(val) % 2 != 0:
        return False
    return all(ch in _HEX_CHARS for ch in val)


def _validate_rpc_port(rpc_port: int) -> None:
    if not _is_exact_int(rpc_port) or not (1 <= rpc_port <= 65535):
        raise VaultError(f"invalid rpc_port {rpc_port!r}; expected integer in 1..65535")


class VaultError(ValueError):
    """Domain or accounting violation in Espresso Vaults."""


class VaultStatus(str, Enum):
    REGISTERED = "REGISTERED"
    DEPOSIT_OBSERVED = "DEPOSIT_OBSERVED"
    COLLATERAL_RESERVED = "COLLATERAL_RESERVED"
    EPOCH_SETTLED = "EPOCH_SETTLED"
    WITHDRAWAL_PREPARED = "WITHDRAWAL_PREPARED"
    SETTLEMENT_CONFIRMED = "SETTLEMENT_CONFIRMED"
    REORG_RECOVERING = "REORG_RECOVERING"
    QUARANTINED = "QUARANTINED"


class AuthorizationStatus(str, Enum):
    UNREQUESTED = "UNREQUESTED"
    BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED = "BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED"
    BLOCKED_SIGNET_READ_ONLY_SCOPE = "BLOCKED_SIGNET_READ_ONLY_SCOPE"
    PQSB_ONE_TIME_RESERVED_OFFCHAIN_PROOF_UNENFORCED = "PQSB_ONE_TIME_RESERVED_OFFCHAIN_PROOF_UNENFORCED"
    WALLET_COMPARATOR_ONLY_NOT_PROOF_ENFORCED = "WALLET_COMPARATOR_ONLY_NOT_PROOF_ENFORCED"
    BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING = "BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING"
    QUARANTINED_CONFLICT = "QUARANTINED_CONFLICT"


@dataclass(frozen=True)
class SignetReadOnlyConfig:
    """Persistent read-only Bitcoin Signet configuration for observation only."""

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

    def to_dict(self) -> dict:
        return asdict(self)

    def render_conf(self) -> str:
        return "\n".join(self.bitcoin_conf_lines) + "\n"


def build_signet_readonly_config(rpc_port: int = 38332) -> SignetReadOnlyConfig:
    """Build deterministic stock Bitcoin Core 31.1 read-only Signet config."""
    _validate_rpc_port(rpc_port)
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
        # Default BIP-325 Signet 1-of-2 challenge script (OP_1 <pk1> <pk2> OP_2 OP_CHECKMULTISIG)
        default_signet_challenge_hex=(
            "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430"
            "210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"
        ),
        bitcoin_conf_lines=(
            "# Espresso Vaults — Bitcoin Core 31.1 Signet Read-Only Observer Config",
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


def build_signet_isolated_staging_config(rpc_port: int = 38333) -> dict:
    """Scoped BIP-325 isolated Signet staging config per `docs/SIGNET_SCOPE_POLICY.md`.

    Authorizes isolated custom Signet (`-signet -signetchallenge=51 -connect=0 -networkactive=0
    -acceptnonstdtxn=0`) with owned synthetic funds and read-only observation of public default
    Signet headers (`pq-signet01`). Public broadcast remains disabled (`public_broadcast_allowed=False`).
    """
    _validate_rpc_port(rpc_port)
    return {
        "schema": "espresso-vaults-signet-isolated-staging-config/v1",
        "network": "signet",
        "signet_mode": "isolated_bip325_custom_signet",
        "genesis_hash": SIGNET_GENESIS_HASH,
        "core_version_required": "Bitcoin Core v31.1.0 (310100)",
        "signetchallenge_hex": "51",
        "bip325_coinbase_magic": "ecc7daa2",
        "acceptnonstdtxn": 0,
        "isolated_execution_authorized": True,
        "public_observation_authorized": True,
        "public_broadcast_allowed": False,
        "policy_document": "docs/SIGNET_SCOPE_POLICY.md",
        "rpc_port": rpc_port,
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
    }


@dataclass
class VaultSnapshot:
    """Serializable, deterministic snapshot of one Espresso Vault."""

    schema: str
    vault_id: str
    network: str
    custody_profile: str
    policy_version: str
    policy_digest: str
    funding_txid: str
    funding_vout: int
    funding_script_pubkey_hex: str
    funded_amount_sats: int
    deposit_confirmations: int
    deposit_block_hash: str | None
    status: str
    available_collateral_sats: int
    reserved_collateral_sats: int
    settled_withdrawal_sats: int
    remaining_rollover_collateral_sats: int
    epoch_split_fee_sats: int
    withdrawal_fee_sats: int
    protocol_fee_sats: int
    rollover_outpoint: str | None
    rollover_script_pubkey_hex: str | None
    epoch_id: str | None
    position: dict | None
    payout_commitment_sha256: str | None
    withdrawal_request: dict | None
    proof_backend: str | None
    proof_verification_status: str
    proof_accepted: bool
    proof_verdict: dict | None
    authorization_status: str
    custody_authorized: bool
    bitvm_onchain_enforcement_complete: bool
    disclosure_state: str
    sticky_reservation_fingerprint: str | None
    confirmed_txid: str | None
    confirmed_tx_bytes_sha256: str | None
    confirmed_block_hash: str | None
    recovery_status: str
    reorg_count: int
    restart_count: int
    security_qualification: str
    release_qualified: bool

    def to_dict(self) -> dict:
        return asdict(self)

    def check_satoshi_conservation(self) -> None:
        """Verify exact satoshi accounting across all vault states."""
        for field_name, val in (
            ("available_collateral_sats", self.available_collateral_sats),
            ("reserved_collateral_sats", self.reserved_collateral_sats),
            ("settled_withdrawal_sats", self.settled_withdrawal_sats),
            ("remaining_rollover_collateral_sats", self.remaining_rollover_collateral_sats),
            ("epoch_split_fee_sats", self.epoch_split_fee_sats),
            ("withdrawal_fee_sats", self.withdrawal_fee_sats),
        ):
            if not _is_exact_int(val) or val < 0:
                raise VaultError(f"negative or non-integer satoshi field {field_name}={val!r}")
        if self.status in (VaultStatus.REGISTERED.value,):
            return
        if self.status in (
            VaultStatus.DEPOSIT_OBSERVED.value,
            VaultStatus.COLLATERAL_RESERVED.value,
            VaultStatus.EPOCH_SETTLED.value,
        ):
            total = self.available_collateral_sats + self.reserved_collateral_sats
            if total != self.funded_amount_sats:
                raise VaultError(
                    f"pre-withdrawal conservation violation: {self.available_collateral_sats} + "
                    f"{self.reserved_collateral_sats} != {self.funded_amount_sats}"
                )
        else:
            total = (
                self.settled_withdrawal_sats
                + self.remaining_rollover_collateral_sats
                + self.epoch_split_fee_sats
                + self.withdrawal_fee_sats
            )
            if total != self.funded_amount_sats:
                raise VaultError(
                    f"settlement conservation violation: withdrawal({self.settled_withdrawal_sats}) + "
                    f"remaining({self.remaining_rollover_collateral_sats}) + "
                    f"split_fee({self.epoch_split_fee_sats}) + "
                    f"withdrawal_fee({self.withdrawal_fee_sats}) = {total} != funded({self.funded_amount_sats})"
                )
        if self.protocol_fee_sats != 0:
            raise VaultError("SHZ zero-fee protocol invariant violated")


class EspressoVaultAdapter:
    """Durable SQLite-backed Espresso Vaults v1 adapter with sticky one-time PQSB ledger."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._catalog = build_custody_profile_catalog()
        if self.db_path == ":memory:":
            self._disclosure_db_path: str | Path = ":memory:"
        else:
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._disclosure_db_path = p.with_suffix(".disclosure.sqlite")
        self.disclosure = DurableSQLiteLedger(self._disclosure_db_path)
        self._conn = sqlite3.connect(self.db_path)
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vaults (
                vault_id TEXT PRIMARY KEY,
                snapshot_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vault_audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                vault_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self.disclosure.close()
        self._conn.close()

    def _save(self, snap: VaultSnapshot, event_type: str, detail: dict) -> VaultSnapshot:
        snap.check_satoshi_conservation()
        raw = json.dumps(snap.to_dict(), sort_keys=True, separators=(",", ":"))
        self._conn.execute(
            "INSERT OR REPLACE INTO vaults (vault_id, snapshot_json) VALUES (?, ?)",
            (snap.vault_id, raw),
        )
        self._conn.execute(
            "INSERT INTO vault_audit_log (vault_id, event_type, detail_json) VALUES (?, ?, ?)",
            (snap.vault_id, event_type, json.dumps(detail, sort_keys=True, separators=(",", ":"))),
        )
        self._conn.commit()
        return snap

    def get_vault(self, vault_id: str) -> VaultSnapshot:
        row = self._conn.execute(
            "SELECT snapshot_json FROM vaults WHERE vault_id = ?",
            (vault_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown vault_id: {vault_id}")
        return VaultSnapshot(**json.loads(row[0]))

    def audit_log(self, vault_id: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT seq, event_type, detail_json FROM vault_audit_log WHERE vault_id = ? ORDER BY seq ASC",
            (vault_id,),
        ).fetchall()
        return [{"seq": r[0], "event_type": r[1], "detail": json.loads(r[2])} for r in rows]

    # 1. Vault registration and policy identification
    def register_vault(
        self,
        *,
        vault_id: str,
        network: str,
        custody_profile: str,
        funding_txid: str,
        funding_vout: int,
        funding_script_pubkey_hex: str,
        funded_amount_sats: int,
        policy_digest: str,
        policy_version: str = POLICY_VERSION,
    ) -> VaultSnapshot:
        if network not in SUPPORTED_NETWORKS:
            raise VaultError(f"unsupported network {network!r}; expected {SUPPORTED_NETWORKS}")
        if custody_profile not in self._catalog:
            raise VaultError(f"unknown custody_profile {custody_profile!r}")
        if (
            not _is_exact_int(funded_amount_sats)
            or funded_amount_sats <= 0
            or not _is_exact_int(funding_vout)
            or funding_vout < 0
        ):
            raise VaultError("invalid funding amount or vout")
        if not _is_strict_hex(funding_txid, 32):
            raise VaultError("funding_txid must be 64-char hex")
        if not _is_strict_hex(policy_digest, 32):
            raise VaultError("policy_digest must be 64-char hex")
        if not _is_strict_hex(funding_script_pubkey_hex):
            raise VaultError("funding_script_pubkey_hex must be non-empty hex")
        if policy_version != POLICY_VERSION:
            raise VaultError(f"unsupported policy_version {policy_version!r}")

        existing = self._conn.execute("SELECT 1 FROM vaults WHERE vault_id = ?", (vault_id,)).fetchone()
        if existing is not None:
            raise VaultError(f"vault already registered: {vault_id}")

        script_sha256 = hashlib.sha256(bytes.fromhex(funding_script_pubkey_hex)).hexdigest()
        self.disclosure.register_domain(vault_id, script_sha256, policy_digest)

        auth_status = (
            AuthorizationStatus.BLOCKED_SIGNET_READ_ONLY_SCOPE.value
            if network == "signet"
            else AuthorizationStatus.UNREQUESTED.value
        )
        snap = VaultSnapshot(
            schema=VAULT_SCHEMA,
            vault_id=vault_id,
            network=network,
            custody_profile=custody_profile,
            policy_version=policy_version,
            policy_digest=policy_digest,
            funding_txid=funding_txid,
            funding_vout=funding_vout,
            funding_script_pubkey_hex=funding_script_pubkey_hex,
            funded_amount_sats=funded_amount_sats,
            deposit_confirmations=0,
            deposit_block_hash=None,
            status=VaultStatus.REGISTERED.value,
            available_collateral_sats=0,
            reserved_collateral_sats=0,
            settled_withdrawal_sats=0,
            remaining_rollover_collateral_sats=0,
            epoch_split_fee_sats=0,
            withdrawal_fee_sats=0,
            protocol_fee_sats=0,
            rollover_outpoint=None,
            rollover_script_pubkey_hex=None,
            epoch_id=None,
            position=None,
            payout_commitment_sha256=None,
            withdrawal_request=None,
            proof_backend=None,
            proof_verification_status="PENDING",
            proof_accepted=False,
            proof_verdict=None,
            authorization_status=auth_status,
            custody_authorized=False,
            bitvm_onchain_enforcement_complete=False,
            disclosure_state=DomainState.UNRESERVED.value,
            sticky_reservation_fingerprint=None,
            confirmed_txid=None,
            confirmed_tx_bytes_sha256=None,
            confirmed_block_hash=None,
            recovery_status="HEALTHY",
            reorg_count=0,
            restart_count=0,
            security_qualification="UNVERIFIED",
            release_qualified=False,
        )
        return self._save(
            snap,
            "register_vault",
            {
                "network": network,
                "custody_profile": custody_profile,
                "funding_outpoint": f"{funding_txid}:{funding_vout}",
                "policy_digest": policy_digest,
            },
        )

    # 2. Deposit observation and confirmation
    def observe_deposit(
        self,
        vault_id: str,
        *,
        observed_txid: str,
        observed_vout: int,
        observed_amount_sats: int,
        observed_script_pubkey_hex: str,
        confirmations: int,
        block_hash: str,
    ) -> VaultSnapshot:
        snap = self.get_vault(vault_id)
        if (observed_txid, observed_vout) != (snap.funding_txid, snap.funding_vout):
            raise VaultError("observed outpoint does not match registered vault funding outpoint")
        if observed_amount_sats != snap.funded_amount_sats:
            raise VaultError("observed deposit amount does not match registered funded_amount_sats")
        if observed_script_pubkey_hex != snap.funding_script_pubkey_hex:
            raise VaultError("observed scriptPubKey does not match registered vault scriptPubKey")
        if confirmations < 1:
            raise VaultError("deposit observation requires >= 1 confirmation")

        snap.deposit_confirmations = confirmations
        snap.deposit_block_hash = block_hash
        if snap.status == VaultStatus.REGISTERED.value:
            snap.status = VaultStatus.DEPOSIT_OBSERVED.value
            snap.available_collateral_sats = observed_amount_sats
            snap.reserved_collateral_sats = 0
        return self._save(
            snap,
            "observe_deposit",
            {"confirmations": confirmations, "block_hash": block_hash, "sats": observed_amount_sats},
        )

    # 3. Available and reserved collateral accounting
    def reserve_margin(
        self,
        vault_id: str,
        *,
        epoch_id: str,
        usd_notional: int,
        entry_price_usd: int,
        long_leverage_bps: int,
        short_leverage_bps: int,
    ) -> VaultSnapshot:
        snap = self.get_vault(vault_id)
        if snap.status != VaultStatus.DEPOSIT_OBSERVED.value:
            raise VaultError(f"cannot reserve margin in state {snap.status}")
        long_margin = shz_margin_for_leverage_bps(usd_notional, entry_price_usd, long_leverage_bps)
        short_margin = shz_margin_for_leverage_bps(usd_notional, entry_price_usd, short_leverage_bps)
        required = long_margin + short_margin
        if required > snap.available_collateral_sats:
            raise VaultError(
                f"insufficient available collateral: need {required} sats, have {snap.available_collateral_sats} sats"
            )
        snap.available_collateral_sats -= required
        snap.reserved_collateral_sats += required
        snap.epoch_id = epoch_id
        snap.status = VaultStatus.COLLATERAL_RESERVED.value
        snap.position = {
            "instrument": "BTC-INVERSE-PERP",
            "usd_notional": usd_notional,
            "entry_price_usd": entry_price_usd,
            "long_leverage_bps": long_leverage_bps,
            "short_leverage_bps": short_leverage_bps,
            "long_margin_sats": long_margin,
            "short_margin_sats": short_margin,
            "reserved_margin_sats": required,
            "protocol_fee_bps": 0,
            "oracle_price_usd": None,
            "long_payout_sats": None,
            "short_payout_sats": None,
        }
        return self._save(snap, "reserve_margin", snap.position)

    # 4. Settlement epoch processing & payout commitment
    def settle_epoch_with_oracle(
        self,
        vault_id: str,
        *,
        epoch_id: str,
        oracle_price_usd: int,
        beneficiary_spk_hex: str,
        epoch_split_fee_sats: int,
        withdrawal_fee_sats: int,
        policy_digest_override: str | None = None,
    ) -> VaultSnapshot:
        snap = self.get_vault(vault_id)
        if snap.status != VaultStatus.COLLATERAL_RESERVED.value or snap.position is None:
            raise VaultError(f"cannot settle epoch in state {snap.status}")
        if snap.epoch_id != epoch_id:
            raise VaultError(f"epoch_id mismatch: active={snap.epoch_id}, supplied={epoch_id}")
        if not _is_exact_int(oracle_price_usd) or oracle_price_usd <= 0:
            raise VaultError("oracle_price_usd must be a positive integer")
        if (
            not _is_exact_int(epoch_split_fee_sats)
            or epoch_split_fee_sats < 0
            or not _is_exact_int(withdrawal_fee_sats)
            or withdrawal_fee_sats < 0
        ):
            raise VaultError("network fees must be non-negative integers")
        if not _is_strict_hex(beneficiary_spk_hex):
            raise VaultError("beneficiary_spk_hex must be non-empty hex")
        if policy_digest_override is not None and not _is_strict_hex(policy_digest_override, 32):
            raise VaultError("policy_digest_override must be 64-char hex")

        pos = dict(snap.position)
        long_sats, short_sats, fee_sats = shz_inverse_payout_sats(
            usd_notional=pos["usd_notional"],
            entry_price_usd=pos["entry_price_usd"],
            long_margin_sats=pos["long_margin_sats"],
            short_margin_sats=pos["short_margin_sats"],
            settlement_price_usd=oracle_price_usd,
        )
        assert fee_sats == 0 and long_sats + short_sats == pos["reserved_margin_sats"]
        pos["oracle_price_usd"] = oracle_price_usd
        pos["long_payout_sats"] = long_sats
        pos["short_payout_sats"] = short_sats
        pos["long_pnl_sats"] = long_sats - pos["long_margin_sats"]
        pos["short_pnl_sats"] = short_sats - pos["short_margin_sats"]
        snap.position = pos

        remaining = snap.funded_amount_sats - long_sats - epoch_split_fee_sats - withdrawal_fee_sats
        if remaining < 0:
            raise VaultError("oracle settlement withdrawal + network fees exceed funded collateral")

        eff_policy_digest = policy_digest_override or snap.policy_digest
        snap.policy_digest = eff_policy_digest
        snap.payout_commitment_sha256 = compute_payout_commitment_sha256(
            vault_id=vault_id,
            network=snap.network,
            epoch_id=epoch_id,
            policy_digest=eff_policy_digest,
            usd_notional=pos["usd_notional"],
            entry_price_usd=pos["entry_price_usd"],
            settlement_price_usd=oracle_price_usd,
            long_payout_sats=long_sats,
            short_payout_sats=short_sats,
            withdrawal_sats=long_sats,
            remaining_collateral_sats=remaining,
            epoch_split_fee_sats=epoch_split_fee_sats,
            withdrawal_fee_sats=withdrawal_fee_sats,
            beneficiary_spk_hex=beneficiary_spk_hex,
        )
        snap.status = VaultStatus.EPOCH_SETTLED.value
        return self._save(
            snap,
            "settle_epoch_with_oracle",
            {
                "epoch_id": epoch_id,
                "oracle_price_usd": oracle_price_usd,
                "long_payout_sats": long_sats,
                "short_payout_sats": short_sats,
                "payout_commitment_sha256": snap.payout_commitment_sha256,
            },
        )

    # 5 & 6. Consume actual proof verifier verdict (NEVER hardcoded!)
    def apply_proof_verdict(
        self,
        vault_id: str,
        statement: ShzEspressoSettlementStatement,
        verdict: ProofBackendVerdict,
    ) -> VaultSnapshot:
        snap = self.get_vault(vault_id)
        if snap.status != VaultStatus.EPOCH_SETTLED.value or snap.position is None or snap.payout_commitment_sha256 is None:
            raise VaultError("cannot apply proof verdict before epoch settlement or after withdrawal preparation")

        # Independently check exact binding between vault state, typed statement, and proof verdict
        if statement.vault_id != vault_id or statement.epoch_id != snap.epoch_id:
            raise VaultError("statement vault_id or epoch_id mismatch")
        if statement.network != snap.network or verdict.network != snap.network:
            raise VaultError("statement or verdict network mismatch")
        if not hmac.compare_digest(statement.policy_digest, snap.policy_digest):
            raise VaultError("statement policy_digest mismatch")
        if not hmac.compare_digest(statement.payout_commitment_sha256, snap.payout_commitment_sha256):
            raise VaultError("statement payout_commitment_sha256 mismatch")
        if statement.long_payout_sats != snap.position["long_payout_sats"]:
            raise VaultError("statement payout does not match independently computed SHZ payoff")
        if verdict.statement_id != statement.statement_id:
            raise VaultError("verdict statement_id mismatch")
        if not hmac.compare_digest(verdict.public_192b_sha256, statement.public_192b_sha256):
            raise VaultError("verdict public_192b_sha256 mismatch")
        if not hmac.compare_digest(verdict.verifier_input_sha256, statement.verifier_input_sha256):
            raise VaultError("verdict verifier_input_sha256 mismatch")
        if not hmac.compare_digest(verdict.policy_digest, statement.policy_digest):
            raise VaultError("verdict policy_digest mismatch")
        if not hmac.compare_digest(verdict.terminal_metadata_root, statement.terminal_metadata_root):
            raise VaultError("verdict terminal_metadata_root mismatch")
        if verdict.payout_amount_sats != statement.withdrawal_sats:
            raise VaultError("verdict payout_amount_sats mismatch")
        if verdict.custody_authorized is not False or verdict.release_qualified is not False:
            raise VaultError("proof verdict overclaimed custody_authorized or release_qualified")

        snap.proof_backend = verdict.backend_id
        snap.proof_verification_status = verdict.verification_status
        snap.proof_accepted = bool(verdict.proof_accepted)
        snap.proof_verdict = verdict.to_dict()

        # Off-chain proof acceptance NEVER grants Bitcoin custody authorization by itself!
        snap.custody_authorized = False
        snap.bitvm_onchain_enforcement_complete = False
        return self._save(
            snap,
            "apply_proof_verdict",
            {
                "backend_id": verdict.backend_id,
                "verification_status": verdict.verification_status,
                "proof_accepted": snap.proof_accepted,
                "custody_authorized": snap.custody_authorized,
            },
        )

    # 7. Withdrawal preparation, sticky PQSB reservation & explicit authorization evaluation
    def prepare_withdrawal(
        self,
        vault_id: str,
        *,
        beneficiary_spk_hex: str,
        withdrawal_sats: int,
        epoch_split_fee_sats: int,
        withdrawal_fee_sats: int,
        csv_delay_blocks: int,
        dispute_window_blocks: int,
        tx_fingerprint: str,
        rollover_outpoint: str | None,
        rollover_script_pubkey_hex: str | None,
        mode: str = "bitvm_proof_conditioned",  # "bitvm_proof_conditioned" | "pqsb_one_time_spend" | "wallet_comparator"
    ) -> VaultSnapshot:
        snap = self.get_vault(vault_id)
        if snap.network == "signet":
            snap.authorization_status = AuthorizationStatus.BLOCKED_SIGNET_READ_ONLY_SCOPE.value
            snap.custody_authorized = False
            self._save(snap, "withdrawal_blocked_signet_scope", {"network": "signet"})
            raise PermissionError(
                "Signet withdrawal signing/broadcast is blocked until EspressoVM regtest-only scope is revised"
            )

        if snap.status != VaultStatus.EPOCH_SETTLED.value:
            raise VaultError(f"cannot prepare withdrawal in state {snap.status}")
        if not snap.proof_accepted:
            raise VaultError(
                f"withdrawal refused: proof not verified (status={snap.proof_verification_status})"
            )
        if mode not in ("bitvm_proof_conditioned", "pqsb_one_time_spend", "wallet_comparator"):
            raise VaultError(f"unknown withdrawal authorization mode: {mode}")
        if (
            not _is_exact_int(withdrawal_sats)
            or withdrawal_sats <= 0
            or not _is_exact_int(epoch_split_fee_sats)
            or epoch_split_fee_sats < 0
            or not _is_exact_int(withdrawal_fee_sats)
            or withdrawal_fee_sats < 0
            or not _is_exact_int(csv_delay_blocks)
            or not _is_exact_int(dispute_window_blocks)
            or dispute_window_blocks <= 0
        ):
            raise VaultError("invalid withdrawal amounts, fees, or CSV parameters")
        if not _is_strict_hex(beneficiary_spk_hex):
            raise VaultError("beneficiary_spk_hex must be non-empty hex")
        if not _is_strict_hex(tx_fingerprint, 32):
            raise VaultError("tx_fingerprint must be 64-char hex")
        if snap.position is None or snap.payout_commitment_sha256 is None or snap.epoch_id is None:
            raise VaultError("vault missing settled epoch position or payout commitment")
        if withdrawal_sats != snap.position["long_payout_sats"]:
            raise VaultError("withdrawal_sats does not match settled SHZ Long payout")
        if csv_delay_blocks < dispute_window_blocks:
            raise VaultError("csv_delay_blocks violates dispute_window_blocks")
        remaining = snap.funded_amount_sats - withdrawal_sats - epoch_split_fee_sats - withdrawal_fee_sats
        if remaining < 0:
            raise VaultError("withdrawal + network fees exceed funded vault amount")
        expected_payout_commitment = compute_payout_commitment_sha256(
            vault_id=vault_id,
            network=snap.network,
            epoch_id=snap.epoch_id,
            policy_digest=snap.policy_digest,
            usd_notional=snap.position["usd_notional"],
            entry_price_usd=snap.position["entry_price_usd"],
            settlement_price_usd=snap.position["oracle_price_usd"],
            long_payout_sats=snap.position["long_payout_sats"],
            short_payout_sats=snap.position["short_payout_sats"],
            withdrawal_sats=withdrawal_sats,
            remaining_collateral_sats=remaining,
            epoch_split_fee_sats=epoch_split_fee_sats,
            withdrawal_fee_sats=withdrawal_fee_sats,
            beneficiary_spk_hex=beneficiary_spk_hex,
        )
        if not hmac.compare_digest(expected_payout_commitment, snap.payout_commitment_sha256):
            raise VaultError(
                "withdrawal parameters (beneficiary, fees, or amount) do not match verified payout_commitment_sha256"
            )
        if remaining > 0:
            if not _is_strict_hex(rollover_script_pubkey_hex):
                raise VaultError(
                    "PQSB one-time safety violation: remaining change collateral requires a fresh non-empty rollover scriptPubKey"
                )
            if rollover_script_pubkey_hex.lower() == snap.funding_script_pubkey_hex.lower():
                raise VaultError(
                    "PQSB one-time safety violation: remaining change collateral MUST pay to a fresh vault domain"
                )

        # Sticky pre-disclosure reservation in durable SQLite ledger
        disc = self.disclosure.reserve(vault_id, tx_fingerprint)
        snap.disclosure_state = disc.state.value
        snap.sticky_reservation_fingerprint = disc.reserved_fingerprint

        snap.settled_withdrawal_sats = withdrawal_sats
        snap.remaining_rollover_collateral_sats = remaining
        snap.epoch_split_fee_sats = epoch_split_fee_sats
        snap.withdrawal_fee_sats = withdrawal_fee_sats
        snap.available_collateral_sats = remaining
        snap.reserved_collateral_sats = 0
        snap.rollover_outpoint = rollover_outpoint
        snap.rollover_script_pubkey_hex = rollover_script_pubkey_hex
        snap.status = VaultStatus.WITHDRAWAL_PREPARED.value

        if mode == "bitvm_proof_conditioned":
            snap.authorization_status = AuthorizationStatus.BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED.value
        elif mode == "pqsb_one_time_spend":
            snap.authorization_status = (
                AuthorizationStatus.PQSB_ONE_TIME_RESERVED_OFFCHAIN_PROOF_UNENFORCED.value
            )
        elif mode == "wallet_comparator":
            snap.authorization_status = AuthorizationStatus.WALLET_COMPARATOR_ONLY_NOT_PROOF_ENFORCED.value
        else:
            raise VaultError(f"unknown withdrawal authorization mode: {mode}")

        # Regardless of mode, off-chain proof does not establish BitVM-enforced custody authorization
        snap.custody_authorized = False
        snap.bitvm_onchain_enforcement_complete = False
        snap.withdrawal_request = {
            "beneficiary_spk_hex": beneficiary_spk_hex,
            "withdrawal_sats": withdrawal_sats,
            "epoch_split_fee_sats": epoch_split_fee_sats,
            "withdrawal_fee_sats": withdrawal_fee_sats,
            "total_network_fees_sats": epoch_split_fee_sats + withdrawal_fee_sats,
            "remaining_rollover_collateral_sats": remaining,
            "csv_delay_blocks": csv_delay_blocks,
            "dispute_window_blocks": dispute_window_blocks,
            "tx_fingerprint": tx_fingerprint,
            "mode": mode,
        }
        return self._save(snap, "prepare_withdrawal", snap.withdrawal_request)

    # 8. Confirmed settlement reconciliation
    def reconcile_confirmed_settlement(
        self,
        vault_id: str,
        *,
        confirmed_txid: str,
        raw_tx_bytes: bytes,
        tx_fingerprint: str,
        block_hash: str,
    ) -> VaultSnapshot:
        snap = self.get_vault(vault_id)
        if snap.status not in (VaultStatus.WITHDRAWAL_PREPARED.value, VaultStatus.REORG_RECOVERING.value):
            raise VaultError(f"cannot reconcile confirmation in state {snap.status}")
        try:
            disc = self.disclosure.confirm_exact_bytes(vault_id, raw_tx_bytes, tx_fingerprint)
        except PermissionError:
            disc_after = self.disclosure.get_record(vault_id)
            if disc_after.state == DomainState.QUARANTINED:
                snap.status = VaultStatus.QUARANTINED.value
                snap.disclosure_state = disc_after.state.value
                snap.authorization_status = AuthorizationStatus.QUARANTINED_CONFLICT.value
                snap.custody_authorized = False
                snap.recovery_status = "QUARANTINED_CONFLICTING_CONFIRMATION"
                self._save(
                    snap,
                    "reconcile_quarantined_conflict",
                    {"confirmed_txid": confirmed_txid, "block_hash": block_hash},
                )
            raise
        snap.disclosure_state = disc.state.value
        snap.confirmed_txid = confirmed_txid
        snap.confirmed_tx_bytes_sha256 = disc.confirmed_bytes_sha256
        snap.confirmed_block_hash = block_hash
        snap.status = VaultStatus.SETTLEMENT_CONFIRMED.value
        snap.recovery_status = (
            "REORG_RECONFIRMED_EXACT_BYTES" if snap.reorg_count > 0 else "CONFIRMED_RECONCILED"
        )
        return self._save(
            snap,
            "reconcile_confirmed_settlement",
            {
                "confirmed_txid": confirmed_txid,
                "confirmed_tx_bytes_sha256": snap.confirmed_tx_bytes_sha256,
                "block_hash": block_hash,
                "recovery_status": snap.recovery_status,
            },
        )

    # 9. Restart and reorg recovery
    def record_restart_recovery(self, vault_id: str) -> VaultSnapshot:
        """Re-read durable vault and disclosure state after restart and verify exact alignment."""
        snap = self.get_vault(vault_id)
        disc = self.disclosure.get_record(vault_id)
        if disc.reserved_fingerprint != snap.sticky_reservation_fingerprint:
            raise VaultError("restart recovery detected disclosure/vault sticky reservation divergence")
        snap.restart_count += 1
        snap.disclosure_state = disc.state.value
        if snap.recovery_status == "HEALTHY":
            snap.recovery_status = "RESTART_RECOVERED_STATE_INTACT"
        return self._save(
            snap,
            "restart_recovery",
            {
                "restart_count": snap.restart_count,
                "sticky_reservation_fingerprint": disc.reserved_fingerprint,
                "disclosure_state": disc.state.value,
            },
        )

    def handle_reorg(self, vault_id: str, *, invalidated_block_hash: str) -> VaultSnapshot:
        """Clear confirmation height on chain reorg while strictly preserving sticky PQSB reservation."""
        snap = self.get_vault(vault_id)
        if snap.status == VaultStatus.QUARANTINED.value:
            raise PermissionError(f"cannot process reorg on quarantined vault {vault_id}")
        if snap.status not in (
            VaultStatus.WITHDRAWAL_PREPARED.value,
            VaultStatus.SETTLEMENT_CONFIRMED.value,
            VaultStatus.REORG_RECOVERING.value,
        ):
            raise VaultError(f"cannot process reorg in state {snap.status}")
        disc = self.disclosure.handle_reorg(vault_id)
        if disc.reserved_fingerprint != snap.sticky_reservation_fingerprint:
            raise VaultError("reorg lost sticky PQSB reservation")
        snap.reorg_count += 1
        snap.confirmed_block_hash = None
        snap.disclosure_state = disc.state.value
        snap.status = VaultStatus.REORG_RECOVERING.value
        snap.recovery_status = "REORG_DETECTED_STICKY_RESERVATION_PRESERVED"
        return self._save(
            snap,
            "handle_reorg",
            {
                "invalidated_block_hash": invalidated_block_hash,
                "reorg_count": snap.reorg_count,
                "sticky_reservation_fingerprint": disc.reserved_fingerprint,
            },
        )
