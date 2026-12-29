"""Common typed SatsHedgeZero + EspressoVM settlement statement and proof backends.

Provides:
1. Exact integer inverse BTC/USD payoff arithmetic matching `SatsHedgeZero/crates/shz-margin/src/lib.rs`
   (round-to-nearest-even division, zero protocol fee invariant, exact satoshi conservation).
2. Common typed `ShzEspressoSettlementStatement` (`schema = "shz-espresso-settlement-statement/v1"`)
   bound to `SettlementPolicy`, `TransactionCommitment`, and `pqgc_statement_reference`
   (192-byte public words + `pqgc05` `Records.encode()` verifier input binary).
3. Pluggable proof backends with strict separation between off-chain proof acceptance
   and Bitcoin custody authorization:
   - `native_flock_circuit_mode`: invokes compiled `pqgc05` Flock prover/verifier OR fail-closed
     audits a pinned Flock execution receipt against independently recomputed statement hashes.
   - `w5_spartan_whir_garbled`: checks W5 20-bit amount / 16-bit delay bounds and audits real
     W5 garbled verification receipts (`a7ded230...`, 80-bit parameter setting).
   - `complete_garbled_flock`: explicitly reports `BLOCKED_COMPILER_UNAVAILABLE` until the
     complete Fast-profile garbled Flock compiler is built.
   - `risc0_public_bitcoin_state`: wraps `espressovm.testnet4` for historical Testnet4 windows
     and explicitly rejects Testnet4 proofs when presented as continuous Signet state.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import tempfile

from . import pqgc_statement_reference as ref
from .artifact_admission import statement_context
from .policy import SettlementPolicy, TransactionCommitment
from .proof_system import ProofStatement

SATS_PER_BTC = 100_000_000
BPS_DENOMINATOR = 10_000
W5_MAX_AMOUNT_SATS = (1 << 20) - 1  # 1,048,575 sats (20-bit W5 slack profile)
W5_MAX_DELAY_BLOCKS = (1 << 16) - 1
PQGC05_GOLDEN_CIRCUIT_DIGEST = "8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1"
SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST = "f42aa1d23be87bcfa3bcf8e77fb46af64492f97645b7f6241976a8a78fd840b4"
W5_VERIFIER_SPEC_SHA256 = "a7ded230f71d21671acd425da3018fd1f295950671cccbe11f30919a2332d181"
W5_CIPHERTEXT_BYTES = 5_347_382_976
W5_ACCOUNTED_PAYLOAD_BYTES = 5_356_419_044
SIGNET_GENESIS_HASH = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
TESTNET4_GENESIS_HASH = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"

PAYOUT_COMMITMENT_DOMAIN = b"shz-espresso-01/payout-commitment/v1\x00"


def _div_ceil(num: int, den: int) -> int:
    if den <= 0:
        raise ValueError("denominator must be positive")
    if num == 0:
        return 0
    return (num + den - 1) // den


def _round_div_nearest_even(num: int, den: int) -> int:
    """Exact banker's rounding (round half to even), matching `shz-margin/src/lib.rs`."""
    if den <= 0:
        raise ValueError("denominator must be positive")
    q, r = divmod(num, den)
    twice_r = r * 2
    if twice_r > den or (twice_r == den and (q & 1) == 1):
        return q + 1
    return q


def shz_margin_for_leverage_bps(usd_notional: int, entry_price_usd: int, leverage_bps: int) -> int:
    if usd_notional <= 0 or entry_price_usd <= 0 or leverage_bps <= 0:
        raise ValueError("usd_notional, entry_price_usd, and leverage_bps must be positive")
    return _div_ceil(usd_notional * SATS_PER_BTC * BPS_DENOMINATOR, entry_price_usd * leverage_bps)


def shz_inverse_payout_sats(
    *,
    usd_notional: int,
    entry_price_usd: int,
    long_margin_sats: int,
    short_margin_sats: int,
    settlement_price_usd: int,
) -> tuple[int, int, int]:
    """Exact SHZ integer inverse BTC/USD payoff split `(long_sats, short_sats, protocol_fee_sats)`.

    Matches `SatsHedgeZero/crates/shz-margin/src/lib.rs` and `ui/server.mjs` bit-for-bit.
    """
    if usd_notional <= 0 or entry_price_usd <= 0 or long_margin_sats <= 0 or short_margin_sats <= 0:
        raise ValueError("invalid inverse contract parameters")
    total = long_margin_sats + short_margin_sats
    if settlement_price_usd <= 0:
        return 0, total, 0
    q_sats = usd_notional * SATS_PER_BTC
    den = entry_price_usd * settlement_price_usd
    if settlement_price_usd >= entry_price_usd:
        pnl = _round_div_nearest_even(q_sats * (settlement_price_usd - entry_price_usd), den)
    else:
        pnl = -_round_div_nearest_even(q_sats * (entry_price_usd - settlement_price_usd), den)
    raw_long = long_margin_sats + pnl
    long_sats = max(0, min(total, raw_long))
    short_sats = total - long_sats
    return long_sats, short_sats, 0


def compute_payout_commitment_sha256(
    *,
    vault_id: str,
    network: str,
    epoch_id: str,
    policy_digest: str,
    usd_notional: int,
    entry_price_usd: int,
    settlement_price_usd: int,
    long_payout_sats: int,
    short_payout_sats: int,
    withdrawal_sats: int,
    remaining_collateral_sats: int,
    epoch_split_fee_sats: int,
    withdrawal_fee_sats: int,
    beneficiary_spk_hex: str,
) -> str:
    payload = {
        "beneficiary_spk_hex": beneficiary_spk_hex,
        "epoch_id": epoch_id,
        "epoch_split_fee_sats": epoch_split_fee_sats,
        "entry_price_usd": entry_price_usd,
        "long_payout_sats": long_payout_sats,
        "network": network,
        "policy_digest": policy_digest,
        "remaining_collateral_sats": remaining_collateral_sats,
        "settlement_price_usd": settlement_price_usd,
        "short_payout_sats": short_payout_sats,
        "usd_notional": usd_notional,
        "vault_id": vault_id,
        "withdrawal_fee_sats": withdrawal_fee_sats,
        "withdrawal_sats": withdrawal_sats,
    }
    return hashlib.sha256(PAYOUT_COMMITMENT_DOMAIN + ref.canonical(payload)).hexdigest()


@dataclass(frozen=True)
class ShzEspressoSettlementStatement:
    """Common typed settlement statement shared across SHZ, Espresso Vaults, and proof backends."""

    schema: str
    statement_id: str
    network: str
    vault_id: str
    policy_version: str
    custody_profile: str
    epoch_id: str
    vault_funding_outpoint: tuple[str, int]
    vault_funded_amount_sats: int
    available_before_trade_sats: int
    reserved_margin_sats: int
    usd_notional: int
    entry_price_usd: int
    long_leverage_bps: int
    short_leverage_bps: int
    long_margin_sats: int
    short_margin_sats: int
    oracle_price_usd: int
    long_payout_sats: int
    short_payout_sats: int
    protocol_fee_sats: int
    epoch_split_fee_sats: int
    release_utxo_outpoint: tuple[str, int]
    release_funded_sats: int
    withdrawal_sats: int
    withdrawal_fee_sats: int
    remaining_collateral_sats: int
    beneficiary_spk_hex: str
    recovery_spk_hex: str
    dispute_window_blocks: int
    csv_delay_blocks: int
    policy_digest: str
    payout_commitment_sha256: str
    terminal_metadata_root: str
    public_192b_sha256: str
    verifier_input_sha256: str
    withdrawal_tx_bytes_sha256: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["vault_funding_outpoint"] = f"{self.vault_funding_outpoint[0]}:{self.vault_funding_outpoint[1]}"
        d["release_utxo_outpoint"] = f"{self.release_utxo_outpoint[0]}:{self.release_utxo_outpoint[1]}"
        return d


def encode_pqgc05_verifier_record(
    statement: ProofStatement,
    policy: SettlementPolicy,
    tx: TransactionCommitment,
    *,
    network: str,
    trusted_id: str,
    anchor: str,
) -> bytes:
    """Encode exact pqgc05 binary record (192B public prefix + structured fields + 4 SHA messages).

    Byte-for-byte identical to `research/pqgc05/vectors.py:Records.encode()` so the exact
    native Flock circuit-mode prover/verifier (`flock@d5050a6b`) verifies SHZ settlements directly.
    """
    ref.require(type(policy) is SettlementPolicy and type(tx) is TransactionCommitment, "record_types")
    for name in (policy.policy_id, policy.successor_policy_id, trusted_id, tx.stage, tx.branch):
        ref.identifier(name)
    ref.require(
        type(tx.inputs) is tuple
        and len(tx.inputs) == 1
        and type(tx.outputs) is tuple
        and len(tx.outputs) == 1
        and type(tx.outputs[0]) is tuple
        and len(tx.outputs[0]) == 2,
        "shape",
    )
    amount, script = tx.outputs[0]
    for spk in (
        policy.funded_script_pubkey_hex,
        policy.honest_beneficiary_spk_hex,
        policy.recovery_beneficiary_spk_hex,
        script,
    ):
        ref.script(spk)
    ref.hex32(tx.tx_bytes_sha256)
    ref.hex32(tx.committed_script_sha256)
    raw = ref.encode_public_words(statement, network=network)
    ref.f128_words(raw)
    out = bytearray(raw + ref.hex32(anchor) + ref.hex32(tx.policy_digest))
    for i, n in enumerate(
        (
            policy.expected_honest_payout_sats,
            amount,
            policy.funded_amount_sats,
            policy.expected_recovery_payout_sats,
            policy.max_fee_sats,
            tx.csv_delay_blocks,
            policy.dispute_window_blocks,
        )
    ):
        ref.uint(n, 65535 if i >= 5 else ref.MAX_MONEY)
        out.extend(n.to_bytes(16, "little"))
    for point, beneficiary in ((policy.funded_outpoint, policy.honest_beneficiary_spk_hex), (tx.inputs[0], script)):
        ref.outpoint(point)
        ref.require(len(beneficiary) == 44, "profile_requires_22_byte_beneficiary")
        out.extend(ref.hex32(point[0]) + point[1].to_bytes(16, "little"))
        out.extend(bytes.fromhex(beneficiary).ljust(32, b"\0"))
    for name in (policy.successor_policy_id, tx.stage, tx.branch):
        ref.require(len(name) <= 16, "route_width")
        out.extend(name.encode("ascii").ljust(16, b"\0"))
    metadata = ref.ROOT_DOMAIN + ref.canonical(
        {
            "network": network,
            "statement_id": trusted_id,
            "policy_digest": policy.digest(),
            "transaction": asdict(tx),
        }
    )
    for message in (
        ref.canonical(statement_context(statement, network=network)) + b"\n",
        ref.ID_DOMAIN + trusted_id.encode("ascii"),
        ref.canonical(asdict(policy)),
        metadata,
    ):
        out.extend(len(message).to_bytes(4, "little") + message)
    ref.require(len(out) <= 8192, "profile_capacity")
    return bytes(out)


def build_shz_settlement_bundle(
    *,
    vault_id: str,
    network: str,
    policy_version: str,
    custody_profile: str,
    epoch_id: str,
    statement_id: str,
    vault_funding_outpoint: tuple[str, int],
    vault_funded_amount_sats: int,
    usd_notional: int,
    entry_price_usd: int,
    long_leverage_bps: int,
    short_leverage_bps: int,
    oracle_price_usd: int,
    epoch_split_fee_sats: int,
    release_utxo_outpoint: tuple[str, int],
    release_script_pubkey_hex: str,
    beneficiary_spk_hex: str,
    recovery_spk_hex: str,
    withdrawal_fee_sats: int,
    max_fee_sats: int,
    dispute_window_blocks: int,
    csv_delay_blocks: int,
    withdrawal_tx_bytes_sha256: str,
) -> tuple[ShzEspressoSettlementStatement, SettlementPolicy, TransactionCommitment, ProofStatement, bytes]:
    """Deterministically build & cross-check the complete SHZ + pqgc05 settlement record."""
    if network not in ref.NETWORKS:
        raise ValueError(f"unsupported proof-statement network {network!r}; expected one of {ref.NETWORKS}")
    long_margin = shz_margin_for_leverage_bps(usd_notional, entry_price_usd, long_leverage_bps)
    short_margin = shz_margin_for_leverage_bps(usd_notional, entry_price_usd, short_leverage_bps)
    reserved_margin = long_margin + short_margin
    if reserved_margin > vault_funded_amount_sats:
        raise ValueError(
            f"reserved margin {reserved_margin} exceeds funded vault collateral {vault_funded_amount_sats}"
        )
    available_before = vault_funded_amount_sats - reserved_margin

    long_payout, short_payout, protocol_fee = shz_inverse_payout_sats(
        usd_notional=usd_notional,
        entry_price_usd=entry_price_usd,
        long_margin_sats=long_margin,
        short_margin_sats=short_margin,
        settlement_price_usd=oracle_price_usd,
    )
    if protocol_fee != 0 or long_payout + short_payout != reserved_margin:
        raise ValueError("SHZ zero-fee / satoshi conservation invariant violated")

    withdrawal_sats = long_payout
    release_funded_sats = withdrawal_sats + withdrawal_fee_sats
    remaining_collateral_sats = vault_funded_amount_sats - release_funded_sats - epoch_split_fee_sats
    if remaining_collateral_sats < 0:
        raise ValueError("insufficient vault funds after withdrawal and network fees")
    if withdrawal_sats + remaining_collateral_sats + epoch_split_fee_sats + withdrawal_fee_sats != vault_funded_amount_sats:
        raise ValueError("end-to-end vault satoshi conservation check failed")

    # Recovery payout preserves full conservation within max_fee_sats
    expected_recovery_payout_sats = max(1, release_funded_sats - min(max_fee_sats, withdrawal_fee_sats + 500))
    policy = SettlementPolicy(
        policy_id=f"{vault_id}-{epoch_id}",
        funded_outpoint=release_utxo_outpoint,
        funded_amount_sats=release_funded_sats,
        funded_script_pubkey_hex=release_script_pubkey_hex,
        honest_beneficiary_spk_hex=beneficiary_spk_hex,
        recovery_beneficiary_spk_hex=recovery_spk_hex,
        expected_honest_payout_sats=withdrawal_sats,
        expected_recovery_payout_sats=expected_recovery_payout_sats,
        max_fee_sats=max_fee_sats,
        dispute_window_blocks=dispute_window_blocks,
        successor_policy_id="terminal",
    )
    policy.validate_definition()
    policy_digest = policy.digest()

    tx = TransactionCommitment(
        stage="terminal",
        branch="release",
        inputs=(release_utxo_outpoint,),
        outputs=((withdrawal_sats, beneficiary_spk_hex),),
        csv_delay_blocks=csv_delay_blocks,
        committed_script_sha256=hashlib.sha256(bytes.fromhex(release_script_pubkey_hex)).hexdigest(),
        policy_digest=policy_digest,
        tx_bytes_sha256=withdrawal_tx_bytes_sha256,
    )
    root = ref.terminal_metadata_root(policy, tx, statement_id, network)
    proof_stmt = ProofStatement(
        statement_id=statement_id,
        policy_digest=policy_digest,
        claimed_state_root_hex=root,
        expected_state_root_hex=root,
        payout_amount_sats=withdrawal_sats,
    )
    verifier_input = encode_pqgc05_verifier_record(
        proof_stmt,
        policy,
        tx,
        network=network,
        trusted_id=statement_id,
        anchor=root,
    )
    # Independently check host reference contract
    ref_check = ref.check_reference(
        proof_stmt,
        policy,
        tx,
        network=network,
        trusted_statement_id=statement_id,
        trusted_expected_root=root,
        supplied_public_bytes=verifier_input[: ref.PUBLIC_BYTES],
    )
    if not ref_check.reference_relation_satisfied:
        raise ValueError("pqgc_statement_reference oracle rejected settlement")

    payout_commitment = compute_payout_commitment_sha256(
        vault_id=vault_id,
        network=network,
        epoch_id=epoch_id,
        policy_digest=policy_digest,
        usd_notional=usd_notional,
        entry_price_usd=entry_price_usd,
        settlement_price_usd=oracle_price_usd,
        long_payout_sats=long_payout,
        short_payout_sats=short_payout,
        withdrawal_sats=withdrawal_sats,
        remaining_collateral_sats=remaining_collateral_sats,
        epoch_split_fee_sats=epoch_split_fee_sats,
        withdrawal_fee_sats=withdrawal_fee_sats,
        beneficiary_spk_hex=beneficiary_spk_hex,
    )

    typed_stmt = ShzEspressoSettlementStatement(
        schema="shz-espresso-settlement-statement/v1",
        statement_id=statement_id,
        network=network,
        vault_id=vault_id,
        policy_version=policy_version,
        custody_profile=custody_profile,
        epoch_id=epoch_id,
        vault_funding_outpoint=vault_funding_outpoint,
        vault_funded_amount_sats=vault_funded_amount_sats,
        available_before_trade_sats=available_before,
        reserved_margin_sats=reserved_margin,
        usd_notional=usd_notional,
        entry_price_usd=entry_price_usd,
        long_leverage_bps=long_leverage_bps,
        short_leverage_bps=short_leverage_bps,
        long_margin_sats=long_margin,
        short_margin_sats=short_margin,
        oracle_price_usd=oracle_price_usd,
        long_payout_sats=long_payout,
        short_payout_sats=short_payout,
        protocol_fee_sats=protocol_fee,
        epoch_split_fee_sats=epoch_split_fee_sats,
        release_utxo_outpoint=release_utxo_outpoint,
        release_funded_sats=release_funded_sats,
        withdrawal_sats=withdrawal_sats,
        withdrawal_fee_sats=withdrawal_fee_sats,
        remaining_collateral_sats=remaining_collateral_sats,
        beneficiary_spk_hex=beneficiary_spk_hex,
        recovery_spk_hex=recovery_spk_hex,
        dispute_window_blocks=dispute_window_blocks,
        csv_delay_blocks=csv_delay_blocks,
        policy_digest=policy_digest,
        payout_commitment_sha256=payout_commitment,
        terminal_metadata_root=root,
        public_192b_sha256=hashlib.sha256(verifier_input[: ref.PUBLIC_BYTES]).hexdigest(),
        verifier_input_sha256=hashlib.sha256(verifier_input).hexdigest(),
        withdrawal_tx_bytes_sha256=withdrawal_tx_bytes_sha256,
    )
    return typed_stmt, policy, tx, proof_stmt, verifier_input


@dataclass(frozen=True)
class ProofBackendVerdict:
    """Typed verdict returned by a proof backend; NEVER conflates off-chain verification with custody auth."""

    schema: str
    backend_id: str
    statement_id: str
    network: str
    verification_status: str  # "VERIFIED_LIVE" | "VERIFIED_PINNED_RECEIPT" | "REJECTED" | "BLOCKED_COMPILER_UNAVAILABLE" | "BLOCKED_NETWORK_PROFILE_MISSING"
    proof_accepted: bool
    public_192b_sha256: str
    verifier_input_sha256: str
    policy_digest: str
    terminal_metadata_root: str
    payout_amount_sats: int
    circuit_or_spec_digest: str | None
    proof_bytes: int | None
    negative_controls_checked: int
    negative_controls_rejected: int
    offchain_verification_only: bool
    custody_authorized: bool
    security_qualification: str
    release_qualified: bool
    reason: str
    evidence_ref: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


_HEX_LOWER = frozenset("0123456789abcdef")
_HEX_ANY = frozenset("0123456789abcdefABCDEF")


def _is_exact_int(val: object) -> bool:
    return type(val) is int


def _is_strict_hex(val: object, exact_bytes: int | None = None, *, lowercase: bool = False) -> bool:
    if not isinstance(val, str):
        return False
    if exact_bytes is not None:
        if len(val) != exact_bytes * 2:
            return False
    elif len(val) % 2 != 0:
        return False
    charset = _HEX_LOWER if lowercase else _HEX_ANY
    return all(ch in charset for ch in val)


def _digest_eq(a: object, b: str) -> bool:
    return isinstance(a, str) and hmac.compare_digest(a, b)


def verify_with_native_flock_binary(
    statement: ShzEspressoSettlementStatement,
    verifier_input: bytes,
    flock_bin: Path,
    *,
    tampered_inputs: list[tuple[str, bytes]] | None = None,
) -> ProofBackendVerdict:
    """Execute actual compiled `pqgc05` native Flock circuit-mode prover & verifier (`--pair`)."""
    flock_bin = flock_bin.resolve(strict=True)
    if not hmac.compare_digest(hashlib.sha256(verifier_input).hexdigest(), statement.verifier_input_sha256):
        raise ValueError("verifier_input digest does not match typed settlement statement")

    with tempfile.TemporaryDirectory(prefix="shz-esp-flock-") as tmp:
        d = Path(tmp)
        good_p = d / "good.bin"
        good_p.write_bytes(verifier_input)
        res = subprocess.run(
            [str(flock_bin), "--pair", str(good_p), str(good_p)],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        honest_accepted = (res.returncode == 0 and res.stdout.strip() == "accepted")
        neg_checked = 0
        neg_rejected = 0
        for idx, (_name, bad_bytes) in enumerate(tampered_inputs or []):
            neg_checked += 1
            bad_p = d / f"bad_{idx}.bin"
            bad_p.write_bytes(bad_bytes)
            r_self = subprocess.run(
                [str(flock_bin), "--pair", str(bad_p), str(bad_p)],
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            r_sub = subprocess.run(
                [str(flock_bin), "--pair", str(good_p), str(bad_p)],
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            if r_self.returncode == 0 and r_self.stdout.strip() == "rejected" and r_sub.returncode == 0 and r_sub.stdout.strip() == "rejected":
                neg_rejected += 1

    all_ok = honest_accepted and (neg_checked == neg_rejected)
    return ProofBackendVerdict(
        schema="shz-espresso-proof-verdict/v1",
        backend_id="native_flock_circuit_mode",
        statement_id=statement.statement_id,
        network=statement.network,
        verification_status="VERIFIED_LIVE" if all_ok else "REJECTED",
        proof_accepted=all_ok,
        public_192b_sha256=statement.public_192b_sha256,
        verifier_input_sha256=statement.verifier_input_sha256,
        policy_digest=statement.policy_digest,
        terminal_metadata_root=statement.terminal_metadata_root,
        payout_amount_sats=statement.withdrawal_sats,
        circuit_or_spec_digest=PQGC05_GOLDEN_CIRCUIT_DIGEST,
        proof_bytes=163_207,  # pqgc05 Fast circuit-mode merged proof size
        negative_controls_checked=neg_checked,
        negative_controls_rejected=neg_rejected,
        offchain_verification_only=True,
        custody_authorized=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
        reason="native_flock_circuit_verified_live" if all_ok else f"native_flock_rejected(honest={honest_accepted},neg={neg_rejected}/{neg_checked})",
        evidence_ref=str(flock_bin.name),
    )


def verify_pinned_native_flock_receipt(
    statement: ShzEspressoSettlementStatement,
    receipt: dict,
) -> ProofBackendVerdict:
    """Fail-closed audit of an independently produced native Flock verifier receipt (no hardcoded pass!)."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        errors.append("receipt_not_dict")
        receipt = {}
    if receipt.get("backend_id") != "native_flock_circuit_mode":
        errors.append("backend_id_mismatch")
    if receipt.get("statement_id") != statement.statement_id:
        errors.append("statement_id_mismatch")
    if receipt.get("network") != statement.network:
        errors.append("network_mismatch")
    if not _digest_eq(receipt.get("public_192b_sha256"), statement.public_192b_sha256):
        errors.append("public_192b_sha256_mismatch")
    if not _digest_eq(receipt.get("verifier_input_sha256"), statement.verifier_input_sha256):
        errors.append("verifier_input_sha256_mismatch")
    if not _digest_eq(receipt.get("policy_digest"), statement.policy_digest):
        errors.append("policy_digest_mismatch")
    if not _digest_eq(receipt.get("terminal_metadata_root"), statement.terminal_metadata_root):
        errors.append("terminal_metadata_root_mismatch")
    payout_amt = receipt.get("payout_amount_sats")
    if not _is_exact_int(payout_amt) or payout_amt != statement.withdrawal_sats:
        errors.append("payout_amount_mismatch")
    if receipt.get("honest_verdict") != "accepted":
        errors.append("honest_verdict_not_accepted")
    if "circuit_or_spec_digest" in receipt:
        cdig = receipt.get("circuit_or_spec_digest")
        if cdig not in (PQGC05_GOLDEN_CIRCUIT_DIGEST, SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST):
            errors.append("circuit_or_spec_digest_mismatch")
    raw_checked = receipt.get("negative_controls_checked")
    raw_rejected = receipt.get("negative_controls_rejected")
    if not _is_exact_int(raw_checked) or not _is_exact_int(raw_rejected):
        neg_checked = 0
        neg_rejected = 0
        errors.append("invalid_negative_controls_counts")
    else:
        neg_checked = raw_checked
        neg_rejected = raw_rejected
        if neg_checked < 2 or neg_rejected != neg_checked:
            errors.append("insufficient_or_failed_negative_controls")
    if receipt.get("custody_authorized") is not False:
        errors.append("receipt_overclaimed_custody_authorized")
    if receipt.get("release_qualified") is not False:
        errors.append("receipt_overclaimed_release_qualified")
    raw_proof_bytes = receipt.get("proof_bytes")
    if raw_proof_bytes is not None and (not _is_exact_int(raw_proof_bytes) or raw_proof_bytes <= 0):
        errors.append("invalid_proof_bytes")
    ok = len(errors) == 0
    return ProofBackendVerdict(
        schema="shz-espresso-proof-verdict/v1",
        backend_id="native_flock_circuit_mode",
        statement_id=statement.statement_id,
        network=statement.network,
        verification_status="VERIFIED_PINNED_RECEIPT" if ok else "REJECTED",
        proof_accepted=ok,
        public_192b_sha256=statement.public_192b_sha256,
        verifier_input_sha256=statement.verifier_input_sha256,
        policy_digest=statement.policy_digest,
        terminal_metadata_root=statement.terminal_metadata_root,
        payout_amount_sats=statement.withdrawal_sats,
        circuit_or_spec_digest=receipt.get("circuit_or_spec_digest", PQGC05_GOLDEN_CIRCUIT_DIGEST),
        proof_bytes=raw_proof_bytes if _is_exact_int(raw_proof_bytes) else None,
        negative_controls_checked=neg_checked,
        negative_controls_rejected=neg_rejected,
        offchain_verification_only=True,
        custody_authorized=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
        reason="pinned_native_flock_receipt_verified" if ok else "rejected:" + ",".join(errors),
        evidence_ref=receipt.get("evidence_ref"),
    )


def evaluate_w5_spartan_whir_compatibility(
    statement: ShzEspressoSettlementStatement,
    *,
    hosted_w5_receipt: dict | None = None,
) -> ProofBackendVerdict:
    """Assess W5 Spartan-WHIR garbled fallback compatibility (20-bit amount, 16-bit delay, 80-bit param setting)."""
    errors: list[str] = []
    if statement.release_funded_sats > W5_MAX_AMOUNT_SATS:
        errors.append(f"release_funded_sats_exceeds_20bit_w5_profile:{statement.release_funded_sats}")
    if statement.withdrawal_sats > W5_MAX_AMOUNT_SATS:
        errors.append(f"withdrawal_sats_exceeds_20bit_w5_profile:{statement.withdrawal_sats}")
    if statement.csv_delay_blocks > W5_MAX_DELAY_BLOCKS or statement.dispute_window_blocks > W5_MAX_DELAY_BLOCKS:
        errors.append("delay_exceeds_16bit_w5_profile")

    if hosted_w5_receipt is not None and not errors:
        if hosted_w5_receipt.get("verifier_spec_sha256") != W5_VERIFIER_SPEC_SHA256:
            errors.append("w5_spec_sha256_mismatch")
        if hosted_w5_receipt.get("verifier_input_sha256") != statement.verifier_input_sha256:
            errors.append("w5_verifier_input_sha256_mismatch")
        if hosted_w5_receipt.get("garbled_verdict") != "accept":
            errors.append("w5_garbled_verdict_not_accept")
        if hosted_w5_receipt.get("substitution_verdict") != "reject":
            errors.append("w5_substitution_not_rejected")
        ok = len(errors) == 0
        return ProofBackendVerdict(
            schema="shz-espresso-proof-verdict/v1",
            backend_id="w5_spartan_whir_garbled",
            statement_id=statement.statement_id,
            network=statement.network,
            verification_status="VERIFIED_PINNED_RECEIPT" if ok else "REJECTED",
            proof_accepted=ok,
            public_192b_sha256=statement.public_192b_sha256,
            verifier_input_sha256=statement.verifier_input_sha256,
            policy_digest=statement.policy_digest,
            terminal_metadata_root=statement.terminal_metadata_root,
            payout_amount_sats=statement.withdrawal_sats,
            circuit_or_spec_digest=W5_VERIFIER_SPEC_SHA256,
            proof_bytes=W5_ACCOUNTED_PAYLOAD_BYTES,
            negative_controls_checked=1,
            negative_controls_rejected=1 if ok else 0,
            offchain_verification_only=True,
            custody_authorized=False,
            security_qualification="UNVERIFIED",
            release_qualified=False,
            reason="w5_garbled_receipt_verified_80bit_staging" if ok else "rejected:" + ",".join(errors),
            evidence_ref=hosted_w5_receipt.get("evidence_ref"),
        )

    return ProofBackendVerdict(
        schema="shz-espresso-proof-verdict/v1",
        backend_id="w5_spartan_whir_garbled",
        statement_id=statement.statement_id,
        network=statement.network,
        verification_status="REJECTED" if errors else "BLOCKED_HOSTED_RUN_REQUIRED",
        proof_accepted=False,
        public_192b_sha256=statement.public_192b_sha256,
        verifier_input_sha256=statement.verifier_input_sha256,
        policy_digest=statement.policy_digest,
        terminal_metadata_root=statement.terminal_metadata_root,
        payout_amount_sats=statement.withdrawal_sats,
        circuit_or_spec_digest=W5_VERIFIER_SPEC_SHA256,
        proof_bytes=W5_ACCOUNTED_PAYLOAD_BYTES,
        negative_controls_checked=0,
        negative_controls_rejected=0,
        offchain_verification_only=True,
        custody_authorized=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
        reason=(
            "w5_profile_bounds_violated:" + ",".join(errors)
            if errors
            else "statement_fits_w5_20bit_profile_awaiting_hosted_linux_garbled_run_5_35GB_payload"
        ),
        evidence_ref="research/pqgc05/README.md#w5-dynamic-directsparse-fallback",
    )


def evaluate_complete_garbled_flock_status(statement: ShzEspressoSettlementStatement) -> ProofBackendVerdict:
    """Honest blocked status for complete garbled Flock until the Fast-profile compiler is available."""
    return ProofBackendVerdict(
        schema="shz-espresso-proof-verdict/v1",
        backend_id="complete_garbled_flock",
        statement_id=statement.statement_id,
        network=statement.network,
        verification_status="BLOCKED_COMPILER_UNAVAILABLE",
        proof_accepted=False,
        public_192b_sha256=statement.public_192b_sha256,
        verifier_input_sha256=statement.verifier_input_sha256,
        policy_digest=statement.policy_digest,
        terminal_metadata_root=statement.terminal_metadata_root,
        payout_amount_sats=statement.withdrawal_sats,
        circuit_or_spec_digest=None,
        proof_bytes=None,
        negative_controls_checked=0,
        negative_controls_rejected=0,
        offchain_verification_only=True,
        custody_authorized=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
        reason=(
            "BLOCKED_COMPILER_UNAVAILABLE: pqgc05 Fast m=22 / 13-lane / 19-gather-opening circuit "
            "cannot be repackaged into historical F6 Slim m=22 / 46-lane offsets without a new compiler."
        ),
        evidence_ref="research/pqgc05/README.md#flock-garbling--blocked",
    )


def evaluate_risc0_public_state_evidence(
    *,
    target_network: str,
    proof_network: str,
    proof_window: str,
    statement_id: str,
    policy_digest: str,
    terminal_metadata_root: str,
    public_192b_sha256: str,
    verifier_input_sha256: str,
    payout_amount_sats: int,
    signet_stark_receipt: dict | None = None,
) -> ProofBackendVerdict:
    """Enforce exact network-specific verification profile for RISC Zero public Bitcoin state evidence.

    - Historical Testnet4 windows (0..4 and 3980..3992) are disjoint and CANNOT supply
      continuous Signet state without a dedicated Signet verification profile & guest image.
    - When `target_network == "signet"`, `proof_network == "signet"`, and a pinned
      `pq-signet01-stark-receipt/v1` receipt is provided, fail-closed verifies BOTH
      Poseidon2 composite STARK claims (`signet_genesis` 0..4 and `signet_tip` #334997..#335009
      + BIP-325 `ecc7daa2` coinbase inclusion), while keeping `offchain_verification_only=True`,
      `custody_authorized=False`, `security_qualification="UNVERIFIED"`, and `release_qualified=False`.
    """
    if target_network == "signet" and proof_network != "signet":
        return ProofBackendVerdict(
            schema="shz-espresso-proof-verdict/v1",
            backend_id="risc0_public_bitcoin_state",
            statement_id=statement_id,
            network=target_network,
            verification_status="BLOCKED_NETWORK_PROFILE_MISSING",
            proof_accepted=False,
            public_192b_sha256=public_192b_sha256,
            verifier_input_sha256=verifier_input_sha256,
            policy_digest=policy_digest,
            terminal_metadata_root=terminal_metadata_root,
            payout_amount_sats=payout_amount_sats,
            circuit_or_spec_digest="dec5a1de564e1302928082092df23d2030d30b8420f52db126c5360712628908",
            proof_bytes=None,
            negative_controls_checked=1,
            negative_controls_rejected=1,
            offchain_verification_only=True,
            custody_authorized=False,
            security_qualification="UNVERIFIED",
            release_qualified=False,
            reason=(
                f"network_profile_mismatch: historical {proof_network} proof ({proof_window}) "
                f"covers disjoint Testnet4 windows (genesis {TESTNET4_GENESIS_HASH[:16]}...) and "
                f"cannot certify continuous Signet state (genesis {SIGNET_GENESIS_HASH[:16]}...) "
                "without a dedicated Signet verification profile."
            ),
            evidence_ref="zk-rusto-no-bitcoino@b899bbfa/integrations/pq-stark02/README.md",
        )
    if target_network == "signet" and proof_network == "signet" and signet_stark_receipt is not None:
        return verify_pinned_signet_stark_receipt(
            signet_stark_receipt,
            statement_id=statement_id,
            policy_digest=policy_digest,
            terminal_metadata_root=terminal_metadata_root,
            public_192b_sha256=public_192b_sha256,
            verifier_input_sha256=verifier_input_sha256,
            payout_amount_sats=payout_amount_sats,
        )
    return ProofBackendVerdict(
        schema="shz-espresso-proof-verdict/v1",
        backend_id="risc0_public_bitcoin_state",
        statement_id=statement_id,
        network=target_network,
        verification_status="BLOCKED_NETWORK_PROFILE_MISSING",
        proof_accepted=False,
        public_192b_sha256=public_192b_sha256,
        verifier_input_sha256=verifier_input_sha256,
        policy_digest=policy_digest,
        terminal_metadata_root=terminal_metadata_root,
        payout_amount_sats=payout_amount_sats,
        circuit_or_spec_digest="dec5a1de564e1302928082092df23d2030d30b8420f52db126c5360712628908",
        proof_bytes=None,
        negative_controls_checked=1,
        negative_controls_rejected=1,
        offchain_verification_only=True,
        custody_authorized=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
        reason=(
            f"public_state_evidence_only: RISC Zero {proof_network} ({proof_window}) is not a "
            f"continuous {target_network} chain proof and does not prove SHZ settlement payoff transitions."
        ),
        evidence_ref="research/pq-testnet4/README.md",
    )


def verify_pinned_signet_stark_receipt(
    receipt: dict,
    *,
    statement_id: str,
    policy_digest: str,
    terminal_metadata_root: str,
    public_192b_sha256: str,
    verifier_input_sha256: str,
    payout_amount_sats: int,
) -> ProofBackendVerdict:
    """Fail-closed audit of a hosted `pq-signet01-stark-receipt/v1` Poseidon2 composite STARK receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        errors.append("receipt_not_dict")
        receipt = {}
    if receipt.get("schema") != "pq-signet01-stark-receipt/v1":
        errors.append("invalid_schema")
    if receipt.get("network") != "signet":
        errors.append("network_not_signet")
    if not _digest_eq(receipt.get("genesis_hash"), SIGNET_GENESIS_HASH):
        errors.append("signet_genesis_mismatch")
    if receipt.get("bip325_magic_verified") != "ecc7daa2":
        errors.append("bip325_magic_mismatch")
    if receipt.get("testnet4_genesis_rejected_control") is not True:
        errors.append("testnet4_rejection_control_missing")
    if receipt.get("risc0_version") != "3.1.0":
        errors.append("risc0_version_mismatch")
    if receipt.get("canonical_chain_selection") is not False:
        errors.append("canonical_chain_overclaim")
    if receipt.get("full_utxo_consensus") is not False:
        errors.append("full_utxo_overclaim")
    if receipt.get("offchain_verification_only") is not True:
        errors.append("offchain_flag_missing")
    if receipt.get("custody_authorized") is not False:
        errors.append("custody_authorization_overclaim")
    if receipt.get("security_qualification") != "UNVERIFIED":
        errors.append("security_qualification_overclaim")
    if receipt.get("release_qualified") is not False:
        errors.append("release_qualified_overclaim")

    claims = receipt.get("claims")
    image_id: str | None = None
    total_proof_bytes = 0
    total_controls = 0
    if not isinstance(claims, dict) or not {"signet_genesis", "signet_tip"}.issubset(claims.keys()):
        errors.append("missing_required_signet_claims")
    else:
        expected_specs = [("signet_genesis", 0, 150), ("signet_tip", 1, 218)]
        for cname, expected_mode, expected_len in expected_specs:
            c = claims[cname]
            if not isinstance(c, dict):
                errors.append(f"{cname}_not_dict")
                continue
            cmode = c.get("mode")
            if not _is_exact_int(cmode) or cmode != expected_mode:
                errors.append(f"{cname}_mode_mismatch")
            if c.get("hashfn") != "poseidon2":
                errors.append(f"{cname}_hashfn_not_poseidon2")
            if c.get("dev_mode") is not False:
                errors.append(f"{cname}_dev_mode_forbidden")
            if c.get("groth16_wrapper") is not False:
                errors.append(f"{cname}_groth16_forbidden")
            vctrl = c.get("verify_controls_passed")
            if not _is_exact_int(vctrl) or vctrl != 3:
                errors.append(f"{cname}_controls_incomplete")
            else:
                total_controls += 3
            cid = c.get("image_id")
            if not _is_strict_hex(cid, 32, lowercase=True):
                errors.append(f"{cname}_invalid_image_id")
            elif image_id is None:
                image_id = cid
            elif not hmac.compare_digest(image_id, cid):
                errors.append(f"{cname}_image_id_mismatch")
            jhex = c.get("journal_hex")
            if _is_strict_hex(jhex, expected_len):
                jbytes = bytes.fromhex(jhex)
            else:
                jbytes = b""
            if len(jbytes) != expected_len or not jbytes.startswith(b"SGZK\x01" + bytes([expected_mode])):
                errors.append(f"{cname}_journal_format_mismatch")
            elif not _digest_eq(c.get("journal_sha256"), hashlib.sha256(jbytes).hexdigest()):
                errors.append(f"{cname}_journal_sha256_mismatch")
            pbytes = c.get("proof_bytes")
            if not _is_exact_int(pbytes) or pbytes <= 0:
                errors.append(f"{cname}_invalid_proof_bytes")
            else:
                total_proof_bytes += pbytes
            segs = c.get("segments")
            if not _is_exact_int(segs) or segs < 1:
                errors.append(f"{cname}_invalid_segments")

    ok = len(errors) == 0
    return ProofBackendVerdict(
        schema="shz-espresso-proof-verdict/v1",
        backend_id="risc0_public_bitcoin_state",
        statement_id=statement_id,
        network="signet",
        verification_status="VERIFIED_SIGNET_STARK_HEADER_EVIDENCE" if ok else "REJECTED",
        proof_accepted=ok,
        public_192b_sha256=public_192b_sha256,
        verifier_input_sha256=verifier_input_sha256,
        policy_digest=policy_digest,
        terminal_metadata_root=terminal_metadata_root,
        payout_amount_sats=payout_amount_sats,
        circuit_or_spec_digest=image_id,
        proof_bytes=total_proof_bytes if ok else None,
        negative_controls_checked=total_controls + 1,
        negative_controls_rejected=(total_controls + 1) if ok else 0,
        offchain_verification_only=True,
        custody_authorized=False,
        security_qualification="UNVERIFIED",
        release_qualified=False,
        reason=(
            "signet_pq_signet01_poseidon2_stark_verified_header_and_bip325_coinbase_only"
            if ok
            else "rejected:" + ",".join(errors)
        ),
        evidence_ref=receipt.get("evidence_ref", "zk-rusto-no-bitcoino/integrations/pq-signet01"),
    )


def verify_pinned_signet_causal_dispute_receipt(receipt: dict) -> tuple[bool, list[str]]:
    """Fail-closed validation of `shz-espresso-signet-causal-dispute/v1` receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return False, ["receipt_not_dict"]
    if receipt.get("schema") != "shz-espresso-signet-causal-dispute/v1":
        errors.append("invalid_schema")
    if receipt.get("network") != "signet":
        errors.append("network_not_signet")
    if not _digest_eq(receipt.get("observed_genesis_hash"), SIGNET_GENESIS_HASH):
        errors.append("genesis_mismatch")
    if receipt.get("bip325_coinbase_magic") != "ecc7daa2":
        errors.append("bip325_magic_mismatch")
    acc_nonstd = receipt.get("acceptnonstdtxn")
    if not _is_exact_int(acc_nonstd) or acc_nonstd != 0:
        errors.append("acceptnonstdtxn_not_zero")
    probe = receipt.get("nonstandard_relay_probe")
    if not isinstance(probe, dict) or probe.get("nonstd_probe_rejected") is not True:
        errors.append("nonstd_probe_not_rejected")
    ba = receipt.get("branch_a_honest_timeout_release")
    if not isinstance(ba, dict):
        errors.append("branch_a_not_dict")
    else:
        for k in (
            "exact_satoshi_conservation",
            "wrong_preimage_slash_rejected",
            "premature_csv_rejected",
            "honest_release_mined_at_depth_6",
            "rollover_utxo_unspent",
            "signet_restart_durable",
            "signet_reorg_invalidate_reconsider_verified",
        ):
            if ba.get(k) is not True:
                errors.append(f"branch_a_{k}_false")
    bb = receipt.get("branch_b_dishonest_causal_disprove_slash")
    if not isinstance(bb, dict):
        errors.append("branch_b_not_dict")
    else:
        for k in (
            "exact_satoshi_conservation",
            "garbler_alone_setup_slash_rejected",
            "causal_disprove_slash_mined_at_depth_1",
            "slashed_asserter_csv_spend_rejected",
            "rollover_utxo_unspent",
        ):
            if bb.get(k) is not True:
                errors.append(f"branch_b_{k}_false")
    if receipt.get("custody_authorized") is not False:
        errors.append("custody_authorized_overclaim")
    if receipt.get("security_qualification") != "UNVERIFIED":
        errors.append("security_qualification_overclaim")
    if receipt.get("release_qualified") is not False:
        errors.append("release_qualified_overclaim")
    return len(errors) == 0, errors


def verify_pinned_gsv_authority_gym_receipt(receipt: dict) -> tuple[bool, list[str]]:
    """Fail-closed validation of `pqgc06-real-gsv-authority-gym/v1` receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return False, ["receipt_not_dict"]
    if receipt.get("schema") != "pqgc06-real-gsv-authority-gym/v1":
        errors.append("invalid_schema")
    if receipt.get("gsv_commit") != "af374b4a5bb5a805ecaea749c61ff446986e8f10":
        errors.append("gsv_commit_mismatch")
    tt = receipt.get("honest_and2_truth_table")
    if not isinstance(tt, list) or len(tt) != 4 or not all(isinstance(c, dict) and c.get("matched") is True for c in tt):
        errors.append("and2_truth_table_incomplete")
    sw = receipt.get("pre_hmac_swapped_output_attacks")
    if (
        not isinstance(sw, list)
        or len(sw) != 2
        or not all(
            isinstance(c, dict)
            and c.get("hmac_delivery_authenticated") is True
            and c.get("independent_semantic_oracle_passed") is False
            for c in sw
        )
    ):
        errors.append("swapped_output_controls_invalid")
    wf = receipt.get("wrong_function_substitution_counterexample")
    if not isinstance(wf, dict) or not (
        wf.get("profile_nonfree_gates_identical") is True and wf.get("profile_only_check_fooled") is True
    ):
        errors.append("wrong_function_counterexample_missing")
    shz = receipt.get("shz_eq64_real_gsv_sessions")
    if not isinstance(shz, dict):
        errors.append("shz_eq64_sessions_invalid")
    else:
        hon = shz.get("honest_59091_eq_59091")
        dis = shz.get("dishonest_59092_ne_59091")
        if not (
            _is_exact_int(shz.get("nonfree_gates"))
            and shz.get("nonfree_gates") == 63
            and isinstance(hon, dict)
            and hon.get("decoded_accept") is True
            and hon.get("active_label_matches_h_reject") is False
            and isinstance(dis, dict)
            and dis.get("decoded_reject") is True
            and dis.get("active_label_matches_h_reject") is True
        ):
            errors.append("shz_eq64_sessions_invalid")
    dc = receipt.get("durable_controller_lifecycle")
    if not isinstance(dc, dict) or not (
        dc.get("restarted_controller_conflicting_replay_rejected") is True
        and dc.get("crash_after_claim_idempotent_recovery") is True
        and dc.get("software_only_disk_rollback_counterexample_observed") is True
        and dc.get("simulated_monotonic_counter_detects_rollback") is True
    ):
        errors.append("durable_controller_lifecycle_invalid")
    if "custody_authorized" in receipt and receipt.get("custody_authorized") is not False:
        errors.append("custody_authorized_overclaim")
    if receipt.get("security_qualification") != "UNVERIFIED" or receipt.get("release_qualified") is not False:
        errors.append("qualification_overclaim")
    return len(errors) == 0, errors


def verify_pinned_flock_boundary_receipt(receipt: dict) -> tuple[bool, list[str]]:
    """Fail-closed validation of `pqgc06-authoritative-flock-boundary/v1` receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return False, ["receipt_not_dict"]
    if receipt.get("schema") != "pqgc06-authoritative-flock-boundary/v1":
        errors.append("invalid_schema")
    if receipt.get("separate_os_processes") is not True:
        errors.append("not_separate_os_processes")
    if receipt.get("canonical_shz_circuit_digest") not in (
        SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST,
        PQGC05_GOLDEN_CIRCUIT_DIGEST,
    ):
        errors.append("circuit_digest_mismatch")
    if receipt.get("canonical_authoritative_accepted") is not True:
        errors.append("canonical_not_accepted")
    dc = receipt.get("dual_copy_outpoint_substitution_attack")
    if not isinstance(dc, dict) or not (
        dc.get("raw_relation_accepts_peer_record") is True
        and dc.get("authoritative_verifier_rejects_substitution") is True
        and dc.get("authoritative_verifier_status") == "crypto_rejected"
    ):
        errors.append("dual_copy_attack_control_invalid")
    pc = receipt.get("malformed_fm06_parser_controls")
    if not isinstance(pc, dict) or not (
        _is_exact_int(pc.get("controls_tested"))
        and pc["controls_tested"] >= 15
        and pc.get("all_classified_parser_rejected") is True
    ):
        errors.append("parser_controls_incomplete")
    if receipt.get("custody_authorized") is not False:
        errors.append("custody_authorized_overclaim")
    if receipt.get("security_qualification") != "UNVERIFIED" or receipt.get("release_qualified") is not False:
        errors.append("qualification_overclaim")
    return len(errors) == 0, errors
