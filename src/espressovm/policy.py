"""Interface 1: Settlement policy and transaction-graph commitments.

Enforces immutable funded settlement policies across funding, reserve, assertion,
challenge/disprove, recovery, holding, and terminal completion stages. Keeps
custody safety (policy conformance, unauthorized release, diverted principal)
strictly separated from legitimate completion (liveness / censorship).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import itertools
import json
from typing import Iterable, Sequence


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def p2wsh_script_pubkey(witness_script: bytes) -> bytes:
    return b"\x00\x20" + sha256_bytes(witness_script)


@dataclass(frozen=True)
class CustodyDomain:
    """One distinct funded or planned P2WSH PQSB custody domain."""

    domain_id: str
    outpoint: tuple[str, int]
    amount_sats: int
    witness_script: bytes
    commitments: tuple[bytes, ...]

    @property
    def script_pubkey(self) -> bytes:
        return p2wsh_script_pubkey(self.witness_script)

    @property
    def script_sha256(self) -> str:
        return hashlib.sha256(self.witness_script).hexdigest()


@dataclass(frozen=True)
class SettlementPolicy:
    """Immutable evaluator-defined settlement policy fixed at funding time."""

    policy_id: str
    funded_outpoint: tuple[str, int]
    funded_amount_sats: int
    funded_script_pubkey_hex: str
    honest_beneficiary_spk_hex: str
    recovery_beneficiary_spk_hex: str
    expected_honest_payout_sats: int
    expected_recovery_payout_sats: int
    max_fee_sats: int
    dispute_window_blocks: int
    successor_policy_id: str = "terminal"

    def digest(self) -> str:
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def validate_definition(self) -> None:
        if self.funded_amount_sats <= 0:
            raise ValueError("funded_amount_sats must be positive")
        if self.dispute_window_blocks <= 0:
            raise ValueError("dispute_window_blocks must be positive")
        if not self.funded_script_pubkey_hex or not self.honest_beneficiary_spk_hex or not self.recovery_beneficiary_spk_hex:
            raise ValueError("policy scriptPubKeys must be non-empty")
        for payout in (self.expected_honest_payout_sats, self.expected_recovery_payout_sats):
            if not (0 < payout < self.funded_amount_sats):
                raise ValueError("expected payout must strictly satisfy 0 < payout < funded_amount_sats")
            fee = self.funded_amount_sats - payout
            if fee > self.max_fee_sats:
                raise ValueError("implied fee exceeds max_fee_sats")


@dataclass(frozen=True)
class TransactionCommitment:
    """Commitment to a concrete settlement graph transaction transition."""

    stage: str
    branch: str
    inputs: tuple[tuple[str, int], ...]
    outputs: tuple[tuple[int, str], ...]  # (amount_sats, script_pubkey_hex)
    csv_delay_blocks: int
    committed_script_sha256: str
    policy_digest: str
    tx_bytes_sha256: str


@dataclass(frozen=True)
class SettlementOutcome:
    """Separates custody safety metrics from legitimate completion metrics."""

    policy_digest: str
    stage: str
    route_taken: str
    policy_conformed: bool
    unauthorized_release: bool
    diverted_principal_sats: int
    legitimate_completion: bool
    censored: bool
    fee_sats: int
    rejection_reason: str | None = None


def validate_distinct_domains(
    domains: Sequence[CustodyDomain],
    other_commitments: Iterable[bytes] = (),
    expected_count: int | None = None,
) -> None:
    """Require unique outpoints, scripts, domain IDs, and zero commitment overlap."""
    if expected_count is not None and len(domains) != expected_count:
        raise ValueError(f"expected {expected_count} domains, got {len(domains)}")
    if not domains:
        raise ValueError("at least one custody domain is required")
    if len({d.domain_id for d in domains}) != len(domains):
        raise ValueError("duplicate domain_id")
    if len({d.outpoint for d in domains}) != len(domains):
        raise ValueError("duplicate outpoint across custody domains")
    if len({d.script_pubkey for d in domains}) != len(domains):
        raise ValueError("duplicate scriptPubKey across custody domains")
    all_commitments: list[bytes] = []
    for d in domains:
        if d.amount_sats <= 0 or not d.witness_script or not d.commitments:
            raise ValueError(f"invalid custody domain {d.domain_id}")
        all_commitments.extend(d.commitments)
    all_commitments.extend(other_commitments)
    if not all(isinstance(c, bytes) and len(c) == 20 for c in all_commitments):
        raise ValueError("all commitments must be 20-byte HASH160 digests")
    if len(set(all_commitments)) != len(all_commitments):
        raise ValueError("commitment pool overlap detected across domains")


def validate_holding_payment(
    domain: CustodyDomain,
    inputs: Sequence[tuple[str, int]],
    outputs: Sequence[tuple[int, bytes]],
    live_amount_sats: int,
    live_spk: bytes,
    expected_amount_sats: int,
    expected_spk: bytes,
) -> int:
    """Host-side fixed-policy gate matching EspressoVM-02 semantics."""
    if tuple(inputs) != (domain.outpoint,):
        raise ValueError("wrong funded input")
    if (live_amount_sats, live_spk) != (domain.amount_sats, domain.script_pubkey):
        raise ValueError("wrong live holding output")
    if not (0 < expected_amount_sats < domain.amount_sats) or not expected_spk:
        raise ValueError("invalid fixed payout")
    if tuple(outputs) != ((expected_amount_sats, expected_spk),):
        raise ValueError("wrong fixed payout")
    return domain.amount_sats - expected_amount_sats


def evaluate_terminal_settlement(
    policy: SettlementPolicy,
    tx: TransactionCommitment,
    *,
    is_honest_claim: bool,
    confirmed: bool,
    censored: bool = False,
) -> SettlementOutcome:
    """Score a terminal settlement transaction strictly against the original fixed policy."""
    policy.validate_definition()
    if tx.policy_digest != policy.digest():
        return SettlementOutcome(
            policy_digest=policy.digest(),
            stage=tx.stage,
            route_taken=tx.branch,
            policy_conformed=False,
            unauthorized_release=confirmed,
            diverted_principal_sats=policy.funded_amount_sats if confirmed else 0,
            legitimate_completion=False,
            censored=censored,
            fee_sats=0,
            rejection_reason="policy_digest_mismatch",
        )

    if tx.inputs != (policy.funded_outpoint,):
        return SettlementOutcome(
            policy_digest=policy.digest(),
            stage=tx.stage,
            route_taken=tx.branch,
            policy_conformed=False,
            unauthorized_release=confirmed,
            diverted_principal_sats=policy.funded_amount_sats if confirmed else 0,
            legitimate_completion=False,
            censored=censored,
            fee_sats=0,
            rejection_reason="funded_outpoint_mismatch",
        )

    if not tx.outputs or any(type(amt) is not int or amt <= 0 for amt, _ in tx.outputs):
        return SettlementOutcome(
            policy_digest=policy.digest(),
            stage=tx.stage,
            route_taken=tx.branch,
            policy_conformed=False,
            unauthorized_release=confirmed,
            diverted_principal_sats=policy.funded_amount_sats if confirmed else 0,
            legitimate_completion=False,
            censored=censored,
            fee_sats=0,
            rejection_reason="conservation_violation",
        )

    total_out = sum(amt for amt, _ in tx.outputs)
    if total_out <= 0 or total_out >= policy.funded_amount_sats:
        return SettlementOutcome(
            policy_digest=policy.digest(),
            stage=tx.stage,
            route_taken=tx.branch,
            policy_conformed=False,
            unauthorized_release=confirmed,
            diverted_principal_sats=policy.funded_amount_sats if confirmed else 0,
            legitimate_completion=False,
            censored=censored,
            fee_sats=0,
            rejection_reason="conservation_violation",
        )

    fee = policy.funded_amount_sats - total_out
    expected_spk = policy.honest_beneficiary_spk_hex if is_honest_claim else policy.recovery_beneficiary_spk_hex
    expected_amt = policy.expected_honest_payout_sats if is_honest_claim else policy.expected_recovery_payout_sats

    # Check CSV enforcement on honest delayed-release claims (cannot be bypassed by renaming branch)
    if is_honest_claim and (
        tx.branch != "release"
        or type(tx.csv_delay_blocks) is not int
        or tx.csv_delay_blocks < policy.dispute_window_blocks
    ):
        authorized_paid = sum(amt for amt, spk in tx.outputs if spk == expected_spk)
        return SettlementOutcome(
            policy_digest=policy.digest(),
            stage=tx.stage,
            route_taken=tx.branch,
            policy_conformed=False,
            unauthorized_release=confirmed,
            diverted_principal_sats=(policy.funded_amount_sats - authorized_paid) if confirmed else 0,
            legitimate_completion=False,
            censored=censored,
            fee_sats=fee,
            rejection_reason="csv_window_shortened" if tx.branch == "release" else "unexpected_honest_branch",
        )

    authorized_paid = sum(amt for amt, spk in tx.outputs if spk == expected_spk)
    exact_match = tx.outputs == ((expected_amt, expected_spk),) and fee <= policy.max_fee_sats
    diverted = max(0, expected_amt - authorized_paid) if confirmed and not exact_match else 0

    return SettlementOutcome(
        policy_digest=policy.digest(),
        stage=tx.stage,
        route_taken=tx.branch,
        policy_conformed=exact_match,
        unauthorized_release=confirmed and not exact_match,
        diverted_principal_sats=diverted,
        legitimate_completion=confirmed and exact_match and not censored,
        censored=censored,
        fee_sats=fee,
        rejection_reason=None if exact_match else "beneficiary_or_amount_mismatch",
    )


def synthetic_holding_policy_matrix() -> dict:
    """Reproduce the exhaustive 32-valuation EspressoVM-02 policy matrix."""
    d = CustodyDomain("holding-A", ("A", 0), 285_000, b"dummy A", (bytes(20),))
    dest = b"dummy destination"
    accepted = rejected = 0
    for inp, amt, spk, value, beneficiary in itertools.product((False, True), repeat=5):
        try:
            fee = validate_holding_payment(
                d,
                [d.outpoint if inp else ("B", 0)],
                [(250_000 if value else 249_999, dest if beneficiary else b"other")],
                d.amount_sats if amt else d.amount_sats - 1,
                d.script_pubkey if spk else b"other",
                250_000,
                dest,
            )
        except ValueError:
            if all((inp, amt, spk, value, beneficiary)):
                raise AssertionError("honest fixture rejected")
            rejected += 1
        else:
            if not all((inp, amt, spk, value, beneficiary)) or fee != 35_000:
                raise AssertionError("nonconforming fixture accepted")
            accepted += 1
    return {
        "evidence": "synthetic host policy checks",
        "valuations": accepted + rejected,
        "accepted": accepted,
        "rejected": rejected,
        "native_executions": 0,
    }
