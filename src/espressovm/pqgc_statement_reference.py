"""PQGC-05 reference contract for one owned terminal release in staging.

This module is an executable specification and host-side test oracle. The
frozen F6 relation does not check this contract. No function returns a
VerificationVerdict, a disprove preimage, or custody authorization.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re

from .artifact_admission import statement_context, statement_context_sha256
from .policy import SettlementPolicy, TransactionCommitment
from .proof_system import ProofStatement

MAX_MONEY = 2_100_000_000_000_000
PUBLIC_WORDS = 12
PUBLIC_BYTES = PUBLIC_WORDS * 16
PUBLIC_TAG = b"ESPQGCSTMTv1".ljust(16, b"\x00")
ROOT_DOMAIN = b"espressovm/pqgc05/terminal-metadata-root/v1\x00"
ID_DOMAIN = b"espressovm/pqgc05/statement-id/v1\x00"
NETWORKS = ("regtest", "staging")


class ContractError(ValueError):
    """An input violates the staging reference contract."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ContractError(reason)


def digest(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def hex32(value: object) -> bytes:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "digest_encoding")
    return bytes.fromhex(value)


def script(value: object) -> None:
    require(type(value) is str and 2 <= len(value) <= 20_000
            and len(value) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", value) is not None,
            "script_encoding")


def uint(value: object, maximum: int, *, minimum: int = 0) -> None:
    require(type(value) is int and minimum <= value <= maximum, "integer_range")


def identifier(value: object) -> None:
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value) is not None,
            "identifier_encoding")


def outpoint(value: object) -> None:
    require(type(value) is tuple and len(value) == 2, "outpoint_shape")
    hex32(value[0])
    uint(value[1], 0xFFFFFFFF)


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def check_policy(policy: SettlementPolicy) -> None:
    require(type(policy) is SettlementPolicy, "policy_type")
    identifier(policy.policy_id)
    identifier(policy.successor_policy_id)
    outpoint(policy.funded_outpoint)
    for spk in (policy.funded_script_pubkey_hex, policy.honest_beneficiary_spk_hex,
                policy.recovery_beneficiary_spk_hex):
        script(spk)
    for amount in (policy.funded_amount_sats, policy.expected_honest_payout_sats,
                   policy.expected_recovery_payout_sats):
        uint(amount, MAX_MONEY, minimum=1)
    uint(policy.max_fee_sats, MAX_MONEY)
    uint(policy.dispute_window_blocks, 0xFFFF, minimum=1)
    require(policy.successor_policy_id == "terminal", "nonterminal_policy")
    for amount in (policy.expected_honest_payout_sats, policy.expected_recovery_payout_sats):
        require(0 < amount < policy.funded_amount_sats, "policy_value_conservation")
        require(policy.funded_amount_sats - amount <= policy.max_fee_sats, "policy_fee_bound")
    policy.validate_definition()


def check_transaction(policy: SettlementPolicy, tx: TransactionCommitment) -> None:
    check_policy(policy)
    require(type(tx) is TransactionCommitment, "transaction_type")
    require(tx.stage == "terminal" and tx.branch == "release", "wrong_terminal_route")
    require(type(tx.inputs) is tuple and len(tx.inputs) == 1, "transaction_input_shape")
    outpoint(tx.inputs[0])
    require(tx.inputs == (policy.funded_outpoint,), "funded_outpoint_mismatch")
    require(type(tx.outputs) is tuple and len(tx.outputs) == 1
            and type(tx.outputs[0]) is tuple and len(tx.outputs[0]) == 2,
            "transaction_output_shape")
    amount, spk = tx.outputs[0]
    uint(amount, MAX_MONEY, minimum=1)
    script(spk)
    require(amount == policy.expected_honest_payout_sats, "payout_mismatch")
    require(spk == policy.honest_beneficiary_spk_hex, "beneficiary_mismatch")
    require(0 < amount < policy.funded_amount_sats, "value_conservation")
    require(policy.funded_amount_sats - amount <= policy.max_fee_sats, "fee_bound")
    uint(tx.csv_delay_blocks, 0xFFFF)
    require(tx.csv_delay_blocks >= policy.dispute_window_blocks, "csv_window_shortened")
    hex32(tx.committed_script_sha256)
    hex32(tx.tx_bytes_sha256)
    require(hex32(tx.policy_digest) == hex32(policy.digest()), "policy_digest_mismatch")


def terminal_metadata_root(policy: SettlementPolicy, tx: TransactionCommitment,
                           statement_id: str, network: str) -> str:
    """Root for this NEW fixture relation, over checked metadata.

    The caller must independently obtain the authoritative policy, expected
    statement ID and actual transaction metadata. This function does not parse
    raw Bitcoin transactions or establish chain finality. The transaction hash
    is a field of the supplied metadata.
    """
    check_transaction(policy, tx)
    identifier(statement_id)
    require(network in NETWORKS, "network")
    payload = {"network": network, "statement_id": statement_id,
               "policy_digest": policy.digest(), "transaction": asdict(tx)}
    return digest(ROOT_DOMAIN + canonical(payload)).hex()


def encode_public_words(statement: ProofStatement, *, network: str) -> bytes:
    """Exact 192-byte public segment, 12 little-endian F128 words.

    The verifier derives this from its caller-owned statement. In a native
    circuit proof these words must be tied to the actual checked relation
    through the circuit public layout, not merely absorbed into a transcript.
    """
    statement_context(statement, network=network)
    require(network in NETWORKS, "network")
    raw = (PUBLIC_TAG
           + hex32(statement_context_sha256(statement, network=network))
           + digest(ID_DOMAIN + statement.statement_id.encode("ascii"))
           + hex32(statement.policy_digest)
           + hex32(statement.claimed_state_root_hex)
           + hex32(statement.expected_state_root_hex)
           + statement.payout_amount_sats.to_bytes(16, "little"))
    require(len(raw) == PUBLIC_BYTES, "public_geometry")
    return raw


def f128_words(raw: bytes) -> tuple[int, ...]:
    require(type(raw) is bytes and len(raw) == PUBLIC_BYTES, "public_geometry")
    require(raw[:16] == PUBLIC_TAG, "public_domain")
    require(raw[-8:] == bytes(8), "payout_padding")
    uint(int.from_bytes(raw[-16:], "little"), MAX_MONEY)
    return tuple(int.from_bytes(raw[i:i+16], "little") for i in range(0, len(raw), 16))


@dataclass(frozen=True)
class ReferenceCheck:
    scope: str
    public_bytes: bytes
    expected_metadata_root: str
    reference_relation_satisfied: bool
    settlement_authorized: bool = False
    security_qualification: str = "UNVERIFIED"


def check_reference(statement: ProofStatement, policy: SettlementPolicy,
                    tx: TransactionCommitment, *, network: str,
                    trusted_statement_id: str, trusted_expected_root: str,
                    supplied_public_bytes: bytes) -> ReferenceCheck:
    """Check against independently anchored expected state; reject on mismatch.

    This host reference neither checks a Flock proof nor grants a payout.
    """
    identifier(trusted_statement_id)
    trusted = hex32(trusted_expected_root)
    expected_public = encode_public_words(statement, network=network)
    f128_words(supplied_public_bytes)
    require(supplied_public_bytes == expected_public, "public_statement_mismatch")
    require(statement.statement_id == trusted_statement_id, "statement_id_mismatch")
    actual_root = terminal_metadata_root(policy, tx, trusted_statement_id, network)
    require(hex32(actual_root) == trusted, "trusted_root_mismatch")
    require(hex32(statement.policy_digest) == hex32(policy.digest()), "statement_policy_mismatch")
    require(hex32(statement.expected_state_root_hex) == trusted, "expected_state_mismatch")
    require(hex32(statement.claimed_state_root_hex) == trusted, "claimed_state_mismatch")
    require(statement.payout_amount_sats == policy.expected_honest_payout_sats,
            "statement_payout_mismatch")
    return ReferenceCheck("HOST_REFERENCE_ONLY", expected_public, actual_root, True)
