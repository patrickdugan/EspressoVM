#!/usr/bin/env python3
"""Probe the W5 output decoder and authority assumptions with ephemeral labels.

Scope: DECODER_PROTOCOL_MODEL. This script executes neither GSV nor Bitcoin.
It imports the pinned controller's real authentication helpers. The Rust
label commitment is translated byte for byte. The input/output truth relation
is supplied by the model; no garbled gate is constructed or evaluated.

Run from any directory, optionally redirecting stdout to an aggregate receipt.
All checks remain active under python -O. No keys, labels, openings, hashes of
ephemeral labels, or signed transactions are exported. The full-witness role
example models signature availability; it does not execute Script or verify a
signature. Existing W5 fixture assertions catch both swapped-output cases.
"""
from hashlib import sha256
import hmac
import importlib.util
import json
from pathlib import Path
import secrets
import sys


ROOT = Path(__file__).resolve().parents[2]
SOURCE_COMMIT = "9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e"
PINS = {
    "research/pqgc05/fallback/session.rs":
        "bba67d92d24d616b1aec219fbbc095ba23424362ca1e0ac97fe4180c9c34f75b",
    "research/pqgc05/sessions.py":
        "0ef68b7eb60e2c52a9ee6dc77d30782407fc8bb7099d4c3e97913361d09518dc",
}
DOMAIN = b"pqgc05/whir/label/v1"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def controller():
    for path, expected in PINS.items():
        require(sha256((ROOT / path).read_bytes()).hexdigest() == expected,
                f"source pin mismatch: {path}")
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "research/pqgc05")]
    spec = importlib.util.spec_from_file_location(
        "pqgc05_pinned_sessions", ROOT / "research/pqgc05/sessions.py")
    require(spec is not None and spec.loader is not None, "controller import failed")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def label_hash(salt, index, choice, label):
    """Rust order: domain, u128-LE salt, u64-LE index, u8 choice, u128-LE label."""
    require(len(salt) == 16 and len(label) == 16, "label width")
    require(type(choice) is bool and 0 <= index < 2**64, "commitment fields")
    return sha256(DOMAIN + salt + index.to_bytes(8, "little")
                  + bytes([int(choice)]) + label).digest()


def run():
    source = controller()
    key, salt = secrets.token_bytes(32), secrets.token_bytes(16)
    labels = [secrets.token_bytes(16), secrets.token_bytes(16)]
    require(labels[0] != labels[1], "ephemeral label collision")
    cases = []
    for truth in (False, True):
        active = labels[int(truth)]
        for swapped in (False, True):
            commitments = [label_hash(salt, 2, bit, labels[int(bit ^ swapped)])
                           for bit in (False, True)]
            record = {"session": "pqgc06-decoder-model",
                      "setup": sha256(b"".join(commitments)).hexdigest()}
            tag = hmac.digest(key, source.canonical(record), "sha256")
            source.authenticate(key, record, tag)
            matches = [hmac.compare_digest(commitments[int(bit)],
                                          label_hash(salt, 2, bit, active))
                       for bit in (False, True)]
            require(matches[0] ^ matches[1], "ambiguous output")
            accepted = matches[1]
            fixture_oracle = accepted == truth
            require(accepted == (truth ^ swapped), "unexpected decoder result")
            require(fixture_oracle == (not swapped), "fixture oracle mismatch")
            cases.append({"truth": truth, "mapping": "swapped" if swapped else "honest",
                          "authentication_passed": True, "decoded_accept": accepted,
                          "fixture_want_assertion_passes": fixture_oracle})
    changed_hash = ("0" if record["setup"][0] != "0" else "1") + record["setup"][1:]
    changed = dict(record, setup=changed_hash)
    try:
        source.authenticate(key, changed, tag)
    except ValueError:
        tamper_rejected = True
    else:
        raise RuntimeError("after-authentication mutation accepted")

    # Complete witness conditions in a finite role model, using a raw SHA-256
    # hashlock. This differs from the salted, indexed W5 label commitment.
    raw_reject_hash = sha256(labels[0]).digest()
    preimage_available = hmac.compare_digest(sha256(labels[0]).digest(), raw_reject_hash)
    counterparty_signature_available = False
    hash_only = preimage_available
    hash_and_signature = preimage_available and counterparty_signature_available
    require(hash_only and not hash_and_signature, "role model mismatch")
    return {
        "schema": "pqgc06-authority-probe/v1",
        "scope": "DECODER_PROTOCOL_MODEL",
        "source_commit": SOURCE_COMMIT,
        "source_sha256": PINS,
        "authentication_helpers": "imported research/pqgc05/sessions.py",
        "commitment_encoding": "domain || salt_u128_le || index_u64_le || choice_u8 || label_u128_le",
        "cases": cases,
        "after_hmac_tamper_rejected": tamper_rejected,
        "pre_hmac_swaps_authenticated": 2,
        "pre_hmac_swaps_caught_by_current_fixture_oracle": 2,
        "false_accept_through_existing_harness_demonstrated": False,
        "role_model": {
            "reject_evaluation_performed": False,
            "producer_knows_raw_reject_preimage_at_setup": preimage_available,
            "hash_only_branch_witness_satisfied": hash_only,
            "hash_and_counterparty_signature_branch_witness_satisfied": hash_and_signature,
            "assumption": "Counterparty supplies no signature and producer lacks its signing key.",
            "signature_check": "availability Boolean only; no cryptographic signature verification",
            "script_check": "modeled conjunction only; no Script execution",
        },
        "gsv_execution": "NOT_RUN",
        "bitcoin_execution": "NOT_RUN",
        "full_w5_execution": "NOT_RUN",
        "security_qualification": "UNVERIFIED",
        "settlement_authorized": False,
        "release_qualified": False,
        "ephemeral_material_exported": False,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
