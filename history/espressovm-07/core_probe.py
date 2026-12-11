#!/usr/bin/env python3
"""Finite Script boundary controls on an isolated Bitcoin Core 31.1 regtest node.

Run from the repository root after preparing the pinned PQSB checkout and Core
archive. BITCOIN_BIN must point to the extracted bitcoin-31.1/bin directory.
Only aggregate outcomes are printed; generated wallet material and transactions
remain in a disposable regtest directory. This does not execute a candidate
EspressoVM graph or establish a complete Script refinement theorem.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys


UPSTREAM_REV = "3580b122962cca4089b92ae11cbd0ab1791682c5"
CORE_REV = "9be056a8a72b624dae9623b2f7bded92c2a21c91"
CORE_ARCHIVE_SHA256 = "b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e"
CORE_BINARY_SHA256 = "986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08"
APP_PINS = {
    "qsb2/ecc.py": "e4ab4f20903159b07a19c4334077f012a572d43b",
    "qsb2/model.py": "ff9c7fb923da782111ce2da0431bfa6c011bee1c",
    "qsb2/script.py": "14c16855e3444abf1e4c48e3598259b785ef5089",
    "qsb2/tx.py": "fe55e118324e20eb985a1c600d5604ee6538604f",
}
HARNESS_PIN = "a2ff83c25764b1e987997803be5bf9ba5d3dbc85"


def require(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def git_blob(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def verify_dependencies(upstream: Path) -> Path:
    revision = subprocess.check_output(
        ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
    ).strip()
    require(revision == UPSTREAM_REV, "PQSB checkout is not the pinned revision")
    app = upstream / "pqai-btc-everything" / "implementation-app"
    for relative, expected in APP_PINS.items():
        require(git_blob(app / relative) == expected, f"PQSB blob mismatch: {relative}")
    repo = Path(__file__).resolve().parents[2]
    harness = repo / "research" / "jb-pqvm-02" / "core_node.py"
    require(git_blob(harness) == HARNESS_PIN, "Core harness blob mismatch")
    binary = Path(os.environ.get("BITCOIN_BIN", "")) / "bitcoind"
    require(binary.is_file(), "BITCOIN_BIN must identify the extracted Core 31.1 bin directory")
    require(hashlib.sha256(binary.read_bytes()).hexdigest() == CORE_BINARY_SHA256,
            "bitcoind binary differs from the pinned Linux x86_64 Core 31.1 archive")
    sys.path.insert(0, str(app))
    sys.path.insert(0, str(harness.parent))
    return binary


def cases(encode_num):
    """Each tuple gives name, script, initial witness, model, relay, consensus."""
    return [
        ("pick_five_byte_zero", "796d51", [b"x", bytes(5)], True, False, False),
        ("roll_five_byte_zero", "7a7551", [b"x", bytes(5)], True, False, False),
        ("add_five_byte_zero", "93", [bytes(5), b"\x01"], True, False, False),
        ("add_minimal_minus_2pow31", "93", [encode_num(-2147483648), encode_num(2147483647)], True, False, False),
        ("pick_canonical_zero", "796d51", [b"x", b""], True, True, True),
        ("roll_canonical_zero", "7a7551", [b"x", b""], True, True, True),
        ("add_canonical_zero_one", "93", [b"", b"\x01"], True, True, True),
        ("pick_negative_zero", "796d51", [b"x", b"\x80"], True, False, True),
        ("twenty_byte_public_key", "ad51", None, False, False, False),
        # The signature and public key are filled in after the input is funded.
        ("valid_compressed_public_key", "ad51", None, True, True, True),
        ("cleanstack_extra_item", "51", [b"\x01"], False, False, False),
        ("cleanstack_exact_item", "51", [], True, True, True),
    ]


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(upstream: Path) -> dict:
    verify_dependencies(upstream)
    from core_node import CoreNode
    from qsb2 import ecc, model
    from qsb2.script import encode_num
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    node = CoreNode(
        port=available_port(), acceptnonstdtxn=0,
        extra=("-connect=0", "-networkactive=0", "-dnsseed=0"),
    )
    rows = []
    try:
        network = node.call("getnetworkinfo")
        require(node.call("getblockchaininfo")["chain"] == "regtest", "wrong chain")
        require(network["version"] == 310100, "wrong Core version")
        require(network["networkactive"] is False and network["connections"] == 0,
                "regtest network isolation failed")
        policy = node.verify_standardness_enforced()
        require(policy["nonstd_probe_rejected"], "standard policy control failed")
        amount = 100_000
        for name, script_hex, witness, expected_model, expected_relay, expected_block in cases(encode_num):
            script = bytes.fromhex(script_hex)
            txid, vout, _, _, _ = node.fund_p2wsh(script, amount, p2wsh_address, parse_tx)
            require(node.call("gettxout", txid, vout) is not None, f"{name}: missing funding output")
            tx = Tx()
            tx.inputs = [Input(txid, vout)]
            _, output_script = node.new_spk("espressovm07-boundary-control")
            tx.outputs = [(90_000, output_script)]
            if witness is None:
                # Scalar one is a public test fixture on this disposable chain.
                public_key = ecc.compress(ecc.mul(1))
                signature = ecc.der(*ecc.sign(1, tx.bip143_digest(0, script, amount)))
                require(model.run(script, [signature, public_key], tx, 0, amount, legacy=False)[0],
                        f"{name}: corresponding compressed-key signature control failed")
                if name == "twenty_byte_public_key":
                    public_key = public_key[:20]
                witness = [signature, public_key]
            tx.inputs[0].witness = [*witness, script]
            accepted, reason, _ = model.run(script, witness, tx, 0, amount, legacy=False)
            require(accepted is expected_model, f"{name}: model outcome changed: {reason}")
            relay = node.relay(tx)
            require(relay["allowed"] is expected_relay, f"{name}: unexpected relay outcome: {relay}")
            relay_reason = relay.get("reject-reason")
            if not expected_relay:
                require("script-verify-flag" in (relay_reason or ""),
                        f"{name}: rejected before Script evaluation: {relay_reason}")
            before = node.call("getbestblockhash")
            block_reason = None
            try:
                node.call("generateblock", node.addr, [tx.serialize().hex()])
                block_accepted = True
            except RuntimeError as error:
                block_accepted = False
                # Core appends per-run transaction hashes and outpoints. Keep
                # the exact Script error prefix in the deterministic receipt.
                block_reason = str(error).split(", input 0 of ", 1)[0]
                require(node.call("getbestblockhash") == before,
                        f"{name}: failed block changed the chain tip")
                require("TestBlockValidity failed" in block_reason,
                        f"{name}: unrelated block-production failure: {block_reason}")
            require(block_accepted is expected_block,
                    f"{name}: unexpected consensus outcome: {block_reason}")
            rows.append({
                "name": name,
                "script_hex": script_hex,
                "model": {"accepted": accepted, "reason": reason},
                "core_mempool": {"accepted": relay["allowed"], "reject_reason": relay_reason},
                "core_block": {"accepted": block_accepted, "reject_reason": block_reason},
            })
        network = node.call("getnetworkinfo")
        require(network["networkactive"] is False and network["connections"] == 0,
                "network isolation changed during replay")
        return {
            "schema": "espressovm07-core-boundaries-v1",
            "core": {
                "version": 310100, "source_commit": CORE_REV,
                "archive_sha256": CORE_ARCHIVE_SHA256, "binary_sha256": CORE_BINARY_SHA256,
                "chain": "regtest", "network_active": False, "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": policy["relay_result"].get("reject-reason"),
            },
            "upstream_commit": UPSTREAM_REV,
            "block_error_format": "Exact Core error prefix; per-run transaction and outpoint context omitted",
            "summary": {
                "cases": len(rows),
                "model_accepted": sum(row["model"]["accepted"] for row in rows),
                "core_mempool_accepted": sum(row["core_mempool"]["accepted"] for row in rows),
                "core_block_accepted": sum(row["core_block"]["accepted"] for row in rows),
                "model_core_consensus_disagreements": sum(
                    row["model"]["accepted"] != row["core_block"]["accepted"] for row in rows),
                "policy_consensus_disagreements": sum(
                    row["core_mempool"]["accepted"] != row["core_block"]["accepted"] for row in rows),
                "unexpected_outcomes": 0,
            },
            "cases": rows,
            "scope": "Finite opcode, key-length and cleanstack controls; no candidate graph execution or full Script refinement",
        }
    finally:
        node.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--check", type=Path, help="Require byte-for-byte equality with an existing aggregate receipt")
    args = parser.parse_args()
    output = json.dumps(run(args.upstream.resolve()), indent=2, sort_keys=True) + "\n"
    if args.check:
        require(args.check.read_text() == output, "aggregate native receipt changed")
    print(output, end="")


if __name__ == "__main__":
    main()
