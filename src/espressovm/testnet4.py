"""Verify the two pinned Testnet4 demonstration statements with the Rust sidecar.

The verifier executable and its digest come from the operator's trusted build.
No proof supplies the verifier, guest identity or expected journal.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import tempfile

IMAGE = "dec5a1de564e1302928082092df23d2030d30b8420f52db126c5360712628908"
LIMIT = 8 << 20
GENESIS = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
STATE_TIP = "000000008f5794caa45c418a0184303e848e9d6756e4d77234c9aada983b4265"
ROOT = "2655e4229ee06b99ef2709ffbad0d7901f56c5a3d3a70b083f2045123985e17b"
ANCHOR = "000000001e4d5b0aeee77192340fc424ba484e55ae869e15c206045b20bb8034"
BLOCK = "0000000013f50331f466198b338ca82c32647f095348556987ea6bd17bf4fcb3"
TIP = "000000002cd04eed1ddfb1b2ae9d41168cbb2a7cdc59aec7441dc5e08cef6469"
TXID = "2064dea73e5c94407ec53be8fa6c93bf3a4958ccd6efc4c53e7a6a557c13caed"
SCRIPT = "0014693ae286bae3d1301ff222e2f3074099748ba105"


def _le(n: int, size: int = 4) -> bytes:
    return n.to_bytes(size, "little")


def _hash(display: str) -> bytes:
    return bytes.fromhex(display)[::-1]


def expected(kind: str) -> bytes:
    prefix = b"T4ZK\x01"
    if kind == "state":
        return (prefix + b"\x00" + _hash(GENESIS) + _le(0) + _hash(GENESIS)
                + _le(4) + _hash(STATE_TIP) + _le(0x500050005, 8)
                + _le(4) + _le(20_000_000_000, 8) + bytes.fromhex(ROOT))
    if kind == "payment":
        return (prefix + b"\x01" + _hash(GENESIS) + _le(3980) + _hash(ANCHOR)
                + _le(3992) + _hash(TIP) + _le(0x800080008, 8)
                + _le(3991) + _hash(BLOCK) + _hash(TXID)
                + _le(1) + _le(6102, 8) + b"\x16" + bytes.fromhex(SCRIPT))
    raise ValueError("unknown Testnet4 proof kind")


def verify(kind: str, proof: Path, verifier: Path, trusted_digest: str) -> dict:
    journal = expected(kind)
    if (
        not isinstance(trusted_digest, str)
        or len(trusted_digest) != 64
        or not all(c in "0123456789abcdef" for c in trusted_digest)
    ):
        raise ValueError("untrusted verifier binary")
    verifier = verifier.resolve(strict=True)
    with verifier.open("rb") as stream:
        if not hmac.compare_digest(hashlib.file_digest(stream, "sha256").hexdigest(), trusted_digest):
            raise ValueError("untrusted verifier binary")
    with proof.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("invalid proof size")
    digest = sha256(raw).hexdigest()
    jhash = sha256(journal).hexdigest()
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "receipt"
        copy.write_bytes(raw)
        result = subprocess.run(
            [str(verifier), "verify", IMAGE, journal.hex(), digest, str(copy)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False,
        )
    line = (f"verified={journal[5]} controls=3 journal_sha256={jhash} "
            f"proof_sha256={digest}\n").encode("ascii")
    if result.returncode or result.stdout != line:
        raise ValueError("Testnet4 STARK rejected")
    statement = (
        dict(height=4, tip=STATE_TIP, chainwork=0x500050005, utxos=4,
             total_sats=20_000_000_000, utxo_commitment=ROOT)
        if kind == "state" else
        dict(anchor_height=3980, anchor=ANCHOR, height=3991, block=BLOCK,
             tip_height=3992, tip=TIP, confirmations=2, confirmation_work=0x800080008,
             txid=TXID, vout=1, sats=6102, script_pubkey=SCRIPT)
    )
    return dict(kind=kind, network="testnet4", statement=statement, image_id=IMAGE,
                proof_sha256=digest, journal_sha256=jhash, verified_stark=True,
                status="STAGING_ONLY", security="UNVERIFIED", canonical_chain=False,
                release_qualified=False, settlement_authorized=False)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kind", choices=("state", "payment"))
    p.add_argument("proof", type=Path)
    p.add_argument("--verifier", type=Path, required=True)
    p.add_argument("--trusted-sha256", required=True)
    args = p.parse_args()
    try:
        report = verify(args.kind, args.proof, args.verifier, args.trusted_sha256)
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        p.error(str(exc))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
