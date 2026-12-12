"""Local authenticated W5 delivery benchmark. Only aggregate results leave CI."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from espressovm.artifact_admission import (
    ArtifactAdmissionError, PqgcArtifactClient, W5_BYTES, W5_CORE_SHA256,
    statement_context_sha256,
)
from vectors import fixture


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def authenticate(key, record, tag):
    if not hmac.compare_digest(hmac.digest(key, canonical(record), "sha256"), tag):
        raise ValueError("session integrity")


def reject(call, expected):
    try:
        call()
    except expected:
        return
    raise AssertionError("negative control accepted")


def run(root, exe, script, case):
    assert digest(script) == W5_CORE_SHA256
    assert case in ("valid0", "valid1")
    start = time.monotonic()
    record = fixture(int(case[-1]))
    context = statement_context_sha256(record.statement, network="regtest")
    sid = secrets.token_hex(32)
    key = secrets.token_bytes(32)  # one trusted controller, never sent to child processes
    source = root / "producer"
    source.mkdir(mode=0o700)
    spool = root / "receiver"
    ct = source / "ciphertext.bin"
    cmd = ["/usr/bin/time", "-f", "peak_kib=%M wall=%e", str(exe),
           "--exact", "pqgc05_release", "--nocapture"]
    env = dict(os.environ, CASE=case, SESSION=str(source), ACTION="produce")
    with (root / "producer.log").open("w") as log, subprocess.Popen(
            cmd, env=env, stdout=log, stderr=subprocess.STDOUT) as producer:
        while not (source / "ready").exists():
            if producer.poll() is not None:
                for line in (root / "producer.log").read_text().splitlines():
                    if line.startswith(("profile ", "geometry ", "peak_kib=", "Command terminated")):
                        print(line)
                    match = re.search(r"panicked at ([\w./-]+:\d+:\d+)", line)
                    if match:
                        print("failure site", match[1])
                raise RuntimeError(f"producer status={producer.returncode} bytes={ct.stat().st_size if ct.exists() else 0}")
            time.sleep(0.05)
        assert ct.stat().st_size == W5_BYTES
        assert (source / "setup").stat().st_size == 48 + 64*112359
        pre = dict(session=sid, context=context, profile="W5",
                   proof=digest(source / "proof"), setup=digest(source / "setup"),
                   ciphertext=digest(ct))
        tag = hmac.digest(key, canonical(pre), "sha256")
        (root / "commitment").write_bytes(canonical(pre) + tag)
        (source / "committed").touch(exist_ok=False)
        assert producer.wait(timeout=300) == 0
    output = (root / "producer.log").read_text()
    for line in output.splitlines():
        if line.startswith(("produce ", "geometry ", "profile ", "selection_us=", "peak_kib=")):
            print(line, flush=True)
    input_hash = re.search(r"input_sha256=([a-f0-9]{64})", output)[1]
    reported = case == "valid0"
    receipt = dict(schema="pqgc03-public-export/v1", producer_session_id=sid,
                   ciphertext_sha256=pre["ciphertext"], ciphertext_bytes=W5_BYTES,
                   gates=1203420965, ands=334211684, input_sha256=input_hash,
                   output_sha256=hashlib.sha256(bytes([reported])).hexdigest(),
                   acceptance=reported, source_commit="7dfe7b49ec86da49ca4d88652937998d251cbb2a",
                   mode="direct-sparse-w5")
    (root / "receipt").write_bytes(canonical(receipt))
    manifest = root / "manifest"
    subprocess.run([sys.executable, "-I", str(script), "pack", "--profile", "W5",
                    "--ciphertext", str(ct), "--out", str(manifest),
                    "--context-sha256", context, "--public-receipt", str(root / "receipt"),
                    "--chunk-bytes", str(16*1024**2)], check=True, stdout=subprocess.DEVNULL)
    opts = dict(expected_manifest_sha256=digest(manifest), expected_profile="W5")
    args = (record.statement, manifest, spool)
    client = PqgcArtifactClient(script, timeout_seconds=600)
    then = time.monotonic()
    reject(lambda: client.receive(fixture(1-int(case[-1])).statement, manifest, spool,
                                  ct, **opts), ArtifactAdmissionError)
    admission = client.receive(*args, ct, **opts)
    assert admission.session_id == sid and admission.ciphertext_sha256 == pre["ciphertext"]
    ct.unlink()
    target = spool / sid
    assert client.inspect(*args, **opts).handoff_state == "verified"
    delivery = dict(pre, manifest=digest(manifest), selected=digest(source / "selected"),
                    input_hash=input_hash)
    packet_tag = hmac.digest(key, canonical(delivery), "sha256")
    reject(lambda: authenticate(key, dict(delivery, session=secrets.token_hex(32)), packet_tag),
           ValueError)
    reject(lambda: authenticate(key, dict(delivery, selected="00"*32), packet_tag), ValueError)
    assert (source / "selected").stat().st_size == 112358*16
    for name in ("proof", "setup", "selected"):
        shutil.copyfile(source / name, target / name)
    observed = dict(pre, session=admission.session_id, context=admission.context_sha256,
                    setup=digest(target / "setup"), proof=digest(target / "proof"),
                    ciphertext=admission.ciphertext_sha256)
    authenticate(key, observed, tag)
    authenticate(key, dict(delivery, **observed, selected=digest(target / "selected")), packet_tag)
    request = secrets.token_hex(32)
    assert client.claim(*args, request_id=request, **opts).handoff_state == "handed_off"
    reject(lambda: client.claim(*args, request_id=secrets.token_hex(32), **opts),
           ArtifactAdmissionError)
    # The transport permits same-request retries. Enforce single execution too.
    def consume():
        with (target / "consumed").open("xb") as f:
            f.write(bytes.fromhex(request))
            f.flush()
            os.fsync(f.fileno())
    consume()
    reject(consume, FileExistsError)
    admission_seconds = time.monotonic() - then
    print("admitted", case, "seconds", round(admission_seconds, 3), flush=True)
    result = subprocess.run(cmd, env=dict(env, SESSION=str(target), ACTION="evaluate"),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in result.stdout.splitlines():
        if line.startswith(("evaluate ", "profile ", "peak_kib=")):
            print(line, flush=True)
        match = re.search(r"panicked at ([\w./-]+:\d+:\d+)", line)
        if match:
            print("evaluator failure site", match[1])
    result.check_returncode()
    assert f"input_sha256={input_hash}" in result.stdout
    assert f"evaluate accept={str(reported).lower()} nonfree=334211684 " in result.stdout
    print("session", json.dumps(dict(case=case, accepted=reported, seconds=round(time.monotonic()-start,3),
          ciphertext_bytes=W5_BYTES, manifest_bytes=manifest.stat().st_size,
          setup_bytes=(target/"setup").stat().st_size, selected_bytes=(target/"selected").stat().st_size,
          proof_bytes=(target/"proof").stat().st_size, tags_bytes=len(tag)+len(packet_tag),
          negative_controls=5, settlement_authorized=False), sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3])
