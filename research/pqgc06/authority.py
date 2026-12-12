"""Trusted local controller experiment. All actors share an operator and private pipes."""
from hashlib import sha256
from pathlib import Path
import hmac
import json
import secrets
import shutil
import subprocess
import sys
import tempfile

from authority_probe import controller, label_hash, require

w5 = controller()
from vectors import fixture

if not __debug__:
    raise RuntimeError("test assertions required")


def digest(x):
    return sha256(x).hexdigest()


def authenticated(key, record):
    tag = hmac.digest(key, w5.canonical(record), "sha256")
    w5.authenticate(key, record, tag)
    return tag


def evaluate(binary, frame, bits, selected, op="eval"):
    return subprocess.check_output([binary, op], input=frame[:256]+bits+selected,
                                   stderr=subprocess.DEVNULL, timeout=10)


class Session:
    def __init__(self, binary, context, producer="and"):
        self.binary = binary
        seed = secrets.token_bytes(32)
        self.mac = secrets.token_bytes(32)
        self.process = subprocess.Popen([binary, producer], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.process.stdin.write(seed)
        self.process.stdin.flush()
        f = self.frame = self.process.stdout.read(320)
        require(len(f) == 320, "setup")
        self.locks = (f[256:288], f[288:])
        profile = dict(gsv="af374b4a5bb5a805ecaea749c61ff446986e8f10",
                       binary=digest(Path(binary).read_bytes()), capacity=16,
                       constants=["false:0", "true:1"], inputs=["native:2", "policy:3"],
                       gates=["AND(2,3)->4"], outputs=["4:false=reject,true=release"],
                       label="pqgc05/whir/label/v1:index2", script="SHA256(raw16LE)",
                       mode="AesCcrGateHasher/seed32/private", context=digest(context),
                       session=secrets.token_hex(32), setup=digest(f[:240]),
                       ciphertext=digest(f[240:256]), locks=digest(f[256:]))
        # Model a producer who can authenticate an arbitrary frame under this profile.
        self.tag = authenticated(self.mac, profile)
        self.profile = profile
        self.sid = digest(w5.canonical(profile))
        # A different process recomputes *AND* including BOTH truth-indexed hashes.
        audit = subprocess.check_output([binary, "and"], input=seed+b"\2",
                                        stderr=subprocess.DEVNULL, timeout=10)
        self.approved = hmac.compare_digest(audit[:320], f)
        self.audited_frame = digest(audit[:320])
        self.pair = (audit[320:336], audit[336:352])  # setup auditor only
        if self.approved:
            for i, raw in enumerate(self.pair):
                require(len(raw) == 16 and sha256(raw).digest() == self.locks[i]
                        and label_hash(f[:16], 2, bool(i), raw) == f[176+i*32:208+i*32],
                        "setup audit")
            require(self.locks[0] != self.locks[1], "ambiguous locks")

    def select(self, bits):
        out, _ = self.process.communicate(b"\1"+bits, timeout=10)
        require(self.process.returncode == 0 and len(out) == 32, "selection")
        return out

    def packet(self, frame, bits, selected, request):
        return dict(domain=self.domain, profile=self.sid, frame=digest(frame),
                    request=digest(request), bits=bits.hex(), selected=digest(selected))

    def receive(self, frame, bits, selected, request, tag):
        w5.authenticate(self.mac, self.packet(frame, bits, selected, request), tag)
        require(self.approved and digest(frame) == self.audited_frame, "unaudited frame")
        return evaluate(self.binary, frame, bits, selected)

    def retire(self):
        self.process.communicate(b"\0", timeout=10)
        require(self.process.returncode == 0, "retire")

    def register(self, root, script, policy):
        require(self.approved, "refuse before funding")
        w5.authenticate(self.mac, self.profile, self.tag)
        require(self.sid == digest(w5.canonical(self.profile)) and
                self.audited_frame == digest(self.frame), "setup changed")
        self.root = root
        self.script, self.policy = digest(script), policy
        self.domain = digest(w5.canonical([self.sid, self.script, policy]))
        self.key = secrets.token_bytes(32)
        self.used = False
        require(self.claim("init", b"") == 0, "registration")

    def claim(self, op, request):
        payload = [self.domain, self.script, self.policy, digest(request), op]
        return subprocess.run([sys.executable, Path(__file__).with_name("claim.py"), self.root],
                              input=json.dumps(payload).encode(), stderr=subprocess.DEVNULL,
                              timeout=20).returncode

    def decide(self, bits, request, *, test_delivery=False):
        require(self.claim("claim", bits+request) == 0, "spent or unavailable")
        selected = self.select(bits)
        fields = (self.frame, bits, selected, request)
        tag = authenticated(self.mac, self.packet(*fields))
        if test_delivery:
            for i, buf in enumerate(fields):
                changed = list(fields)
                changed[i] = bytes([buf[0] ^ 1]) + buf[1:]
                try:
                    self.receive(*changed, tag)
                except ValueError:
                    continue
                raise RuntimeError("changed delivery")
        out = self.receive(*fields, tag)
        require(len(out) == 17 and out[0] in (0, 1), "decode")
        bit, raw = out[0], out[1:]
        require(sha256(raw).digest() == self.locks[bit], "script preimage")
        data = dict(domain=self.domain, branch=bit, request=digest(request), label=digest(raw))
        return bit, raw, authenticated(self.key, data)

    def authorize(self, grant, request):
        bit, raw, tag = grant
        w5.authenticate(self.key, dict(domain=self.domain, branch=bit, request=digest(request),
                                       label=digest(raw)), tag)
        require(not self.used and sha256(raw).digest() == self.locks[bit], "used or invalid")
        self.used = True
        return bit, raw


def run(binary, root):
    r = fixture()
    totals = {}
    for mode in ("and", "swap", "or"):
        for n in range(4):
            s = Session(binary, r.encode(), mode)
            assert s.approved == (mode == "and")
            bits = bytes([n >> 1, n & 1])
            want = int(all(bits))
            try:
                w5.authenticate(s.mac, dict(s.profile, setup="0"*64), s.tag)
            except ValueError:
                pass
            else:
                raise RuntimeError("post-auth tamper")
            if s.approved:
                # Complete hash-only witness known at setup, with no selection.
                script = b"\xa8\x20"+s.locks[0]+b"\x87"
                assert sha256(s.pair[0]).digest() == script[2:34]
                s.register(root, script, r.policy.digest())
                grant = s.decide(bits, r.encode(), test_delivery=True)
                actual = s.authorize(grant, r.encode())[0]
                assert s.claim("claim", bits+r.encode()) == 10
            else:
                # Quarantined delivery control only. Never register or fund these frames.
                s.domain = s.sid
                selected = s.select(bits)
                actual = evaluate(binary, s.frame, bits, selected,
                                  "eval-or" if mode == "or" else "eval")[0]
                if mode == "or":
                    totals[f"or_strict_and_{n}"] = evaluate(binary, s.frame, bits, selected)[0]
            assert actual == (int(any(bits)) if mode == "or" else want ^ (mode == "swap"))
            totals[mode+str(n)] = dict(authenticated=True, reconstructed=s.approved,
                                       decoded=actual, fixture_equal=actual == want)
    s = Session(binary, r.encode())
    s.register(root, b"crash"+s.frame, r.policy.digest())
    db, nv = root/"ledger.db", root/(s.domain+".nv")
    shutil.copyfile(db, root/"before")
    before = nv.read_bytes()
    assert s.claim("crash", b"test") == 11
    s.retire()
    assert s.claim("claim", b"test") == 10
    for suffix in ("-wal", "-shm"):
        assert not Path(str(db)+suffix).exists()
    shutil.copyfile(root/"before", db)
    assert s.claim("claim", b"test") == 10
    nv.write_bytes(before)
    assert s.claim("claim", b"test") == 0  # counterexample, no second delivery
    return dict(cases=totals, setup_hash_only_complete=4, post_auth_denied=12, delivery_denied=16,
                restart_denied=4, crash_retired=True, database_restore_denied=True,
                joint_restore_reclaimed=True, settlement_authorized=False)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print("PQGC06 A", json.dumps(run(sys.argv[1], Path(tmp)), sort_keys=True))
