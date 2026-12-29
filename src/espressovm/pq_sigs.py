"""Pure-Python stdlib NIST Post-Quantum Digital Signatures (FIPS 204 & FIPS 205).

Implements exact NIST-standardized post-quantum signatures with ZERO external
dependencies (Python stdlib `hashlib` + `hmac` only), bit-for-bit cross-validated
against official Rust crates `fips204 0.5.0` and `fips205 0.5.0`:

  1. **ML-DSA-44 (NIST FIPS 204, Security Category 2):**
     - `pk = 1,312 B`, `sk = 2,560 B`, `sig = 2,420 B`
     - Module-lattice (Dilithium) signature using SHAKE128 / SHAKE256.
  2. **SLH-DSA-SHA2-128f (NIST FIPS 205, Security Category 1, fast signing):**
     - `pk = 32 B`, `sk = 64 B`, `sig = 17,088 B`
     - Stateless hash-based (SPHINCS+) signature using SHA-256 only.
  3. **SLH-DSA-SHA2-128s (NIST FIPS 205, Security Category 1, small signature):**
     - `pk = 32 B`, `sk = 64 B`, `sig = 7,856 B`
     - Stateless hash-based (SPHINCS+) signature using SHA-256 only.

Intended strictly for research prototyping, isolated loopback multi-process BFT
disclosure tests, and independent BitVMArena public-key certificate verification.
NOT constant-time (use native constant-time Rust/C libraries such as `fips204`
and `fips205` in production deployments).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac


# ===========================================================================
# 1. NIST FIPS 204 — ML-DSA-44 (k=4, l=4, eta=2, tau=39, gamma1=2^17, omega=80)
# ===========================================================================

_Q = 8380417
_N = 256
_D = 13
_K = 4
_L = 4
_ETA = 2
_TAU = 39
_BETA = _TAU * _ETA  # 78
_GAMMA1 = 1 << 17    # 131072
_GAMMA2 = (_Q - 1) // 88  # 95232
_OMEGA = 80
_CTILDE_BYTES = 32
_ROOT_OF_UNITY = 1753
_INV_256 = pow(_N, _Q - 2, _Q)

ML_DSA_44_PK_BYTES = 32 + _K * 320  # 1312
ML_DSA_44_SK_BYTES = 32 + 32 + 64 + (_L + _K) * 96 + _K * 416  # 2560
ML_DSA_44_SIG_BYTES = _CTILDE_BYTES + _L * 576 + (_OMEGA + _K)  # 2420


def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_ZETAS: tuple[int, ...] = tuple(
    pow(_ROOT_OF_UNITY, _bitrev8(i), _Q) for i in range(_N)
)


def _ntt(poly: list[int]) -> list[int]:
    w = [c % _Q for c in poly]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < _N:
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % _Q
                u = w[j]
                w[j] = (u + t) % _Q
                w[j + length] = (u - t) % _Q
            start += 2 * length
        length >>= 1
    return w


def _inv_ntt(poly: list[int]) -> list[int]:
    w = [c % _Q for c in poly]
    m = 256
    length = 1
    while length < _N:
        start = 0
        while start < _N:
            m -= 1
            z = (_Q - _ZETAS[m]) % _Q
            for j in range(start, start + length):
                u = w[j]
                v = w[j + length]
                w[j] = (u + v) % _Q
                w[j + length] = (z * ((u - v) % _Q)) % _Q
            start += 2 * length
        length <<= 1
    return [(c * _INV_256) % _Q for c in w]


def _ntt_mul(a: list[int], b: list[int]) -> list[int]:
    return [(x * y) % _Q for x, y in zip(a, b)]


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % _Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % _Q for x, y in zip(a, b)]


def _mod_pm(r: int, alpha: int) -> int:
    rem = r % alpha
    if rem > (alpha >> 1):
        rem -= alpha
    return rem


def _centered(c: int) -> int:
    c %= _Q
    if c > (_Q - 1) // 2:
        c -= _Q
    return c


def _inf_norm_poly(poly: list[int]) -> int:
    return max(abs(_centered(c)) for c in poly)


def _inf_norm_vec(vec: list[list[int]]) -> int:
    return max(_inf_norm_poly(p) for p in vec)


def _power2round(r: int) -> tuple[int, int]:
    r %= _Q
    r0 = _mod_pm(r, 1 << _D)
    r1 = (r - r0) >> _D
    return r1, r0


def _decompose(r: int) -> tuple[int, int]:
    r %= _Q
    r0 = _mod_pm(r, 2 * _GAMMA2)
    if r - r0 == _Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * _GAMMA2), r0


def _high_bits(r: int) -> int:
    return _decompose(r)[0]


def _low_bits(r: int) -> int:
    return _decompose(r)[1]


def _make_hint(z: int, r: int) -> int:
    return 1 if _high_bits(r) != _high_bits((r + z) % _Q) else 0


def _use_hint(h: int, r: int) -> int:
    m = (_Q - 1) // (2 * _GAMMA2)  # 44
    r1, r0 = _decompose(r)
    if h == 1:
        if r0 > 0:
            return (r1 + 1) % m
        return (r1 - 1) % m
    return r1


def _rej_ntt_poly(seed: bytes) -> list[int]:
    # 900 bytes is ample for 256 rejections (<0.5% rejection rate per 3 bytes)
    stream = hashlib.shake_128(seed).digest(1024)
    out: list[int] = []
    pos = 0
    while len(out) < _N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) + 512)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        val = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
        if val < _Q:
            out.append(val)
    return out


def _rej_bounded_poly_eta2(seed: bytes) -> list[int]:
    stream = hashlib.shake_256(seed).digest(256)
    out: list[int] = []
    pos = 0
    while len(out) < _N:
        if pos >= len(stream):
            stream = hashlib.shake_256(seed).digest(len(stream) + 128)
        b = stream[pos]
        pos += 1
        z0 = b & 0x0F
        z1 = b >> 4
        if z0 < 15:
            out.append((_ETA - (z0 % 5)) % _Q)
        if z1 < 15 and len(out) < _N:
            out.append((_ETA - (z1 % 5)) % _Q)
    return out


def _expand_a(rho: bytes) -> list[list[list[int]]]:
    return [
        [_rej_ntt_poly(rho + bytes([s, r])) for s in range(_L)]
        for r in range(_K)
    ]


def _expand_s(rho_prime: bytes) -> tuple[list[list[int]], list[list[int]]]:
    s1 = [_rej_bounded_poly_eta2(rho_prime + r.to_bytes(2, "little")) for r in range(_L)]
    s2 = [_rej_bounded_poly_eta2(rho_prime + (r + _L).to_bytes(2, "little")) for r in range(_K)]
    return s1, s2


def _bit_pack_unsigned(poly: list[int], bits: int) -> bytes:
    buf = 0
    nbits = 0
    out = bytearray()
    mask = (1 << bits) - 1
    for c in poly:
        buf |= (c & mask) << nbits
        nbits += bits
        while nbits >= 8:
            out.append(buf & 0xFF)
            buf >>= 8
            nbits -= 8
    return bytes(out)


def _bit_unpack_unsigned(data: bytes, bits: int) -> list[int]:
    buf = 0
    nbits = 0
    pos = 0
    mask = (1 << bits) - 1
    out: list[int] = []
    for _ in range(_N):
        while nbits < bits:
            buf |= data[pos] << nbits
            pos += 1
            nbits += 8
        out.append(buf & mask)
        buf >>= bits
        nbits -= bits
    return out


def _bit_pack_signed(poly: list[int], a: int, b: int) -> bytes:
    bits = (a + b).bit_length()
    return _bit_pack_unsigned([b - _centered(c) for c in poly], bits)


def _bit_unpack_signed(data: bytes, a: int, b: int) -> list[int]:
    bits = (a + b).bit_length()
    return [(b - v) % _Q for v in _bit_unpack_unsigned(data, bits)]


def _expand_mask(rho_pp: bytes, kappa: int) -> list[list[int]]:
    # gamma1 = 2^17 => bits = 18 => 576 bytes per polynomial
    out: list[list[int]] = []
    for r in range(_L):
        raw = hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(576)
        out.append(_bit_unpack_signed(raw, _GAMMA1 - 1, _GAMMA1))
    return out


def _sample_in_ball(ctilde: bytes) -> list[int]:
    stream = hashlib.shake_256(ctilde).digest(256)
    sign_bits = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * _N
    for i in range(_N - _TAU, _N):
        while True:
            if pos >= len(stream):
                stream = hashlib.shake_256(ctilde).digest(len(stream) + 128)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (_Q - 1) if (sign_bits & 1) else 1
        sign_bits >>= 1
    return c


def _w1_encode(w1: list[list[int]]) -> bytes:
    # For ML-DSA-44: (Q-1)/(2*gamma2)-1 = 43 => 6 bits per coefficient => 192 bytes/poly
    return b"".join(_bit_pack_unsigned(p, 6) for p in w1)


def _pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    return rho + b"".join(_bit_pack_unsigned(p, 10) for p in t1)


def _pk_decode(pk: bytes) -> tuple[bytes, list[list[int]]]:
    if len(pk) != ML_DSA_44_PK_BYTES:
        raise ValueError(f"invalid ML-DSA-44 pk length: {len(pk)}")
    rho = pk[:32]
    t1 = [_bit_unpack_unsigned(pk[32 + i * 320 : 32 + (i + 1) * 320], 10) for i in range(_K)]
    return rho, t1


def _sk_encode(
    rho: bytes,
    key_k: bytes,
    tr: bytes,
    s1: list[list[int]],
    s2: list[list[int]],
    t0: list[list[int]],
) -> bytes:
    parts = [rho, key_k, tr]
    for p in s1:
        parts.append(_bit_pack_signed(p, _ETA, _ETA))
    for p in s2:
        parts.append(_bit_pack_signed(p, _ETA, _ETA))
    for p in t0:
        parts.append(_bit_pack_signed(p, (1 << (_D - 1)) - 1, 1 << (_D - 1)))
    return b"".join(parts)


def _sk_decode(sk: bytes) -> tuple[bytes, bytes, bytes, list[list[int]], list[list[int]], list[list[int]]]:
    if len(sk) != ML_DSA_44_SK_BYTES:
        raise ValueError(f"invalid ML-DSA-44 sk length: {len(sk)}")
    rho = sk[0:32]
    key_k = sk[32:64]
    tr = sk[64:128]
    off = 128
    s1: list[list[int]] = []
    for _ in range(_L):
        s1.append(_bit_unpack_signed(sk[off : off + 96], _ETA, _ETA))
        off += 96
    s2: list[list[int]] = []
    for _ in range(_K):
        s2.append(_bit_unpack_signed(sk[off : off + 96], _ETA, _ETA))
        off += 96
    t0: list[list[int]] = []
    for _ in range(_K):
        t0.append(_bit_unpack_signed(sk[off : off + 416], (1 << (_D - 1)) - 1, 1 << (_D - 1)))
        off += 416
    return rho, key_k, tr, s1, s2, t0


def _hint_bit_pack(h: list[list[int]]) -> bytes:
    y = bytearray(_OMEGA + _K)
    idx = 0
    for i in range(_K):
        for j in range(_N):
            if h[i][j] != 0:
                y[idx] = j
                idx += 1
        y[_OMEGA + i] = idx
    return bytes(y)


def _hint_bit_unpack(y: bytes) -> list[list[int]] | None:
    if len(y) != _OMEGA + _K:
        return None
    h = [[0] * _N for _ in range(_K)]
    idx = 0
    for i in range(_K):
        limit = y[_OMEGA + i]
        if limit < idx or limit > _OMEGA:
            return None
        first = idx
        while idx < limit:
            if idx > first and y[idx] <= y[idx - 1]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for j in range(idx, _OMEGA):
        if y[j] != 0:
            return None
    return h


def _sig_encode(ctilde: bytes, z: list[list[int]], h: list[list[int]]) -> bytes:
    return (
        ctilde
        + b"".join(_bit_pack_signed(p, _GAMMA1 - 1, _GAMMA1) for p in z)
        + _hint_bit_pack(h)
    )


def _sig_decode(sig: bytes) -> tuple[bytes, list[list[int]], list[list[int]]] | None:
    if len(sig) != ML_DSA_44_SIG_BYTES:
        return None
    ctilde = sig[:_CTILDE_BYTES]
    off = _CTILDE_BYTES
    z: list[list[int]] = []
    for _ in range(_L):
        z.append(_bit_unpack_signed(sig[off : off + 576], _GAMMA1 - 1, _GAMMA1))
        off += 576
    h = _hint_bit_unpack(sig[off:])
    if h is None:
        return None
    return ctilde, z, h


def _mat_vec_mul_ntt(a_hat: list[list[list[int]]], v_hat: list[list[int]]) -> list[list[int]]:
    out: list[list[int]] = []
    for row in a_hat:
        acc = [0] * _N
        for a_ij, v_j in zip(row, v_hat):
            prod = _ntt_mul(a_ij, v_j)
            acc = _poly_add(acc, prod)
        out.append(acc)
    return out


def ml_dsa_44_keygen_from_seed(xi: bytes) -> tuple[bytes, bytes]:
    """FIPS 204 Algorithm 6 ML-DSA.KeyGen_internal for ML-DSA-44."""
    if len(xi) != 32:
        raise ValueError("ML-DSA-44 seed xi must be 32 bytes")
    h = hashlib.shake_256(xi + bytes([_K, _L])).digest(128)
    rho, rho_prime, key_k = h[0:32], h[32:96], h[96:128]
    a_hat = _expand_a(rho)
    s1, s2 = _expand_s(rho_prime)
    s1_hat = [_ntt(p) for p in s1]
    t_hat = _mat_vec_mul_ntt(a_hat, s1_hat)
    t = [_poly_add(_inv_ntt(t_hat[i]), s2[i]) for i in range(_K)]
    t1: list[list[int]] = []
    t0: list[list[int]] = []
    for poly in t:
        p1: list[int] = []
        p0: list[int] = []
        for c in poly:
            c1, c0 = _power2round(c)
            p1.append(c1)
            p0.append(c0 % _Q)
        t1.append(p1)
        t0.append(p0)
    pk = _pk_encode(rho, t1)
    tr = hashlib.shake_256(pk).digest(64)
    sk = _sk_encode(rho, key_k, tr, s1, s2, t0)
    return pk, sk


def ml_dsa_44_sign(
    sk: bytes,
    message: bytes,
    *,
    ctx: bytes = b"",
    rnd: bytes = b"\x00" * 32,
) -> bytes:
    """FIPS 204 Algorithm 2 + 7 ML-DSA-44 pure signature (deterministic if rnd=0^32)."""
    if len(ctx) > 255 or len(rnd) != 32:
        raise ValueError("invalid ML-DSA-44 ctx or rnd length")
    m_prime = bytes([0, len(ctx)]) + ctx + message
    rho, key_k, tr, s1, s2, t0 = _sk_decode(sk)
    s1_hat = [_ntt(p) for p in s1]
    s2_hat = [_ntt(p) for p in s2]
    t0_hat = [_ntt(p) for p in t0]
    a_hat = _expand_a(rho)
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    rho_pp = hashlib.shake_256(key_k + rnd + mu).digest(64)

    kappa = 0
    for _ in range(814):
        y = _expand_mask(rho_pp, kappa)
        kappa += _L
        y_hat = [_ntt(p) for p in y]
        w = [_inv_ntt(p) for p in _mat_vec_mul_ntt(a_hat, y_hat)]
        w1 = [[_high_bits(c) for c in p] for p in w]
        ctilde = hashlib.shake_256(mu + _w1_encode(w1)).digest(_CTILDE_BYTES)
        c_poly = _sample_in_ball(ctilde)
        c_hat = _ntt(c_poly)
        cs1 = [_inv_ntt(_ntt_mul(c_hat, p)) for p in s1_hat]
        cs2 = [_inv_ntt(_ntt_mul(c_hat, p)) for p in s2_hat]
        z = [_poly_add(y[i], cs1[i]) for i in range(_L)]
        if _inf_norm_vec(z) >= _GAMMA1 - _BETA:
            continue
        w_minus_cs2 = [_poly_sub(w[i], cs2[i]) for i in range(_K)]
        r0 = [[_low_bits(c) for c in p] for p in w_minus_cs2]
        if max(abs(c) for p in r0 for c in p) >= _GAMMA2 - _BETA:
            continue
        ct0 = [_inv_ntt(_ntt_mul(c_hat, p)) for p in t0_hat]
        if _inf_norm_vec(ct0) >= _GAMMA2:
            continue
        neg_ct0 = [[(_Q - c) % _Q for c in p] for p in ct0]
        w_minus_cs2_plus_ct0 = [_poly_add(w_minus_cs2[i], ct0[i]) for i in range(_K)]
        h = [
            [_make_hint(neg_ct0[i][j], w_minus_cs2_plus_ct0[i][j]) for j in range(_N)]
            for i in range(_K)
        ]
        if sum(sum(p) for p in h) > _OMEGA:
            continue
        return _sig_encode(ctilde, z, h)
    raise RuntimeError("ML-DSA-44 signing exceeded rejection bound")


def ml_dsa_44_verify(pk: bytes, message: bytes, sig: bytes, *, ctx: bytes = b"") -> bool:
    """FIPS 204 Algorithm 3 + 8 ML-DSA-44 signature verification."""
    if len(ctx) > 255 or len(pk) != ML_DSA_44_PK_BYTES or len(sig) != ML_DSA_44_SIG_BYTES:
        return False
    decoded = _sig_decode(sig)
    if decoded is None:
        return False
    ctilde, z, h = decoded
    if _inf_norm_vec(z) >= _GAMMA1 - _BETA:
        return False
    rho, t1 = _pk_decode(pk)
    m_prime = bytes([0, len(ctx)]) + ctx + message
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    a_hat = _expand_a(rho)
    c_hat = _ntt(_sample_in_ball(ctilde))
    z_hat = [_ntt(p) for p in z]
    az_hat = _mat_vec_mul_ntt(a_hat, z_hat)
    t1_scaled_hat = [_ntt([(c << _D) % _Q for c in p]) for p in t1]
    w_approx = [
        _inv_ntt(_poly_sub(az_hat[i], _ntt_mul(c_hat, t1_scaled_hat[i])))
        for i in range(_K)
    ]
    w1_prime = [
        [_use_hint(h[i][j], w_approx[i][j]) for j in range(_N)]
        for i in range(_K)
    ]
    ctilde_prime = hashlib.shake_256(mu + _w1_encode(w1_prime)).digest(_CTILDE_BYTES)
    return hmac.compare_digest(ctilde, ctilde_prime)


# ===========================================================================
# 2. NIST FIPS 205 — SLH-DSA-SHA2-128f & SLH-DSA-SHA2-128s (SHA-256 Category 1)
# ===========================================================================

@dataclass(frozen=True)
class SlhDsaParams:
    name: str
    n: int       # 16
    h: int       # 66 (128f) or 63 (128s)
    d: int       # 22 (128f) or 7 (128s)
    hp: int      # h // d: 3 (128f) or 9 (128s)
    a: int       # 6 (128f) or 12 (128s)
    k: int       # 33 (128f) or 14 (128s)
    lg_w: int    # 4 (w = 16)
    m: int       # 34 (128f) or 30 (128s)

    @property
    def w(self) -> int:
        return 1 << self.lg_w

    @property
    def len1(self) -> int:
        return (8 * self.n + self.lg_w - 1) // self.lg_w  # 32

    @property
    def len2(self) -> int:
        return ((self.len1 * (self.w - 1)).bit_length() - 1) // self.lg_w + 1  # 3

    @property
    def wots_len(self) -> int:
        return self.len1 + self.len2  # 35

    @property
    def pk_bytes(self) -> int:
        return 2 * self.n  # 32

    @property
    def sk_bytes(self) -> int:
        return 4 * self.n  # 64

    @property
    def sig_bytes(self) -> int:
        return self.n * (1 + self.k * (1 + self.a) + self.h + self.d * self.wots_len)


SLH_DSA_SHA2_128F = SlhDsaParams(
    name="SLH-DSA-SHA2-128f", n=16, h=66, d=22, hp=3, a=6, k=33, lg_w=4, m=34
)
SLH_DSA_SHA2_128S = SlhDsaParams(
    name="SLH-DSA-SHA2-128s", n=16, h=63, d=7, hp=9, a=12, k=14, lg_w=4, m=30
)

_ADRS_WOTS_HASH = 0
_ADRS_WOTS_PK = 1
_ADRS_TREE = 2
_ADRS_FORS_TREE = 3
_ADRS_FORS_ROOTS = 4
_ADRS_WOTS_PRF = 5
_ADRS_FORS_PRF = 6


class _Adrs:
    """FIPS 205 Section 4.2 32-byte ADRS with 22-byte SHA2 compressed view."""

    __slots__ = ("b",)

    def __init__(self, init: bytearray | None = None) -> None:
        self.b = bytearray(32) if init is None else bytearray(init)

    def copy(self) -> _Adrs:
        return _Adrs(self.b)

    def set_layer(self, layer: int) -> None:
        self.b[0:4] = layer.to_bytes(4, "big")

    def set_tree(self, tree: int) -> None:
        self.b[4:16] = tree.to_bytes(12, "big")

    def set_type_and_clear(self, adrs_type: int) -> None:
        self.b[16:20] = adrs_type.to_bytes(4, "big")
        self.b[20:32] = b"\x00" * 12

    def set_key_pair(self, kp: int) -> None:
        self.b[20:24] = kp.to_bytes(4, "big")

    def get_key_pair(self) -> int:
        return int.from_bytes(self.b[20:24], "big")

    def set_chain(self, chain: int) -> None:
        self.b[24:28] = chain.to_bytes(4, "big")

    def set_tree_height(self, height: int) -> None:
        self.b[24:28] = height.to_bytes(4, "big")

    def set_hash(self, h: int) -> None:
        self.b[28:32] = h.to_bytes(4, "big")

    def set_tree_index(self, idx: int) -> None:
        self.b[28:32] = idx.to_bytes(4, "big")

    def get_tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self) -> bytes:
        # ADRS^c = layer[3] || tree[4..12] || type[19] || bytes[20..32] (22 bytes)
        return bytes(self.b[3:4] + self.b[8:16] + self.b[19:20] + self.b[20:32])


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _sha256_block_pad(pk_seed: bytes) -> bytes:
    return pk_seed + b"\x00" * (64 - len(pk_seed))


def _tweak_hash(pk_pad: bytes, adrs: _Adrs, payload: bytes, n: int) -> bytes:
    return hashlib.sha256(pk_pad + adrs.compressed() + payload).digest()[:n]


def _prf_msg(sk_prf: bytes, opt_rand: bytes, m_prime: bytes, n: int) -> bytes:
    return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha256).digest()[:n]


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes, m_len: int) -> bytes:
    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    return _mgf1_sha256(r + pk_seed + inner, m_len)


def _base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    inp = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out: list[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[inp]
            inp += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _wots_chain(x: bytes, start: int, steps: int, pk_pad: bytes, adrs: _Adrs, n: int) -> bytes:
    tmp = x
    for j in range(start, start + steps):
        adrs.set_hash(j)
        tmp = _tweak_hash(pk_pad, adrs, tmp, n)
    return tmp


def _wots_msg_with_checksum(msg: bytes, params: SlhDsaParams) -> list[int]:
    digits = _base_2b(msg, params.lg_w, params.len1)
    csum = sum(params.w - 1 - d for d in digits)
    shift = (8 - ((params.len2 * params.lg_w) % 8)) % 8
    csum <<= shift
    csum_bytes = csum.to_bytes((params.len2 * params.lg_w + 7) // 8, "big")
    return digits + _base_2b(csum_bytes, params.lg_w, params.len2)


def _wots_pk_gen(sk_seed: bytes, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
    sk_adrs.set_key_pair(adrs.get_key_pair())
    work = adrs.copy()
    parts: list[bytes] = []
    for i in range(params.wots_len):
        sk_adrs.set_chain(i)
        sk_i = _tweak_hash(pk_pad, sk_adrs, sk_seed, params.n)
        work.set_chain(i)
        parts.append(_wots_chain(sk_i, 0, params.w - 1, pk_pad, work, params.n))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    pk_adrs.set_key_pair(adrs.get_key_pair())
    return _tweak_hash(pk_pad, pk_adrs, b"".join(parts), params.n)


def _wots_sign(msg: bytes, sk_seed: bytes, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    digits = _wots_msg_with_checksum(msg, params)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
    sk_adrs.set_key_pair(adrs.get_key_pair())
    work = adrs.copy()
    sig_parts: list[bytes] = []
    for i, d_i in enumerate(digits):
        sk_adrs.set_chain(i)
        sk_i = _tweak_hash(pk_pad, sk_adrs, sk_seed, params.n)
        work.set_chain(i)
        sig_parts.append(_wots_chain(sk_i, 0, d_i, pk_pad, work, params.n))
    return b"".join(sig_parts)


def _wots_pk_from_sig(sig: bytes, msg: bytes, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    digits = _wots_msg_with_checksum(msg, params)
    work = adrs.copy()
    parts: list[bytes] = []
    for i, d_i in enumerate(digits):
        work.set_chain(i)
        chunk = sig[i * params.n : (i + 1) * params.n]
        parts.append(_wots_chain(chunk, d_i, params.w - 1 - d_i, pk_pad, work, params.n))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    pk_adrs.set_key_pair(adrs.get_key_pair())
    return _tweak_hash(pk_pad, pk_adrs, b"".join(parts), params.n)


def _xmss_node(sk_seed: bytes, i: int, z: int, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    if z == 0:
        leaf_adrs = adrs.copy()
        leaf_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
        leaf_adrs.set_key_pair(i)
        return _wots_pk_gen(sk_seed, pk_pad, leaf_adrs, params)
    lnode = _xmss_node(sk_seed, 2 * i, z - 1, pk_pad, adrs, params)
    rnode = _xmss_node(sk_seed, 2 * i + 1, z - 1, pk_pad, adrs, params)
    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)
    tree_adrs.set_tree_height(z)
    tree_adrs.set_tree_index(i)
    return _tweak_hash(pk_pad, tree_adrs, lnode + rnode, params.n)


def _xmss_sign(msg: bytes, sk_seed: bytes, idx: int, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    auth = [
        _xmss_node(sk_seed, (idx >> j) ^ 1, j, pk_pad, adrs, params)
        for j in range(params.hp)
    ]
    w_adrs = adrs.copy()
    w_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    w_adrs.set_key_pair(idx)
    sig = _wots_sign(msg, sk_seed, pk_pad, w_adrs, params)
    return sig + b"".join(auth)


def _xmss_pk_from_sig(idx: int, sig_xmss: bytes, msg: bytes, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    wots_size = params.wots_len * params.n
    w_adrs = adrs.copy()
    w_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    w_adrs.set_key_pair(idx)
    node = _wots_pk_from_sig(sig_xmss[:wots_size], msg, pk_pad, w_adrs, params)
    t_adrs = adrs.copy()
    t_adrs.set_type_and_clear(_ADRS_TREE)
    t_adrs.set_tree_index(idx)
    for k in range(params.hp):
        auth_k = sig_xmss[wots_size + k * params.n : wots_size + (k + 1) * params.n]
        t_adrs.set_tree_height(k + 1)
        cur_idx = t_adrs.get_tree_index()
        t_adrs.set_tree_index(cur_idx >> 1)
        if (idx >> k) & 1 == 0:
            node = _tweak_hash(pk_pad, t_adrs, node + auth_k, params.n)
        else:
            node = _tweak_hash(pk_pad, t_adrs, auth_k + node, params.n)
    return node


def _fors_sk_gen(sk_seed: bytes, pk_pad: bytes, adrs: _Adrs, idx: int, params: SlhDsaParams) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
    sk_adrs.set_key_pair(adrs.get_key_pair())
    sk_adrs.set_tree_height(0)
    sk_adrs.set_tree_index(idx)
    return _tweak_hash(pk_pad, sk_adrs, sk_seed, params.n)


def _fors_node(sk_seed: bytes, i: int, z: int, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    if z == 0:
        sk_val = _fors_sk_gen(sk_seed, pk_pad, adrs, i, params)
        leaf_adrs = adrs.copy()
        leaf_adrs.set_tree_height(0)
        leaf_adrs.set_tree_index(i)
        return _tweak_hash(pk_pad, leaf_adrs, sk_val, params.n)
    lnode = _fors_node(sk_seed, 2 * i, z - 1, pk_pad, adrs, params)
    rnode = _fors_node(sk_seed, 2 * i + 1, z - 1, pk_pad, adrs, params)
    n_adrs = adrs.copy()
    n_adrs.set_tree_height(z)
    n_adrs.set_tree_index(i)
    return _tweak_hash(pk_pad, n_adrs, lnode + rnode, params.n)


def _fors_sign(md: bytes, sk_seed: bytes, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    indices = _base_2b(md, params.a, params.k)
    parts: list[bytes] = []
    for i, idx in enumerate(indices):
        base = i << params.a
        parts.append(_fors_sk_gen(sk_seed, pk_pad, adrs, base + idx, params))
        for j in range(params.a):
            s = (idx >> j) ^ 1
            parts.append(_fors_node(sk_seed, (i << (params.a - j)) + s, j, pk_pad, adrs, params))
    return b"".join(parts)


def _fors_pk_from_sig(sig_fors: bytes, md: bytes, pk_pad: bytes, adrs: _Adrs, params: SlhDsaParams) -> bytes:
    indices = _base_2b(md, params.a, params.k)
    roots: list[bytes] = []
    stride = (1 + params.a) * params.n
    for i, idx in enumerate(indices):
        chunk = sig_fors[i * stride : (i + 1) * stride]
        sk_val = chunk[: params.n]
        work = adrs.copy()
        work.set_tree_height(0)
        work.set_tree_index((i << params.a) + idx)
        node = _tweak_hash(pk_pad, work, sk_val, params.n)
        for j in range(params.a):
            auth_j = chunk[(1 + j) * params.n : (2 + j) * params.n]
            work.set_tree_height(j + 1)
            cur_idx = work.get_tree_index()
            work.set_tree_index(cur_idx >> 1)
            if (idx >> j) & 1 == 0:
                node = _tweak_hash(pk_pad, work, node + auth_j, params.n)
            else:
                node = _tweak_hash(pk_pad, work, auth_j + node, params.n)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    pk_adrs.set_key_pair(adrs.get_key_pair())
    return _tweak_hash(pk_pad, pk_adrs, b"".join(roots), params.n)


def slh_dsa_keygen_from_seed(
    sk_seed: bytes, sk_prf: bytes, pk_seed: bytes, params: SlhDsaParams = SLH_DSA_SHA2_128F
) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 18 slh_keygen_internal for SHA2-128f / SHA2-128s."""
    if len(sk_seed) != params.n or len(sk_prf) != params.n or len(pk_seed) != params.n:
        raise ValueError("invalid SLH-DSA seed lengths")
    pk_pad = _sha256_block_pad(pk_seed)
    adrs = _Adrs()
    adrs.set_layer(params.d - 1)
    pk_root = _xmss_node(sk_seed, 0, params.hp, pk_pad, adrs, params)
    pk = pk_seed + pk_root
    sk = sk_seed + sk_prf + pk_seed + pk_root
    return pk, sk


def slh_dsa_sign(
    sk: bytes,
    message: bytes,
    params: SlhDsaParams = SLH_DSA_SHA2_128F,
    *,
    ctx: bytes = b"",
    opt_rand: bytes | None = None,
) -> bytes:
    """FIPS 205 Algorithm 19 + 22 pure SLH-DSA signing (deterministic if opt_rand=None)."""
    if len(ctx) > 255 or len(sk) != params.sk_bytes:
        raise ValueError("invalid SLH-DSA sk or ctx")
    n = params.n
    sk_seed, sk_prf, pk_seed, pk_root = sk[0:n], sk[n : 2 * n], sk[2 * n : 3 * n], sk[3 * n : 4 * n]
    pk_pad = _sha256_block_pad(pk_seed)
    m_prime = bytes([0, len(ctx)]) + ctx + message
    rand = pk_seed if opt_rand is None else opt_rand
    r = _prf_msg(sk_prf, rand, m_prime, n)
    digest = _h_msg(r, pk_seed, pk_root, m_prime, params.m)

    ka_bytes = (params.k * params.a + 7) // 8
    tree_bytes = (params.h - params.hp + 7) // 8
    leaf_bytes = (params.hp + 7) // 8
    md = digest[:ka_bytes]
    idx_tree = int.from_bytes(digest[ka_bytes : ka_bytes + tree_bytes], "big") & (
        (1 << (params.h - params.hp)) - 1
    )
    idx_leaf = int.from_bytes(
        digest[ka_bytes + tree_bytes : ka_bytes + tree_bytes + leaf_bytes], "big"
    ) & ((1 << params.hp) - 1)

    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(_ADRS_FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    sig_fors = _fors_sign(md, sk_seed, pk_pad, adrs, params)
    pk_fors = _fors_pk_from_sig(sig_fors, md, pk_pad, adrs, params)

    # Hypertree sign
    ht_parts: list[bytes] = []
    root = pk_fors
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(params.d):
        ht_adrs = _Adrs()
        ht_adrs.set_layer(layer)
        ht_adrs.set_tree(cur_tree)
        sig_tmp = _xmss_sign(root, sk_seed, cur_leaf, pk_pad, ht_adrs, params)
        ht_parts.append(sig_tmp)
        if layer < params.d - 1:
            root = _xmss_pk_from_sig(cur_leaf, sig_tmp, root, pk_pad, ht_adrs, params)
            cur_leaf = cur_tree & ((1 << params.hp) - 1)
            cur_tree >>= params.hp
    return r + sig_fors + b"".join(ht_parts)


def slh_dsa_verify(
    pk: bytes,
    message: bytes,
    sig: bytes,
    params: SlhDsaParams = SLH_DSA_SHA2_128F,
    *,
    ctx: bytes = b"",
) -> bool:
    """FIPS 205 Algorithm 20 + 24 pure SLH-DSA signature verification."""
    if len(ctx) > 255 or len(pk) != params.pk_bytes or len(sig) != params.sig_bytes:
        return False
    n = params.n
    pk_seed, pk_root = pk[0:n], pk[n : 2 * n]
    pk_pad = _sha256_block_pad(pk_seed)
    m_prime = bytes([0, len(ctx)]) + ctx + message
    r = sig[0:n]
    fors_size = params.k * (1 + params.a) * n
    sig_fors = sig[n : n + fors_size]
    sig_ht = sig[n + fors_size :]

    digest = _h_msg(r, pk_seed, pk_root, m_prime, params.m)
    ka_bytes = (params.k * params.a + 7) // 8
    tree_bytes = (params.h - params.hp + 7) // 8
    leaf_bytes = (params.hp + 7) // 8
    md = digest[:ka_bytes]
    idx_tree = int.from_bytes(digest[ka_bytes : ka_bytes + tree_bytes], "big") & (
        (1 << (params.h - params.hp)) - 1
    )
    idx_leaf = int.from_bytes(
        digest[ka_bytes + tree_bytes : ka_bytes + tree_bytes + leaf_bytes], "big"
    ) & ((1 << params.hp) - 1)

    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(_ADRS_FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    node = _fors_pk_from_sig(sig_fors, md, pk_pad, adrs, params)

    xmss_size = (params.wots_len + params.hp) * n
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(params.d):
        ht_adrs = _Adrs()
        ht_adrs.set_layer(layer)
        ht_adrs.set_tree(cur_tree)
        sig_layer = sig_ht[layer * xmss_size : (layer + 1) * xmss_size]
        node = _xmss_pk_from_sig(cur_leaf, sig_layer, node, pk_pad, ht_adrs, params)
        cur_leaf = cur_tree & ((1 << params.hp) - 1)
        cur_tree >>= params.hp
    return hmac.compare_digest(node, pk_root)


# ===========================================================================
# 3. Unified Dispatch Helpers for Multi-Scheme BFT Disclosure Authority
# ===========================================================================

SUPPORTED_PQ_SCHEMES = (
    "Ed25519",
    "ML-DSA-44",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-128s",
)


def derive_scheme_keypair(scheme: str, seed32: bytes) -> tuple[str, str]:
    """Deterministically derive (pk_hex, sk_hex) from a 32-byte synthetic seed."""
    if len(seed32) != 32:
        raise ValueError("seed32 must be 32 bytes")
    if scheme == "Ed25519":
        from .bft_disclosure import ed25519_public_key_hex
        return ed25519_public_key_hex(seed32), seed32.hex()
    if scheme == "ML-DSA-44":
        pk, sk = ml_dsa_44_keygen_from_seed(seed32)
        return pk.hex(), sk.hex()
    if scheme in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"):
        params = SLH_DSA_SHA2_128F if scheme.endswith("f") else SLH_DSA_SHA2_128S
        mat = hashlib.shake_256(b"espressovm-slh-seed|" + seed32).digest(48)
        pk, sk = slh_dsa_keygen_from_seed(mat[0:16], mat[16:32], mat[32:48], params)
        return pk.hex(), sk.hex()
    raise ValueError(f"unsupported signature scheme: {scheme}")


def scheme_sign_hex(scheme: str, sk_hex: str, msg: bytes) -> str:
    if scheme == "Ed25519":
        from .bft_disclosure import ed25519_sign_hex
        return ed25519_sign_hex(bytes.fromhex(sk_hex), msg)
    if scheme == "ML-DSA-44":
        return ml_dsa_44_sign(bytes.fromhex(sk_hex), msg).hex()
    if scheme == "SLH-DSA-SHA2-128f":
        return slh_dsa_sign(bytes.fromhex(sk_hex), msg, SLH_DSA_SHA2_128F).hex()
    if scheme == "SLH-DSA-SHA2-128s":
        return slh_dsa_sign(bytes.fromhex(sk_hex), msg, SLH_DSA_SHA2_128S).hex()
    raise ValueError(f"unsupported signature scheme: {scheme}")


_STRICT_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_strict_hex(val: object) -> bool:
    return isinstance(val, str) and len(val) % 2 == 0 and all(ch in _STRICT_HEX_CHARS for ch in val)


def scheme_verify_hex(scheme: str, pk_hex: str, msg: bytes, sig_hex: str) -> bool:
    if not _is_strict_hex(pk_hex) or not _is_strict_hex(sig_hex):
        return False
    try:
        if scheme == "Ed25519":
            from .bft_disclosure import ed25519_verify_hex
            return ed25519_verify_hex(pk_hex, msg, sig_hex)
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
        if scheme == "ML-DSA-44":
            return ml_dsa_44_verify(pk, msg, sig)
        if scheme == "SLH-DSA-SHA2-128f":
            return slh_dsa_verify(pk, msg, sig, SLH_DSA_SHA2_128F)
        if scheme == "SLH-DSA-SHA2-128s":
            return slh_dsa_verify(pk, msg, sig, SLH_DSA_SHA2_128S)
    except (ValueError, TypeError):
        return False
    return False
