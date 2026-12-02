"""
Graduate Benchmark & Cryptosystem Comparison ("The Sengoku Protocol" - Project #2)

Satisfies the Graduate Student requirements:
  1. Measures SHA-256 file hashing time across multiple payload sizes.
  2. Measures ElGamal processing time (safe-prime parameter gen, shared-param
     keypair gen, sign, and verify) across bit lengths.
  3. Compares ElGamal against RSA (CRT), Rabin (Blum integer), and ECDSA
     (NIST P-256) — all implemented in pure Python 3 stdlib for a fair
     apples-to-apples algorithmic comparison — to show how alternative schemes
     reduce processing time and signature size.

Run with:
    python -m demos.benchmark
"""

import hashlib
import math
import os
import secrets
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from src import elgamal

# =============================================================================
# Prime Helpers (for RSA & Rabin)
# =============================================================================


def _generate_prime(bits: int, blum: bool = False) -> int:
    """Generate a random `bits`-bit prime (optionally p == 3 mod 4 for Rabin)."""
    msb = 1 << (bits - 1)
    while True:
        candidate = secrets.randbits(bits) | msb | 1
        if blum:
            candidate |= 3  # Forces candidate == 3 (mod 4)
        if elgamal.is_probable_prime(candidate, rounds=40):
            return candidate


# =============================================================================
# 1. RSA Signatures (Hash-and-Sign, e = 65537, CRT-accelerated signing)
# =============================================================================


def rsa_keygen(bits: int = 1024, e: int = 65537) -> Tuple[Dict[str, int], Dict[str, int]]:
    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            break

    n = p * q
    d = pow(e, -1, phi)
    priv = {
        "n": n,
        "p": p,
        "q": q,
        "dp": d % (p - 1),
        "dq": d % (q - 1),
        "qinv": pow(q, -1, p),
    }
    pub = {"n": n, "e": e}
    return priv, pub


def rsa_sign(message: bytes, priv: Dict[str, int]) -> int:
    h = int.from_bytes(hashlib.sha256(message).digest(), "big") % priv["n"]
    s1 = pow(h, priv["dp"], priv["p"])
    s2 = pow(h, priv["dq"], priv["q"])
    m = (priv["qinv"] * (s1 - s2)) % priv["p"]
    return s2 + m * priv["q"]


def rsa_verify(message: bytes, signature: int, pub: Dict[str, int]) -> bool:
    if not (0 <= signature < pub["n"]):
        return False
    h = int.from_bytes(hashlib.sha256(message).digest(), "big") % pub["n"]
    return pow(signature, pub["e"], pub["n"]) == h


# =============================================================================
# 2. Rabin Signatures (Blum Integer n = p*q, Ultra-Fast Squaring Verification)
# =============================================================================


def rabin_keygen(bits: int = 1024) -> Tuple[Dict[str, int], Dict[str, int]]:
    half = bits // 2
    p = _generate_prime(half, blum=True)
    q = _generate_prime(bits - half, blum=True)
    while q == p:
        q = _generate_prime(bits - half, blum=True)
    n = p * q
    priv = {"n": n, "p": p, "q": q, "qinv": pow(q, -1, p)}
    pub = {"n": n}
    return priv, pub


def _rabin_hash(message: bytes, pad: int, n: int) -> int:
    digest = hashlib.sha256(message + pad.to_bytes(4, "big")).digest()
    return int.from_bytes(digest, "big") % n


def rabin_sign(message: bytes, priv: Dict[str, int]) -> Tuple[int, int]:
    p, q, n = priv["p"], priv["q"], priv["n"]
    pad = 0
    while True:
        h = _rabin_hash(message, pad, n)
        # Euler's criterion: h must be a quadratic residue mod both p and q
        if pow(h, (p - 1) // 2, p) == 1 and pow(h, (q - 1) // 2, q) == 1:
            rp = pow(h, (p + 1) // 4, p)
            rq = pow(h, (q + 1) // 4, q)
            m = (priv["qinv"] * (rp - rq)) % p
            s = rq + m * q
            return s, pad
        pad += 1


def rabin_verify(message: bytes, signature: Tuple[int, int], pub: Dict[str, int]) -> bool:
    s, pad = signature
    n = pub["n"]
    if not (0 <= s < n and pad >= 0):
        return False
    h = _rabin_hash(message, pad, n)
    return pow(s, 2, n) == h


# =============================================================================
# 3. ECDSA on NIST P-256 (secp256r1) with Jacobian Projective Coordinates
# =============================================================================

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

JacobianPoint = Tuple[int, int, int]
AffinePoint = Optional[Tuple[int, int]]


def _jac_double(pt: JacobianPoint) -> JacobianPoint:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    p = _P256_P
    s = (4 * x1 * y1 * y1) % p
    z1_sq = (z1 * z1) % p
    # Optimized for a = -3 mod p: M = 3 * (X1 - Z1^2) * (X1 + Z1^2)
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * pow(y1, 4, p)) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jac_add(pt1: JacobianPoint, pt2: JacobianPoint) -> JacobianPoint:
    x1, y1, z1 = pt1
    x2, y2, z2 = pt2
    if z1 == 0:
        return pt2
    if z2 == 0:
        return pt1
    p = _P256_P
    z1_sq = (z1 * z1) % p
    z2_sq = (z2 * z2) % p
    u1 = (x1 * z2_sq) % p
    u2 = (x2 * z1_sq) % p
    s1 = (y1 * z2 * z2_sq) % p
    s2 = (y2 * z1 * z1_sq) % p
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(pt1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h_sq = (h * h) % p
    h_cu = (h * h_sq) % p
    x3 = (r * r - h_cu - 2 * u1 * h_sq) % p
    y3 = (r * (u1 * h_sq - x3) - s1 * h_cu) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _jac_to_affine(pt: JacobianPoint) -> AffinePoint:
    x, y, z = pt
    if z == 0:
        return None
    p = _P256_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    z_inv3 = (z_inv2 * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv3) % p)


def _scalar_mult(k: int, point: Tuple[int, int]) -> AffinePoint:
    result: JacobianPoint = (0, 1, 0)
    addend: JacobianPoint = (point[0], point[1], 1)
    while k:
        if k & 1:
            result = _jac_add(result, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_affine(result)


def ecdsa_keygen() -> Tuple[int, Tuple[int, int]]:
    d = secrets.randbelow(_P256_N - 1) + 1
    q = _scalar_mult(d, (_P256_GX, _P256_GY))
    assert q is not None
    return d, q


def ecdsa_sign(message: bytes, priv_d: int) -> Tuple[int, int]:
    z = int.from_bytes(hashlib.sha256(message).digest(), "big") % _P256_N
    while True:
        k = secrets.randbelow(_P256_N - 1) + 1
        pt = _scalar_mult(k, (_P256_GX, _P256_GY))
        if pt is None:
            continue
        r = pt[0] % _P256_N
        if r == 0:
            continue
        s = (pow(k, -1, _P256_N) * (z + r * priv_d)) % _P256_N
        if s != 0:
            return r, s


def ecdsa_verify(message: bytes, signature: Tuple[int, int], pub_q: Tuple[int, int]) -> bool:
    r, s = signature
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big") % _P256_N
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    p1 = _scalar_mult(u1, (_P256_GX, _P256_GY))
    p2 = _scalar_mult(u2, pub_q)
    if p1 is None or p2 is None:
        return False
    pt = _jac_to_affine(_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))
    if pt is None:
        return False
    return (pt[0] % _P256_N) == r


# =============================================================================
# Benchmarking Routines
# =============================================================================


def _hash_file_chunked(path: str, chunk_size: int = 4096) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def benchmark_hashing(trials: int = 10) -> List[Dict[str, float]]:
    sizes = [
        ("1 KB", 1024),
        ("100 KB", 100 * 1024),
        ("1 MB", 1024 * 1024),
        ("10 MB", 10 * 1024 * 1024),
    ]
    results = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for label, num_bytes in sizes:
            path = os.path.join(tmpdir, f"sample_{num_bytes}.bin")
            with open(path, "wb") as f:
                f.write(os.urandom(num_bytes))

            t0 = time.perf_counter()
            for _ in range(trials):
                _hash_file_chunked(path)
            elapsed = (time.perf_counter() - t0) / trials
            ms = elapsed * 1000.0
            mb_s = (num_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
            results.append({"label": label, "ms": ms, "mb_s": mb_s})
    return results


def benchmark_elgamal_scaling(sign_trials: int = 20) -> List[Dict[str, object]]:
    sample_msg = b"Buster Call Authorization - Marine HQ Document Payload"
    configs = [
        ("ElGamal 256-bit (dynamic)", 256, False),
        ("ElGamal 512-bit (dynamic)", 512, False),
        ("ElGamal 1024-bit (dynamic)", 1024, False),
        ("ElGamal 1536-bit (RFC 3526)", 1536, True),
    ]
    rows = []
    for name, bits, preset in configs:
        if preset:
            param_ms = 0.0
            p, g = elgamal.RFC3526_1536_P, elgamal.RFC3526_1536_G
        else:
            t0 = time.perf_counter()
            p, g = elgamal.generate_params(bits=bits)
            param_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        for _ in range(sign_trials):
            _, _, x, y = elgamal.generate_keys(p=p, g=g)
        keypair_ms = ((time.perf_counter() - t0) / sign_trials) * 1000.0

        t0 = time.perf_counter()
        sigs = [elgamal.sign(sample_msg, p, g, x) for _ in range(sign_trials)]
        sign_ms = ((time.perf_counter() - t0) / sign_trials) * 1000.0

        t0 = time.perf_counter()
        for r, s in sigs:
            assert elgamal.verify(sample_msg, r, s, p, g, y)
        verify_ms = ((time.perf_counter() - t0) / sign_trials) * 1000.0

        sig_bytes = 2 * ((bits + 7) // 8)
        rows.append(
            {
                "name": name,
                "bits": bits,
                "param_ms": param_ms,
                "keypair_ms": keypair_ms,
                "sign_ms": sign_ms,
                "verify_ms": verify_ms,
                "sig_bytes": sig_bytes,
            }
        )
    return rows


def benchmark_scheme_comparison(trials: int = 20) -> List[Dict[str, object]]:
    sample_msg = b"Marine HQ Classified Approval: Buster Call Order #42"
    rows = []

    # 1. ElGamal 1024-bit (shared domain params vs full)
    t0 = time.perf_counter()
    p, g, x, y = elgamal.generate_keys(bits=1024)
    eg_keygen_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    eg_sigs = [elgamal.sign(sample_msg, p, g, x) for _ in range(trials)]
    eg_sign_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    t0 = time.perf_counter()
    for r, s in eg_sigs:
        assert elgamal.verify(sample_msg, r, s, p, g, y)
    eg_verify_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    rows.append(
        {
            "scheme": "ElGamal (1024-bit safe prime)",
            "keygen_ms": eg_keygen_ms,
            "sign_ms": eg_sign_ms,
            "verify_ms": eg_verify_ms,
            "sig_bytes": 256,
        }
    )

    # 2. RSA 1024-bit (CRT signing, e=65537)
    t0 = time.perf_counter()
    rsa_priv, rsa_pub = rsa_keygen(bits=1024)
    rsa_keygen_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    rsa_sigs = [rsa_sign(sample_msg, rsa_priv) for _ in range(trials)]
    rsa_sign_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    t0 = time.perf_counter()
    for sig in rsa_sigs:
        assert rsa_verify(sample_msg, sig, rsa_pub)
    rsa_verify_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    rows.append(
        {
            "scheme": "RSA (1024-bit, CRT, e=65537)",
            "keygen_ms": rsa_keygen_ms,
            "sign_ms": rsa_sign_ms,
            "verify_ms": rsa_verify_ms,
            "sig_bytes": 128,
        }
    )

    # 3. Rabin 1024-bit (Blum integer)
    t0 = time.perf_counter()
    rab_priv, rab_pub = rabin_keygen(bits=1024)
    rab_keygen_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    rab_sigs = [rabin_sign(sample_msg, rab_priv) for _ in range(trials)]
    rab_sign_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    t0 = time.perf_counter()
    for sig in rab_sigs:
        assert rabin_verify(sample_msg, sig, rab_pub)
    rab_verify_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    rows.append(
        {
            "scheme": "Rabin (1024-bit Blum)",
            "keygen_ms": rab_keygen_ms,
            "sign_ms": rab_sign_ms,
            "verify_ms": rab_verify_ms,
            "sig_bytes": 132,
        }
    )

    # 4. ECDSA NIST P-256 (equivalent to ~3072-bit ElGamal/RSA security)
    t0 = time.perf_counter()
    ec_d, ec_q = ecdsa_keygen()
    ec_keygen_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    ec_sigs = [ecdsa_sign(sample_msg, ec_d) for _ in range(trials)]
    ec_sign_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    t0 = time.perf_counter()
    for sig in ec_sigs:
        assert ecdsa_verify(sample_msg, sig, ec_q)
    ec_verify_ms = ((time.perf_counter() - t0) / trials) * 1000.0
    rows.append(
        {
            "scheme": "ECDSA (P-256 / 256-bit)",
            "keygen_ms": ec_keygen_ms,
            "sign_ms": ec_sign_ms,
            "verify_ms": ec_verify_ms,
            "sig_bytes": 64,
        }
    )

    return rows


def _maybe_plot_chart(comparison_rows: List[Dict[str, object]]) -> None:
    try:
        import matplotlib.pyplot as plt  # type: ignore
    except ImportError:
        print("\n[Note] Install matplotlib (`pip install matplotlib`) to also export benchmark_chart.png.")
        return

    schemes = [str(r["scheme"]).split(" (")[0] for r in comparison_rows]
    sign_times = [float(r["sign_ms"]) for r in comparison_rows]
    verify_times = [float(r["verify_ms"]) for r in comparison_rows]

    x = list(range(len(schemes)))
    width = 0.35
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar([i - width / 2 for i in x], sign_times, width, label="Sign (ms)")
    ax.bar([i + width / 2 for i in x], verify_times, width, label="Verify (ms)")
    ax.set_ylabel("Time per Operation (ms)")
    ax.set_title("Pure-Python Signature Processing Time: ElGamal vs. Alternatives")
    ax.set_xticks(x)
    ax.set_xticklabels(schemes)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    fig.tight_layout()
    out_path = "benchmark_chart.png"
    fig.savefig(out_path, dpi=150)
    print(f"\n[Chart] Saved comparison chart to {out_path}")


def main() -> None:
    print("=" * 78)
    print("  THE SENGOKU PROTOCOL - GRADUATE TIMING & ALGORITHM BENCHMARK SUITE")
    print("=" * 78)

    # Part A: File Hashing
    print("\n--- Part A: SHA-256 File Hashing Time (4096-byte binary chunks) ---")
    hash_rows = benchmark_hashing(trials=10)
    print(f"| {'File Size':<10} | {'Avg Hash Time (ms)':>18} | {'Throughput (MB/s)':>17} |")
    print(f"|{'-' * 12}|{'-' * 20}|{'-' * 19}|")
    for r in hash_rows:
        print(f"| {r['label']:<10} | {r['ms']:>18.3f} | {r['mb_s']:>17.1f} |")

    # Part B: ElGamal Scaling
    print("\n--- Part B: ElGamal Processing Time Breakdown ---")
    eg_rows = benchmark_elgamal_scaling(sign_trials=15)
    print(
        f"| {'Configuration':<28} | {'Params (ms)':>11} | {'Keypair (ms)':>12} | "
        f"{'Sign (ms)':>9} | {'Verify (ms)':>11} | {'Sig (B)':>7} |"
    )
    print(f"|{'-' * 30}|{'-' * 13}|{'-' * 14}|{'-' * 11}|{'-' * 13}|{'-' * 9}|")
    for r in eg_rows:
        print(
            f"| {r['name']:<28} | {r['param_ms']:>11.2f} | {r['keypair_ms']:>12.3f} | "
            f"{r['sign_ms']:>9.3f} | {r['verify_ms']:>11.3f} | {r['sig_bytes']:>7d} |"
        )

    # Part C: Scheme Comparison
    print("\n--- Part C: ElGamal vs. RSA, Rabin, and ECDSA (Pure Python) ---")
    comp_rows = benchmark_scheme_comparison(trials=15)
    eg_verify = float(comp_rows[0]["verify_ms"])
    print(
        f"| {'Scheme':<30} | {'Keygen (ms)':>11} | {'Sign (ms)':>9} | "
        f"{'Verify (ms)':>11} | {'Verify Speedup':>14} | {'Sig (B)':>7} |"
    )
    print(f"|{'-' * 32}|{'-' * 13}|{'-' * 11}|{'-' * 13}|{'-' * 16}|{'-' * 9}|")
    for r in comp_rows:
        speedup = eg_verify / float(r["verify_ms"]) if float(r["verify_ms"]) > 0 else 0.0
        print(
            f"| {r['scheme']:<30} | {r['keygen_ms']:>11.2f} | {r['sign_ms']:>9.3f} | "
            f"{r['verify_ms']:>11.3f} | {speedup:>13.1f}x | {r['sig_bytes']:>7d} |"
        )

    _maybe_plot_chart(comp_rows)
    print("\n" + "=" * 78)


if __name__ == "__main__":
    main()
