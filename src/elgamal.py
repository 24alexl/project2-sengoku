"""
ElGamal Digital Signature Module ("The Sengoku Protocol" - Project #2)

Implements ElGamal domain parameter generation (safe primes p = 2q + 1 and
primitive root generators g), key generation, randomized signing (fresh CSPRNG
ephemeral key k per signature), and signature verification using only Python 3's
standard library (secrets, math, hashlib).
"""

import hashlib
import math
import secrets
from typing import Tuple, Union

# Standard RFC 3526 1536-bit MODP safe prime preset (optional fast domain params)
RFC3526_1536_P: int = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF",
    16,
)
RFC3526_1536_G: int = 2

# First 100 prime numbers used for fast trial-division sieving before Miller-Rabin
_SMALL_PRIMES: Tuple[int, ...] = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29,
    31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
    127, 131, 137, 139, 149, 151, 157, 163, 167, 173,
    179, 181, 191, 193, 197, 199, 211, 223, 227, 229,
    233, 239, 241, 251, 257, 263, 269, 271, 277, 281,
    283, 293, 307, 311, 313, 317, 331, 337, 347, 349,
    353, 359, 367, 373, 379, 383, 389, 397, 401, 409,
    419, 421, 431, 433, 439, 443, 449, 457, 461, 463,
    467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
)

MessageInput = Union[bytes, str, int]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """
    Test whether integer n is prime using small-prime sieving followed by
    the Miller-Rabin probabilistic primality test.

    With rounds=40, the probability of a composite passing is < 4^-40 = 2^-80.
    """
    if n < 2:
        return False
    for sp in _SMALL_PRIMES:
        if n == sp:
            return True
        if n % sp == 0:
            return False

    # Write n - 1 as d * 2^s with d odd
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # Random base in [2, n - 2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_safe_prime(bits: int = 512, mr_rounds: int = 40) -> Tuple[int, int]:
    """
    Generate a safe prime p = 2q + 1 of the requested bit length, where q is
    also prime (a Sophie Germain prime).

    Why safe primes?
    Because p - 1 = 2q has no small odd prime factors, defending against
    Pohlig-Hellman attacks on the Discrete Logarithm Problem and making
    primitive root verification exact.

    Returns:
        (p, q): Safe prime p of `bits` bits and Sophie Germain prime q.
    """
    if bits < 16:
        raise ValueError("Bit length must be at least 16.")

    q_bits = bits - 1
    msb_mask = 1 << (q_bits - 1)

    while True:
        # Random odd candidate q with exact bit length (bits - 1)
        q = secrets.randbits(q_bits) | msb_mask | 1
        p = 2 * q + 1

        # Fast trial-division filter on both q and p = 2q + 1
        composite = False
        for sp in _SMALL_PRIMES:
            if q == sp or p == sp:
                continue
            if q % sp == 0 or p % sp == 0:
                composite = True
                break
        if composite:
            continue

        # Fast 1-round Miller-Rabin pre-check on q and p before full verification
        if not is_probable_prime(q, rounds=1):
            continue
        if not is_probable_prime(p, rounds=1):
            continue

        # Full Miller-Rabin verification
        if is_probable_prime(q, rounds=mr_rounds) and is_probable_prime(p, rounds=mr_rounds):
            return p, q


def find_generator(p: int, q: int) -> int:
    """
    Find a primitive root (generator) g of the multiplicative group Z_p*
    for a safe prime p = 2q + 1.

    Since |Z_p*| = p - 1 = 2q has prime factors {2, q}, g in [2, p - 2] is a
    generator of full order (p - 1) iff:
        g^2 != 1 (mod p)  AND  g^q != 1 (mod p).
    """
    if p != 2 * q + 1:
        raise ValueError("Expected safe prime parameters with p = 2q + 1.")

    while True:
        g = secrets.randbelow(p - 3) + 2
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g


def generate_params(bits: int = 512) -> Tuple[int, int]:
    """
    Generate ElGamal domain parameters (p, g) where p is a `bits`-bit safe
    prime and g is a primitive root modulo p.
    """
    p, q = generate_safe_prime(bits=bits)
    g = find_generator(p, q)
    return p, g


def generate_keys(
    bits: int = 512,
    p: int | None = None,
    g: int | None = None,
) -> Tuple[int, int, int, int]:
    """
    Generate an ElGamal keypair (p, g, x, y).

    - If p and g are omitted, fresh domain parameters of `bits` bits are generated.
    - If shared domain parameters (p, g) are provided, only the officer's
      private key x and public key y = g^x mod p are generated (instantaneous).

    Returns:
        (p, g, x, y): prime p, generator g, private key x, public key y.
    """
    if (p is None) != (g is None):
        raise ValueError("Provide both p and g, or omit both.")

    if p is None or g is None:
        p, g = generate_params(bits=bits)

    # Private key x chosen uniformly in [2, p - 2]
    x = secrets.randbelow(p - 3) + 2
    # Public key y = g^x mod p
    y = pow(g, x, p)
    return p, g, x, y


def _is_sha256_hex(value: str) -> bool:
    """Return True if value is a 64-character hexadecimal SHA-256 digest."""
    if len(value) != 64:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def _normalize_hash(message_hash: MessageInput, p: int) -> int:
    """
    Deterministically normalize a message or digest into an integer H in [0, p - 2].

    Accepted input types:
        - str (64-char hex SHA-256 digest): parsed directly as base-16 integer.
        - str (any other text): UTF-8 encoded, then SHA-256 hashed.
        - bytes: SHA-256 hashed directly.
        - int: used directly.

    All forms are reduced modulo (p - 1).
    """
    if isinstance(message_hash, int):
        h_int = message_hash
    elif isinstance(message_hash, bytes):
        h_int = int.from_bytes(hashlib.sha256(message_hash).digest(), "big")
    elif isinstance(message_hash, str):
        if _is_sha256_hex(message_hash):
            h_int = int(message_hash, 16)
        else:
            h_int = int.from_bytes(
                hashlib.sha256(message_hash.encode("utf-8")).digest(), "big"
            )
    else:
        raise TypeError(
            f"message_hash must be bytes, str, or int; got {type(message_hash).__name__}"
        )

    return h_int % (p - 1)


def sign(message_hash: MessageInput, p: int, g: int, x: int) -> Tuple[int, int]:
    """
    Sign a message digest using ElGamal with a fresh CSPRNG ephemeral key k.

    Steps:
        1. Normalize digest to H mod (p - 1).
        2. Pick random k in [2, p - 2] with gcd(k, p - 1) == 1.
        3. Compute r = g^k mod p.
        4. Compute s = (H - x * r) * k^(-1) mod (p - 1).
        5. Retry with a fresh k if s == 0.

    Returns:
        (r, s): ElGamal signature pair.
    """
    h = _normalize_hash(message_hash, p)
    p_minus_1 = p - 1

    while True:
        k = secrets.randbelow(p - 3) + 2
        if math.gcd(k, p_minus_1) != 1:
            continue

        r = pow(g, k, p)
        k_inv = pow(k, -1, p_minus_1)
        s = ((h - x * r) * k_inv) % p_minus_1

        if s != 0:
            return r, s


def verify(
    message_hash: MessageInput,
    r: int,
    s: int,
    p: int,
    g: int,
    y: int,
) -> bool:
    """
    Verify an ElGamal signature (r, s) against message_hash and public key (p, g, y).

    Checks:
        1. Strict range validation: 1 <= r < p and 1 <= s < p - 1
           (prevents existential forgery attacks).
        2. Congruence check: g^H == y^r * r^s (mod p).

    Returns:
        True if valid, False otherwise.
    """
    if not (isinstance(r, int) and isinstance(s, int)):
        return False
    if not (1 <= r < p and 1 <= s < p - 1):
        return False

    h = _normalize_hash(message_hash, p)
    lhs = pow(g, h, p)
    rhs = (pow(y, r, p) * pow(r, s, p)) % p
    return lhs == rhs


if __name__ == "__main__":
    import time

    print("=== ElGamal Self-Test (The Sengoku Protocol) ===")
    t0 = time.perf_counter()
    p, g, x, y = generate_keys(bits=512)
    t1 = time.perf_counter()
    print(f"Generated 512-bit safe prime & keys in {(t1 - t0):.3f}s")
    print(f"p bit-length: {p.bit_length()}, generator g: {g}")

    sample_doc_hash = hashlib.sha256(b"Buster Call Authorization - Enies Lobby").hexdigest()
    r1, s1 = sign(sample_doc_hash, p, g, x)
    r2, s2 = sign(sample_doc_hash, p, g, x)

    print(f"Signature 1 valid: {verify(sample_doc_hash, r1, s1, p, g, y)}")
    print(f"Signature 2 valid: {verify(sample_doc_hash, r2, s2, p, g, y)}")
    print(f"Distinct signatures for same doc (fresh k): {(r1, s1) != (r2, s2)}")
    print(f"Tampered doc rejected: {not verify(sample_doc_hash[:-1] + '0', r1, s1, p, g, y)}")
