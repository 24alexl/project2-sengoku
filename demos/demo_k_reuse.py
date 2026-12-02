"""
ElGamal Nonce (k) Reuse Attack Demo ("The Sengoku Protocol" - Project #2)

Demonstrates why ElGamal MUST generate a fresh cryptographically secure random
ephemeral key `k` for every single signature: if an officer signs two distinct
documents with the same `k`, an attacker reading the public ledger can recover
the officer's private key `x` using basic modular algebra and forge any future
approval.

Run with:
    python -m demos.demo_k_reuse
"""

import math
import secrets
from typing import List, Tuple

from src import elgamal


def _unsafe_sign_with_fixed_k(
    message_hash: elgamal.MessageInput,
    p: int,
    g: int,
    x: int,
    k: int,
) -> Tuple[int, int]:
    """
    INTENTIONALLY INSECURE helper for educational demonstration only.
    Signs a message using a caller-supplied ephemeral key k.
    """
    p_minus_1 = p - 1
    if math.gcd(k, p_minus_1) != 1:
        raise ValueError("Ephemeral key k must be coprime to p - 1.")

    h = elgamal._normalize_hash(message_hash, p)
    r = pow(g, k, p)
    k_inv = pow(k, -1, p_minus_1)
    s = ((h - x * r) * k_inv) % p_minus_1
    return r, s


def _solve_linear_congruence(a: int, b: int, m: int) -> List[int]:
    """
    Solve a * z == b (mod m) and return all distinct solutions modulo m.

    For a safe prime p = 2q + 1, m = p - 1 = 2q has only small factor 2, so
    d = gcd(a, m) is almost always 1 or 2 (yielding at most 2 candidates).
    """
    a %= m
    b %= m
    d = math.gcd(a, m)
    if b % d != 0:
        return []

    a_red = a // d
    b_red = b // d
    m_red = m // d
    z0 = (b_red * pow(a_red, -1, m_red)) % m_red
    return [z0 + j * m_red for j in range(d)]


def recover_private_key_from_reused_k(
    msg1: elgamal.MessageInput,
    sig1: Tuple[int, int],
    msg2: elgamal.MessageInput,
    sig2: Tuple[int, int],
    p: int,
    g: int,
    y: int,
) -> Tuple[int, int]:
    """
    Given two distinct messages signed with the SAME ephemeral key k (so r1 == r2),
    recover both the reused nonce `k` and the signer's secret private key `x`.

    Math:
        1) (s1 - s2) * k == (H1 - H2) (mod p - 1)   --> recover k
        2) r * x == (H1 - k * s1)     (mod p - 1)   --> recover x

    Returns:
        (recovered_k, recovered_x)
    """
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise ValueError("Signatures do not share the same r; nonce k was not reused.")

    r = r1
    p_minus_1 = p - 1
    h1 = elgamal._normalize_hash(msg1, p)
    h2 = elgamal._normalize_hash(msg2, p)

    # Step 1: Recover k from (s1 - s2) * k == (h1 - h2) (mod p - 1)
    k_candidates = _solve_linear_congruence(s1 - s2, h1 - h2, p_minus_1)
    recovered_k = None
    for cand in k_candidates:
        if pow(g, cand, p) == r:
            recovered_k = cand
            break
    if recovered_k is None:
        raise RuntimeError("Failed to recover ephemeral key k.")

    # Step 2: Recover private key x from r * x == (h1 - k * s1) (mod p - 1)
    x_candidates = _solve_linear_congruence(r, h1 - recovered_k * s1, p_minus_1)
    recovered_x = None
    for cand in x_candidates:
        if pow(g, cand, p) == y:
            recovered_x = cand
            break
    if recovered_x is None:
        raise RuntimeError("Failed to recover private key x.")

    return recovered_k, recovered_x


def run_demo(bits: int = 512) -> None:
    print("=" * 68)
    print("  THE SENGOKU PROTOCOL - ELGAMAL NONCE (k) REUSE ATTACK DEMO")
    print("=" * 68)

    # 1. Generate Sengoku's real keypair
    p, g, x_true, y = elgamal.generate_keys(bits=bits)
    print(f"\n[1] Fleet Admiral Sengoku generates a {bits}-bit safe-prime keypair.")
    print(f"    Public key y  (truncated): {hex(y)[:34]}...")
    print(f"    Secret key x  (truncated): {hex(x_true)[:34]}...")

    # 2. Sengoku accidentally reuses the same ephemeral key k on two orders
    while True:
        reused_k = secrets.randbelow(p - 3) + 2
        if math.gcd(reused_k, p - 1) == 1:
            break

    order_1 = b"Marine HQ Supply Requisition #101 - APPROVED"
    order_2 = b"Bounty Poster Update #202 - APPROVED"

    sig1 = _unsafe_sign_with_fixed_k(order_1, p, g, x_true, reused_k)
    sig2 = _unsafe_sign_with_fixed_k(order_2, p, g, x_true, reused_k)

    print("\n[2] Sengoku mistakenly signs two orders with the SAME ephemeral key k:")
    print(f"    Order 1 valid: {elgamal.verify(order_1, sig1[0], sig1[1], p, g, y)}")
    print(f"    Order 2 valid: {elgamal.verify(order_2, sig2[0], sig2[1], p, g, y)}")
    print(f"    Notice r1 == r2 on the public ledger: {sig1[0] == sig2[0]}")

    # 3. Double Agent Vergo intercepts the two public signatures and recovers x
    recovered_k, recovered_x = recover_private_key_from_reused_k(
        order_1, sig1, order_2, sig2, p, g, y
    )
    print("\n[3] Double Agent Vergo reads the two public signatures from the ledger:")
    print(f"    Recovered k matches true k: {recovered_k == reused_k}")
    print(f"    Recovered x matches true x: {recovered_x == x_true}")
    print(f"    Stolen key x  (truncated): {hex(recovered_x)[:34]}...")

    # 4. Vergo forges an unauthorized Buster Call using the stolen private key
    forged_order = b"UNAUTHORIZED BUSTER CALL ON MARINEFORD - APPROVED"
    forged_r, forged_s = elgamal.sign(forged_order, p, g, recovered_x)
    verified = elgamal.verify(forged_order, forged_r, forged_s, p, g, y)

    print("\n[4] Vergo forges a malicious order using Sengoku's stolen private key:")
    print(f"    Forged order: {forged_order.decode('utf-8')}")
    print(f"    Passes elgamal.verify() as Sengoku: {verified}")
    print("\nTakeaway: elgamal.sign() ALWAYS draws a fresh CSPRNG k via `secrets`")
    print("          so this key-recovery attack is completely prevented.")
    print("=" * 68)


if __name__ == "__main__":
    run_demo()
