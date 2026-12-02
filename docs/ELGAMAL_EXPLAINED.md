# ElGamal Digital Signature Technical Documentation

## 1. Overview
The ElGamal digital signature scheme provides **authentication**, **integrity**, and **non-repudiation** for document approvals recorded on the Marine Headquarters ledger. A signer uses a secret **private key** ($x$) to generate a unique cryptographic signature $(r, s)$ over a document's SHA-256 digest ($H$). Anyone with the signer's **public key** $(p, g, y)$ can verify that the signature is authentic and that the underlying document has not been modified.

Security relies on the **Discrete Logarithm Problem (DLP)** in the multiplicative group $\mathbb{Z}_p^*$: computing $y = g^x \bmod p$ from $(p, g, x)$ is computationally fast, whereas recovering $x$ from $(p, g, y)$ is computationally infeasible for sufficiently large primes $p$.

---

## 2. Parameters & Symbols

| Symbol | Name | Visibility | Description |
|---|---|---|---|
| $p$ | Safe Prime | Public | Large prime of the form $p = 2q + 1$, where $q$ is also prime. |
| $q$ | Sophie Germain Prime | Public | Equal to $(p - 1) / 2$; eliminates small odd prime factors in $p - 1$. |
| $g$ | Generator (Primitive Root) | Public | Base integer in $[2, p - 2]$ of full multiplicative order $p - 1$ modulo $p$. |
| $x$ | Private Key | **Secret** | Uniformly random integer in $[2, p - 2]$ held exclusively by the signer. |
| $y$ | Public Key | Public | Computed as $y = g^x \bmod p$ and published for signature verification. |
| $H$ | Message Digest | Public | SHA-256 hash of the document or transaction payload, mapped modulo $(p - 1)$. |
| $k$ | Ephemeral Key (Nonce) | **Secret (Single-Use)** | Fresh CSPRNG integer in $[2, p - 2]$ with $\gcd(k, p - 1) = 1$, generated uniquely per signature. |
| $(r, s)$ | Signature Pair | Public | Two integers stored alongside the transaction on the blockchain. |

---

## 3. Mathematical Specification

### 3.1 Domain Parameter & Key Generation (`generate_params`, `generate_keys`)
1. **Safe Prime Selection**: Generate a `(bits - 1)`-bit prime $q$ such that $p = 2q + 1$ is also prime. Primality is verified using small-prime trial division followed by 40 rounds of the Miller-Rabin primality test (false-positive probability $< 2^{-80}$).
2. **Generator Selection**: Select a random $g \in [2, p - 2]$ such that:
   $$g^2 \not\equiv 1 \pmod p \quad \text{and} \quad g^q \not\equiv 1 \pmod p$$
   Because $|\mathbb{Z}_p^*| = p - 1 = 2q$ has prime factors $\{2, q\}$, these two conditions guarantee that $g$ generates the entire group $\mathbb{Z}_p^*$.
3. **Keypair Generation**: Select a random private key $x \in [2, p - 2]$ via a cryptographically secure random generator (`secrets.randbelow`) and compute:
   $$y = g^x \bmod p$$

Multiple officers may share a single set of domain parameters $(p, g)$—such as a dynamically generated safe prime or the standardized **RFC 3526 1536-bit MODP safe prime**—while each generating an independent keypair $(x, y)$.

---

### 3.2 Signing (`sign`)
Given a message digest $H \in [0, p - 2]$, domain parameters $(p, g)$, and private key $x$:

1. Sample a fresh random ephemeral key $k \in [2, p - 2]$ such that:
   $$\gcd(k, p - 1) = 1$$
   Coprimality ensures the modular multiplicative inverse $k^{-1} \bmod (p - 1)$ exists.
2. Compute the signature components:
   $$r = g^k \bmod p$$
   $$s = (H - x \cdot r) \cdot k^{-1} \bmod (p - 1)$$
3. If $s = 0$, discard $k$ and repeat from Step 1.
4. Output the signature pair $(r, s)$.

Because $k$ is freshly randomized for every signing operation, signing the same document twice produces two distinct, mathematically valid signatures.

---

### 3.3 Verification (`verify`)
Given a message digest $H$, signature $(r, s)$, and public key $(p, g, y)$:

1. **Range Validation**: Reject the signature immediately unless:
   $$1 \le r < p \quad \text{and} \quad 1 \le s < p - 1$$
2. **Congruence Check**: Accept the signature if and only if:
   $$g^H \equiv y^r \cdot r^s \pmod p$$

---

## 4. Proof of Correctness
Substituting $y = g^x \bmod p$ and $r = g^k \bmod p$ into the right-hand side of the verification equation:

$$y^r \cdot r^s \equiv (g^x)^r \cdot (g^k)^s \equiv g^{x \cdot r + k \cdot s} \pmod p$$

From the signing formula $s \equiv (H - x \cdot r) \cdot k^{-1} \pmod{p - 1}$, multiplying both sides by $k$ gives:

$$k \cdot s \equiv H - x \cdot r \pmod{p - 1} \implies x \cdot r + k \cdot s \equiv H \pmod{p - 1}$$

By Fermat's Little Theorem ($g^{p - 1} \equiv 1 \pmod p$), exponents modulo $p$ reduce modulo $p - 1$, yielding:

$$y^r \cdot r^s \equiv g^H \pmod p$$

Thus, any valid signature generated with private key $x$ satisfies the verification equation without exposing $x$ or $k$.

---

## 5. Worked Numerical Example
The following small-parameter example illustrates the complete lifecycle:

- **Key Generation**:
  - Safe prime: $p = 23$ (with $q = 11$, $p = 2(11) + 1 = 23$, $p - 1 = 22$).
  - Generator: $g = 5$ ($5^2 \equiv 2 \not\equiv 1 \pmod{23}$ and $5^{11} \equiv 22 \not\equiv 1 \pmod{23}$).
  - Private key: $x = 6$.
  - Public key: $y = 5^6 \bmod 23 = 8$.
- **Signing** ($H = 7$):
  - Ephemeral key: $k = 3$ ($\gcd(3, 22) = 1$, and $k^{-1} = 15$ since $3 \times 15 = 45 \equiv 1 \pmod{22}$).
  - $r = 5^3 \bmod 23 = 125 \bmod 23 = 10$.
  - $s = (7 - 6 \cdot 10) \cdot 15 \bmod 22 = (-53) \cdot 15 \bmod 22 = 13 \cdot 15 \bmod 22 = 195 \bmod 22 = 19$.
  - Signature: $(r, s) = (10, 19)$.
- **Verification**:
  - Range check: $1 \le 10 < 23$ and $1 \le 19 < 22$ (passed).
  - Left-hand side: $g^H \bmod 23 = 5^7 \bmod 23 = 17$.
  - Right-hand side: $y^r \cdot r^s \bmod 23 = 8^{10} \cdot 10^{19} \bmod 23 = 3 \cdot 21 \bmod 23 = 63 \bmod 23 = 17$.
  - Since $17 = 17$, the signature is **valid**.

---

## 6. Security Considerations

1. **Resistance to Pohlig-Hellman Attacks (Safe Primes)**:
   If $p - 1$ factors into small primes, the Pohlig-Hellman algorithm can reduce the Discrete Logarithm Problem into smaller, easily solvable subgroups. Enforcing $p = 2q + 1$ with prime $q$ ensures the group order contains a single large prime factor $q$.
2. **Existential Forgery Prevention (Range Checks)**:
   Omitting the check $1 \le r < p$ allows an attacker to construct a forged pair $(r, s)$ using the Chinese Remainder Theorem that satisfies $g^H \equiv y^r r^s \pmod p$ without knowing $x$. Strictly enforcing $1 \le r < p$ and $1 \le s < p - 1$ eliminates this attack vector.
3. **Cryptographically Secure Randomness**:
   Both the private key $x$ and ephemeral key $k$ are generated using Python's `secrets` module (backed by the OS CSPRNG) rather than the predictable Mersenne Twister (`random`).
4. **Ephemeral Key ($k$) Reuse Vulnerability (`demo_k_reuse.py`)**:
   If a signer reuses the same $k$ across two distinct digests $H_1 \neq H_2$, both signatures share the same $r = g^k \bmod p$:
   $$k \cdot s_1 \equiv H_1 - x \cdot r \pmod{p - 1}$$
   $$k \cdot s_2 \equiv H_2 - x \cdot r \pmod{p - 1}$$
   Subtracting the two congruences eliminates $x \cdot r$:
   $$(s_1 - s_2) \cdot k \equiv (H_1 - H_2) \pmod{p - 1}$$
   Solving this linear congruence modulo $p - 1$ (testing up to $d = \gcd(s_1 - s_2, p - 1)$ candidates against $g^k \equiv r \pmod p$) recovers $k$. Substituting $k$ back into $r \cdot x \equiv H_1 - k \cdot s_1 \pmod{p - 1}$ recovers the private key $x$, completely compromising the signer. The implementation in `elgamal.py` prevents this by generating a fresh CSPRNG $k$ inside `sign()` on every invocation.
5. **Key Size Trade-Offs**:
   Dynamic generation defaults to `512` bits for rapid interactive execution (~0.5–2.8s in pure Python), while the built-in `RFC3526_1536_P` preset provides immediate 1536-bit security. Production deployments should use $\ge 2048$-bit safe primes (or migrate to 256-bit ECDSA for equivalent security with substantially lower overhead).

---

## 7. Module API Summary (`elgamal.py`)
- `generate_params(bits=512) -> tuple[int, int]`: Returns a safe prime $p$ and primitive root $g$.
- `generate_keys(bits=512, p=None, g=None) -> tuple[int, int, int, int]`: Returns `(p, g, x, y)`. Reuses shared `(p, g)` when provided.
- `sign(message_hash, p, g, x) -> tuple[int, int]`: Accepts `bytes`, 64-char SHA-256 hex `str`, plain `str`, or `int`; returns `(r, s)`.
- `verify(message_hash, r, s, p, g, y) -> bool`: Returns `True` if `(r, s)` is a valid signature for `message_hash` under `(p, g, y)`.
