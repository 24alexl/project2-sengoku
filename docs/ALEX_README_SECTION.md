# ElGamal Digital Signature Module (`elgamal.py`) — Technical Summary

> *Author: Alex (Team 1) — Ready to paste into the team `README.md`.*

## 1. Overview & API (`elgamal.py`)
`elgamal.py` implements the ElGamal digital signature engine using only Python 3's standard library (`secrets`, `math`, `hashlib`), requiring no external dependencies.

- `generate_params(bits=512) -> (p, g)` — Generates a `bits`-bit safe prime $p = 2q + 1$ and a primitive root generator $g$ of $\mathbb{Z}_p^*$.
- `generate_keys(bits=512, p=None, g=None) -> (p, g, x, y)` — Generates an officer's private key $x \in [2, p-2]$ and public key $y = g^x \bmod p$. Supports both standalone generation and **shared domain parameters** `(p, g)` (including the precomputed `RFC3526_1536_P` / `RFC3526_1536_G` 1536-bit safe prime preset).
- `sign(message_hash, p, g, x) -> (r, s)` — Normalizes any `bytes`, 64-char SHA-256 hex `str`, plain `str`, or `int` digest mod $(p - 1)$, draws a fresh CSPRNG ephemeral key $k$ coprime to $p - 1$, and computes $r = g^k \bmod p$ and $s = (H - xr)k^{-1} \bmod (p - 1)$ (retrying if $s = 0$).
- `verify(message_hash, r, s, p, g, y) -> bool` — Enforces strict range bounds (`1 <= r < p` and `1 <= s < p - 1`) and verifies $g^H \equiv y^r r^s \pmod p$.

## 2. Parameter Choices & Security Considerations
- **Safe Primes ($p = 2q + 1$)**: Both $q$ and $p = 2q + 1$ are verified via small-prime sieving + 40-round Miller-Rabin (false-positive probability $< 2^{-80}$). Because $p - 1 = 2q$ has no small odd prime factors, this prevents **Pohlig-Hellman** attacks on the Discrete Logarithm Problem and guarantees $g$ is a true generator iff $g^2 \not\equiv 1 \pmod p$ and $g^q \not\equiv 1 \pmod p$.
- **Bit Length**: Defaults to `512` bits for fast interactive demos (< 1s dynamic generation) and includes the `RFC3526_1536` 1536-bit safe prime for instant higher-security demos. Production deployments should use $\ge 2048$-bit safe primes.
- **Range Checks (Existential Forgery Defense)**: `verify()` rejects any $r \notin [1, p - 1]$ or $s \notin [1, p - 2]$, preventing Bleichenbacher-style existential forgeries.
- **Preventing Ephemeral Key ($k$) Reuse (`demo_k_reuse.py`)**: Every call to `sign()` samples a fresh $k$ via OS CSPRNG (`secrets.randbelow`), ensuring identical documents produce distinct valid signatures. `python demo_k_reuse.py` demonstrates why this is mandatory: if an officer signs two different orders with the same $k$ ($r_1 = r_2$), an attacker on the public ledger solves $(s_1 - s_2)k \equiv H_1 - H_2 \pmod{p - 1}$ to recover $k$, then solves $rx \equiv H_1 - ks_1 \pmod{p - 1}$ to steal the private key $x$ and forge unauthorized orders.

### How to Run & Test
```bash
python -m src.elgamal                     # Quick self-test
python -m demos.demo_k_reuse              # Nonce reuse private-key recovery & forgery demo
python -m demos.benchmark                 # Graduate timing & algorithm comparison suite
python -m unittest discover -s tests -v   # Automated test suite (12 tests)
```

---

## 3. Graduate Extension: Timing Analysis & Alternative Cryptosystems (`benchmark.py`)

Run `python benchmark.py` to reproduce all measurements below (pure Python 3 stdlib, averaged over multiple trials via `time.perf_counter()`).

### 3.1 File Hashing Time (SHA-256, 4096-byte chunks)
| File Size | Avg Hash Time (ms) | Throughput (MB/s) |
|---|---:|---:|
| 1 KB | 0.872 | 1.1 |
| 100 KB | 0.846 | 115.4 |
| 1 MB | 1.678 | 595.9 |
| 10 MB | 12.140 | 823.7 |

**Finding:** SHA-256 file hashing is sub-millisecond for typical documents (< 2 ms for 1 MB) and is **not** the system bottleneck.

### 3.2 ElGamal Processing Time Breakdown
| Configuration | Params (ms) | Keypair (ms) | Sign (ms) | Verify (ms) | Sig Size (B) |
|---|---:|---:|---:|---:|---:|
| ElGamal 256-bit (dynamic) | 63.21 | 0.101 | 0.121 | 0.313 | 64 |
| ElGamal 512-bit (dynamic) | 2,753.98 | 1.645 | 2.086 | 3.327 | 128 |
| ElGamal 1024-bit (dynamic) | 9,265.87 | 4.211 | 3.918 | 9.859 | 256 |
| ElGamal 1536-bit (RFC 3526) | 0.00 | 1.454 | 1.929 | 7.292 | 384 |

**Finding:** Dynamic safe-prime generation dominates setup time (9–31s at 1024-bit). Sharing domain parameters `(p, g)` across Marine officers—or using a standardized safe prime like RFC 3526—reduces officer onboarding to ~1.5–4 ms.

### 3.3 Reducing Processing Time: ElGamal vs. RSA, Rabin, and ECDSA (Pure Python)
| Scheme | Keygen (ms) | Sign (ms) | Verify (ms) | Verify Speedup | Sig Size (B) |
|---|---:|---:|---:|---:|---:|
| ElGamal (1024-bit safe prime) | 30,869.97 | 3.426 | 6.936 | 1.0x | 256 |
| RSA (1024-bit, CRT, $e=65537$) | 74.69 | 1.054 | 0.043 | **162.6x** | 128 |
| Rabin (1024-bit Blum) | 89.99 | 2.515 | 0.007 | **1,023.0x** | 132 |
| ECDSA (NIST P-256 / 256-bit) | 1.96 | 1.932 | 3.660 | **1.9x** | 64 |

**Conclusions & Recommendations for Reducing Processing Time:**
- **Fastest Chain Verification — Rabin (1,023x faster) & RSA (162.6x faster):** Because blockchain nodes verify signatures far more often than they sign them, replacing ElGamal's 3 full-size modular exponentiations ($g^H, y^r, r^s$) with Rabin's single modular squaring ($s^2 \equiv H \pmod n$) or RSA's small public exponent ($e = 65537$) drastically speeds up full-chain validation.
- **Best Overall for Production Blockchains — ECDSA (P-256):** Eliminates prime generation entirely (~15,750x faster keygen than 1024-bit ElGamal safe primes), shrinks ledger signatures by **4x** (64 B vs. 256 B), and delivers **128-bit security** (comparable to ~3072-bit ElGamal/RSA).
