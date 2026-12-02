# The Sengoku Protocol (Project 2)
## Cryptography Fundamentals

**Marine Headquarters Digital Document & Approval Ledger** — a tamper-proof document read/approval system backed by ElGamal digital signatures and a custom Proof-of-Work blockchain in Python 3.

**Team 1:** Alex, Jackie, Salah, and Nate

---

## Project Structure

```text
project2-sengoku/
├── README.md                  # Project overview, setup, and technical documentation
├── main.py                    # Main CLI entry point (`python main.py`)
├── src/                       # Core application modules
│   ├── __init__.py
│   ├── elgamal.py             # [Alex] Safe primes, key generation, sign, and verify
│   ├── documents.py           # [Jackie] File-agnostic SHA-256 hashing
│   ├── transactions.py        # [Jackie] Transaction model (READ/APPROVED) & officer registry
│   ├── blockchain.py          # [Salah] Block, PoW mining, chain & signature validation
│   └── visualize.py           # [Nate] CLI ledger visualization
├── demos/                     # Standalone demos & benchmarks
│   ├── __init__.py
│   ├── demo_k_reuse.py        # [Alex] ElGamal nonce (k) reuse private-key recovery demo
│   ├── demo_tamper.py         # [Salah] File & signature tamper-detection demos
│   └── benchmark.py           # [Alex - Grad] SHA-256 & ElGamal vs. RSA/Rabin/ECDSA benchmarks
├── tests/                     # Automated unit tests
│   └── test_elgamal.py        # [Alex] Unit tests for ElGamal, k-reuse & benchmarks
├── sample_docs/               # Sample test files (.pdf, .txt, .png, .docx)
└── docs/                      # Technical documentation & team meeting minutes
    ├── ELGAMAL_EXPLAINED.md   # [Alex] ElGamal technical documentation
    └── MEETING_MINUTES.md     # [Nate] Team meeting minutes
```

---

## Quick Start

Requires **Python 3.10+** (standard library only for core modules).

```bash
# Run main application (once integrated)
python main.py

# Run ElGamal unit tests
python -m unittest discover -s tests -v

# Run standalone demos & benchmarks
python -m demos.demo_k_reuse
python -m demos.benchmark
```

---

## Team Workflow
- Each teammate works on their assigned modules to avoid merge conflicts.
- Place core modules in `src/` and import cleanly from the repo root (e.g., `from src import elgamal`).
- Final technical write-ups and meeting minutes will be consolidated here and in `docs/` by Nate.
