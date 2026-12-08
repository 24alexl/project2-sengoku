# The Sengoku Protocol (`project2-sengoku`)

**Marine Headquarters Digital Document & Approval Ledger** — a tamper-proof document read and approval system built in Python 3 using ElGamal digital signatures and a custom Proof-of-Work blockchain.

**Team 1:** Alex, Jackie, Salah, and Nate

---

## Project Structure

```text
project2-sengoku/
├── main.py                  # Main CLI entry point
├── demo.ipynb               # Step-by-step interactive demo notebook
├── slides.html              # Presentation slide deck (open in any browser)
├── src/                     # Core modules
│   ├── elgamal.py           # [Alex] Safe primes, keygen, sign, verify
│   ├── documents.py         # [Jackie] File-agnostic SHA-256 hashing
│   ├── transactions.py      # [Jackie] Officer registry & READ/APPROVED transactions
│   ├── blockchain.py        # [Salah] Blocks, PoW mining, chain validation
│   └── visualize.py         # CLI ledger visualization & audit summary
├── demos/                   # Security demos & graduate benchmarks
│   ├── demo_k_reuse.py      # [Alex] Nonce (k) reuse key-recovery attack
│   ├── demo_tamper.py       # [Salah] Six tamper-detection attacks
│   └── benchmark.py         # [Alex] SHA-256 & ElGamal vs. RSA/Rabin/ECDSA
├── tests/                   # Automated unit tests (`test_elgamal.py`, `test_transactions.py`)
├── sample_docs/             # Sample .txt, .pdf, .png, and .docx test files
└── docs/                    # Technical write-ups & team meeting minutes
```

---

## How to Run & Demo

Requires **Python 3.10+** (standard library only). Run all commands from the repository root (`project2-sengoku/`), or step through the full demo interactively in [`demo.ipynb`](demo.ipynb) alongside [`slides.html`](slides.html):

```bash
# 1. Build, visualize, and validate the approval ledger
python main.py
python main.py --bits 1024 --difficulty 5

# 2. Run the six live tamper-detection attacks
python -m demos.demo_tamper

# 3. Run the ElGamal nonce (k) reuse private-key recovery demo
python -m demos.demo_k_reuse

# 4. Run the graduate timing & algorithm comparison benchmark
python -m demos.benchmark

# 5. Run automated unit tests
python -m unittest discover -s tests -v
```

---

## Documentation
- [`docs/ELGAMAL_EXPLAINED.md`](docs/ELGAMAL_EXPLAINED.md) — ElGamal math, proof, and security specification
- [`docs/ALEX_README_SECTION.md`](docs/ALEX_README_SECTION.md) — ElGamal & graduate benchmark report
- [`docs/JACKIE_README_SECTION.md`](docs/JACKIE_README_SECTION.md) — Document hashing & transactions report
- [`docs/SALAH_README_SECTION.md`](docs/SALAH_README_SECTION.md) — Blockchain & tamper-detection report
- [`docs/MEETING_MINUTES.md`](docs/MEETING_MINUTES.md) — Team meeting minutes & technical decisions
