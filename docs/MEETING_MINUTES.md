# Meetings with Team 1

All were present within the team and taken place within a Discord Group Chat.

---

## Meeting #1 — Architecture, Role Split & Interface Contracts
- **Date:** December 1, 2026
- **Format:** Remote (Discord Group Chat)
- **Attendees:** Alex, Jackie, Salah, Nate (all present)

### Task Assignments
We split the project along clean module boundaries so everyone could work in parallel without stepping on each other's files:

- **Alex (`src/elgamal.py`)**
  Handling the ElGamal cryptographic layer — safe prime (`p = 2q + 1`) and generator (`g`) generation, keypair creation, signing with a fresh random ephemeral key `k`, and signature verification.

- **Jackie (`src/documents.py`, `src/transactions.py`)**
  Handling file ingestion and transactions — file-agnostic SHA-256 hashing, the `Officer` registry, `Transaction` model (`READ` / `APPROVED`), deterministic signing payloads, and the `read_document` / `approve_document` helpers.

- **Salah (`src/blockchain.py`, `main.py`)**
  Handling the blockchain core and integration — `Block` and `Blockchain` classes, Proof-of-Work mining, two-layer chain validation (block hashes/PoW plus ElGamal signatures and reused-`k` checks), and wiring all modules together in `main.py`.

- **Nate (`src/visualize.py`)**
  Handling ledger visualization — building the CLI ledger renderer (`print_chain(chain, errors)`) to clearly display blocks, transactions, and any tampered block flags returned by Salah's validator.

### Technical Decisions
1. **Zero external dependencies for core code:** Stick to Python 3's standard library (`secrets`, `math`, `hashlib`, `json`) so the project runs cleanly on every teammate's machine out of the box.
2. **Repo layout:** Use a standard `src/`, `demos/`, `tests/`, `sample_docs/`, and `docs/` structure with `main.py` at the root so imports stay consistent (`from src import elgamal`) and merge conflicts stay minimal.
3. **Shared `(p, g)` domain parameters:** Generate one safe prime `p` and generator `g` (default 512-bit for fast demos, configurable via `--bits`) and share them across all Marine officers so onboarding new officers is instantaneous instead of repeating safe-prime searches.
4. **Deterministic transaction serialization:** Both signing (`transactions.py`) and verification (`blockchain.py`) hash the exact same sorted-key canonical payload so signatures never mismatch.
5. **Validator-to-visualizer interface:** `Blockchain.is_valid()` returns `(ok, errors)` where `errors` is a list of `(block_index, message)` tuples for `src/visualize.py` to highlight tampered blocks.

### Demo Plan (Tuesday, December 8, 2026)
- **Alex:** Key generation, ElGamal security (`k`-reuse), and graduate benchmark takeaways
- **Jackie:** Hashing and signing multiple file types (`READ` vs. `APPROVED`)
- **Nate:** Ledger visualization and audit trail walkthrough
- **Salah:** Live tamper detection demos and Q&A
