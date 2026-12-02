"""
main.py  (Salah)

Integration script for The Sengoku Protocol. Wires together:
  src/elgamal.py       (Alex)    key generation, signing, verification
  src/documents.py     (Jackie)  file-agnostic SHA-256 hashing
  src/transactions.py  (Jackie)  READ / APPROVED transactions
  src/blockchain.py    (Salah)   blocks, Proof-of-Work, chain validation
  src/visualize.py     (Nate)    ledger display (falls back to a basic view)

Run:  python3 main.py                  (512-bit keys, difficulty 4)
      python3 main.py --bits 1024 --difficulty 5
"""

import argparse
import os
import time

from src import elgamal
from src.blockchain import Blockchain
from src.transactions import Officer, read_document, approve_document

SAMPLES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_docs")
KEY_BITS = 512      # default demo size (about 2s to generate); use --bits 1024 or more for stronger keys
DIFFICULTY = 4      # leading hex zeros for Proof-of-Work


def sample(name):
    return os.path.join(SAMPLES, name)


# ---------------------------------------------------------------------------
# Display (Nate's src/visualize.py is used when it exists)
# ---------------------------------------------------------------------------
try:
    from src.visualize import print_chain
except ImportError:
    def print_chain(chain, errors=None):
        bad = {i for i, _ in (errors or [])}
        for block in chain.chain:
            flag = "  <-- TAMPERED" if block.index in bad else ""
            print(f"+--- Block #{block.index} {'-' * 40}{flag}")
            print(f"|  hash      {block.hash[:32]}...")
            print(f"|  prev      {block.previous_hash[:32]}...")
            print(f"|  nonce     {block.nonce}")
            when = "genesis" if block.index == 0 else time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(block.timestamp))
            print(f"|  time      {when}")
            if not block.transactions:
                print("|  (genesis block, no transactions)")
            for tx in block.transactions:
                r, s = tx.signature
                print(f"|  [{tx.action:8}] {tx.officer_id:14} {tx.filename or ''}")
                print(f"|             doc {tx.doc_hash[:24]}...  sig r={str(r)[:10]}.. s={str(s)[:10]}..")
            print("+" + "-" * 56)
            if block.index < len(chain.chain) - 1:
                print("            |\n            v")


def report(chain, title="CHAIN VALIDATION"):
    ok, errors = chain.is_valid()
    print(f"\n=== {title}: {'VALID' if ok else 'TAMPERING DETECTED'} ===")
    for block_idx, msg in errors:
        print(f"   Block #{block_idx}: {msg}")
    return ok, errors


# ---------------------------------------------------------------------------
# Build the demo ledger (also imported by tamper_demo.py)
# ---------------------------------------------------------------------------
def build_demo_ledger(verbose=True, bits=KEY_BITS, difficulty=DIFFICULTY):
    log = print if verbose else (lambda *a, **k: None)

    log("[1] Generating shared ElGamal domain parameters (safe prime p, generator g)...")
    t0 = time.perf_counter()
    params = elgamal.generate_params(bits)
    log(f"    p is {params[0].bit_length()} bits, found in {time.perf_counter() - t0:.2f}s")

    log("[2] Generating officer key pairs...")
    officers = {oid: Officer(oid, params=params) for oid in ("SENGOKU", "TSURU", "VERGO")}
    for oid, off in officers.items():
        log(f"    {oid:8} public key y = {str(off.y)[:20]}...")

    chain = Blockchain(difficulty=difficulty)
    for oid, off in officers.items():
        chain.register_officer(oid, off.public_key)

    sengoku, tsuru = officers["SENGOKU"], officers["TSURU"]

    log("[3] Signing actions on different file types...")
    for tx in (read_document(sengoku, sample("bounty_notice.txt")),
               approve_document(sengoku, sample("buster_call.pdf")),
               read_document(tsuru, sample("marine_emblem.png"))):
        chain.add_transaction(tx)
        log(f"    {tx.officer_id:8} {tx.action:8} {tx.filename}")

    block = chain.mine_block()
    log(f"[4] Mined block #{block.index} (nonce {block.nonce}, {block.mining_time:.2f}s)")

    for tx in (read_document(tsuru, sample("supply_requisition.docx")),
               approve_document(sengoku, sample("supply_requisition.docx"))):
        chain.add_transaction(tx)
        log(f"    {tx.officer_id:8} {tx.action:8} {tx.filename}")

    block = chain.mine_block()
    log(f"[5] Mined block #{block.index} (nonce {block.nonce}, {block.mining_time:.2f}s)")

    return chain, officers


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="The Sengoku Protocol demo ledger")
    ap.add_argument("--bits", type=int, default=KEY_BITS, help="safe prime size in bits")
    ap.add_argument("--difficulty", type=int, default=DIFFICULTY, help="PoW leading zeros")
    args = ap.parse_args()

    print("=" * 58)
    print("   THE SENGOKU PROTOCOL  |  Marine HQ Approval Ledger")
    print("=" * 58)
    chain, officers = build_demo_ledger(bits=args.bits, difficulty=args.difficulty)
    print()
    ok, errors = chain.is_valid()
    print_chain(chain, errors)
    report(chain)

    ok, records = chain.verify_document(sample("buster_call.pdf"))
    print(f"\nIs buster_call.pdf approved on the ledger? {'YES' if ok else 'NO'}")
    for block_idx, tx in records:
        when = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(tx.timestamp))
        print(f"   Block #{block_idx}: {tx.officer_id} {tx.action} at {when}")
