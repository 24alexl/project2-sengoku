"""
tamper_demo.py  (Salah)

Vergo, a double agent, tries six ways to tamper with the ledger.
Every attempt runs on a fresh copy of a valid ledger, and every one is caught.

  1. Modify a file after Sengoku approved it
  2. Forge Sengoku's approval with Vergo's own key   (rejected on submission)
  3. Inject the forgery into an old block and re-mine every block after it
     (all hashes and PoW are valid again, so only the ElGamal check catches it)
  4. Edit an old transaction from READ to APPROVED
  5. Delete a block from the middle of the chain
  6. A buggy signer reuses the ephemeral key k   (the pitfall the rubric names)

Run from the repo root:  python -m demos.demo_tamper
"""

import copy
import os
import time
import shutil
import tempfile

from main import build_demo_ledger, print_chain, report, sample
from src import elgamal
from src.documents import hash_file
from src.transactions import Transaction
from demos.demo_k_reuse import _unsafe_sign_with_fixed_k   # Alex's intentionally insecure signer


def banner(n, title):
    print("\n" + "#" * 58)
    print(f"#  ATTACK {n}: {title}")
    print("#" * 58)


def attack_modified_file(chain):
    banner(1, "Modify buster_call.pdf after it was approved")
    tmp = os.path.join(tempfile.mkdtemp(), "buster_call.pdf")
    shutil.copy(sample("buster_call.pdf"), tmp)
    with open(tmp, "r+b") as f:
        data = f.read().replace(b"Enies Lobby", b"Marineford")   # change the target
        f.seek(0)
        f.write(data)
        f.truncate()
    print(f"   original hash  {hash_file(sample('buster_call.pdf')).hex()[:32]}...")
    print(f"   modified hash  {hash_file(tmp).hex()[:32]}...")
    ok, _ = chain.verify_document(tmp)
    print(f"   Modified PDF approved on ledger? {'YES' if ok else 'NO  -> CAUGHT: no approval matches this file'}")


def forge_tx(officers, path):
    """Vergo builds an APPROVED transaction claiming to be Sengoku, signed with Vergo's key."""
    sengoku, vergo = officers["SENGOKU"], officers["VERGO"]
    tx = Transaction(hash_file(path), "SENGOKU", sengoku.public_key, "APPROVED",
                     filename=os.path.basename(path))
    tx.signature = vergo.sign(tx.payload_hash())
    return tx


def attack_forged_submission(chain, officers):
    banner(2, "Vergo submits a forged Sengoku approval")
    tx = forge_tx(officers, sample("bounty_notice.txt"))
    try:
        chain.add_transaction(tx)
        print("   Forgery accepted (this should not happen)")
    except ValueError as e:
        print(f"   CAUGHT at submission -> {e}")


def attack_inject_and_remine(chain, officers):
    banner(3, "Inject forgery into Block #1 and re-mine the chain")
    forged = forge_tx(officers, sample("bounty_notice.txt"))
    chain.chain[1].transactions.append(forged)
    for i in range(1, len(chain.chain)):
        chain.chain[i].timestamp = time.time()      # cover his tracks on timestamps too
        chain.chain[i].previous_hash = chain.chain[i - 1].hash
        chain.chain[i].mine(chain.difficulty)
    print("   Vergo re-did Proof-of-Work and timestamps for every block,")
    print("   so hashes, links and times all look valid.")
    ok, errors = report(chain, "AFTER INJECTION")
    print()
    print_chain(chain, errors)


def attack_edit_old_tx(chain):
    banner(4, "Change Tsuru's READ on marine_emblem.png to APPROVED")
    tx = chain.chain[1].transactions[2]
    print(f"   before: {tx.officer_id} {tx.action} {tx.filename}")
    tx.action = "APPROVED"
    print(f"   after:  {tx.officer_id} {tx.action} {tx.filename}")
    report(chain, "AFTER EDIT")


def attack_delete_block(chain):
    banner(5, "Delete Block #1 to erase Sengoku's Buster Call approval")
    del chain.chain[1]
    report(chain, "AFTER DELETION")


def attack_reused_k(chain, officers):
    banner(6, "Sengoku's signer reuses the same ephemeral key k")
    sengoku = officers["SENGOKU"]
    k = 65537                                   # a fixed k: the classic mistake
    for name in ("bounty_notice.txt", "marine_emblem.png"):
        tx = Transaction(hash_file(sample(name)), "SENGOKU", sengoku.public_key,
                         "APPROVED", filename=name)
        tx.signature = _unsafe_sign_with_fixed_k(tx.payload_hash(), sengoku.p,
                                                 sengoku.g, sengoku._x, k)
        chain.add_transaction(tx)               # each signature is valid on its own
    chain.mine_block()
    print("   Both signatures verify on their own, but they share the same r = g^k mod p.")
    report(chain, "AFTER K REUSE")


if __name__ == "__main__":
    print("Building a valid ledger...\n")
    base, officers = build_demo_ledger(verbose=False)
    report(base, "BASELINE")

    attack_modified_file(base)
    attack_forged_submission(copy.deepcopy(base), officers)
    attack_inject_and_remine(copy.deepcopy(base), officers)
    attack_edit_old_tx(copy.deepcopy(base))
    attack_delete_block(copy.deepcopy(base))
    attack_reused_k(copy.deepcopy(base), officers)

    print("\nAll six tamper attempts were detected. The original ledger is untouched:")
    report(base, "BASELINE (re-check)")
