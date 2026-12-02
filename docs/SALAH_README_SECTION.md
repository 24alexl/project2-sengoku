# Blockchain Core and Integration (Salah)

Paste into the README under Architecture / Blockchain.

## Files
- `src/blockchain.py`: Block and Blockchain classes, Proof-of-Work, chain validation, document lookup
- `main.py`: wires every module together and builds the demo ledger
- `demos/demo_tamper.py`: six tamper attacks, each one detected
- `sample_docs/`: buster_call.pdf, bounty_notice.txt, marine_emblem.png, supply_requisition.docx

## How a block works
Each block stores its index, timestamp, list of signed transactions, the hash of the previous block, and a nonce. The block hash is SHA-256 over all of those fields, serialized as JSON with sorted keys so the hash is always computed the same way. Mining raises the nonce until the hash starts with a set number of zeros (difficulty 4 in the demo, which takes about a second per block). Because every block contains the previous block's hash, changing any old block breaks every link after it.

## How validation works
`Blockchain.is_valid()` walks the whole chain and checks two layers.

1. Block layer: the stored hash matches a fresh recomputation, the Proof-of-Work target is met, indexes are in order, every `previous_hash` matches the block before it, and block timestamps never run backwards.
2. Signature layer: every transaction's ElGamal signature is verified again, the signer's public key has to match the trusted officer registry, no transaction is signed after its block was created, and no officer ever reuses the same ephemeral key k.

Detecting k reuse: r = g^k mod p, so if the same officer signs twice with the same k, both signatures share the same r. With two signatures that share k, an attacker can solve for k and then for the private key x. The ledger flags any repeated (officer, r) pair across the whole chain.

It returns `(ok, errors)`, where `errors` is a list of `(block_index, message)` so the visualizer can flag the bad blocks.

Transactions are also checked when they are submitted, so a forged or unsigned transaction never reaches a block.

## Why both layers matter
Hashes and Proof-of-Work alone are not enough. In attack 3, Vergo injects a forged approval and then re-mines every block after it with fresh timestamps, so all the hashes, links and times come out valid. Only the ElGamal check catches it, because Vergo cannot produce a valid signature under Sengoku's public key without Sengoku's private key (the discrete log problem).

## Tamper attacks (demos/demo_tamper.py)
| # | Attack | How it is caught |
|---|--------|------------------|
| 1 | Edit buster_call.pdf after approval | The file's SHA-256 no longer matches any approval on the ledger |
| 2 | Vergo submits a forged Sengoku approval | Signature fails at submission |
| 3 | Forgery injected into an old block, chain re-mined | Signature layer: invalid ElGamal signature |
| 4 | Old READ changed to APPROVED | Block hash mismatch and invalid signature |
| 5 | Block deleted from the middle | Broken previous_hash link and index gap |
| 6 | Signer reuses the ephemeral key k | Two signatures from one officer share the same r |

## Run
```
python main.py                               # build, display, and validate the ledger
python main.py --bits 1024 --difficulty 5   # stronger keys, harder Proof-of-Work
python -m demos.demo_tamper                  # run all six attacks
```
Python 3.10 or newer, standard library only. Run everything from the repo root.

## Notes for teammates
- `main.py` and `demos/demo_tamper.py` need Jackie's `src/documents.py` (`hash_file(path) -> bytes`) and `src/transactions.py` (`Officer`, `Transaction`, `read_document`, `approve_document`) before they run.
- `Transaction.payload_bytes()` defines exactly what gets signed. It must be deterministic (sorted JSON keys) or every signature check will fail. `Transaction.verify_signature()` is what the validator calls.
- `Officer(officer_id, params=(p, g))` should call Alex's `elgamal.generate_keys(p=p, g=g)` so all officers share one set of domain parameters, and expose `p`, `g`, `y`, `public_key` (a dict of p, g, y), `sign(msg)`, and the private key as `_x` (used only by the k reuse demo).
- If `src/visualize.py` exists with `print_chain(chain, errors)`, main.py uses Nate's version automatically. Otherwise it falls back to a basic ASCII view.
- The demo defaults to a 512-bit safe prime. `--bits` raises it. Real deployments should use 2048 bits or more.
