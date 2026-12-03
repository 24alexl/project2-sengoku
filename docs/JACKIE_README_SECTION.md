# Document Hashing and Transactions (Jackie)

Paste into the README under Architecture / Transactions.

## Files
- `src/documents.py`: SHA-256 hashing for any file type
- `src/transactions.py`: `Officer`, `OfficerRegistry`, `Transaction`, `read_document`, `approve_document`
- `sample_docs/`: buster_call.pdf, bounty_notice.txt, marine_emblem.png, supply_requisition.docx
- `sample_docs/generate_samples.py`: builds the four sample files (same bytes every run)
- `tests/test_transactions.py`: hashing, signing, tampering, registry and blockchain tests

## How hashing works
`hash_file(path)` opens a file in binary mode and runs it through SHA-256 in 64 KB chunks. It never looks at what is inside, so .txt, .pdf, .png and .docx all work the same way. The result is a 64-character lowercase hex string (the "document hash"). Change even one byte of the file and the hash changes completely.

*The hash is the file's **Vivre Card**. A Vivre Card is a tiny scrap of paper that stands in for a person, and if the person changes, the card stops matching. The hash does the same for a document. If someone edits `buster_call.pdf` after it was approved, its Vivre Card no longer matches the one on the ledger.

## What a transaction holds
| Field | Meaning | Signed? |
|---|---|---|
| `doc_hash` | SHA-256 of the document | Yes |
| `officer_id` | Who acted (for example SENGOKU) | Yes |
| `action` | `READ` or `APPROVED` | Yes |
| `timestamp` | Whole Unix seconds (an integer) | Yes |
| `signature` | ElGamal pair `(r, s)` | It is the signature |
| `public_key` | `{p, g, y}` of the officer | No, checked against the registry |
| `filename` | Display name only | No, but the block hash protects it |

A transaction is one line in the Marine HQ logbook: "Sengoku APPROVED document X at time T", stamped with Sengoku's personal seal.

## What gets signed
```
payload = doc_hash | officer_id | action | timestamp      (joined with "|", UTF-8 bytes)
message = int( SHA-256(payload) )                          (the number ElGamal signs)
```
`Transaction.signing_payload()` is the only place these bytes are built. Signing and verifying both call it, so they can never write the data differently.

The seal only matches if the checker reads the order word for word like the signer wrote it. If one side writes "SENGOKU, APPROVED" and the other reads "APPROVED, SENGOKU", the seal fails on a perfectly honest order. One shared function means both sides always read the same wording.

## Why it is built this way
- **The action is signed.** If only the document hash were signed, a valid READ signature could be copied onto an APPROVED transaction. *Like whiting out "SEEN" on a stamped form and writing "APPROVED".* Because the action is inside the signed payload, that edit breaks the seal.
- **The timestamp is an integer.** Floats and formatted dates can round or format differently on each side, which breaks verification.
- **`|` is a safe separator.** The hash is hex and the action is fixed. `Officer` refuses any `officer_id` that contains `|`.
- **The message is 256 bits and the prime is bigger.** With a 512-bit (or larger) prime, nothing is lost when ElGamal reduces the message mod (p - 1).

## Officers and the registry
`Officer(officer_id, params=(p, g))` makes an ElGamal key pair from the shared parameters. The private key `x` stays inside the object. Only the public key `{p, g, y}` goes on the ledger.

`x` is Sengoku's personal seal, which only he holds. `y` is a sample imprint of that seal kept at Marine HQ, so anyone can check a stamp without being able to make one.

`OfficerRegistry` is HQ's roster of authorized officers. `registry.as_dict()` is passed to `Blockchain(registry=...)`, which rejects any transaction from an unknown officer or with the wrong public key. *A pirate in a Marine coat can sign whatever he likes, but he is not on the roster, and he does not have Sengoku's seal.*

## Using it
```python
from src.transactions import Officer, read_document, approve_document

tx = read_document(officer, "sample_docs/bounty_notice.txt")     # signed READ
tx = approve_document(officer, "sample_docs/buster_call.pdf")    # signed APPROVED
tx.verify_signature()    # True
```

## Security notes
- **Fresh nonce every time.** `Officer.sign` calls `elgamal.sign`, which draws a new random `k` from `secrets` on each signature. *Every stamp uses a new random ink pattern.* If the same pattern is used twice, the seal's secret leaks. The blockchain flags two signatures by one officer with the same `r`.
- **Edits are caught.** Changing any signed field makes `verify_signature()` return `False`. Editing a document changes its hash, so `Blockchain.verify_document()` no longer finds it.
- **Forged identity is rejected** at submission, because the key check against the registry fails.
- **Known limitation.** Submitting the same signed transaction twice is not blocked at submission. `is_valid()` would flag it (same `r`), but there is no dedicated duplicate check.

## Run
```
python3 sample_docs/generate_samples.py          # (re)build the sample files
python -m unittest discover -s tests -v          # run every test
python main.py                                   # build, display and validate the ledger
```
Python 3.10 or newer, standard library only. Run everything from the repo root.

## Notes for teammates
- `hash_file(path)` returns a lowercase hex `str` (not bytes). `Blockchain.find_records` accepts either.
- `Transaction.signing_payload()` defines exactly what gets signed (`payload_bytes()` is an alias). `Transaction.message_int()` is the integer passed to `elgamal.sign` and `elgamal.verify`.
- `tx.public_key` is a dict `{p, g, y}`, equal to `Officer.public_key`, so the registry comparison in `check_transaction` works.
- `Officer` exposes `p`, `g`, `x`, `y`, `public_key` and `sign(message_int)`. `_x` is an alias of the private key for the k-reuse demo.
- `to_dict()` and `from_dict()` keep transactions JSON-safe, because `Block.compute_hash` serializes them.
- `read_document` and `approve_document` take an optional `timestamp=` so demos can control time.