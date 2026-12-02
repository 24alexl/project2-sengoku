"""
blockchain.py  (Salah)

Blockchain core for The Sengoku Protocol.

  Block       index, timestamp, transactions, previous_hash, nonce, hash
  Blockchain  pending pool, Proof-of-Work mining, chain validation,
              document lookup

Validation catches tampering in BOTH layers:
  1. Block layer      recomputed hash, PoW target, previous-hash links
  2. Signature layer  every ElGamal signature re-verified, and every
                      public key checked against the officer registry
"""

import hashlib
import json
import time

from src.documents import hash_file


class Block:
    def __init__(self, index, transactions, previous_hash, timestamp=None, nonce=0):
        self.index = index
        self.timestamp = timestamp if timestamp is not None else time.time()
        self.transactions = list(transactions)
        self.previous_hash = previous_hash
        self.nonce = nonce
        self.hash = self.compute_hash()

    def header_dict(self):
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": [tx.to_dict() for tx in self.transactions],
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }

    def compute_hash(self):
        data = json.dumps(self.header_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(data.encode()).hexdigest()

    def mine(self, difficulty):
        """Proof-of-Work: find a nonce so the hash starts with `difficulty` zeros."""
        target = "0" * difficulty
        start = time.perf_counter()
        self.nonce = 0
        self.hash = self.compute_hash()
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.compute_hash()
        return time.perf_counter() - start


class Blockchain:
    def __init__(self, difficulty=4, registry=None):
        """
        difficulty  number of leading hex zeros required (4 is fast for demos)
        registry    {officer_id: public_key_dict}, the trusted officer list
        """
        self.difficulty = difficulty
        self.registry = dict(registry or {})
        self.pending = []
        self.chain = [self._create_genesis()]

    # ---------- setup ----------
    def _create_genesis(self):
        genesis = Block(0, [], "0" * 64, timestamp=0)
        genesis.mine(self.difficulty)
        return genesis

    def register_officer(self, officer_id, public_key):
        self.registry[officer_id] = dict(public_key)

    @property
    def last_block(self):
        return self.chain[-1]

    # ---------- transactions ----------
    def check_transaction(self, tx):
        """Return a list of problems with a transaction (empty list = valid)."""
        problems = []
        registered = self.registry.get(tx.officer_id)
        if registered is None:
            problems.append(f"officer '{tx.officer_id}' is not registered")
        elif registered != tx.public_key:
            problems.append(f"public key does not match registry for '{tx.officer_id}'")
        if not tx.verify_signature():
            problems.append("ElGamal signature is invalid")
        return problems

    def add_transaction(self, tx):
        """Queue a transaction. Forged or unsigned transactions are rejected."""
        problems = self.check_transaction(tx)
        if problems:
            raise ValueError("REJECTED: " + "; ".join(problems))
        self.pending.append(tx)
        return True

    # ---------- mining ----------
    def mine_block(self):
        if not self.pending:
            return None
        block = Block(len(self.chain), self.pending, self.last_block.hash)
        elapsed = block.mine(self.difficulty)
        self.chain.append(block)
        self.pending = []
        block.mining_time = elapsed
        return block

    # ---------- validation ----------
    def is_valid(self):
        """
        Walk the whole chain. Returns (ok, errors) where errors is a list of
        (block_index, message) so the visualizer can flag the bad blocks.
        """
        errors = []
        target = "0" * self.difficulty
        seen_r = {}     # (officer_id, r) -> block index, to catch ephemeral key reuse

        for i, block in enumerate(self.chain):
            # Block layer
            if block.hash != block.compute_hash():
                errors.append((i, "block hash does not match its contents"))
            if not block.hash.startswith(target):
                errors.append((i, "Proof-of-Work target not met"))
            if block.index != i:
                errors.append((i, f"index is {block.index}, expected {i}"))
            if i == 0:
                if block.previous_hash != "0" * 64:
                    errors.append((i, "genesis block has been altered"))
            else:
                if block.previous_hash != self.chain[i - 1].hash:
                    errors.append((i, "previous_hash link is broken"))
                # Audit trail: time must never run backwards along the chain
                if block.timestamp < self.chain[i - 1].timestamp:
                    errors.append((i, "block timestamp is earlier than the previous block"))

            # Signature layer
            for t, tx in enumerate(block.transactions):
                label = f"tx {t} ({tx.officer_id}, {tx.action})"
                for problem in self.check_transaction(tx):
                    errors.append((i, f"{label}: {problem}"))
                if i > 0 and tx.timestamp > block.timestamp:
                    errors.append((i, f"{label}: signed after its block was created"))
                # r = g^k mod p, so the same officer reusing k produces the same r.
                # Reused k lets anyone solve for the private key x.
                if tx.signature:
                    key = (tx.officer_id, tx.signature[0])
                    if key in seen_r:
                        errors.append((i, f"{label}: ephemeral key k reused "
                                          f"(same r as a signature in block #{seen_r[key]})"))
                    else:
                        seen_r[key] = i

        return (len(errors) == 0, errors)

    # ---------- document lookup ----------
    def find_records(self, doc_hash):
        doc_hash = doc_hash if isinstance(doc_hash, str) else doc_hash.hex()
        return [(block.index, tx) for block in self.chain
                for tx in block.transactions if tx.doc_hash == doc_hash]

    def verify_document(self, path, action="APPROVED"):
        """Is this exact file (byte for byte) recorded on the ledger with this action?"""
        records = [(b, tx) for b, tx in self.find_records(hash_file(path))
                   if tx.action == action]
        return (len(records) > 0, records)
