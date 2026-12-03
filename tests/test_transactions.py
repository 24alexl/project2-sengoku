"""
Tests for documents.py and transactions.py (Jackie).
Run from the project root:   python3 -m unittest tests.test_transactions -v
"""
import copy
import hashlib
import os
import shutil
import tempfile
import unittest

from src import elgamal
from src.blockchain import Blockchain
from src.documents import hash_file
from src.transactions import (Officer, OfficerRegistry, Transaction,
                              read_document, approve_document, READ, APPROVED)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "sample_docs")
PARAMS = elgamal.generate_params(256 + 64)   # 320-bit: fast for tests, still > 256-bit digest


def sample(n):
    return os.path.join(SAMPLES, n)


class HashingTests(unittest.TestCase):
    def test_matches_hashlib_for_every_file_type(self):
        for name in ("bounty_notice.txt", "buster_call.pdf", "marine_emblem.png", "supply_requisition.docx"):
            with open(sample(name), "rb") as f:
                self.assertEqual(hash_file(sample(name)), hashlib.sha256(f.read()).hexdigest())

    def test_one_byte_change_changes_hash(self):
        tmp = tempfile.mkdtemp()
        try:
            copy_path = os.path.join(tmp, "copy.pdf")
            shutil.copy(sample("buster_call.pdf"), copy_path)
            before = hash_file(copy_path)
            with open(copy_path, "ab") as f:
                f.write(b" ")
            self.assertNotEqual(before, hash_file(copy_path))
        finally:
            shutil.rmtree(tmp)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            hash_file(sample("nope.txt"))


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.sengoku = Officer("SENGOKU", params=PARAMS)
        self.tsuru = Officer("TSURU", params=PARAMS)

    def test_valid_signatures(self):
        for fn in (read_document, approve_document):
            self.assertTrue(fn(self.sengoku, sample("buster_call.pdf")).verify_signature())

    def test_roundtrip_through_dict_still_verifies(self):
        tx = approve_document(self.sengoku, sample("bounty_notice.txt"))
        self.assertTrue(Transaction.from_dict(tx.to_dict()).verify_signature())

    def test_tampering_with_any_signed_field_fails(self):
        base = approve_document(self.sengoku, sample("buster_call.pdf"))
        other_hash = hash_file(sample("bounty_notice.txt"))
        for field, value in (("doc_hash", other_hash), ("officer_id", "TSURU"),
                             ("action", READ), ("timestamp", base.timestamp + 1)):
            tx = copy.deepcopy(base)
            setattr(tx, field, value)
            self.assertFalse(tx.verify_signature(), field)

    def test_read_signature_cannot_be_replayed_as_approved(self):
        tx = read_document(self.sengoku, sample("buster_call.pdf"))
        tx.action = APPROVED
        self.assertFalse(tx.verify_signature())

    def test_unsigned_transaction_fails(self):
        tx = Transaction(hash_file(sample("buster_call.pdf")), "SENGOKU",
                         self.sengoku.public_key, READ)
        self.assertFalse(tx.verify_signature())

    def test_fresh_k_each_signature(self):
        a = read_document(self.sengoku, sample("buster_call.pdf"), timestamp=1000)
        b = read_document(self.sengoku, sample("buster_call.pdf"), timestamp=1000)
        self.assertNotEqual(a.signature, b.signature)

    def test_bad_inputs_rejected(self):
        with self.assertRaises(ValueError):
            Officer("BAD|ID", params=PARAMS)
        with self.assertRaises(ValueError):
            Transaction("xyz", "SENGOKU", self.sengoku.public_key, READ)
        with self.assertRaises(ValueError):
            Transaction(hash_file(sample("buster_call.pdf")), "SENGOKU", self.sengoku.public_key, "MAYBE")

    def test_registry(self):
        reg = OfficerRegistry()
        reg.add(self.sengoku)
        with self.assertRaises(ValueError):
            reg.add(self.sengoku)
        self.assertEqual(reg.as_dict()["SENGOKU"], self.sengoku.public_key)


class BlockchainIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.reg = OfficerRegistry()
        self.sengoku = self.reg.add(Officer("SENGOKU", params=PARAMS))
        self.tsuru = self.reg.add(Officer("TSURU", params=PARAMS))
        self.chain = Blockchain(difficulty=2, registry=self.reg.as_dict())
        self.chain.add_transaction(read_document(self.tsuru, sample("buster_call.pdf")))
        self.chain.add_transaction(approve_document(self.sengoku, sample("buster_call.pdf")))
        self.chain.mine_block()

    def test_clean_chain_valid_and_document_found(self):
        self.assertTrue(self.chain.is_valid()[0])
        self.assertTrue(self.chain.verify_document(sample("buster_call.pdf"))[0])
        self.assertFalse(self.chain.verify_document(sample("bounty_notice.txt"))[0])

    def test_forged_signature_rejected_at_submission(self):
        tx = approve_document(self.sengoku, sample("bounty_notice.txt"))
        tx.officer_id = "TSURU"
        tx.public_key = self.tsuru.public_key
        with self.assertRaises(ValueError):
            self.chain.add_transaction(tx)

    def test_unregistered_officer_rejected(self):
        stranger = Officer("SMOKER", params=PARAMS)
        with self.assertRaises(ValueError):
            self.chain.add_transaction(read_document(stranger, sample("buster_call.pdf")))

    def test_tampered_action_in_mined_block_detected(self):
        self.chain.chain[1].transactions[0].action = APPROVED
        ok, errors = self.chain.is_valid()
        self.assertFalse(ok)

    def test_modified_document_not_verified(self):
        tmp = tempfile.mkdtemp()
        try:
            forged = os.path.join(tmp, "buster_call.pdf")
            shutil.copy(sample("buster_call.pdf"), forged)
            with open(forged, "ab") as f:
                f.write(b"\n% extra target added")
            self.assertFalse(self.chain.verify_document(forged)[0])
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()