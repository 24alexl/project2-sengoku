"""
transactions.py  (Jackie)

Officers, transactions, and the read / approve workflow.

WHAT GETS SIGNED (the one rule that keeps sign and verify in sync):

    payload = doc_hash | officer_id | action | timestamp      (UTF-8 bytes)
    message = int(SHA-256(payload))                            (what ElGamal signs)

Transaction.signing_payload() is the ONLY place the payload is built. Both
signing and verification call it. The signature (r, s) and the public key are
never part of the signed bytes; the public key is checked against the
blockchain's officer registry instead.

The timestamp is an integer (whole Unix seconds). Floats and formatted dates
are avoided because they are the classic cause of sign/verify mismatches.
"""

import hashlib
import os
import time

from src import elgamal
from src.documents import hash_file, is_valid_hash

READ = "READ"
APPROVED = "APPROVED"
VALID_ACTIONS = (READ, APPROVED)

SEPARATOR = "|"   # safe: doc_hash is hex, action is fixed, officer_id may not contain it


def _check_officer_id(officer_id):
    if not isinstance(officer_id, str) or not officer_id.strip():
        raise ValueError("officer_id must be a non-empty string")
    if SEPARATOR in officer_id:
        raise ValueError(f"officer_id may not contain '{SEPARATOR}'")


# ---------------------------------------------------------------------------
# Officer
# ---------------------------------------------------------------------------
class Officer:
    """
    A Marine officer who owns an ElGamal key pair.

    Officer("SENGOKU", params=(p, g))   shared domain parameters (fast)
    Officer("SENGOKU", bits=512)        generates fresh parameters (slow)
    """

    def __init__(self, officer_id, params=None, bits=512):
        _check_officer_id(officer_id)
        self.officer_id = officer_id
        if params is None:
            p, g, x, y = elgamal.generate_keys(bits=bits)
        else:
            p, g = params
            p, g, x, y = elgamal.generate_keys(p=p, g=g)
        self.p, self.g, self.x, self.y = p, g, x, y

    @property
    def _x(self):
        """Alias for the private key, kept for demos that read officer._x (k-reuse demo)."""
        return self.x

    @property
    def public_key(self):
        """Public data only: this is what goes on the ledger and into the registry."""
        return {"p": self.p, "g": self.g, "y": self.y}

    def sign(self, message_int):
        """ElGamal-sign an integer message. Fresh random k every call (in elgamal.sign)."""
        return elgamal.sign(message_int, self.p, self.g, self.x)


class OfficerRegistry:
    """Trusted list of officers. as_dict() feeds Blockchain(registry=...)."""

    def __init__(self):
        self._officers = {}

    def add(self, officer):
        if officer.officer_id in self._officers:
            raise ValueError(f"officer '{officer.officer_id}' is already registered")
        self._officers[officer.officer_id] = officer
        return officer

    def get(self, officer_id):
        return self._officers[officer_id]

    def __contains__(self, officer_id):
        return officer_id in self._officers

    def ids(self):
        return list(self._officers)

    def as_dict(self):
        """{officer_id: public_key_dict}"""
        return {oid: o.public_key for oid, o in self._officers.items()}


# ---------------------------------------------------------------------------
# Transaction
# ---------------------------------------------------------------------------
class Transaction:
    def __init__(self, doc_hash, officer_id, public_key, action,
                 timestamp=None, signature=None, filename=None):
        if not is_valid_hash(doc_hash):
            raise ValueError("doc_hash must be a lowercase 64-char SHA-256 hex string")
        _check_officer_id(officer_id)
        if action not in VALID_ACTIONS:
            raise ValueError(f"action must be one of {VALID_ACTIONS}")

        self.doc_hash = doc_hash
        self.officer_id = officer_id
        self.public_key = dict(public_key)          # {"p":..., "g":..., "y":...}
        self.action = action
        self.timestamp = int(timestamp if timestamp is not None else time.time())
        self.signature = tuple(signature) if signature else None   # (r, s)
        self.filename = filename                    # display only, NOT signed

    # ----- the single source of truth for signed bytes -----
    def signing_payload(self) -> bytes:
        return SEPARATOR.join([
            self.doc_hash,
            self.officer_id,
            self.action,
            str(int(self.timestamp)),
        ]).encode("utf-8")

    def payload_bytes(self) -> bytes:
        """Alias of signing_payload(), kept so older notes and demos still work."""
        return self.signing_payload()

    def message_int(self) -> int:
        """The integer ElGamal actually signs/verifies (256-bit, below any 512-bit+ p)."""
        return int.from_bytes(hashlib.sha256(self.signing_payload()).digest(), "big")

    # ----- sign / verify -----
    def sign(self, officer):
        if officer.officer_id != self.officer_id or officer.public_key != self.public_key:
            raise ValueError("officer does not match this transaction")
        self.signature = officer.sign(self.message_int())
        return self

    def verify_signature(self) -> bool:
        if not self.signature:
            return False
        try:
            r, s = self.signature
            pk = self.public_key
            return elgamal.verify(self.message_int(), r, s, pk["p"], pk["g"], pk["y"])
        except (KeyError, TypeError, ValueError):
            return False

    # ----- serialization (used by Block.compute_hash, so must be JSON-safe) -----
    def to_dict(self):
        return {
            "doc_hash": self.doc_hash,
            "officer_id": self.officer_id,
            "public_key": dict(self.public_key),
            "action": self.action,
            "timestamp": self.timestamp,
            "signature": list(self.signature) if self.signature else None,
            "filename": self.filename,
        }

    @classmethod
    def from_dict(cls, d):
        return cls(d["doc_hash"], d["officer_id"], d["public_key"], d["action"],
                   timestamp=d["timestamp"], signature=d.get("signature"),
                   filename=d.get("filename"))

    def __repr__(self):
        return (f"Transaction({self.action} {self.officer_id} "
                f"{self.doc_hash[:12]}... t={self.timestamp})")


# ---------------------------------------------------------------------------
# Workflow functions (used by main.py)
# ---------------------------------------------------------------------------
def _make_signed(officer, path, action, timestamp=None):
    tx = Transaction(
        doc_hash=hash_file(path),
        officer_id=officer.officer_id,
        public_key=officer.public_key,
        action=action,
        timestamp=timestamp,
        filename=os.path.basename(path),
    )
    return tx.sign(officer)


def read_document(officer, path, timestamp=None):
    """Officer acknowledges reading the file. Returns a signed READ transaction."""
    return _make_signed(officer, path, READ, timestamp)


def approve_document(officer, path, timestamp=None):
    """Officer approves the file. Returns a signed APPROVED transaction."""
    return _make_signed(officer, path, APPROVED, timestamp)