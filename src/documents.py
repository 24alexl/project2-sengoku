"""
documents.py  (Jackie)

File-agnostic hashing for The Sengoku Protocol.

Any file type (.txt, .pdf, .png, .docx, ...) is treated as raw bytes, so the
hash changes if even one byte of the file changes. The 64-character lowercase
SHA-256 hex digest is the "document hash" recorded in every transaction.
"""

import hashlib
import os

CHUNK_SIZE = 64 * 1024  # read files in 64 KB pieces so large files don't fill memory


def hash_bytes(data: bytes) -> str:
    """SHA-256 hex digest (lowercase, 64 chars) of a bytes object."""
    return hashlib.sha256(data).hexdigest()


def hash_file(path: str) -> str:
    """
    SHA-256 hex digest (lowercase, 64 chars) of any file, read in binary mode.

    Raises FileNotFoundError if the path is not a file.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"No such file: {path}")
    digest = hashlib.sha256()
    with open(path, "rb") as f:          # "rb": never let Python translate line endings
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_valid_hash(value: str) -> bool:
    """True if value looks like a lowercase 64-char SHA-256 hex digest."""
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))