"""
visualize.py

CLI ledger visualization for The Sengoku Protocol.

Displays blockchain blocks, document transactions,
officer approvals, timestamps, and tampering warnings.
"""

import os
import sys
import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False

    if sys.platform == "win32":
        os.system("")

    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _supports_unicode() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in enc


class _Style:
    def __init__(self, use_color: bool) -> None:
        self.reset = "\033[0m" if use_color else ""
        self.bold = "\033[1m" if use_color else ""
        self.dim = "\033[2m" if use_color else ""
        self.red = "\033[91m" if use_color else ""
        self.green = "\033[92m" if use_color else ""
        self.yellow = "\033[93m" if use_color else ""
        self.cyan = "\033[96m" if use_color else ""
        self.magenta = "\033[95m" if use_color else ""


class _Box:
    def __init__(self, use_unicode: bool) -> None:
        if use_unicode:
            self.tl, self.tr = "┌", "┐"
            self.bl, self.br = "└", "┘"
            self.h, self.v = "─", "│"
            self.ml, self.mr = "├", "┤"
            self.arrow_v, self.arrow_tip = "│", "▼"
            self.ok_mark, self.bad_mark = "✓", "✗"
        else:
            self.tl, self.tr = "+", "+"
            self.bl, self.br = "+", "+"
            self.h, self.v = "-", "|"
            self.ml, self.mr = "+", "+"
            self.arrow_v, self.arrow_tip = "|", "v"
            self.ok_mark, self.bad_mark = "OK", "X"


def _format_timestamp(timestamp) -> str:
    """Convert a timestamp into a readable date and time."""

    try:
        return time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(timestamp)
        )
    except (TypeError, ValueError, OverflowError, OSError):
        return str(timestamp)


def _format_time(block) -> str:
    if block.index == 0 and block.timestamp == 0:
        return "GENESIS"

    return _format_timestamp(block.timestamp)


def _short_sig(sig) -> str:
    """Shorten the signature so it fits in the terminal."""

    if not sig:
        return "(unsigned)"

    try:
        r, s = sig
        return f"r={str(r)[:10]}..  s={str(s)[:10]}.."
    except (TypeError, ValueError):
        return "(invalid signature format)"


def _group_errors(
    errors: Optional[List[Tuple[int, str]]]
) -> Dict[int, List[str]]:

    grouped = defaultdict(list)

    for idx, msg in (errors or []):
        grouped[idx].append(msg)

    return grouped


def print_chain(
    chain,
    errors: Optional[List[Tuple[int, str]]] = None
) -> None:
    """
    Display the blockchain and its validation results.

    Each block shows its hash, previous hash, timestamp,
    nonce, transactions, and any validation errors.
    """

    c = _Style(_supports_color())
    b = _Box(_supports_unicode())

    width = 80

    # Automatically validate the blockchain if needed.
    if errors is None:
        result = chain.is_valid()

        if isinstance(result, tuple):
            _, errors = result
        else:
            errors = result

    err_map = _group_errors(errors)

    total_blocks = len(chain.chain)

    total_txs = sum(
        len(block.transactions)
        for block in chain.chain
    )

    total_errors = sum(
        len(messages)
        for messages in err_map.values()
    )

    is_clean = total_errors == 0

    # Ledger status
    if is_clean:
        status_badge = (
            f"{c.green}{c.bold}"
            f"[{b.ok_mark} LEDGER VALID]"
            f"{c.reset}"
        )
    else:
        status_badge = (
            f"{c.red}{c.bold}"
            f"[{b.bad_mark} TAMPERING DETECTED: "
            f"{total_errors} ISSUE(S)]"
            f"{c.reset}"
        )

    # Main ledger header
    print()
    print(f"{c.bold}{b.tl}{b.h * (width - 2)}{b.tr}{c.reset}")

    print(
        f"{b.v}  {c.cyan}{c.bold}"
        f"MARINE HEADQUARTERS"
        f"{c.reset}"
    )

    print(
        f"{b.v}  {c.bold}"
        f"THE SENGOKU PROTOCOL"
        f"{c.reset}"
    )

    print(f"{b.v}  {status_badge}")

    print(
        f"{b.v}  Blocks: {total_blocks}  |  "
        f"Transactions: {total_txs}  |  "
        f"Officers: {len(chain.registry)}"
    )

    print(
        f"{b.v}  Proof of Work Difficulty: "
        f"{chain.difficulty} leading zeros"
    )

    print(f"{c.bold}{b.bl}{b.h * (width - 2)}{b.br}{c.reset}")
    print()

    # Display each block in the blockchain.
    for pos, block in enumerate(chain.chain):

        block_errors = err_map.get(pos, [])
        tampered = len(block_errors) > 0

        # Choose block color and status.
        if tampered:
            border_color = c.red
            badge = (
                f"{c.red}{c.bold}"
                f"[{b.bad_mark} TAMPERED]"
                f"{c.reset}"
            )

        elif block.index == 0:
            border_color = c.yellow
            badge = (
                f"{c.yellow}{c.bold}"
                f"[GENESIS]"
                f"{c.reset}"
            )

        else:
            border_color = c.green
            badge = (
                f"{c.green}{c.bold}"
                f"[{b.ok_mark} VALID]"
                f"{c.reset}"
            )

        # Block header
        title = f" Block #{block.index} "
        fill = max(2, width - 4 - len(title))

        print(
            f"{border_color}{b.tl}{b.h * 2}"
            f"{c.bold}{title}{c.reset}"
            f"{border_color}{b.h * fill}"
            f"{b.tr}{c.reset} {badge}"
        )

        # Mining information
        mine_info = ""

        if hasattr(block, "mining_time"):
            mine_info = f" ({block.mining_time:.2f}s)"

        # Block information
        print(
            f"{border_color}{b.v}{c.reset}  "
            f"Hash:      {block.hash[:44]}..."
        )

        print(
            f"{border_color}{b.v}{c.reset}  "
            f"Prev Hash: {block.previous_hash[:44]}..."
        )

        print(
            f"{border_color}{b.v}{c.reset}  "
            f"Timestamp: {_format_time(block)}"
        )

        print(
            f"{border_color}{b.v}{c.reset}  "
            f"Nonce:     {block.nonce}{mine_info}"
        )

        print(
            f"{border_color}{b.v}{c.reset}  "
            f"Transactions: {len(block.transactions)}"
        )

        print(
            f"{border_color}{b.ml}"
            f"{b.h * (width - 2)}"
            f"{b.mr}{c.reset}"
        )

        # Display transactions.
        if not block.transactions:

            print(
                f"{border_color}{b.v}{c.reset}  "
                f"{c.dim}"
                f"(No approval transactions)"
                f"{c.reset}"
            )

        else:
            for t_idx, tx in enumerate(block.transactions):

                # READ and APPROVED have different colors.
                if tx.action == "APPROVED":
                    act_color = c.green
                elif tx.action == "READ":
                    act_color = c.cyan
                else:
                    act_color = c.red

                fname = tx.filename or "(unnamed file)"
                tx_time = _format_timestamp(tx.timestamp)

                print(
                    f"{border_color}{b.v}{c.reset}  "
                    f"Transaction #{t_idx + 1}"
                )

                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"Action: "
                    f"{act_color}{c.bold}"
                    f"[{tx.action}]"
                    f"{c.reset}"
                )

                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"Officer: {tx.officer_id}"
                )

                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"Document: {fname}"
                )

                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"Document Hash: {tx.doc_hash[:32]}..."
                )

                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"Action Time: {tx_time}"
                )

                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"Signature: {_short_sig(tx.signature)}"
                )

                if t_idx < len(block.transactions) - 1:
                    print(
                        f"{border_color}{b.v}{c.reset}     "
                        f"{c.dim}{'-' * 45}{c.reset}"
                    )

        # Display validation errors.
        if tampered:

            print(
                f"{border_color}{b.ml}"
                f"{b.h * (width - 2)}"
                f"{b.mr}{c.reset}"
            )

            print(
                f"{border_color}{b.v}{c.reset}  "
                f"{c.red}{c.bold}"
                f"SECURITY WARNING"
                f"{c.reset}"
            )

            for msg in block_errors:
                print(
                    f"{border_color}{b.v}{c.reset}  "
                    f"{c.red}{c.bold}"
                    f"{b.bad_mark} {msg}"
                    f"{c.reset}"
                )

        # Bottom of block
        print(
            f"{border_color}{b.bl}"
            f"{b.h * (width - 2)}"
            f"{b.br}{c.reset}"
        )

        # Display the connection to the next block.
        if pos < total_blocks - 1:

            next_block = chain.chain[pos + 1]

            link_ok = (
                next_block.previous_hash == block.hash
            )

            if link_ok:
                print(
                    f"            {c.green}"
                    f"{b.arrow_v}  Hash link matches"
                    f"{c.reset}"
                )

                print(
                    f"            {c.green}"
                    f"{b.arrow_tip}{c.reset}"
                )

            else:
                print(
                    f"            {c.red}{c.bold}"
                    f"{b.arrow_v}  "
                    f"{b.bad_mark} BROKEN HASH LINK"
                    f"{c.reset}"
                )

                print(
                    f"            {c.red}{c.bold}"
                    f"{b.arrow_tip}{c.reset}"
                )

    # Final validation summary
    print()

    print("=" * width)

    if is_clean:
        print(
            f"{c.green}{c.bold}"
            f"{b.ok_mark} BLOCKCHAIN VALIDATION PASSED"
            f"{c.reset}"
        )

        print("No tampering was detected.")

    else:
        print(
            f"{c.red}{c.bold}"
            f"{b.bad_mark} BLOCKCHAIN VALIDATION FAILED"
            f"{c.reset}"
        )

        print(f"Total issues detected: {total_errors}")

        for idx, messages in err_map.items():
            for msg in messages:
                print(f"Block position #{idx}: {msg}")

    print("=" * width)
    print()


def print_audit_summary(chain) -> None:
    """
    Display the history of each document.

    Documents are grouped by their SHA-256 hash instead
    of their filename to identify different file contents.
    """

    c = _Style(_supports_color())
    docs = defaultdict(list)

    # Collect all document transactions.
    for block in chain.chain:
        for tx in block.transactions:

            docs[tx.doc_hash].append(
                (
                    block.index,
                    tx.filename or "(unnamed file)",
                    tx.officer_id,
                    tx.action,
                    _format_timestamp(tx.timestamp)
                )
            )

    if not docs:
        print("\nNo documents recorded in the ledger.")
        return

    print()
    print("=" * 80)

    print(
        f"{c.cyan}{c.bold}"
        f"MARINE HQ - DOCUMENT AUDIT TRAIL"
        f"{c.reset}"
    )

    print("=" * 80)

    for doc_hash, events in docs.items():

        filename = events[0][1]

        print()
        print(
            f"{c.cyan}{c.bold}"
            f"Document: {filename}"
            f"{c.reset}"
        )

        print(f"SHA-256: {doc_hash}")
        print(f"Total Actions: {len(events)}")

        print("-" * 80)

        for idx, fname, officer, action, timestamp in events:

            if action == "APPROVED":
                action_color = c.green
            elif action == "READ":
                action_color = c.cyan
            else:
                action_color = c.red

            print(f"Block #{idx}")
            print(f"  Officer: {officer}")
            print(f"  Filename: {fname}")

            print(
                f"  Action: "
                f"{action_color}{c.bold}"
                f"{action}{c.reset}"
            )

            print(f"  Time: {timestamp}")
            print()

    print("=" * 80)
    print(f"Total unique document hashes: {len(docs)}")
    print("=" * 80)
    print()
