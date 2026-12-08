"""
visualize.py

CLI ledger visualization for The Sengoku Protocol.

Exposes `print_chain(chain, errors=None)` (imported automatically by main.py
and demos/demo_tamper.py). Renders a structured, color-coded blockchain tree
with per-block status badges, transaction tables, broken-link indicators, and
inline tamper diagnostics using only Python 3's standard library.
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
        # Enable ANSI VT100 escape processing on Windows consoles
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
            self.tl, self.tr, self.bl, self.br = "┌", "┐", "└", "┘"
            self.h, self.v = "─", "│"
            self.ml, self.mr = "├", "┤"
            self.arrow_v, self.arrow_tip = "│", "▼"
            self.ok_mark, self.bad_mark = "✓", "✗"
        else:
            self.tl, self.tr, self.bl, self.br = "+", "+", "+", "+"
            self.h, self.v = "-", "|"
            self.ml, self.mr = "+", "+"
            self.arrow_v, self.arrow_tip = "|", "v"
            self.ok_mark, self.bad_mark = "OK", "X"


def _format_time(block) -> str:
    if block.index == 0 and block.timestamp == 0:
        return "GENESIS"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(block.timestamp))


def _short_sig(sig) -> str:
    if not sig:
        return "(unsigned)"
    r, s = sig
    return f"r={str(r)[:10]}..  s={str(s)[:10]}.."


def _group_errors(errors: Optional[List[Tuple[int, str]]]) -> Dict[int, List[str]]:
    grouped: Dict[int, List[str]] = defaultdict(list)
    for idx, msg in (errors or []):
        grouped[idx].append(msg)
    return grouped


def print_chain(chain, errors: Optional[List[Tuple[int, str]]] = None) -> None:
    """
    Render the entire blockchain in a clean, visual CLI format.

    Args:
        chain:  Blockchain instance (expects `.chain`, `.difficulty`, `.registry`).
        errors: Optional list of `(block_index, message)` tuples from `chain.is_valid()`.
    """
    c = _Style(_supports_color())
    b = _Box(_supports_unicode())
    width = 74

    err_map = _group_errors(errors)
    total_blocks = len(chain.chain)
    total_txs = sum(len(blk.transactions) for blk in chain.chain)
    is_clean = len(err_map) == 0

    # --- Top Ledger Summary Header ---
    status_badge = (
        f"{c.green}{c.bold}[{b.ok_mark} LEDGER VALID]{c.reset}"
        if is_clean
        else f"{c.red}{c.bold}[{b.bad_mark} TAMPERING DETECTED: {sum(len(v) for v in err_map.values())} ISSUE(S)]{c.reset}"
    )
    print(f"{c.bold}{b.tl}{b.h * (width - 2)}{b.tr}{c.reset}")
    print(
        f"{c.bold}{b.v}{c.reset}  {c.cyan}{c.bold}MARINE HQ APPROVAL LEDGER{c.reset}"
        f"   {status_badge}"
    )
    print(
        f"{c.bold}{b.v}{c.reset}  {c.dim}Blocks: {total_blocks}  |  "
        f"Transactions: {total_txs}  |  PoW Difficulty: {chain.difficulty} zeros  |  "
        f"Officers: {len(chain.registry)}{c.reset}"
    )
    print(f"{c.bold}{b.bl}{b.h * (width - 2)}{b.br}{c.reset}\n")

    # --- Block-by-Block Chain Tree ---
    for pos, block in enumerate(chain.chain):
        block_errors = err_map.get(pos, []) or err_map.get(block.index, [])
        tampered = len(block_errors) > 0

        if tampered:
            border_color = c.red
            badge = f"{c.red}{c.bold}[{b.bad_mark} TAMPERED]{c.reset}"
        elif block.index == 0:
            border_color = c.yellow
            badge = f"{c.yellow}{c.bold}[GENESIS]{c.reset}"
        else:
            border_color = c.green
            badge = f"{c.green}{c.bold}[{b.ok_mark} VALID]{c.reset}"

        # Block header line
        title = f" Block #{block.index} "
        fill = max(2, width - 4 - len(title))
        print(f"{border_color}{b.tl}{b.h * 2}{c.bold}{title}{c.reset}{border_color}{b.h * fill}{b.tr}{c.reset} {badge}")

        # Block metadata
        mine_info = ""
        if hasattr(block, "mining_time"):
            mine_info = f"  ({block.mining_time:.2f}s)"
        print(f"{border_color}{b.v}{c.reset}  {c.dim}Hash:{c.reset}      {block.hash[:44]}...")
        print(f"{border_color}{b.v}{c.reset}  {c.dim}Prev Hash:{c.reset} {block.previous_hash[:44]}...")
        print(
            f"{border_color}{b.v}{c.reset}  {c.dim}Timestamp:{c.reset} {_format_time(block)}    "
            f"{c.dim}Nonce:{c.reset} {block.nonce}{mine_info}"
        )

        # Transactions section
        print(f"{border_color}{b.ml}{b.h * (width - 2)}{b.mr}{c.reset}")
        if not block.transactions:
            print(f"{border_color}{b.v}{c.reset}  {c.dim}(Genesis block — no approval transactions){c.reset}")
        else:
            for t_idx, tx in enumerate(block.transactions):
                act_color = c.green if tx.action == "APPROVED" else c.cyan
                fname = tx.filename or "(unnamed file)"
                print(
                    f"{border_color}{b.v}{c.reset}  #{t_idx} "
                    f"{act_color}{c.bold}[{tx.action:8}]{c.reset} "
                    f"{c.bold}{tx.officer_id:<10}{c.reset} {fname}"
                )
                print(
                    f"{border_color}{b.v}{c.reset}     "
                    f"{c.dim}doc:{c.reset} {tx.doc_hash[:24]}...  "
                    f"{c.dim}sig:{c.reset} {_short_sig(tx.signature)}"
                )

        # Inline tamper diagnostics if this block failed validation
        if tampered:
            print(f"{border_color}{b.ml}{b.h * (width - 2)}{b.mr}{c.reset}")
            for msg in block_errors:
                print(f"{border_color}{b.v}{c.reset}  {c.red}{c.bold}{b.bad_mark} {msg}{c.reset}")

        print(f"{border_color}{b.bl}{b.h * (width - 2)}{b.br}{c.reset}")

        # Connector arrow to next block
        if pos < total_blocks - 1:
            next_block = chain.chain[pos + 1]
            link_ok = next_block.previous_hash == block.hash
            if link_ok:
                print(f"            {c.dim}{b.arrow_v}{c.reset}")
                print(f"            {c.dim}{b.arrow_tip}{c.reset}")
            else:
                print(f"            {c.red}{c.bold}{b.arrow_v}  {b.bad_mark} BROKEN HASH LINK{c.reset}")
                print(f"            {c.red}{c.bold}{b.arrow_tip}{c.reset}")


def print_audit_summary(chain) -> None:
    """Print a compact per-document audit summary across the entire ledger."""
    c = _Style(_supports_color())
    docs: Dict[str, List[Tuple[int, str, str]]] = defaultdict(list)
    for block in chain.chain:
        for tx in block.transactions:
            label = tx.filename or tx.doc_hash[:16]
            docs[label].append((block.index, tx.officer_id, tx.action))

    if not docs:
        return

    print(f"\n{c.bold}--- Document Audit Trail ---{c.reset}")
    for fname, events in docs.items():
        trail = " -> ".join(f"Block #{idx}: {oid} ({act})" for idx, oid, act in events)
        print(f"  {c.cyan}{fname:<26}{c.reset} {trail}")
