"""Check the de-identified tables before they leave the data owner's machine.

    python3 scan.py tracesan_out/<folder>

Every column must be numeric, boolean, a list of integer hashes, or one of the clear-text columns
below; every clear-text value must be on tracesan's allowlists (or be a hashed form like custom:<n>).
manifest.json may hold only short plain tokens. Writes a readable summary to stdout (the
summary.txt that goes with the data): every column with its meaning, and every distinct clear-text
value. Values that fail are printed to stderr only, so they never land in summary.txt. Exit code 1
on any failure.
"""
import glob
import json
import os
import re
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tracesan import ok_value  # noqa: E402

CLEAR = {"tool", "trig", "stop", "cat", "kind", "name", "cmd", "ext", "model", "version", "person", "source"}
DESCR = {
    "calls.parquet": "one row per model call",
    "tools.parquet": "one row per tool call",
    "sessions.parquet": "one row per session",
    "items.parquet": "one row per distinct message block",
    "person": "you (keyed hash)", "host": "machine (keyed hash)", "tool": "claude, codex or antigravity",
    "version": "Claude Code / Codex / Antigravity version", "model": "model name (public names in clear, others hashed)",
    "session": "session id (keyed hash)", "parent_session": "parent session of a subagent (keyed hash)",
    "is_sub": "is a subagent", "t_send": "request sent (unix time)", "t_first": "first output (unix time)",
    "t_end": "call finished (unix time)", "trig": "what started the call", "in_tok": "uncached input tokens",
    "cache_read": "cached input tokens", "cache_write": "cache-write tokens", "out_tok": "output tokens",
    "reasoning_tok": "reasoning tokens", "ctx_c": "context tokens (counted locally)", "n_img": "images in context",
    "_rid": "request id (keyed hash)", "stop": "stop reason", "seq": "call number within its session",
    "base": "row of the previous call of this session", "keep": "context items shared with the previous call",
    "add_items": "keys of the context items added since the previous call", "cut": "earlier calls dropped by --since",
    "new_c": "tokens of the added items", "_dup": "same call seen in another file",
    "call": "row of the model call in calls", "cat": "tool category", "name": "tool name (built-in in clear, others hashed)",
    "cmd": "program name of a shell command (allowlist, else other)", "file": "file path (keyed hash)",
    "ext": "file extension (allowlist, else other)", "t_call": "tool called (unix time)",
    "t_result": "tool result (unix time)", "res_tok": "result tokens", "is_error": "tool failed",
    "cwd": "working dir (keyed hash)", "branch": "git branch (keyed hash)", "repo": "git remote URL (keyed hash)",
    "forked": "forked from another session", "pages": "Codex page files", "t0": "first call (unix time)",
    "t1": "last call (unix time)", "n_calls": "calls", "key": "item key (keyed hash)", "kind": "item type",
    "n_tok": "tokens", "blocks": "keyed hash of every 16 tokens", "source": "submission folder (organiser side)",
}
MANIFEST_OK = re.compile(r"^[A-Za-z0-9_.:+-]{0,40}$")


def main():
    out, hits = sys.argv[1], 0
    bad_lines = []
    print("Everything in this folder, column by column. Columns not marked 'clear text' hold only numbers")
    print("or keyed hashes. Clear-text columns list every distinct value with its count.\n")
    for f in sorted(glob.glob(os.path.join(out, "*.parquet"))):
        D = pd.read_parquet(f)
        base = os.path.basename(f)
        print(f"== {base} ({DESCR.get(base, '')}): {len(D)} rows")
        for c in D.columns:
            s = D[c]
            what = DESCR.get(c, "UNKNOWN COLUMN")
            if pd.api.types.is_bool_dtype(s) or pd.api.types.is_numeric_dtype(s):
                print(f"  {c:<15} {str(s.dtype):<10} {what}")
                continue
            v = s.dropna()
            if c not in CLEAR:
                # only lists of integer hashes may appear outside the clear-text columns
                ok = all(isinstance(x, np.ndarray) and (x.dtype.kind == "i" or len(x) == 0) for x in v)
                if not ok:
                    hits += 1
                    bad_lines.append(f"{base}.{c}: unexpected column type {s.dtype}")
                print(f"  {c:<15} {'list':<10} {what}" + ("  FAILED" if not ok else ""))
                continue
            u = v.astype(str).value_counts()
            bad = [x for x in u.index if not ok_value(c, x)]
            hits += len(bad)
            if bad:
                bad_lines.append(f"{base}.{c}: {len(bad)} values outside the allowlist: {bad[:20]}")
            good = ", ".join(f"{x} ({n})" for x, n in u.items() if x not in bad)
            print(f"  {c:<15} {'clear text':<10} {what}" + (f"  FAILED: {len(bad)} values" if bad else ""))
            print(f"      {good}")
        print()
    mf = os.path.join(out, "manifest.json")
    if os.path.exists(mf):
        with open(mf, encoding="utf-8") as fh:
            M = json.load(fh)
        flat = []

        def walk(x):
            if isinstance(x, dict):
                for k, y in x.items():
                    flat.append(str(k)); walk(y)
            elif isinstance(x, list):
                for y in x:
                    walk(y)
            elif isinstance(x, str):
                flat.append(x)
        walk(M)
        bad = [x for x in flat if not MANIFEST_OK.match(x)]
        hits += len(bad)
        if bad:
            bad_lines.append(f"manifest.json: {len(bad)} values outside the allowed form: {bad[:20]}")
        print("== manifest.json" + (f"  FAILED: {len(bad)} values" if bad else ""))
        print(json.dumps(M, indent=1))
    print(f"\nleak scan: {'FAILED, ' + str(hits) + ' values (shown on screen only)' if hits else 'passed'}")
    if bad_lines:
        print("\n".join(bad_lines), file=sys.stderr)
    sys.exit(1 if hits else 0)


if __name__ == "__main__":
    main()
