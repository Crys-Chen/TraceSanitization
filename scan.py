"""Check the de-identified tables before they leave the data owner's machine.

    python scan.py tracesan_out/<folder>

Every string value in every parquet must be a short token ([A-Za-z0-9_.:+-], at most 40 chars) and
must not look like an e-mail, URL, path, key or long hex string. Prints each string column with its
distinct values (up to 30) for a human look, and exits non-zero on any hit.
"""
import glob
import os
import re
import sys

import pandas as pd

OK = re.compile(r"^[A-Za-z0-9_.:+-]{0,40}$")
BAD = re.compile(r"@|://|/|\\|[0-9a-f]{24,}|sk-|ghp_|AKIA|eyJ", re.I)
out, hits = sys.argv[1], 0
for f in sorted(glob.glob(os.path.join(out, "*.parquet"))):
    D = pd.read_parquet(f)
    print(f"== {os.path.basename(f)}  rows={len(D)}  cols={list(D.columns)}")
    for c in D.columns:
        if not (D[c].dtype == object or pd.api.types.is_string_dtype(D[c])):
            continue
        v = D[c].dropna()
        if len(v) and not isinstance(v.iloc[0], str):
            continue                      # lists of int hashes
        u = v.unique()
        bad = [x for x in u if not OK.match(x) or BAD.search(x)]
        hits += len(bad)
        print(f"  {c}: {len(u)} distinct  {sorted(map(str, u))[:30]}" + (f"  HITS {bad[:5]}" if bad else ""))
print("hits", hits)
sys.exit(1 if hits else 0)
