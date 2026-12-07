"""For the organiser: merge the folders members send into one set of tables.

    python3 merge.py [name=]<.tar.gz or unpacked folder> ... --to merged/

Every member hashes with a personal key, so hashes are comparable only within one member's data.
Prefix an input with name= to set the member label yourself (e.g. alice=a1.tar.gz alice=a2.tar.gz
bob=b.tar.gz); this joins the files of one member even if they were made with different keys.
Row indices that point into calls (calls.base, tools.call) are shifted per input; items is
de-duplicated by key. calls and sessions get a person label and a source column (the folder name).
"""
import argparse
import os
import tarfile
import tempfile

import pandas as pd


def safe_extract(tf, dest):
    try:
        tf.extractall(dest, filter="data")          # Python 3.9.17+, 3.10.12+, 3.11.4+
    except TypeError:
        root = os.path.realpath(dest)
        for m in tf.getmembers():
            p = os.path.realpath(os.path.join(dest, m.name))
            if not (m.isfile() or m.isdir()) or not p.startswith(root + os.sep):
                raise ValueError(f"unexpected member in archive: {m.name!r}")
        tf.extractall(dest)


def open_dir(p, tmp):
    if p.endswith(".tar.gz") or p.endswith(".tgz"):
        with tarfile.open(p) as tf:
            safe_extract(tf, tmp)
        sub = [os.path.join(tmp, d) for d in os.listdir(tmp)]
        return [d for d in sub if os.path.isdir(d)]
    return [p]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+"); ap.add_argument("--to", required=True)
    a = ap.parse_args()
    Cs, Ts, Ss, Is = [], [], [], []
    off = 0
    with tempfile.TemporaryDirectory() as tmp:
        dirs = []
        for i, p in enumerate(a.inputs):
            name, _, path = p.partition("=") if "=" in p and not os.path.exists(p) else ("", "", p)
            t = os.path.join(tmp, str(i)); os.makedirs(t)
            dirs += [(name, d) for d in open_dir(path, t)]
        for name, d in dirs:
            src = os.path.basename(os.path.normpath(d))
            C = pd.read_parquet(os.path.join(d, "calls.parquet"))
            T = pd.read_parquet(os.path.join(d, "tools.parquet"))
            S = pd.read_parquet(os.path.join(d, "sessions.parquet"))
            C["base"] = C.base.where(C.base < 0, C.base + off)
            T["call"] = T.call.where(T.call < 0, T.call + off)
            for X in (C, S):
                X["source"] = src
                X["person"] = name if name else (X["person"].astype(str) if "person" in X else src)
            off += len(C)
            Cs.append(C); Ts.append(T); Ss.append(S)
            Is.append(pd.read_parquet(os.path.join(d, "items.parquet")))
            print(src, name or "", len(C), "calls")
        os.makedirs(a.to, exist_ok=True)
        C = pd.concat(Cs, ignore_index=True)
        # the same call can reach us twice only if one machine was processed twice
        C["_dup"] = C._dup | C.duplicated("_rid", keep="first")
        C.to_parquet(os.path.join(a.to, "calls.parquet"), index=False)
        pd.concat(Ts, ignore_index=True).to_parquet(os.path.join(a.to, "tools.parquet"), index=False)
        pd.concat(Ss, ignore_index=True).to_parquet(os.path.join(a.to, "sessions.parquet"), index=False)
        pd.concat(Is, ignore_index=True).drop_duplicates("key").to_parquet(os.path.join(a.to, "items.parquet"), index=False)
    print("merged", len(C), "calls from", C.person.nunique(), "people,", C.host.nunique(), "machines")


if __name__ == "__main__":
    main()
