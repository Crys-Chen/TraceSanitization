"""For the organiser: merge the folders members send into one set of tables.

    python merge.py [name=]<.tar.gz or unpacked folder> ... --to merged/

Every member hashes with a personal key, so hashes are comparable only within one member's data.
Prefix an input with name= to set the member label yourself (e.g. alice=a1.tar.gz alice=a2.tar.gz
bob=b.tar.gz); this joins the files of one member even if they were made with different keys.
Row indices that point into calls (calls.base, tools.call) are shifted per input; items is
de-duplicated by key.
"""
import argparse
import os
import tarfile
import tempfile

import pandas as pd


def open_dir(p, tmp):
    if p.endswith(".tar.gz"):
        with tarfile.open(p) as tf:
            tf.extractall(tmp, filter="data")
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
            name, _, path = p.rpartition("=") if "=" in p and not os.path.exists(p) else ("", "", p)
            t = os.path.join(tmp, str(i)); os.makedirs(t)
            dirs += [(name, d) for d in open_dir(path, t)]
        for name, d in dirs:
            C = pd.read_parquet(os.path.join(d, "calls.parquet"))
            T = pd.read_parquet(os.path.join(d, "tools.parquet"))
            C["base"] = C.base.where(C.base < 0, C.base + off)
            T["call"] = T.call.where(T.call < 0, T.call + off)
            C["source"] = os.path.basename(d.rstrip("/"))
            if name:
                C["person"] = name
            off += len(C)
            Cs.append(C); Ts.append(T)
            Ss.append(pd.read_parquet(os.path.join(d, "sessions.parquet")))
            Is.append(pd.read_parquet(os.path.join(d, "items.parquet")))
            print(d, len(C), "calls")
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
