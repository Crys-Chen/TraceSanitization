"""TraceSanitization: turn local Claude Code and Codex session logs into de-identified tables.

    python tracesan.py --person <your-name>

Finds the logs on this machine (~/.claude*/projects, $CLAUDE_CONFIG_DIR, ~/.codex or $CODEX_HOME),
parses every model call, and writes only numbers and keyed hashes: no prompt, code, file content,
path, command argument, or project name leaves the machine. See README.md for the full field list.

Output: tracesan_out/<person>_<host>/ (four parquet tables, summary.txt) and the same folder as a
.tar.gz to send. The run stops before packing if the leak scan (scan.py) finds a suspicious value.
Run it on every machine you use, with the same --person and the same key.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime

import numpy as np
import pandas as pd

VERSION = "0.1"
BLK = 16
KEY = b""
CFG = {"exclude": [], "since": None}
_enc = None


def enc():
    global _enc
    if _enc is None:
        import tiktoken
        _enc = tiktoken.get_encoding("o200k_base")
    return _enc


def h(x):
    """Keyed 8-byte hash as signed int64; None stays None."""
    if x is None or x == "":
        return None
    if not isinstance(x, bytes):
        x = str(x).encode()
    return int.from_bytes(hashlib.blake2b(x, digest_size=8, key=KEY).digest(), "little", signed=True)


def ts(s):
    if s is None:
        return np.nan
    if isinstance(s, (int, float)):
        return float(s) / (1e3 if s > 1e11 else 1)
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


# ---------------------------------------------------------------- content items

class Items:
    """Per-file item store: text -> (key, kind, n_tok, blocks)."""

    def __init__(self):
        self.rows = {}

    def add(self, kind, text):
        if not text:
            return None, 0
        k = h(kind.encode() + b"\0" + text.encode("utf-8", "surrogatepass"))
        if k not in self.rows:
            toks = enc().encode_ordinary(text)
            arr = np.asarray(toks, dtype=np.uint32)
            nb = len(arr) // BLK
            blocks = [h(arr[i * BLK:(i + 1) * BLK].tobytes()) for i in range(nb)]
            self.rows[k] = (k, kind, len(arr), blocks)
        return k, self.rows[k][2]


def jtext(x):
    return x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, sort_keys=True)


# ---------------------------------------------------------------- tool categories

CAT = {"read": "read", "glob": "search", "grep": "search", "ls": "search", "edit": "edit", "write": "edit",
       "multiedit": "edit", "notebookedit": "edit", "apply_patch": "edit", "bash": "bash", "bashoutput": "bash",
       "killshell": "bash", "exec": "bash", "exec_command": "bash", "shell": "bash", "local_shell": "bash",
       "write_stdin": "bash", "webfetch": "web", "websearch": "web", "web_search": "web", "task": "subagent",
       "agent": "subagent", "spawn_agent": "subagent", "todowrite": "todo", "update_plan": "todo",
       "view_image": "read", "skill": "skill"}
CMD_OK = re.compile(r"^[A-Za-z0-9_.+-]{1,32}$")
# program names kept in clear; anything else (project scripts, paths, heredoc text) becomes "other"
PROGS = set("""python python3 pip pip3 uv uvx sed awk gawk grep egrep rg ag cat bat head tail less more ls tree find fd
wc sort uniq cut tr xargs echo printf mkdir cp mv rm rmdir ln touch chmod chown git gh curl wget ssh scp rsync tar zip
unzip gzip gunzip zstd xz make cmake ninja meson gcc g++ cc clang clang++ nvcc ld objdump nm gdb lldb valgrind perf
cargo rustc rustup go node npm npx pnpm yarn bun deno tsc eslint prettier pytest tox ruff black mypy jq yq diff patch tee
env which whereis type file stat du df ps kill pkill pgrep top htop free uptime nproc lscpu hostname whoami id date
sleep wait timeout nohup watch nvidia-smi rocm-smi docker podman kubectl helm sbatch srun squeue scancel sinfo
latexmk pdflatex xelatex lualatex bibtex biber pandoc open brew apt apt-get dpkg conda mamba java javac mvn gradle
verilator iverilog yosys vivado vcs sqlite3 duckdb psql mysql redis-cli ffmpeg convert magick sips avconvert
pdftotext pdfinfo qpdf base64 md5sum sha256sum shasum openssl realpath dirname basename readlink seq test true false
nl column paste comm join split fold strings hexdump xxd od bash sh zsh source export cd pwd history alias
claude codex tmux screen kill ping nc dig netstat ss lsof systemctl journalctl crontab
apply_patch shell-loop booksim gem5 ramulator dramsim3 ruby perl php lua R Rscript julia matlab octave""".split())


def tool_cat(name):
    n = (name or "").lower()
    if n.startswith("mcp__") or n.startswith("mcp_"):
        return "mcp", "mcp:" + str(h(n.split("__")[1] if "__" in n else n))
    return CAT.get(n, "other"), (n if CMD_OK.match(n) else "other")


def cmd_name(cmd):
    """First program of a shell command, e.g. 'cd x && pytest -q' -> pytest; anything odd -> other."""
    if isinstance(cmd, list):
        cmd = " ".join(map(str, cmd))
    if not isinstance(cmd, str):
        return None
    for part in re.split(r"&&|\|\||;|\|", cmd):
        try:
            w = shlex.split(part.strip())
        except ValueError:
            w = part.split()
        w = [x for x in w if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", x)]
        if not w:
            continue
        if w[0] in ("bash", "sh", "zsh") and len(w) > 2 and w[1] in ("-c", "-lc"):
            return cmd_name(w[2])
        prog = os.path.basename(w[0])
        if prog.startswith("-"):
            return "other"
        if prog in ("for", "while", "until", "if", "case", "do", "then"):
            return "shell-loop"
        if prog in ("cd", "export", "source", ".", "set", "sudo", "time", "timeout", "nohup", "env"):
            continue
        return prog if prog in PROGS else "other"
    return None


JS_TOOL = re.compile(r"tools\.([A-Za-z_]+)\(")
JS_CMD = re.compile(r'cmd:\s*"((?:[^"\\]|\\.)*)"')


def js_tool(code):
    """Codex code-mode exec: (inner tool name, first shell command) from the JS it runs."""
    if not isinstance(code, str):
        return None, None
    try:
        code = json.loads(code).get("code", code) if code.lstrip().startswith("{") else code
    except Exception:
        pass
    t = JS_TOOL.search(code)
    m = JS_CMD.search(code)
    cmd = None
    if m:
        try:
            cmd = cmd_name(json.loads('"' + m.group(1) + '"'))
        except Exception:
            cmd = "other"
    return (t.group(1) if t else None), cmd


def tool_args(inp):
    """(cmd, file) from a tool input dict or JSON string."""
    if isinstance(inp, str):
        try:
            inp = json.loads(inp)
        except Exception:
            return cmd_name(inp), None
    if not isinstance(inp, dict):
        return None, None
    cmd = inp.get("command", inp.get("cmd"))
    f = inp.get("file_path") or inp.get("path") or inp.get("notebook_path")
    return cmd_name(cmd), f


def path_key(f, cwd):
    """Keyed hash of the path relative to cwd when inside it, plus the extension in clear."""
    if not isinstance(f, str) or not f:
        return None, None
    if cwd and f.startswith(cwd.rstrip("/") + "/"):
        f = f[len(cwd.rstrip("/")) + 1:]
    ext = os.path.splitext(f)[1].lower()
    return h(f), (ext if re.match(r"^\.[a-z0-9]{1,8}$", ext) else "")


# ---------------------------------------------------------------- Claude Code

def claude_file(path, host, person):
    R = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                R.append(json.loads(line))
            except Exception:
                pass
    by = {r["uuid"]: r for r in R if r.get("uuid")}
    api = {r["id"]: r for r in R if r.get("type") == "api-request" and r.get("id")}
    is_sub = "/subagents/" in path
    sid0 = next((r.get("sessionId") for r in R if r.get("sessionId")), None)
    sess = os.path.splitext(os.path.basename(path))[0] if is_sub else sid0
    parent = sid0 if is_sub else None
    if sess is None or excluded(next((r.get("cwd") for r in R if r.get("cwd")), None)):
        return None
    S = Items()
    rec_items = {}            # uuid -> list of item keys (non-thinking blocks)
    ctx_tok = {}              # uuid -> tokens of that record's items
    nimg = {}

    def items_of(r):
        u = r["uuid"]
        if u in rec_items:
            return rec_items[u]
        ks, nt, ni = [], 0, 0
        m = r.get("message") or {}
        c = m.get("content")
        role = r.get("type")
        if isinstance(c, str):
            k, n = S.add(role + ":text", c); ks.append(k); nt += n
        elif isinstance(c, list):
            for b in c:
                t = b.get("type")
                if t == "text":
                    k, n = S.add(role + ":text", b.get("text", ""))
                elif t == "tool_use":
                    k, n = S.add("tool_use", b.get("name", "") + "\n" + jtext(b.get("input")))
                elif t == "tool_result":
                    cc = b.get("content")
                    if isinstance(cc, list):
                        ni += sum(1 for x in cc if x.get("type") == "image")
                        cc = "\n".join(x.get("text", "") for x in cc if x.get("type") == "text")
                    k, n = S.add("tool_result", cc if isinstance(cc, str) else jtext(cc))
                elif t == "image":
                    ni += 1; continue
                else:                      # thinking, redacted_thinking: not carried as context here
                    continue
                if k is not None:
                    ks.append(k); nt += n
        rec_items[u] = [k for k in ks if k is not None]
        ctx_tok[u] = nt; nimg[u] = ni
        return rec_items[u]

    def chain(u):
        out = []
        seen = set()
        while u and u in by and u not in seen:
            seen.add(u)
            r = by[u]
            if r.get("type") in ("user", "assistant"):
                out.append(u)
            u = r.get("parentUuid")
        return out[::-1]

    # group assistant records into calls by message id
    calls = defaultdict(list)
    for r in R:
        if r.get("type") == "assistant" and isinstance(r.get("message"), dict):
            mid = r["message"].get("id") or r.get("requestId") or r["uuid"]
            calls[mid].append(r)
    rows, tools = [], []
    cwd = next((r.get("cwd") for r in R if r.get("cwd")), None)
    branch = next((r.get("gitBranch") for r in R if r.get("gitBranch")), None)
    version = next((r.get("version") for r in R if r.get("version")), None)
    toolpos = {}
    for mid, blocks in calls.items():
        blocks.sort(key=lambda r: r.get("timestamp", ""))
        first = blocks[0]
        if first.get("message", {}).get("model") in ("<synthetic>", None):
            continue
        us = [b["message"].get("usage") or {} for b in blocks]
        u = max(us, key=lambda x: x.get("output_tokens") or 0)
        # parent: first user/assistant record above the first block
        p = first.get("parentUuid")
        while p in by and by[p].get("type") not in ("user", "assistant"):
            p = by[p].get("parentUuid")
        pr = by.get(p)
        trig = "cont"
        if pr is not None and pr.get("type") == "user":
            c = pr["message"].get("content")
            if pr.get("isCompactSummary"):
                trig = "compact"
            elif isinstance(c, list) and any(b.get("type") == "tool_result" for b in c):
                trig = "tool"
            elif not pr.get("isMeta"):
                trig = "user"
        ctx = chain(p) if pr is not None else []
        keys = [k for x in ctx for k in items_of(by[x])]
        ctok = sum(ctx_tok[x] for x in ctx)
        ar = api.get(first.get("requestRef"))
        t_send = ts(ar["timestamp"]) if ar else (ts(pr.get("timestamp")) if pr else np.nan)
        out_tok = u.get("output_tokens") or 0
        rows.append(dict(
            person=person, host=host, tool="claude", version=version, model=first["message"].get("model"),
            session=sess, parent_session=parent, is_sub=is_sub,
            t_send=t_send, t_first=ts(first["timestamp"]), t_end=ts(blocks[-1]["timestamp"]), trig=trig,
            in_tok=u.get("input_tokens") or 0, cache_read=u.get("cache_read_input_tokens") or 0,
            cache_write=u.get("cache_creation_input_tokens") or 0, out_tok=out_tok,
            reasoning_tok=((u.get("output_tokens_details") or {}).get("thinking_tokens") or 0),
            ctx_c=ctok, n_img=sum(nimg[x] for x in ctx), _keys=keys, _rid=mid,
            stop=blocks[-1]["message"].get("stop_reason")))
        ci = len(rows) - 1
        for b in blocks:
            for c in (b["message"].get("content") or []):
                if isinstance(c, dict) and c.get("type") == "tool_use":
                    cat, name = tool_cat(c.get("name"))
                    cmd, f = tool_args(c.get("input"))
                    fk, ext = path_key(f, cwd)
                    toolpos[c.get("id")] = len(tools)
                    tools.append(dict(call=ci, cat=cat, name=name, cmd=cmd, file=fk, ext=ext,
                                      t_call=ts(b["timestamp"]), t_result=np.nan, res_tok=np.nan, is_error=None))
    for r in R:
        if r.get("type") == "user" and isinstance((r.get("message") or {}).get("content"), list):
            for b in r["message"]["content"]:
                if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in toolpos:
                    t = tools[toolpos[b["tool_use_id"]]]
                    t["t_result"] = ts(r.get("timestamp"))
                    t["is_error"] = bool(b.get("is_error"))
                    cc = b.get("content")
                    if isinstance(cc, list):
                        cc = "\n".join(x.get("text", "") for x in cc if x.get("type") == "text")
                    t["res_tok"] = S.add("tool_result", cc if isinstance(cc, str) else jtext(cc))[1]
    return finish(rows, tools, S, dict(session=sess, parent_session=parent, is_sub=is_sub, host=host, tool="claude",
                                       cwd=h(cwd), branch=h(branch)))


# ---------------------------------------------------------------- Codex

CODEX_OUT = {"reasoning", "function_call", "custom_tool_call", "local_shell_call", "web_search_call"}


def codex_lines(path):
    if path.endswith(".zst"):
        try:
            import compression.zstd as z          # Python >= 3.14
            with z.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                yield from fh
            return
        except ImportError:
            pass
        try:
            import io
            import zstandard
            with open(path, "rb") as raw, zstandard.ZstdDecompressor().stream_reader(raw) as r:
                yield from io.TextIOWrapper(r, encoding="utf-8", errors="replace")
            return
        except ImportError:
            pass
        out = subprocess.run(["zstd", "-dc", path], capture_output=True, check=True).stdout
        yield from out.decode("utf-8", "replace").splitlines(True)
    else:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh


def codex_item(S, p):
    t = p.get("type")
    if t == "message":
        role = p.get("role", "")
        txt = "\n".join(c.get("text", "") for c in (p.get("content") or []) if isinstance(c, dict))
        nimg = sum(1 for c in (p.get("content") or []) if isinstance(c, dict) and "image" in c.get("type", ""))
        k, n = S.add(role + ":text", txt)
        return k, n, nimg
    if t in ("function_call", "custom_tool_call"):
        k, n = S.add("tool_use", p.get("name", "") + "\n" + jtext(p.get("arguments", p.get("input"))))
        return k, n, 0
    if t in ("function_call_output", "custom_tool_call_output"):
        o = p.get("output")
        if isinstance(o, dict):
            o = o.get("content", o)
        if isinstance(o, list):
            o = "\n".join(x.get("text", "") for x in o if isinstance(x, dict))
        k, n = S.add("tool_result", o if isinstance(o, str) else jtext(o))
        return k, n, 0
    if t == "additional_tools":
        k, n = S.add("tools", jtext(p.get("tools", p)))
        return k, n, 0
    if t == "agent_message":
        k, n = S.add("agent_msg", jtext(p.get("content", p.get("message", ""))))
        return k, n, 0
    return None, 0, 0           # reasoning (encrypted), web_search_call, etc.


def codex_file(paths, host, person):
    """One Codex thread. A long thread is stored as several page files, each holding only its
    own new items; they are read in order and share one context."""
    meta, rows, tools, S = {}, [], [], Items()
    ctx = []                    # (key, ntok, nimg)
    seg_in, seg_out, last_in_ts, prev_end = [], [], np.nan, np.nan
    seg_calls, nxt_in, nxt_ts = set(), [], np.nan     # tool results of this call's own tools go to the next call
    model, cwd = None, None
    start_ord = None
    have_rec = False
    lines = []
    for path in paths:
        lines.append(None)                      # page marker
        lines += list(codex_lines(path))
    have_rec = any('"token_usage_record"' in x for x in lines if x)
    toolpos = {}
    last_total = None
    page_meta = False
    for line in lines:
        if line is None:
            page_meta = True
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        t, p = r.get("type"), r.get("payload") or {}
        if t == "session_meta" and page_meta:
            page_meta = False
            if excluded(p.get("cwd")):
                return None
            if not meta:
                meta = p
                bi = p.get("base_instructions")
                bi = bi.get("text") if isinstance(bi, dict) else bi
                if isinstance(bi, str):             # system prompt, sent with every call
                    k, n = S.add("system", bi)
                    ctx.append((k, n, 0))
            cwd = p.get("cwd") or cwd
            so = p.get("subagent_history_start_ordinal")
            start_ord = int(so) if so is not None else None
            continue
        if start_ord is not None and (r.get("ordinal") or 0) < start_ord:
            # replayed parent history of a forked / subagent thread: context only
            if t == "response_item":
                k, n, ni = codex_item(S, p)
                if k is not None:
                    ctx.append((k, n, ni))
            continue
        tt = ts(r.get("timestamp"))
        if t == "turn_context":
            model = p.get("model") or model
            cwd = p.get("cwd") or cwd
        elif t == "compacted":
            rh = p.get("replacement_history")
            ctx = []
            if isinstance(rh, list):
                for x in rh:
                    k, n, ni = codex_item(S, x)
                    if k is not None:
                        ctx.append((k, n, ni))
            else:
                k, n = S.add("compact", jtext(p.get("message", "")))
                if k is not None:
                    ctx.append((k, n, 0))
            seg_in.append("compact")
        elif t == "response_item":
            pt = p.get("type")
            is_out = pt in CODEX_OUT or (pt == "message" and p.get("role") == "assistant")
            k, n, ni = codex_item(S, p)
            if is_out:
                if not seg_out:
                    seg_out.append(len(ctx))           # context length at first output
                if pt in ("function_call", "custom_tool_call", "local_shell_call"):
                    nm = p.get("name") or pt
                    arg = p.get("arguments", p.get("input", p.get("action")))
                    if nm in ("exec", "js"):
                        inner, cmd = js_tool(arg)
                        cat = tool_cat(inner)[0] if inner else "other"
                        name, f = nm, None
                    else:
                        cat, name = tool_cat(nm)
                        cmd, f = tool_args(arg)
                    fk, ext = path_key(f, cwd)
                    toolpos[p.get("call_id")] = len(tools)
                    seg_calls.add(p.get("call_id"))
                    tools.append(dict(call=len(rows), cat=cat, name=name, cmd=cmd, file=fk, ext=ext, t_call=tt,
                                      t_result=np.nan, res_tok=np.nan, is_error=None))
            else:
                if pt in ("function_call_output", "custom_tool_call_output"):
                    if p.get("call_id") in seg_calls:   # result logged before the call's token count
                        nxt_in.append("tool"); nxt_ts = tt
                    else:
                        seg_in.append("tool")
                    j = toolpos.get(p.get("call_id"))
                    if j is not None:
                        tools[j]["t_result"] = tt; tools[j]["res_tok"] = n
                        o = p.get("output")
                        if isinstance(o, dict):
                            tools[j]["is_error"] = o.get("success") is False
                elif pt == "message" and p.get("role") == "user":
                    seg_in.append("user")
                if not (pt in ("function_call_output", "custom_tool_call_output") and p.get("call_id") in seg_calls):
                    last_in_ts = tt
            if k is not None:
                ctx.append((k, n, ni))
        elif t == "event_msg" and p.get("type") == "user_message":
            last_in_ts = tt
        usage = None
        if t == "token_usage_record":
            usage = p.get("usage")
        elif t == "event_msg" and p.get("type") == "token_count" and not have_rec:
            info = p.get("info") or {}
            tot = json.dumps(info.get("total_token_usage"), sort_keys=True)
            if info.get("last_token_usage") and tot != last_total:
                usage = info["last_token_usage"]; last_total = tot
        if usage:
            cut = seg_out[0] if seg_out else len(ctx)
            keys = [x[0] for x in ctx[:cut]]
            trig = "user" if "user" in seg_in else "tool" if "tool" in seg_in else "compact" if "compact" in seg_in else "cont"
            send = last_in_ts if not np.isnan(last_in_ts) and (np.isnan(prev_end) or last_in_ts >= prev_end) else prev_end
            rows.append(dict(
                person=person, host=host, tool="codex", version=meta.get("cli_version"), model=model,
                session=meta.get("id"), parent_session=meta.get("parent_thread_id") or meta.get("forked_from_id"),
                is_sub=meta.get("thread_source") == "subagent",
                t_send=send, t_first=np.nan, t_end=tt, trig=trig,
                in_tok=(usage.get("input_tokens") or 0) - (usage.get("cached_input_tokens") or 0),
                cache_read=usage.get("cached_input_tokens") or 0, cache_write=usage.get("cache_write_input_tokens") or 0,
                out_tok=usage.get("output_tokens") or 0, reasoning_tok=usage.get("reasoning_output_tokens") or 0,
                ctx_c=sum(x[1] for x in ctx[:cut]), n_img=sum(x[2] for x in ctx[:cut]), _keys=keys,
                _rid=p.get("response_id") or f"{paths[0]}:{len(rows)}", stop=None))
            seg_in, seg_out, prev_end, last_in_ts = nxt_in, [], tt, nxt_ts
            seg_calls, nxt_in, nxt_ts = set(), [], np.nan
    if not meta.get("id"):
        return None
    return finish(rows, tools, S, dict(session=meta.get("id"), parent_session=meta.get("parent_thread_id") or meta.get("forked_from_id"),
                                       is_sub=meta.get("thread_source") == "subagent", host=host, tool="codex",
                                       cwd=h(meta.get("cwd")), branch=h((meta.get("git") or {}).get("branch")),
                                       repo=h((meta.get("git") or {}).get("repository_url")),
                                       forked=bool(meta.get("forked_from_id")), pages=len(paths)))


# ---------------------------------------------------------------- common

def excluded(cwd):
    return bool(cwd) and any(x.lower() in cwd.lower() for x in CFG["exclude"])


def finish(rows, tools, S, sess):
    """Sort calls, express each context as (base call, kept items, added items), hash identifiers."""
    if CFG["since"] is not None:
        keep = [i for i, r in enumerate(rows) if r["t_end"] >= CFG["since"]]
        if len(keep) < len(rows):
            # contexts refer to earlier calls of the same session; keep the session whole if any call is in range
            if not keep:
                return None
    if not rows:
        return None
    order = sorted(range(len(rows)), key=lambda i: (rows[i]["t_end"], i))
    remap = {o: i for i, o in enumerate(order)}
    rows = [rows[o] for o in order]
    for t in tools:
        t["call"] = remap.get(t["call"], -1)
    prev = None
    for i, r in enumerate(rows):
        keys = r.pop("_keys")
        if prev is None:
            keep = 0
        else:
            keep = 0
            for a, b in zip(prev, keys):
                if a != b:
                    break
                keep += 1
        r["seq"] = i
        r["base"] = i - 1 if prev is not None else -1
        r["keep"] = keep
        r["add_items"] = keys[keep:]
        r["_ntok"] = keys
        prev = keys
    ntok = {k: v[2] for k, v in S.rows.items()}
    for r in rows:
        keys = r.pop("_ntok")
        r["new_c"] = sum(ntok.get(k, 0) for k in r["add_items"])
    sess = dict(sess)
    sess["t0"] = min(r["t_end"] for r in rows)
    sess["t1"] = max(r["t_end"] for r in rows)
    sess["n_calls"] = len(rows)
    return rows, tools, list(S.rows.values()), sess


def work(job):
    kind, path, host, person = job
    try:
        return (claude_file if kind == "claude" else codex_file)(path, host, person)
    except Exception as e:                       # count and keep going; the message may hold a path
        return type(e).__name__


def default_dirs():
    home = os.path.expanduser("~")
    cl = set(glob.glob(os.path.join(home, ".claude*", "projects")))
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        cl.add(os.path.join(os.environ["CLAUDE_CONFIG_DIR"], "projects"))
    cx = os.environ.get("CODEX_HOME") or os.path.join(home, ".codex")
    co = {os.path.join(cx, d) for d in ("sessions", "archived_sessions")}
    return sorted(d for d in cl if os.path.isdir(d)), sorted(d for d in co if os.path.isdir(d))


def discover(sources):
    """sources: list of (host, claude_dirs, codex_dirs). Byte-identical files are read once."""
    jobs, seen = [], set()
    for host, claude_dirs, codex_dirs in sources:
        jobs += _discover(claude_dirs, codex_dirs, host, seen)
    return jobs


def _discover(claude_dirs, codex_dirs, host, seen):
    jobs = []
    for kind, dirs in (("claude", claude_dirs), ("codex", codex_dirs)):
        for top in dirs:
            for root, _, files in os.walk(top, followlinks=True):
                for f in sorted(files):
                    if kind == "claude" and not f.endswith(".jsonl"):
                        continue
                    if kind == "codex" and not (f.startswith("rollout-") and (f.endswith(".jsonl") or f.endswith(".jsonl.zst"))):
                        continue
                    p = os.path.join(root, f)
                    with open(p, "rb") as fh:          # a second account dir may link the same files
                        dig = hashlib.blake2b(fh.read(), digest_size=16).digest()
                    if dig in seen:
                        continue
                    seen.add(dig)
                    jobs.append((kind, p, host))
    # Codex: group page files of one thread (rollout-<time>-<thread>[_<page>].jsonl[.zst]) in time order
    cj = [j for j in jobs if j[0] == "codex"]
    jobs = [j for j in jobs if j[0] != "codex"]
    th = defaultdict(list)
    rx = re.compile(r"rollout-(\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d)-([0-9a-f-]{36})")
    for k, p, hst in cj:
        m = rx.match(os.path.basename(p))
        th[m.group(2) if m else p].append((m.group(1) if m else "", p))
    for v in th.values():
        jobs.append(("codex", [p for _, p in sorted(v)], host))
    return jobs


# ---------------------------------------------------------------- servers from ~/.ssh/config

GIT_HOSTS = ("github", "gitlab", "bitbucket", "gitee", "codeberg", "huggingface", "hf.co")
PROBE = r"""cd ~ 2>/dev/null || exit 3
D=""
for d in .claude*/projects .codex/sessions .codex/archived_sessions; do [ -d "$d" ] && D="$D $d"; done
echo "DIRS:$D"
if [ -n "$D" ]; then
  echo "FP:$(find $D -type f \( -name '*.jsonl' -o -name '*.jsonl.zst' \) 2>/dev/null | LC_ALL=C sort | cksum)"
  echo "KB:$(du -sk $D 2>/dev/null | awk '{s+=$1} END {print s+0}')"
fi
command -v rsync >/dev/null 2>&1 && echo RSYNC:1
"""


def ssh_hosts(path=None, seen=None):
    """Host aliases in ~/.ssh/config (and files it Includes), without wildcard patterns."""
    path = path or os.path.expanduser("~/.ssh/config")
    seen = seen if seen is not None else set()
    out, names = [], {}
    if not os.path.exists(path) or path in seen:
        return out
    seen.add(path)
    cur = []
    for line in open(path, errors="replace"):
        w = line.strip().split(None, 1)
        if len(w) < 2 or w[0].startswith("#"):
            continue
        k, v = w[0].lower(), w[1].strip()
        if k == "include":
            for pat in v.split():
                pat = os.path.expanduser(pat)
                if not os.path.isabs(pat):
                    pat = os.path.join(os.path.expanduser("~/.ssh"), pat)
                for f in sorted(glob.glob(pat)):
                    out += ssh_hosts(f, seen)
        elif k == "host":
            cur = [x for x in v.split() if not any(c in x for c in "*?!")]
            out += [x for x in cur if x not in out]
        elif k == "hostname":
            for x in cur:
                names[x] = v
    return [x for x in out if not any(g in (x + " " + names.get(x, "")).lower() for g in GIT_HOSTS)]


def ssh_run(host, script, timeout=60):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", host, "sh", "-s"],
                          input=script, capture_output=True, text=True, timeout=timeout)


def probe(host):
    try:
        r = ssh_run(host, PROBE)
    except subprocess.TimeoutExpired:
        return host, None, "timeout"
    if r.returncode != 0 or "DIRS:" not in r.stdout:
        return host, None, "no access (needs a password or is down)" if r.returncode == 255 else "no shell"
    info = {}
    for line in r.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k] = v.strip()
    info["dirs"] = info.get("DIRS", "").split()
    return host, info, None


def local_fingerprint():
    r = subprocess.run(["sh", "-s"], input=PROBE, capture_output=True, text=True)
    return next((l[3:].strip() for l in r.stdout.splitlines() if l.startswith("FP:")), None)


def pull(host, info, dest):
    """Copy only the .jsonl / .jsonl.zst files of the remote log dirs into dest/<host>/."""
    d = os.path.join(dest, host)
    os.makedirs(d, exist_ok=True)
    for rd in info["dirs"]:
        tgt = os.path.join(d, rd)
        os.makedirs(tgt, exist_ok=True)
        if info.get("RSYNC") and shutil.which("rsync"):
            subprocess.run(["rsync", "-a", "-e", "ssh -o BatchMode=yes", "--include=*/", "--include=*.jsonl",
                            "--include=*.jsonl.zst", "--exclude=*", f"{host}:{rd}/", tgt + "/"], check=True)
        else:
            cmd = f"cd ~/{rd} && find . -type f \\( -name '*.jsonl' -o -name '*.jsonl.zst' \\) | tar cf - -T -"
            p1 = subprocess.Popen(["ssh", "-o", "BatchMode=yes", host, cmd], stdout=subprocess.PIPE)
            subprocess.run(["tar", "xf", "-", "-C", tgt], stdin=p1.stdout, check=True)
            p1.wait()
    cl = [os.path.join(d, x) for x in info["dirs"] if x.startswith(".claude")]
    cx = [os.path.join(d, x) for x in info["dirs"] if x.startswith(".codex")]
    return cl, cx


def servers(a, raw):
    """Probe the servers in ~/.ssh/config, ask, pull their logs. Returns [(host, claude_dirs, codex_dirs)]."""
    hosts = a.servers if a.servers else ssh_hosts()
    if not hosts:
        return []
    print(f"Probing {len(hosts)} servers from ~/.ssh/config ...", flush=True)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(16) as ex:
        res = list(ex.map(probe, hosts))
    seen_fp = {local_fingerprint()}
    take, rows = [], []
    for host, info, err in res:
        if err:
            rows.append((host, "-", err)); continue
        if not info["dirs"]:
            rows.append((host, "-", "no Claude Code / Codex logs")); continue
        fp = info.get("FP")
        if fp in seen_fp:
            rows.append((host, f"{int(info.get('KB', 0)) / 1024:.0f} MB", "same home as a machine already included, skipped")); continue
        seen_fp.add(fp)
        take.append((host, info))
        rows.append((host, f"{int(info.get('KB', 0)) / 1024:.0f} MB", "will pull: " + " ".join(info["dirs"])))
    w = max(len(r[0]) for r in rows)
    for r in rows:
        print(f"  {r[0]:<{w}}  {r[1]:>8}  {r[2]}")
    if not take:
        return []
    if not a.yes:
        ans = input(f"Pull the logs of these {len(take)} servers to this machine for processing "
                    f"(raw copies are deleted afterwards)? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("Servers skipped.")
            return []
    out = []
    for host, info in take:
        print(f"  pulling {host} ...", flush=True)
        try:
            cl, cx = pull(host, info, raw)
            out.append((host, cl, cx))
        except Exception as e:
            print(f"  {host}: pull failed ({type(e).__name__}), skipped")
    return out


def main():
    global KEY
    ap = argparse.ArgumentParser(description="De-identify local Claude Code / Codex session logs.")
    ap.add_argument("--person", required=True, help="your name or handle; use the same one on every machine")
    ap.add_argument("--key", default=os.path.join(os.path.expanduser("~"), ".tracesan", "key"),
                    help="your personal key file (default: ~/.tracesan/key, created on first run; never send it)")
    ap.add_argument("--claude", nargs="*", help="Claude Code projects/ dirs (default: auto)")
    ap.add_argument("--codex", nargs="*", help="Codex sessions/ dirs (default: auto)")
    ap.add_argument("--exclude", nargs="*", default=[], help="drop sessions whose working dir contains any of these strings (case-insensitive)")
    ap.add_argument("--since", help="drop sessions with no call on or after this date (YYYY-MM-DD)")
    ap.add_argument("--host", default=socket.gethostname(), help="machine label (hashed); default: hostname")
    ap.add_argument("--no-servers", action="store_true", help="only this machine; do not read ~/.ssh/config")
    ap.add_argument("--servers", nargs="*", help="pull from these ssh hosts instead of every host in ~/.ssh/config")
    ap.add_argument("--yes", action="store_true", help="do not ask before pulling server logs")
    ap.add_argument("--keep-raw", action="store_true", help="keep the pulled raw server logs (tracesan_out/.raw)")
    ap.add_argument("--out", default="tracesan_out")
    ap.add_argument("--workers", type=int, default=max(1, min(16, (os.cpu_count() or 2) - 1)))
    a = ap.parse_args()
    if not os.path.exists(a.key):
        os.makedirs(os.path.dirname(os.path.abspath(a.key)), mode=0o700, exist_ok=True)
        fd = os.open(a.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, secrets.token_hex(32).encode()); os.close(fd)
        print(f"Created your personal key {a.key}. Keep it to yourself and do not send it. If you also run\n"
              f"this on a machine that is not in your ~/.ssh/config, copy this key file there first.")
    KEY = bytes.fromhex(open(a.key).read().strip())
    CFG["exclude"] = a.exclude
    if a.since:
        CFG["since"] = datetime.fromisoformat(a.since).timestamp()
    dc, dx = default_dirs()
    cdirs = a.claude if a.claude is not None else dc
    xdirs = a.codex if a.codex is not None else dx
    print(f"This machine: {len(cdirs)} Claude Code dirs, {len(xdirs)} Codex dirs")
    sources = [(a.host, cdirs, xdirs)]
    raw = os.path.join(a.out, ".raw")
    if not a.no_servers:
        os.makedirs(raw, mode=0o700, exist_ok=True)
        sources += servers(a, raw)
    jobs = discover(sources)
    print("files", {k: sum(1 for j in jobs if j[0] == k) for k in ("claude", "codex")}, flush=True)
    person = str(h(a.person.strip().lower()))
    calls, tools, items, sess, errs = [], [], {}, [], defaultdict(int)
    with ProcessPoolExecutor(a.workers, initializer=_init, initargs=(KEY, CFG)) as ex:
        for n, res in enumerate(ex.map(work, [(k, p, hst, person) for k, p, hst in jobs], chunksize=1)):
            if isinstance(res, str):
                errs[res] += 1; continue
            if res is None:
                continue
            rows, tl, it, s = res
            off = len(calls)
            for r in rows:
                if r["base"] >= 0:
                    r["base"] += off
            for t in tl:
                t["call"] = t["call"] + off if t["call"] >= 0 else -1
            calls += rows; tools += tl; sess.append(s)
            for x in it:
                items.setdefault(x[0], x)
            if n % 200 == 0:
                print(f"  {n}/{len(jobs)} files, {len(calls)} calls", flush=True)
    if not calls:
        sys.exit("no model calls found; check --claude / --codex / --exclude / --since")
    tag = f"{person[-8:].lstrip('-')}_{str(h(a.host))[-8:].lstrip('-')}"
    if len(sources) > 1:
        tag = f"{person[-8:].lstrip('-')}_all"
    out = os.path.join(a.out, tag)
    os.makedirs(out, exist_ok=True)
    C = pd.DataFrame(calls)
    # a call logged in two files (resumed or forked Claude sessions copy history): keep the first
    C["_dup"] = C.duplicated("_rid", keep="first")
    C["_rid"] = C["_rid"].map(h)
    for col in ("session", "parent_session"):
        C[col] = C[col].map(h)
    C["host"] = C.host.map(h)
    C.to_parquet(os.path.join(out, "calls.parquet"), index=False)
    T = pd.DataFrame(tools)
    T.to_parquet(os.path.join(out, "tools.parquet"), index=False)
    S = pd.DataFrame(sess)
    for col in ("session", "parent_session", "host"):
        S[col] = S[col].map(h)
    S.to_parquet(os.path.join(out, "sessions.parquet"), index=False)
    I = pd.DataFrame(list(items.values()), columns=["key", "kind", "n_tok", "blocks"])
    I.to_parquet(os.path.join(out, "items.parquet"), index=False)
    d0 = datetime.fromtimestamp(C.t_end.min()).date(); d1 = datetime.fromtimestamp(C.t_end.max()).date()
    manifest = dict(tracesan=VERSION, calls=len(C), duplicate_calls=int(C._dup.sum()), sessions=len(S), tools=len(T),
                    items=len(I), by_tool=C.tool.value_counts().to_dict(), first_day=str(d0), last_day=str(d1),
                    errors=dict(errs), excluded_patterns=len(a.exclude), since=a.since,
                    machines=int(C.host.nunique()))
    json.dump(manifest, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    print(json.dumps(manifest, indent=1))
    scan = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan.py"), out],
                          capture_output=True, text=True)
    open(os.path.join(out, "summary.txt"), "w").write(scan.stdout)
    if scan.returncode != 0:
        print(scan.stdout)
        sys.exit("leak scan found suspicious values (see summary.txt); nothing was packed. Please report this to the organiser.")
    if os.path.isdir(raw) and not a.keep_raw:
        shutil.rmtree(raw, ignore_errors=True)
    tgz = out + ".tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(out, arcname=tag)
    print(f"\nDone. Look over {os.path.join(out, 'summary.txt')}, then send {tgz} ({os.path.getsize(tgz) / 1e6:.1f} MB).")


def _init(key, cfg):
    global KEY
    KEY = key
    CFG.update(cfg)


if __name__ == "__main__":
    main()
