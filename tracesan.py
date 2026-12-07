"""TraceSanitization: turn Claude Code and Codex session logs into de-identified tables.

    python3 tracesan.py --person <your-name>

Finds the logs on this machine (~/.claude*/projects, $CLAUDE_CONFIG_DIR, ~/.codex or $CODEX_HOME) and,
after asking, on the servers in ~/.ssh/config. Parses every model call and writes only numbers, keyed
hashes and a few allowlisted names: no prompt, code, file content, path, command argument or project
name leaves the machine. See README.md for the field list.

Output: tracesan_out/<id>/ (four parquet tables, manifest.json, summary.txt) and <id>.tar.gz to send,
plus tracesan_out/<id>_review.txt, a readable list of the projects that went in. The review file
stays on your machine. The run stops before packing if the leak scan (scan.py) finds a value
outside its allowlists. Linux, macOS and Windows; Python 3.9 or newer.
"""
import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

VERSION = "0.2"
BLK = 16
KEY = b""
CFG = {"exclude": [], "since": None, "until": None, "hash_models": False}
_enc = None


def enc():
    global _enc
    if _enc is None:
        import tiktoken
        _enc = tiktoken.get_encoding("o200k_base")
    return _enc


def h(x):
    """Keyed 8-byte hash as signed int64; None and "" stay None."""
    if x is None or (isinstance(x, float) and np.isnan(x)) or x == "":
        return None
    if not isinstance(x, bytes):
        x = str(x).encode("utf-8", "surrogatepass")
    return int.from_bytes(hashlib.blake2b(x, digest_size=8, key=KEY).digest(), "little", signed=True)


_FRAC = re.compile(r"\.(\d+)")


def ts(s):
    if s is None:
        return np.nan
    if isinstance(s, (int, float)):
        return float(s) / (1e3 if s > 1e11 else 1)
    try:
        s = s.replace("Z", "+00:00")
        s = _FRAC.sub(lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)   # Python < 3.11 wants 6 digits
        return datetime.fromisoformat(s).timestamp()
    except (ValueError, AttributeError):
        return np.nan


def norm_path(p):
    return p.replace("\\", "/").rstrip("/") if isinstance(p, str) else p


# ---------------------------------------------------------------- what may stay in clear

# tool names of Claude Code and Codex; any other name (custom, plugin, MCP) is hashed
BUILTIN = set("""read write edit multiedit notebookedit notebookread glob grep ls bash bashoutput killshell killbash
webfetch websearch task agent todowrite todoread exitplanmode enterplanmode skill slashcommand askuserquestion
toolsearch monitor sendmessage taskstop taskoutput taskcreate taskget tasklist taskupdate listmcpresourcestool
readmcpresourcetool workflow schedulewakeup listagents lsp enterworktree exitworktree croncreate crondelete cronlist
pushnotification remotetrigger senduserfile readnotifications structuredoutput reportfindings artifact
subagenthandback mcpsearch
shell local_shell container.exec exec_command write_stdin unified_exec apply_patch update_plan view_image web_search
exec js js_reset spawn_agent send_input send_message wait wait_agent close_agent resume_agent interrupt_agent
list_agents followup_task list_mcp_resources list_mcp_resource_templates read_mcp_resource request_user_input
request_user_input_async send_message_to_user_async get_goal update_goal create_goal sleep load_workspace_dependencies
image_generation local_shell_call""".split())
CAT = {"read": "read", "notebookread": "read", "view_image": "read", "glob": "search", "grep": "search",
       "ls": "search", "toolsearch": "search", "edit": "edit", "write": "edit", "multiedit": "edit",
       "notebookedit": "edit", "apply_patch": "edit", "bash": "bash", "bashoutput": "bash", "killshell": "bash",
       "killbash": "bash", "monitor": "bash", "exec": "bash", "exec_command": "bash", "shell": "bash",
       "local_shell": "bash", "local_shell_call": "bash", "container.exec": "bash", "unified_exec": "bash", "write_stdin": "bash",
       "webfetch": "web", "websearch": "web", "web_search": "web", "task": "subagent", "agent": "subagent",
       "spawn_agent": "subagent", "send_input": "subagent", "send_message": "subagent", "sendmessage": "subagent",
       "wait": "subagent", "wait_agent": "subagent", "close_agent": "subagent", "resume_agent": "subagent",
       "interrupt_agent": "subagent", "followup_task": "subagent", "list_agents": "subagent",
       "listagents": "subagent", "taskstop": "subagent", "taskoutput": "subagent", "workflow": "subagent",
       "todowrite": "todo", "todoread": "todo", "update_plan": "todo", "skill": "skill"}
# program names kept in clear; anything else (project scripts, paths, heredoc text) becomes "other"
PROGS = set("""python python3 pip pip3 uv uvx sed awk gawk grep egrep rg ag cat bat head tail less more ls tree find fd
wc sort uniq cut tr xargs echo printf mkdir cp mv rm rmdir ln touch chmod chown git gh curl wget ssh scp rsync tar zip
unzip gzip gunzip zstd xz make cmake ninja meson gcc g++ cc clang clang++ nvcc ld objdump nm gdb lldb valgrind perf
cargo rustc rustup go node npm npx pnpm yarn bun deno tsc eslint prettier pytest tox ruff black mypy jq yq diff patch tee
which whereis type file stat du df ps kill pkill pgrep top htop free uptime nproc lscpu hostname whoami id date
sleep wait watch nvidia-smi rocm-smi docker podman kubectl helm sbatch srun squeue scancel sinfo
latexmk pdflatex xelatex lualatex bibtex biber pandoc open brew apt apt-get dpkg conda mamba java javac mvn gradle
verilator iverilog yosys vivado vcs sqlite3 duckdb psql mysql redis-cli ffmpeg convert magick sips avconvert
pdftotext pdfinfo qpdf base64 md5sum sha256sum shasum openssl realpath dirname basename readlink seq test true false
nl column paste comm join split fold strings hexdump xxd od bash sh zsh pwd history alias
claude codex tmux screen ping nc dig netstat ss lsof systemctl journalctl crontab
apply_patch torchrun mpirun mpiexec accelerate deepspeed nsys ncu ipython jupyter bazel salloc sacct module
vsim vlog vcom xrun spike qemu-system-x86_64 qemu-system-riscv64 qemu-system-aarch64 singularity apptainer booksim gem5 ramulator dramsim3 ruby perl php lua R Rscript julia matlab octave
powershell pwsh cmd where dir copy move del findstr""".split())
CMD_CLEAR = PROGS | {"other", "shell-loop"}
# wrappers that run another program: their options that take a value, and how many plain words precede the program
WRAP = {"sudo": ({"-u", "-g", "-p", "-C", "-D", "-h", "-U", "-r", "-t", "-T"}, 0), "env": ({"-u", "-C", "-S"}, 0),
        "timeout": ({"-s", "-k", "--signal", "--kill-after"}, 1), "nice": ({"-n"}, 0), "ionice": ({"-c", "-n"}, 0),
        "nohup": (set(), 0), "time": ({"-f", "-o"}, 0), "exec": ({"-a"}, 0), "command": (set(), 0),
        "builtin": (set(), 0), "stdbuf": (set(), 0), "caffeinate": (set(), 0), "taskset": (set(), 1),
        "numactl": (set(), 0), "chrt": (set(), 1), "unbuffer": (set(), 0), "doas": ({"-u", "-C"}, 0)}
EXT = set(""".py .pyi .ipynb .c .h .cc .cpp .cxx .hpp .hh .cu .cuh .rs .go .java .kt .scala .js .mjs .cjs .ts .tsx .jsx
.vue .svelte .rb .php .pl .lua .r .jl .m .swift .cs .fs .hs .ml .ex .exs .erl .clj .dart .zig .nim .v .sv .svh .vh .vhd
.vhdl .xdc .sdc .tcl .s .asm .ll .mlir .td .proto .thrift .sql .sh .bash .zsh .fish .ps1 .bat .cmd .mk .cmake .gradle
.json .jsonl .yaml .yml .toml .ini .cfg .conf .env .xml .csv .tsv .parquet .npy .npz .pkl .pt .pth .h5 .safetensors
.md .rst .txt .tex .bib .sty .cls .bbl .log .out .output .html .htm .css .scss .svg .png .jpg .jpeg .gif .webp .bmp
.ico .pdf .eps .ps .doc .docx .ppt .pptx .xls .xlsx .zip .tar .gz .tgz .zst .xz .bz2 .diff .patch .lock .dockerfile
.gitignore .in .ac .am .lds .ld .map .dot .gv .drawio .mmd .ipynb_checkpoints .sbatch .slurm .yaml~ .bak .tmp .orig""".split())
STOP = {"end_turn", "tool_use", "max_tokens", "stop_sequence", "pause_turn", "refusal", "model_context_window_exceeded"}
ROLES = {"user", "assistant", "developer", "system", "tool"}
KINDS = {f"{r}:text" for r in ROLES | {"other"}} | {"tool_use", "tool_result", "tools", "agent_msg", "compact", "system"}
TRIG = {"user", "tool", "compact", "cont"}
CATS = set(CAT.values()) | {"mcp", "other"}
MODEL_FAMILY = re.compile(r"^(claude|gpt|chatgpt|o\d|codex|gemini|gemma\d*|qwen\d*(\.\d+)?|qwq|deepseek|kimi|moonshot"
                          r"|glm|chatglm\d*|minimax|abab\d*|llama\d*(\.\d+)?|codellama|mistral|mixtral|codestral"
                          r"|devstral|magistral|ministral|grok|phi\d*|ernie|hunyuan|doubao|internlm\d*|baichuan\d*"
                          r"|nemotron|granite|olmo\d*|starcoder\d*)$")
# words that may follow a family name; any other word makes the name private and it is hashed
MODEL_WORDS = set("""mini nano pro flash lite turbo preview latest codex max high low medium xhigh minimal instruct chat
coder thinking think reasoner opus sonnet haiku fable sol astra terra luna reserve auto review spark exp experimental
distill base it vl omni fast plus ultra large small air next super search audio realtime image oss deep research
online free alpha beta rc instant agentic code math vision tts embed embedding moe dense hybrid latest r k m
awq gptq gguf fp8 fp16 bf16 int4 int8 mlx""".split())
MODEL_TOK = re.compile(r"^(v?\d+(\.\d+)*[a-z]?|a?\d+(\.\d+)?[bmk]|[a-z]\d{1,2}(\.\d+)?|[a-z]{2,4}\d{1,2}|\d{4}-?\d\d-?\d\d|\d{8})$")
VERSION_OK = re.compile(r"^\d+(\.\d+){1,3}(-(alpha|beta|rc|dev|pre|nightly)(\.?\d+){0,3})?$")
HASHED = re.compile(r"^(mcp|custom|model|version):-?\d{1,20}$")


def public_model(s):
    toks = re.split(r"[-_]", s)
    return (len(s) <= 48 and 1 <= len(toks) <= 8 and bool(MODEL_FAMILY.match(toks[0]))
            and all(t in MODEL_WORDS or MODEL_TOK.match(t) for t in toks[1:]))


def model_name(m):
    """Public model names stay in clear, normalised (provider prefix and @date dropped); others are hashed."""
    if not isinstance(m, str) or not m:
        return None
    s = m.strip().lower()
    s = s.split("/")[-1].split("@")[0]
    s = re.sub(r"^((us|eu|apac|global)\.)?anthropic\.", "", s)
    s = re.sub(r"-v\d+:\d+$", "", s)
    if not CFG["hash_models"] and public_model(s):
        return s
    return "model:" + str(h(m))


def version_name(v):
    if not isinstance(v, str) or not v:
        return None
    return v if VERSION_OK.match(v) else "version:" + str(h(v))


def ok_value(col, v):
    """True if a clear-text value is one tracesan may write. Used by scan.py."""
    if v is None:
        return True
    if not isinstance(v, str):
        return False
    if col == "tool":
        return v in ("claude", "codex")
    if col == "trig":
        return v in TRIG
    if col == "stop":
        return v in STOP or v == "other"
    if col == "cat":
        return v in CATS
    if col == "kind":
        return v in KINDS
    if col == "name":
        return v in BUILTIN or bool(HASHED.match(v))
    if col == "cmd":
        return v in CMD_CLEAR
    if col == "ext":
        return v in EXT or v in ("", "other")
    if col == "model":
        return public_model(v) or bool(HASHED.match(v))
    if col == "version":
        return bool(VERSION_OK.match(v) or HASHED.match(v))
    if col == "person":                       # a label set by the organiser in merge.py, or a hash
        return bool(re.match(r"^-?\d{1,20}$|^[A-Za-z][A-Za-z0-9_.-]{0,39}$", v))
    if col == "source":                       # folder name of a submission, set by merge.py
        return bool(re.match(r"^[0-9a-z_]{1,40}$", v))
    return False


# ---------------------------------------------------------------- content items

class Items:
    """Per-file item store: text -> (key, kind, n_tok, blocks)."""

    def __init__(self):
        self.rows = {}

    def add(self, kind, text):
        if not text or not isinstance(text, str):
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


def role_kind(role):
    return (role if role in ROLES else "other") + ":text"


def blocks_text(cc):
    """Text of a tool_result content list; images counted separately."""
    if isinstance(cc, list):
        return "\n".join(x.get("text", "") for x in cc if isinstance(x, dict) and x.get("type") == "text")
    return cc if isinstance(cc, str) else jtext(cc)


# ---------------------------------------------------------------- tools and commands

def tool_cat(name, namespace=None):
    n = (name if isinstance(name, str) else "").strip().lower()
    if namespace:
        ns = str(namespace).lower()
        return "mcp", "mcp:" + str(h(ns[5:] if ns.startswith("mcp__") else ns))
    if n.startswith("mcp__") or n.startswith("mcp_"):
        srv = n.split("__")[1] if "__" in n else ""
        return "mcp", "mcp:" + str(h(srv or n))
    if n in BUILTIN:
        return CAT.get(n, "other"), n
    return "other", ("custom:" + str(h(n)) if n else None)


def _strip_wrappers(w):
    while w:
        prog = w[0].replace("\\", "/").rsplit("/", 1)[-1]
        if prog not in WRAP:
            return w
        opts, npos = WRAP[prog]
        w = w[1:]
        while w and (w[0].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w[0])):
            o = w.pop(0)
            if o in opts and w:
                w.pop(0)
            if o == "--":
                break
        w = w[npos:]
    return w


SHELLS = ("bash", "sh", "zsh", "dash")
SHELL_C = ("-c", "-lc", "-ic", "-lic", "-cl")


def cmd_name(cmd):
    """First program of a shell command, e.g. 'cd x && sudo -u bob pytest -q' -> pytest; anything odd -> other."""
    if isinstance(cmd, list):
        w = [str(x) for x in cmd]
        if len(w) > 2 and w[0].replace("\\", "/").rsplit("/", 1)[-1] in SHELLS and w[1] in SHELL_C:
            return cmd_name(w[2])
        cmd = " ".join(shlex.quote(x) for x in w)
    if not isinstance(cmd, str):
        return None
    try:
        w = shlex.split(cmd.strip())
        if len(w) > 2 and w[0].rsplit("/", 1)[-1] in SHELLS and w[1] in SHELL_C:
            return cmd_name(w[2])
    except ValueError:
        pass
    for part in re.split(r"&&|\|\||;|\||\n", cmd):
        win = bool(re.search(r"(^|\s|[\"'])[A-Za-z]:\\", part))          # Windows path: keep backslashes
        try:
            w = [x.strip("\"'") for x in shlex.split(part.strip(), posix=not win)]
        except ValueError:
            w = part.split()
        w = [x for x in w if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", x)]
        w = _strip_wrappers(w)
        if not w:
            continue
        if w[0] in SHELLS and len(w) > 2 and w[1] in SHELL_C:
            return cmd_name(w[2])
        prog = w[0].replace("\\", "/").rsplit("/", 1)[-1]
        if prog.lower().endswith(".exe"):
            prog = prog[:-4]
        if prog.startswith("-") or prog.startswith("("):
            return "other"
        if prog in ("for", "while", "until", "if", "case", "do", "then", "{"):
            return "shell-loop"
        if prog in ("cd", "pushd", "popd", "export", "source", ".", "set", "unset", "ulimit", "umask", "trap"):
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
    if not isinstance(code, str):
        return None, None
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
    return cmd_name(cmd), (f if isinstance(f, str) else None)


def path_key(f, cwd):
    """Keyed hash of the path (relative to cwd when inside it, '/' separators), plus an allowlisted extension."""
    if not isinstance(f, str) or not f:
        return None, None
    f = norm_path(f)
    c = norm_path(cwd) if cwd else None
    if c and f.lower().startswith(c.lower() + "/"):
        f = f[len(c) + 1:]
    ext = os.path.splitext(f.rsplit("/", 1)[-1])[1].lower()
    return h(f), (ext if ext in EXT else ("other" if ext else ""))


# ---------------------------------------------------------------- Claude Code

def claude_file(path, host, person):
    R = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if not isinstance(r, dict):
                continue
            for k in ("uuid", "parentUuid", "timestamp", "sessionId", "cwd", "type", "requestRef", "id"):
                if k in r and r[k] is not None and not isinstance(r[k], str):
                    r[k] = None
            if "message" in r and not isinstance(r["message"], dict):
                r["message"] = {}
            R.append(r)
    cwds = [r["cwd"] for r in R if isinstance(r.get("cwd"), str) and r["cwd"]]
    cwd = cwds[0] if cwds else None
    hit = next((x for x in dict.fromkeys(cwds) if excluded(x)), None)
    if hit is not None:
        sid = (os.path.splitext(os.path.basename(path))[0] if "subagents" in norm_path(path).split("/")[:-1]
               else next((r.get("sessionId") for r in R if r.get("sessionId")), None))
        return ("skip", "excluded", cwd, excluded(hit), sid)
    by = {r["uuid"]: r for r in R if r.get("uuid")}
    api = {r["id"]: r for r in R if r.get("type") == "api-request" and r.get("id")}
    is_sub = "subagents" in norm_path(path).split("/")[:-1]
    sid0 = next((r.get("sessionId") for r in R if r.get("sessionId")), None)
    sess = os.path.splitext(os.path.basename(path))[0] if is_sub else sid0
    parent = sid0 if is_sub else None
    if sess is None:
        return ("skip", "no session id", cwd, None)
    S = Items()
    rec_items, ctx_tok, nimg = {}, {}, {}

    def items_of(r):
        u = r["uuid"]
        if u in rec_items:
            return rec_items[u]
        ks, nt, ni = [], 0, 0
        m = r.get("message") if isinstance(r.get("message"), dict) else {}
        c = m.get("content")
        role = r.get("type")
        if isinstance(c, str):
            k, n = S.add(role_kind(role), c); ks.append(k); nt += n
        elif isinstance(c, list):
            for b in c:
                if not isinstance(b, dict):
                    continue
                t = b.get("type")
                if t == "text":
                    k, n = S.add(role_kind(role), b.get("text", ""))
                elif t == "tool_use":
                    k, n = S.add("tool_use", str(b.get("name", "")) + "\n" + jtext(b.get("input")))
                elif t == "tool_result":
                    cc = b.get("content")
                    if isinstance(cc, list):
                        ni += sum(1 for x in cc if isinstance(x, dict) and x.get("type") == "image")
                    k, n = S.add("tool_result", blocks_text(cc))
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
        out, seen = [], set()
        while u and u in by and u not in seen:
            seen.add(u)
            r = by[u]
            if r.get("type") in ("user", "assistant"):
                out.append(u)
            u = r.get("parentUuid")
        return out[::-1]

    calls = defaultdict(list)
    for r in R:
        if r.get("type") == "assistant" and isinstance(r.get("message"), dict) and r.get("uuid"):
            mid = r["message"].get("id") or r.get("requestId") or r["uuid"]
            calls[mid].append(r)
    rows, tools = [], []
    branch = next((r.get("gitBranch") for r in R if r.get("gitBranch")), None)
    version = version_name(next((r.get("version") for r in R if r.get("version")), None))
    toolpos = {}
    for mid, blocks in calls.items():
        blocks.sort(key=lambda r: str(r.get("timestamp", "")))
        first = blocks[0]
        if first["message"].get("model") in ("<synthetic>", None):
            continue
        us = [b["message"].get("usage") if isinstance(b["message"].get("usage"), dict) else {} for b in blocks]
        u = max(us, key=lambda x: x.get("output_tokens") or 0)
        p = first.get("parentUuid")
        while p in by and by[p].get("type") not in ("user", "assistant"):
            p = by[p].get("parentUuid")
        pr = by.get(p)
        trig = "cont"
        if pr is not None and pr.get("type") == "user":
            c = (pr.get("message") or {}).get("content")
            if pr.get("isCompactSummary"):
                trig = "compact"
            elif isinstance(c, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in c):
                trig = "tool"
            elif not pr.get("isMeta"):
                trig = "user"
        ctx = chain(p) if pr is not None else []
        keys = [k for x in ctx for k in items_of(by[x])]
        ar = api.get(first.get("requestRef"))
        t_send = ts(ar.get("timestamp")) if ar else (ts(pr.get("timestamp")) if pr else np.nan)
        stop = blocks[-1]["message"].get("stop_reason")
        rows.append(dict(
            person=person, host=host, tool="claude", version=version, model=model_name(first["message"].get("model")),
            session=sess, parent_session=parent, is_sub=is_sub,
            t_send=t_send, t_first=ts(first.get("timestamp")), t_end=ts(blocks[-1].get("timestamp")), trig=trig,
            in_tok=u.get("input_tokens") or 0, cache_read=u.get("cache_read_input_tokens") or 0,
            cache_write=u.get("cache_creation_input_tokens") or 0, out_tok=u.get("output_tokens") or 0,
            reasoning_tok=((u.get("output_tokens_details") or {}).get("thinking_tokens") or 0),
            ctx_c=sum(ctx_tok[x] for x in ctx), n_img=sum(nimg[x] for x in ctx), _keys=keys, _rid=mid,
            stop=(stop if stop in STOP else "other") if stop else None))
        ci = len(rows) - 1
        for b in blocks:
            for c in (b["message"].get("content") or []):
                if isinstance(c, dict) and c.get("type") == "tool_use":
                    cat, name = tool_cat(c.get("name"))
                    cmd, f = tool_args(c.get("input"))
                    cmd = cmd if cat == "bash" else None
                    fk, ext = path_key(f, cwd)
                    toolpos[c.get("id")] = len(tools)
                    tools.append(dict(call=ci, cat=cat, name=name, cmd=cmd, file=fk, ext=ext,
                                      t_call=ts(b.get("timestamp")), t_result=np.nan, res_tok=np.nan, is_error=None))
    for r in R:
        if r.get("type") == "user" and isinstance((r.get("message") or {}).get("content"), list):
            for b in r["message"]["content"]:
                if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in toolpos:
                    t = tools[toolpos[b["tool_use_id"]]]
                    t["t_result"] = ts(r.get("timestamp"))
                    t["is_error"] = bool(b.get("is_error"))
                    t["res_tok"] = S.add("tool_result", blocks_text(b.get("content")))[1]
    return finish(rows, tools, S, dict(session=sess, parent_session=parent, is_sub=is_sub, host=host, tool="claude",
                                       cwd=h(cwd), branch=h(branch), repo=None, forked=False, pages=1), cwd)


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
        cs = [c for c in (p.get("content") or []) if isinstance(c, dict)] if isinstance(p.get("content"), list) else []
        txt = "\n".join(str(c.get("text", "")) for c in cs)
        nimg = sum(1 for c in cs if "image" in str(c.get("type", "")))
        k, n = S.add(role_kind(p.get("role")), txt)
        return k, n, nimg
    if t in ("function_call", "custom_tool_call"):
        k, n = S.add("tool_use", str(p.get("name", "")) + "\n" + jtext(p.get("arguments", p.get("input"))))
        return k, n, 0
    if t in ("function_call_output", "custom_tool_call_output"):
        o = p.get("output")
        if isinstance(o, dict):
            o = o.get("content", o)
        if isinstance(o, list):
            o = "\n".join(str(x.get("text", "")) for x in o if isinstance(x, dict))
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
    model, cwd, cwds = None, None, []
    start_ord = None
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
        if not isinstance(r, dict):
            continue
        t, p = r.get("type"), r.get("payload")
        if not isinstance(p, dict):
            p = {}
        if t == "session_meta" and page_meta:
            page_meta = False
            if not meta:
                meta = p
                bi = p.get("base_instructions")
                bi = bi.get("text") if isinstance(bi, dict) else bi
                if isinstance(bi, str):             # system prompt, sent with every call
                    k, n = S.add("system", bi)
                    ctx.append((k, n, 0))
            cwd = p.get("cwd") or cwd
            cwds.append(p.get("cwd"))
            so = p.get("subagent_history_start_ordinal")
            try:
                start_ord = int(so) if so is not None else None
            except (TypeError, ValueError):
                start_ord = None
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
            cwds.append(p.get("cwd"))
        elif t == "compacted":
            rh = p.get("replacement_history")
            ctx = []
            if isinstance(rh, list):
                for x in rh:
                    if isinstance(x, dict):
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
                    if nm in ("exec", "js") and not p.get("namespace"):
                        inner, cmd = js_tool(arg)
                        cat = tool_cat(inner)[0] if inner else "other"
                        name, f = nm, None
                    else:
                        cat, name = tool_cat(nm, p.get("namespace"))
                        cmd, f = tool_args(arg)
                        cmd = cmd if cat == "bash" else None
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
            info = p.get("info") if isinstance(p.get("info"), dict) else {}
            tot = json.dumps(info.get("total_token_usage"), sort_keys=True)
            if info.get("last_token_usage") and tot != last_total:
                usage = info["last_token_usage"]; last_total = tot
        if isinstance(usage, dict):
            cut = seg_out[0] if seg_out else len(ctx)
            keys = [x[0] for x in ctx[:cut]]
            trig = "user" if "user" in seg_in else "tool" if "tool" in seg_in else "compact" if "compact" in seg_in else "cont"
            send = last_in_ts if not np.isnan(last_in_ts) and (np.isnan(prev_end) or last_in_ts >= prev_end) else prev_end
            rows.append(dict(
                person=person, host=host, tool="codex", version=version_name(meta.get("cli_version")),
                model=model_name(model),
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
    cwd0 = meta.get("cwd") or cwd
    hit = next((x for x in dict.fromkeys(c for c in cwds if isinstance(c, str) and c) if excluded(x)), None)
    if hit is not None:
        return ("skip", "excluded", cwd0, excluded(hit), meta.get("id"))
    if not meta.get("id"):
        return ("skip", "no session id", cwd0, None)
    git = meta.get("git") if isinstance(meta.get("git"), dict) else {}
    return finish(rows, tools, S, dict(session=meta.get("id"), parent_session=meta.get("parent_thread_id") or meta.get("forked_from_id"),
                                       is_sub=meta.get("thread_source") == "subagent", host=host, tool="codex",
                                       cwd=h(meta.get("cwd")), branch=h(git.get("branch")),
                                       repo=h(git.get("repository_url")),
                                       forked=bool(meta.get("forked_from_id")), pages=len(paths)), cwd0)


# ---------------------------------------------------------------- common

def excluded(cwd):
    """The --exclude pattern that matches this working directory, or None. A pattern without '/' matches
    one folder name (wildcards * and ? allowed); a pattern with '/' matches consecutive folders."""
    if not cwd or not CFG["exclude"]:
        return None
    p = norm_path(cwd).lower()
    parts = [x for x in p.split("/") if x]
    for pat in CFG["exclude"]:
        q = norm_path(pat).lower().strip("/")
        if "/" in q:
            if ("/" + q + "/") in ("/" + "/".join(parts) + "/"):
                return pat
        elif any(fnmatch.fnmatchcase(x, q) for x in parts):
            return pat
    return None


def finish(rows, tools, S, sess, cwd):
    """Keep the calls inside --since/--until, sort them, express each context as (base call, kept items,
    added items). The first kept call after a cut has no base: its whole context counts as added."""
    rows_t = [i for i, r in enumerate(rows) if np.isfinite(r["t_end"])]
    if len(rows_t) < len(rows):                  # a call without a time cannot be placed: drop it
        remap0 = {o: i for i, o in enumerate(rows_t)}
        rows = [rows[o] for o in rows_t]
        tools = [dict(t, call=remap0[t["call"]]) for t in tools if t["call"] in remap0]
    if not rows:
        return ("skip", "no model calls", cwd, None)
    order = sorted(range(len(rows)), key=lambda i: (rows[i]["t_end"], i))
    lo, hi = CFG["since"], CFG["until"]
    kept = [o for o in order if (lo is None or rows[o]["t_end"] >= lo) and (hi is None or rows[o]["t_end"] < hi)]
    if not kept:
        return ("skip", "outside the date range", cwd, None)
    cut_before = order.index(kept[0]) > 0
    remap = {o: i for i, o in enumerate(kept)}
    rows = [rows[o] for o in kept]
    tools = [dict(t, call=remap[t["call"]]) for t in tools if t["call"] in remap]
    prev = None
    ref = set()
    for i, r in enumerate(rows):
        keys = r.pop("_keys")
        keep = 0
        if prev is not None:
            for a, b in zip(prev, keys):
                if a != b:
                    break
                keep += 1
        r["seq"] = i
        r["base"] = i - 1 if prev is not None else -1
        r["keep"] = keep
        r["add_items"] = keys[keep:]
        r["cut"] = i == 0 and cut_before
        ref.update(r["add_items"])
        prev = keys
    ntok = {k: v[2] for k, v in S.rows.items()}
    for r in rows:
        r["new_c"] = sum(ntok.get(k, 0) for k in r["add_items"])
    sess = dict(sess)
    sess["t0"] = min(r["t_end"] for r in rows)
    sess["t1"] = max(r["t_end"] for r in rows)
    sess["n_calls"] = len(rows)
    items = [v for k, v in S.rows.items() if k in ref]
    return ("ok", rows, tools, items, sess, dict(cwd=cwd, dropped=len(order) - len(kept)))


def work(job):
    kind, path, host, person = job
    try:
        return (claude_file if kind == "claude" else codex_file)(path, host, person)
    except Exception as e:                       # the message may hold a path or text: keep the class only
        p = path[0] if isinstance(path, list) else path
        return ("error", type(e).__name__, os.path.dirname(p), None)


def default_dirs():
    home = os.path.expanduser("~")
    cl = set(glob.glob(os.path.join(home, ".claude*", "projects")))
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        cl.add(os.path.join(os.environ["CLAUDE_CONFIG_DIR"], "projects"))
    cx = os.environ.get("CODEX_HOME") or os.path.join(home, ".codex")
    co = {os.path.join(cx, d) for d in ("sessions", "archived_sessions")}
    return sorted(d for d in cl if os.path.isdir(d)), sorted(d for d in co if os.path.isdir(d))


def log_files(dirs, kind):
    for top in dirs:
        for root, _, files in os.walk(top, followlinks=True):
            for f in sorted(files):
                if kind == "claude" and f.endswith(".jsonl"):
                    yield os.path.join(root, f)
                elif kind == "codex" and f.startswith("rollout-") and (f.endswith(".jsonl") or f.endswith(".jsonl.zst")):
                    yield os.path.join(root, f)


def discover(sources):
    """sources: list of (host, claude_dirs, codex_dirs). Byte-identical files are read once."""
    jobs, seen = [], set()
    for host, claude_dirs, codex_dirs in sources:
        jobs += _discover(claude_dirs, codex_dirs, host, seen)
    return jobs


def _digest(p):
    d = hashlib.blake2b(digest_size=16)
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            d.update(chunk)
    return d.digest()


def _discover(claude_dirs, codex_dirs, host, seen):
    jobs = []
    for kind, dirs in (("claude", claude_dirs), ("codex", codex_dirs)):
        for p in log_files(dirs, kind):
            dig = _digest(p)                  # a second account dir may link the same files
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

GIT_HOSTS = ("github", "gitlab", "bitbucket", "gitee", "codeberg", "huggingface", "hf.co", "gitea", "gogs",
             "sourcehut", "git.")
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=4"]
PROBE = r"""cd ~ 2>/dev/null || exit 3
D=""
for d in .claude*/projects .codex/sessions .codex/archived_sessions \
         "${CLAUDE_CONFIG_DIR:+$CLAUDE_CONFIG_DIR/projects}" \
         "${CODEX_HOME:+$CODEX_HOME/sessions}" "${CODEX_HOME:+$CODEX_HOME/archived_sessions}"; do
  [ -n "$d" ] && [ -d "$d" ] && case " $D " in *" $d "*) ;; *) D="$D $d";; esac
done
echo "DIRS:$D"
if [ -n "$D" ]; then
  echo "KB:$(du -sk $D 2>/dev/null | awk '{s+=$1} END {print s+0}')"
  find $D -type f \( -name '*.jsonl' -o -name '*.jsonl.zst' \) 2>/dev/null | sed 's|.*/|F:|'
fi
command -v rsync >/dev/null 2>&1 && echo RSYNC:1
exit 0
"""


def ssh_hosts(path=None, seen=None):
    """Host aliases in ~/.ssh/config (and files it Includes), without wildcard patterns and code-hosting sites."""
    path = path or os.path.join(os.path.expanduser("~"), ".ssh", "config")
    seen = seen if seen is not None else set()
    out, names = [], {}
    if not os.path.exists(path) or path in seen:
        return out
    seen.add(path)
    cur = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    for line in lines:
        w = line.strip().replace("=", " ", 1).split(None, 1)
        if len(w) < 2 or w[0].startswith("#"):
            continue
        k, v = w[0].lower(), w[1].strip()
        if k == "include":
            for pat in v.split():
                pat = os.path.expanduser(pat)
                if not os.path.isabs(pat):
                    pat = os.path.join(os.path.expanduser("~"), ".ssh", pat)
                for f in sorted(glob.glob(pat)):
                    out += ssh_hosts(f, seen)
        elif k == "host":
            cur = [x for x in v.split() if not any(c in x for c in "*?!")]
            out += [x for x in cur if x not in out]
        elif k == "hostname":
            for x in cur:
                names[x] = v
    return [x for x in out if not any(g in (x + " " + names.get(x, "")).lower() for g in GIT_HOSTS)]


def ssh_target(host):
    """user@hostname as ssh would use it, for display."""
    try:
        r = subprocess.run(["ssh", "-G", host], capture_output=True, timeout=10)
        kv = dict(l.split(" ", 1) for l in r.stdout.decode("utf-8", "replace").splitlines() if " " in l)
        return f"{kv.get('user', '?')}@{kv.get('hostname', host)}"
    except Exception:
        return host


def ssh_error(stderr):
    s = stderr.lower()
    if "could not resolve" in s or "name or service not known" in s or "nodename nor servname" in s:
        return "unknown host name"
    if "host key verification failed" in s or "authenticity of host" in s:
        return "host key not yet trusted (ssh to it once by hand)"
    if "permission denied" in s:
        return "key login refused (needs a password)"
    if "timed out" in s or "connection refused" in s or "no route" in s or "unreachable" in s:
        return "unreachable"
    return "ssh failed"


def probe(host):
    try:
        r = subprocess.run(["ssh"] + SSH_OPTS + [host, "sh", "-s"], input=PROBE.encode(),
                           capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return host, None, "timeout"
    out = r.stdout.decode("utf-8", "replace")
    if r.returncode == 255:
        return host, None, ssh_error(r.stderr.decode("utf-8", "replace"))
    if "DIRS:" not in out:
        return host, None, "no POSIX shell"
    info = {"files": set()}
    for line in out.splitlines():
        if line.startswith("F:"):
            info["files"].add(line[2:].strip())
        elif ":" in line:
            k, v = line.split(":", 1)
            info[k] = v.strip()
    info["dirs"] = info.get("DIRS", "").split()
    info["mb"] = int(info.get("KB", "0") or 0) / 1024
    return host, info, None


def ask(prompt, default=False, all_ok=False):
    """y/n question; returns True, False or 'all'. A closed stdin counts as the default."""
    try:
        ans = input(prompt).strip().lower()
    except EOFError:
        print("\n  (no terminal to answer from: taken as no; use --yes to answer yes)")
        return False
    if all_ok and ans in ("a", "all"):
        return "all"
    if not ans:
        return default
    return ans in ("y", "yes")


GROUP = {"start_new_session": True} if os.name == "posix" else \
    {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}


def _kill(p):
    try:
        if os.name == "posix":
            os.killpg(p.pid, signal.SIGKILL)
        else:
            p.kill()
    except Exception:
        pass


def _run(cmd, stdin=None):
    """Run cmd; on any interruption kill it together with its children (rsync's ssh, for example)."""
    p = subprocess.Popen(cmd, stdin=stdin, **GROUP)
    try:
        return p.wait()
    except BaseException:
        _kill(p)
        raise


def pull(host, info, dest):
    """Copy only the .jsonl / .jsonl.zst files of the remote log dirs into dest/<n>/."""
    d = os.path.join(dest, str(len(os.listdir(dest))))
    os.makedirs(d)
    use_rsync = info.get("RSYNC") and shutil.which("rsync") and os.name != "nt"
    for rd in info["dirs"]:
        tgt = os.path.join(d, rd.strip("/").replace("/", os.sep))
        os.makedirs(tgt, exist_ok=True)
        print(f"    {rd}", flush=True)
        if use_rsync:
            if _run(["rsync", "-a", "-e", " ".join(["ssh"] + SSH_OPTS), "--include=*/", "--include=*.jsonl",
                     "--include=*.jsonl.zst", "--exclude=*", f"{host}:{rd}/", tgt + "/"]) != 0:
                raise RuntimeError("copy incomplete")
        else:
            cmd = (f"cd ~ && cd {shlex.quote(rd)} && "
                   r"find . -type f \( -name '*.jsonl' -o -name '*.jsonl.zst' \) | tar cf - -T -")
            p1 = subprocess.Popen(["ssh"] + SSH_OPTS + [host, cmd], stdout=subprocess.PIPE, **GROUP)
            try:
                rc2 = _run(["tar", "xf", "-", "-C", tgt], stdin=p1.stdout)
                p1.stdout.close()
                rc1 = p1.wait()
            except BaseException:
                _kill(p1)
                raise
            if rc1 != 0 or rc2 != 0:
                raise RuntimeError("copy incomplete")
    local = lambda rd: os.path.join(d, rd.strip("/").replace("/", os.sep))
    cl = [local(x) for x in info["dirs"] if x.endswith("projects")]          # .claude*/projects, $CLAUDE_CONFIG_DIR/projects
    cx = [local(x) for x in info["dirs"] if not x.endswith("projects")]      # sessions, archived_sessions
    return cl, cx


def servers(a, raw, local_dirs):
    """Probe the servers, ask per server, pull their logs. Returns [(host, claude_dirs, codex_dirs)]."""
    if not shutil.which("ssh"):
        print("No ssh command found; only this machine is processed.")
        return []
    hosts = a.servers or ssh_hosts()
    if not hosts:
        return []
    src = "given on the command line" if a.servers else "in ~/.ssh/config"
    print(f"\n{len(hosts)} ssh hosts {src}: {' '.join(hosts)}")
    if not a.yes and not a.servers:
        print("The tool can log into each of them with your ssh key (no password prompts, read-only) to look\n"
              "for Claude Code and Codex logs. Nothing is copied before you answer per server.")
        if not ask("Look on these hosts? [Y/n] ", default=True):
            print("Servers skipped.")
            return []
    print("Probing ...", flush=True)
    with ThreadPoolExecutor(16) as ex:
        res = list(ex.map(probe, hosts))
        targets = dict(zip(hosts, ex.map(ssh_target, hosts)))
    seen = {os.path.basename(p) for kind, dirs in (("claude", local_dirs[0]), ("codex", local_dirs[1]))
            for p in log_files(dirs, kind)}
    take, rows = [], []
    for host, info, err in res:
        tgt = targets.get(host, host)
        if err:
            rows.append((host, tgt, "", err)); continue
        if not info["dirs"] or not info["files"]:
            rows.append((host, tgt, "", "no Claude Code / Codex logs")); continue
        new = info["files"] - seen
        if len(new) <= 0.02 * len(info["files"]):
            rows.append((host, tgt, f"{info['mb']:.0f} MB", "same files as a machine already included, skipped")); continue
        seen |= info["files"]
        take.append((host, tgt, info))
        rows.append((host, tgt, f"{info['mb']:.0f} MB", "has logs: " + " ".join(info["dirs"])))
    w0 = max(len(r[0]) for r in rows); w1 = max(len(r[1]) for r in rows)
    for r in rows:
        print(f"  {r[0]:<{w0}}  {r[1]:<{w1}}  {r[2]:>8}  {r[3]}")
    if not take:
        return []
    free = shutil.disk_usage(raw).free / 2**20
    total = sum(i["mb"] for _, _, i in take)
    print(f"\nPulling copies needs up to {total:.0f} MB in {raw} ({free:.0f} MB free); the copies are deleted when the\n"
          "run ends, also when it fails or you press Ctrl-C. An account that several people log into holds\n"
          "their sessions too: answer n for such accounts unless they agreed.")
    chosen = []
    for host, tgt, info in take:
        if a.yes:
            chosen.append((host, info)); continue
        r = ask(f"  pull {host} ({tgt}, {info['mb']:.0f} MB)? [y/N/a=all remaining] ", all_ok=True)
        if r == "all":
            chosen += [(hh, ii) for hh, _, ii in take[take.index((host, tgt, info)):]]
            break
        if r:
            chosen.append((host, info))
    if sum(i["mb"] for _, i in chosen) > free * 0.9:
        print("Not enough free disk space for the selected servers; servers skipped. Use --out on a larger disk.")
        return []
    out = []
    for host, info in chosen:
        print(f"  pulling {host} ...", flush=True)
        try:
            cl, cx = pull(host, info, raw)
            out.append((host, cl, cx))
        except Exception as e:
            print(f"  {host}: pull failed ({type(e).__name__}), skipped")
    return out


# ---------------------------------------------------------------- main

def load_key(path):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, secrets.token_hex(32).encode()); os.close(fd)
        print(f"Created your personal key {path}. Keep it to yourself and do not send it.\n"
              f"If you also run this on a machine that is not in your ~/.ssh/config, copy this file there first.")
    with open(path, "rb") as fh:
        s = fh.read().decode("utf-8-sig", "replace").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", s):
        sys.exit(f"{path} is not a valid key (it must hold 64 hex characters). Delete it to create a new one,\n"
                 f"or copy the key file again from the machine where it was created.")
    if os.name == "posix" and os.stat(path).st_mode & 0o077:
        print(f"Warning: {path} can be read by other users. Run: chmod 600 {path}")
    return bytes.fromhex(s)


def day(s, flag):
    try:
        return datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        sys.exit(f"{flag} wants a date like 2026-11-01")


def build_tables(calls, tools, sess):
    hs = lambda x: h(x) if isinstance(x, str) and x else None
    C = pd.DataFrame(calls)
    C["_dup"] = C.duplicated("_rid", keep="first")       # a call logged in two files (resumed or forked sessions)
    C["_rid"] = C._rid.map(hs).astype("Int64")
    for col in ("session", "parent_session"):
        C[col] = C[col].map(hs).astype("Int64")
    C["host"] = C.host.map(hs).astype("Int64")
    C["is_sub"] = C.is_sub.astype(bool)
    C["cut"] = C.cut.astype(bool)
    tcols = ["call", "cat", "name", "cmd", "file", "ext", "t_call", "t_result", "res_tok", "is_error"]
    T = pd.DataFrame(tools, columns=tcols)
    T["call"] = T.call.astype("int64")
    T["file"] = T.file.astype("Int64")
    T["is_error"] = T.is_error.astype("boolean")
    for c in ("t_call", "t_result", "res_tok"):
        T[c] = T[c].astype("float64")
    S = pd.DataFrame(sess)
    for col in ("session", "parent_session", "host"):
        S[col] = S[col].map(hs).astype("Int64")
    for col in ("cwd", "branch", "repo"):
        S[col] = S[col].astype("Int64")
    S["is_sub"] = S.is_sub.astype(bool)
    S["forked"] = S.forked.astype(bool)
    return C, T, S


def write_review(path, a, review, errs, hosts):
    """Readable list of what went in, for the data owner only. Not packed, not sent."""
    by = defaultdict(lambda: dict(sessions=0, calls=0, dropped=0, t0=np.inf, t1=-np.inf, status=defaultdict(int)))
    for host, status, cwd, n_calls, t0, t1, dropped in review:
        k = (host, cwd or "(unknown working dir)")
        e = by[k]
        e["status"][status] += 1
        if status == "included":
            e["sessions"] += 1; e["calls"] += n_calls; e["dropped"] += dropped
            e["t0"] = min(e["t0"], t0); e["t1"] = max(e["t1"], t1)
    fmt = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d") if np.isfinite(t) else ""
    lines = [f"tracesan {VERSION} review, written {datetime.now():%Y-%m-%d %H:%M}. This file stays on your machine;",
             "it is not inside the .tar.gz. One line per (machine, working directory).", "",
             f"--exclude {a.exclude or '(none)'}   --since {a.since or '(none)'}   --until {a.until or '(none)'}",
             f"machines: {', '.join(hosts)}", ""]
    rows = sorted(by.items(), key=lambda kv: (-kv[1]["calls"], kv[0]))
    lines.append(f"{'calls':>7} {'sessions':>8}  {'first day':<10} {'last day':<10}  status / machine:working dir")
    for (host, cwd), e in rows:
        st = ", ".join(f"{k} {v}" for k, v in sorted(e["status"].items()))
        lines.append(f"{e['calls']:>7} {e['sessions']:>8}  {fmt(e['t0']):<10} {fmt(e['t1']):<10}  [{st}] {host}:{cwd}")
    inc = sum(1 for _, e in rows if e["sessions"])
    lines += ["", f"{inc} working dirs included, {len(rows) - inc} with nothing included.",
              "Calls outside --since/--until: " + str(sum(e["dropped"] for _, e in rows)),
              "Files that failed to parse (left out): " + (str(dict(errs)) if errs else "none")]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return lines


def main():
    global KEY
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="De-identify Claude Code / Codex session logs. See README.md.")
    ap.add_argument("--person", required=True, help="your name or handle; use the same one on every machine")
    ap.add_argument("--key", default=os.path.join(os.path.expanduser("~"), ".tracesan", "key"),
                    help="your personal key file (default: ~/.tracesan/key, created on first run; never send it)")
    ap.add_argument("--claude", nargs="*", help="Claude Code projects/ dirs (default: auto); bare --claude skips Claude Code")
    ap.add_argument("--codex", nargs="*", help="Codex sessions/ dirs (default: auto); bare --codex skips Codex")
    ap.add_argument("--exclude", nargs="+", default=[],
                    help="drop sessions whose working dir has a folder with this name (case-insensitive, * and ? "
                         "allowed); a pattern with / matches consecutive folders, e.g. work/secret")
    ap.add_argument("--since", help="keep only calls on or after this day (YYYY-MM-DD, local time)")
    ap.add_argument("--until", help="keep only calls up to and including this day (YYYY-MM-DD, local time)")
    ap.add_argument("--hash-models", action="store_true", help="hash every model name, also public ones")
    ap.add_argument("--host", default=socket.gethostname(), help="label of this machine (hashed); default: hostname")
    ap.add_argument("--no-servers", action="store_true", help="only this machine; do not look at ssh hosts")
    ap.add_argument("--servers", nargs="+", help="look only on these ssh hosts")
    ap.add_argument("--yes", action="store_true", help="answer yes to every question (all servers found)")
    ap.add_argument("--keep-raw", action="store_true", help="keep the pulled server logs (in tracesan_out/.tracesan-raw-*) for inspection; delete them yourself")
    ap.add_argument("--out", default="tracesan_out", help="output folder (default: tracesan_out)")
    ap.add_argument("--workers", type=int, default=max(1, min(8, (os.cpu_count() or 2) - 1)),
                    help="parallel processes (default: CPUs-1, at most 8; each may use ~1 GB on very long sessions)")
    a = ap.parse_args()
    if not a.person.strip():
        sys.exit("--person must not be empty")
    if any(not x.strip().strip("/\\") for x in a.exclude):
        sys.exit("--exclude patterns must not be empty")
    KEY = load_key(a.key)
    CFG.update(exclude=a.exclude, hash_models=a.hash_models)
    if a.since:
        CFG["since"] = day(a.since, "--since").timestamp()
    if a.until:
        CFG["until"] = (day(a.until, "--until") + timedelta(days=1)).timestamp()
    person = h(a.person.strip().lower())
    os.makedirs(a.out, exist_ok=True)
    for old in glob.glob(os.path.join(a.out, RAW_PREFIX + "*")):    # left by a run that was killed hard
        if os.path.exists(os.path.join(old, RAW_MARK)):
            remove_tree(old)
    raw = None

    def on_signal(sig, frame):
        raise SystemExit(f"stopped by signal {sig}")
    for s in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, s):
            try:
                signal.signal(getattr(signal, s), on_signal)
            except (ValueError, OSError):
                pass
    try:
        dc, dx = default_dirs()
        cdirs = a.claude if a.claude is not None else dc
        xdirs = a.codex if a.codex is not None else dx
        print(f"This machine: {len(cdirs)} Claude Code dirs, {len(xdirs)} Codex dirs")
        sources = [(a.host, cdirs, xdirs)]
        if not a.no_servers:
            raw = tempfile.mkdtemp(prefix=RAW_PREFIX, dir=a.out)
            with open(os.path.join(raw, RAW_MARK), "w") as fh:
                fh.write("temporary copies of server logs made by tracesan; safe to delete\n")
            sources += servers(a, raw, (cdirs, xdirs))
        tag = f"{str(person)[-8:].lstrip('-')}_{str(h(a.host))[-8:].lstrip('-')}" + ("_all" if len(sources) > 1 else "")
        out = os.path.join(a.out, tag)
        # earlier outputs of this person (with or without servers), so only one archive is left to send
        for old in glob.glob(os.path.join(a.out, str(person)[-8:].lstrip("-") + "_*")):
            if os.path.isdir(old):
                shutil.rmtree(old, ignore_errors=True)
            elif old.endswith(".tar.gz") or old.endswith("_review.txt"):
                os.remove(old)
        jobs = discover(sources)
        print("files", {k: sum(1 for j in jobs if j[0] == k) for k in ("claude", "codex")}, flush=True)
        calls, tools, items, sess, errs, review = [], [], {}, [], defaultdict(int), []
        done, gone = [], {}                            # ok results; excluded session id -> reason
        ex = ProcessPoolExecutor(a.workers, initializer=_init, initargs=(KEY, dict(CFG)))
        try:
            for n, res in enumerate(ex.map(work, [(k, p, hst, person) for k, p, hst in jobs], chunksize=1)):
                hst = jobs[n][2]
                if n % 200 == 0:
                    print(f"  {n}/{len(jobs)} files, {len(calls)} calls", flush=True)
                if res[0] == "error":
                    errs[res[1]] += 1
                    review.append((hst, f"failed to parse ({res[1]})", "(log folder) " + str(res[2]), 0, np.nan, np.nan, 0))
                    continue
                if res[0] == "skip":
                    reason = f"excluded by '{res[3]}'" if res[1] == "excluded" else res[1]
                    if res[1] == "excluded" and res[4]:
                        gone[res[4]] = reason
                    review.append((hst, reason, res[2], 0, np.nan, np.nan, 0)); continue
                done.append((hst, res))
        except BaseException:                           # Ctrl-C or a signal: stop the workers now
            procs = list((getattr(ex, "_processes", None) or {}).values())
            ex.shutdown(wait=False, cancel_futures=True)
            for pr in procs:
                pr.terminate()
            raise
        ex.shutdown()
        # subagents (and their subagents) of an excluded session go too
        par = {res[4]["session"]: res[4]["parent_session"] for _, res in done}
        def root_gone(sid, depth=0):
            p = par.get(sid)
            return p in gone or (p is not None and depth < 20 and root_gone(p, depth + 1))
        for hst, res in done:
            _, rows, tl, it, s, local = res
            if s["parent_session"] is not None and root_gone(s["session"]):
                review.append((hst, "excluded with its parent session", local["cwd"], 0, np.nan, np.nan, 0)); continue
            off = len(calls)
            for r in rows:
                if r["base"] >= 0:
                    r["base"] += off
            for t in tl:
                t["call"] += off
            calls += rows; tools += tl; s["person"] = person; sess.append(s)
            for x in it:
                items.setdefault(x[0], x)
            review.append((hst, "included", local["cwd"], len(rows), s["t0"], s["t1"], local["dropped"]))
        done = None
        hosts = [x[0] for x in sources]
        rlines = write_review(out + "_review.txt", a, review, errs, hosts)
        if not calls:
            print("\n".join(rlines[:40]))
            sys.exit("no model calls left; see the list above and check --claude / --codex / --exclude / --since")
        os.makedirs(out)
        C, T, S = build_tables(calls, tools, sess)
        C.to_parquet(os.path.join(out, "calls.parquet"), index=False)
        T.to_parquet(os.path.join(out, "tools.parquet"), index=False)
        S.to_parquet(os.path.join(out, "sessions.parquet"), index=False)
        I = pd.DataFrame(list(items.values()), columns=["key", "kind", "n_tok", "blocks"])
        I.to_parquet(os.path.join(out, "items.parquet"), index=False)
        d0 = datetime.fromtimestamp(C.t_end.min()).date(); d1 = datetime.fromtimestamp(C.t_end.max()).date()
        manifest = dict(tracesan=VERSION, calls=len(C), duplicate_calls=int(C._dup.sum()), sessions=len(S),
                        tools=len(T), items=len(I), by_tool=C.tool.value_counts().to_dict(), first_day=str(d0),
                        last_day=str(d1), errors=dict(errs), excluded_patterns=len(a.exclude),
                        excluded_sessions=sum(1 for r in review if r[1].startswith("excluded")),
                        since=a.since, until=a.until, calls_outside_dates=sum(r[6] for r in review),
                        hashed_models=a.hash_models, machines=int(C.host.nunique()))
        with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=1)
        scan = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan.py"), out],
                              capture_output=True, env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        with open(os.path.join(out, "summary.txt"), "w", encoding="utf-8") as fh:
            fh.write(scan.stdout.decode("utf-8", "replace"))
        if scan.returncode != 0:
            print(scan.stderr.decode("utf-8", "replace"))
            sys.exit("The leak scan found values outside its allowlists (listed above, on your screen only); nothing\n"
                     "was packed. Do not send the folder. Tell the organiser the column names shown above, or drop\n"
                     "the project with --exclude, or use --hash-models if the column is 'model'.")
        tgz = out + ".tar.gz"
        with tarfile.open(tgz, "w:gz") as tf:
            tf.add(out, arcname=tag, filter=_anon)
        print("\n" + "\n".join(rlines[:min(len(rlines), 30)]) + ("\n  ..." if len(rlines) > 30 else ""))
        print(f"\nDone: {len(C)} calls, {len(S)} sessions, {d0} to {d1}.")
        print(f"1. Check {out}_review.txt: every working dir that went in (this file is not sent).")
        print(f"2. Look over {os.path.join(out, 'summary.txt')}: every column and every clear-text value sent.")
        print(f"3. Send {tgz} ({os.path.getsize(tgz) / 1e6:.1f} MB) to the organiser.")
    finally:
        if raw and os.path.isdir(raw):
            if a.keep_raw:
                try:
                    os.remove(os.path.join(raw, RAW_MARK))   # not removed by later runs
                except OSError:
                    pass
                print(f"Pulled server logs kept in {raw} (--keep-raw); delete them when done.")
            else:
                try:
                    os.remove(os.path.join(raw, RAW_MARK))      # keep the marker until the copies are gone
                except OSError:
                    pass
                with open(os.path.join(raw, RAW_MARK), "w") as fh:
                    fh.write("delete me\n")
                if not remove_tree(raw):
                    print(f"WARNING: could not delete the pulled server logs in {raw}. Delete that folder by hand.")


RAW_PREFIX = ".tracesan-raw-"
RAW_MARK = "TRACESAN_TEMPORARY"


def remove_tree(d):
    """Delete d, retrying for files that Windows still holds open; True when it is gone."""
    import time
    for i in range(6):
        shutil.rmtree(d, ignore_errors=True)
        if not os.path.exists(d):
            return True
        time.sleep(0.5 * (i + 1))
    return False


def _anon(ti):
    """Tar header without the owner's login name or ids."""
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    return ti


def _init(key, cfg):
    global KEY
    KEY = key
    CFG.update(cfg)
    try:
        for sname in ("SIGINT", "SIGHUP", "SIGTERM", "SIGBREAK"):    # the parent handles these and stops us
            if hasattr(signal, sname):
                signal.signal(getattr(signal, sname), signal.SIG_IGN)
    except (ValueError, OSError):
        pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted. Pulled server logs, if any, were deleted; nothing was packed.")
