# TraceSanitization

把 Claude Code、Codex 和 Antigravity 的 session 日志转换成脱敏后的统计表。输出里只有数字、带密钥的哈希和几类经过白名单检查的名字，不含提示词、代码、文件内容、路径、命令参数和项目名。

这些数据用于研究小型开发团队使用 coding agent 时的推理负载，例如请求的时间分布、上下文长度、同一时刻有多少请求在生成，以及每个人的 session 之间有多少相同的内容。参与完全自愿，可以只交一段时间的数据。

*English version below.*

## 安装

需要 Python 3.9 以上，支持 Linux、macOS 和 Windows。

```bash
git clone https://github.com/Crys-Chen/TraceSanitization.git
cd TraceSanitization
```

再用下面任意一种方式装依赖。系统自带的 Python（Ubuntu 23.04 以后、Debian 12、Homebrew）不允许直接 `pip install`，所以不要用系统 Python 的 pip。

| 环境 | 命令 |
|---|---|
| conda | `conda install -c conda-forge pandas pyarrow tiktoken zstandard` |
| uv | 不用安装，运行时写 `uv run --with-requirements requirements.txt python tracesan.py ...` |
| 其他 | `python3 -m venv .env && .env/bin/pip install -r requirements.txt`，之后用 `.env/bin/python` 运行。Windows 上是 `.env\Scripts\python`。Ubuntu 和 Debian 要先装 `python3-venv` |

macOS 和大多数 Linux 上命令叫 `python3`，Windows 上叫 `python` 或 `py`。

## 使用方法

```bash
python3 tracesan.py --person <你的名字>
```

`--person` 填你的名字或常用 ID，它只在本地参与哈希。每台机器上都要用同一个名字。

**key。** 第一次运行时，程序在 `~/.tracesan/key` 生成你自己的 key，所有哈希都用它计算。这个 key 只留在你的机器上，不要发给任何人，包括组织者。key 文件必须是 64 个十六进制字符，空文件或内容不对时程序会拒绝运行。丢了 key 也没关系，重新生成一个即可，只是新旧两批数据的哈希对不上，组织者会按发件人把它们归到一起。几个人共用一个系统用户时也共用这个 key，这种情况请各自用 `--key` 指定不同的文件。

**服务器。** 程序会读取 `~/.ssh/config` 里的主机列表，用你的 ssh key 逐台登录查找日志，把找到的日志复制到本机，和本机的日志一起处理。整个过程不需要你回答任何问题，不会弹出密码提示，也不改动服务器上的任何东西。屏幕上会列出每台主机的登录用户名、日志大小和处理方式。几点说明如下。
- **多人共用的服务器用户要避开。** 如果一个服务器用户名有好几个人在用，里面的日志也包括他们的 session。这种情况请用 `--servers` 只列出你自己的主机，或用 `--no-servers` 跳过服务器。
- **共用 home 的服务器只拉一次。** 例如同一集群的几台节点通过 NFS 挂载同一个 home。程序比对日志文件名，和本机或已选中的主机基本相同就跳过。即使漏判，后面还有两道去重，内容相同的文件只解析一次，同一次模型调用出现在多个文件里时只保留一份。
- **复制件一定会删除。** 拉下来的日志放在 `tracesan_out/.tracesan-raw-*`，程序结束时删除，出错、按 Ctrl-C 或被 kill 时也一样。万一机器断电，下次运行时会先清掉。
- **代码托管主机不会去连。** 例如 GitHub、GitLab、Hugging Face。
- **不在 `~/.ssh/config` 里的机器要单独运行。** 先把 `~/.tracesan/key` 复制过去，再用同一个名字运行一次。

**检查和发送。** 运行结束后，`tracesan_out/` 下有三样东西。

| 文件 | 内容 | 是否发送 |
|---|---|---|
| `<编号>_review.txt` | 每个工作目录的明文路径，以及它是否纳入、纳入了多少调用、起止日期 | 不发送，只给你自己核对 |
| `<编号>/` | 四张 parquet 表、`manifest.json`、`summary.txt` | 打包在下面的文件里 |
| `<编号>.tar.gz` | 上面那个文件夹的压缩包 | 发给组织者 |

`<编号>` 由你的名字和机器名的哈希组成，处理了服务器时结尾加 `_all`。先看 `_review.txt`，确认纳入的工作目录和日期范围符合预期。再看 `summary.txt`，里面列出每一列的含义，以及每个明文列的全部取值。没有问题就把 `.tar.gz` 私信发给组织者。

程序会自动查找以下目录。
- **Claude Code。** `~/.claude*/projects`，包括 `~/.claude-account2` 这类多套配置目录，以及 `$CLAUDE_CONFIG_DIR/projects`。
- **Codex。** `~/.codex/sessions` 和 `~/.codex/archived_sessions`，设了 `$CODEX_HOME` 时用它。
- **Antigravity。** `~/.gemini/antigravity*`（同时覆盖 CLI 的 `~/.gemini/antigravity-cli` 与 IDE / 桌面端的 `~/.gemini/antigravity`），设了 `$ANTIGRAVITY_DATA_DIR` 时也会检查它；以 `brain/<id>/.system_generated/logs/transcript_full.jsonl` 为主，存在同级 `conversations/<id>.db` 时自动补充精确时间戳、`reasoning_tok`、工作目录和 subagent 关系（缺失时优雅降级）。

### 参数

| 参数 | 作用 |
|---|---|
| `--since 2026-11-01` | 只保留这一天及以后的调用，按本地时间 |
| `--until 2026-11-30` | 只保留这一天及以前的调用 |
| `--hash-models` | 所有模型名都做哈希，包括公开模型 |
| `--claude 目录`、`--codex 目录`、`--antigravity 目录` | 手动指定日志目录。只写 `--claude`（或 `--codex`、`--antigravity`）不跟目录，表示跳过对应工具 |
| `--host 名称` | 本机的机器名，默认取 hostname，只参与哈希 |
| `--no-servers` | 只处理本机，不看 ssh 主机 |
| `--servers 主机1 主机2` | 只看这几台主机 |
| `--keep-raw` | 保留拉下来的原始日志，供你自己查看，用完要手动删除 |
| `--key 文件` | key 文件位置，默认 `~/.tracesan/key` |
| `--out 目录` | 输出目录，默认 `tracesan_out` |
| `--workers N` | 并行进程数，默认为 CPU 数减一，最多 8。特别长的 session 每个进程可能用到 1 GB 内存 |

`--since` 截断时，第一条保留下来的调用不再引用更早的调用，它的整个上下文按新增计算，并在 `cut` 列标出。这条调用的上下文里如果还有更早的消息，这些消息的 token 数和哈希也会随它发出，但不会带上它们的时刻。

第一次运行时 tiktoken 会联网下载 o200k 分词表，约 4 MB，缓存在系统临时目录。机器不能上网时，先在能上网的机器上运行一次，再把缓存目录复制过去，并用环境变量 `TIKTOKEN_CACHE_DIR` 指向它。Codex 的 `.jsonl.zst` 文件在 Python 3.14 以下需要 `zstandard` 包或 `zstd` 命令，上面的安装命令已包含这个包。

## 发送的内容

四张 parquet 表，外加 `manifest.json` 和 `summary.txt`。

| 表 | 每行 | 字段 |
|---|---|---|
| calls | 一次模型调用 | 成员、机器、工具、工具版本、模型名、session 关系，请求发出、开始输出、结束的时刻，触发类型（用户消息、工具结果、compact），服务商报告的输入、缓存命中、缓存写入、输出和推理 token 数，上下文的组成方式 |
| items | 一个不同的消息块 | 类型（用户消息、工具调用、工具结果、模型回复等）、token 数、每 16 个 token 一组的哈希 |
| tools | 一次工具调用 | 类别（read、edit、bash、web 等）、工具名、程序名、文件路径哈希、扩展名、调用与返回时刻、结果 token 数、是否出错 |
| sessions | 一个 session | 成员、父 session、是否 subagent、工作目录哈希、分支哈希、仓库地址哈希、起止时刻、调用数 |

以明文保留的内容如下，每一类都有白名单。
- **数值和时刻。** 时刻精确到毫秒，token 数精确到个。
- **公开模型名。** 名字以 claude、gpt、gemini、qwen、deepseek 等公开系列开头，后面只有版本号、参数量、日期和固定词表里的词（mini、pro、coder、instruct、thinking 等）时保留明文，并去掉 `Qwen/` 这类前缀和 `@日期` 后缀。其他模型名，例如 fine-tune、内部模型或带自定义词的名字，一律做哈希。
- **工具版本号。** 只保留 `2.1.300` 和 `0.171.0-alpha.13` 这种格式，其他做哈希。
- **Claude Code、Codex 和 Antigravity 的内置工具名。** 其他工具名，包括自定义工具和 MCP 工具，都做哈希。
- **约 230 个常见程序名。** 例如 `git`、`python3`、`pytest`，`sudo`、`timeout` 这类前缀会先去掉。名单以外的程序写成 `other`，参数一律丢弃。
- **约 150 个常见文件扩展名。** 其他扩展名写成 `other`。

其余标识符和内容都经过带密钥的 BLAKE2b 哈希，只取 8 字节，包括名字、机器名、session id、路径、仓库地址，以及每 16 个 token 的内容。压缩包里文件的属主信息也已清空，不含你的系统用户名。

打包前程序会自动扫描输出。每一列只能是数值、哈希列表或上面几类明文，每个明文值都必须在白名单里。有一个值不符合就停止，不打包，并把这些值显示在屏幕上，不写进任何文件。遇到这种情况，不要发送文件夹，把屏幕上提示的列名告诉组织者即可。如果是模型名，可以加 `--hash-models` 重跑。

## 隐私上的限制

- **key 只有你自己有。** 没有你的 key，任何人都无法用猜测去核对哈希，包括组织者。例如他无法确认某个仓库地址、某个文件路径或某段已知文字是否出现在你的日志里，更无法还原内容。
- **代价是不同成员的哈希互相比不了。** 同一段内容在两个人那里会得到不同的哈希，所以这份数据只能分析每个人自己的内容复用，不能分析成员之间的共享。
- **组织者知道每份文件是谁发的。** 文件里的成员名是哈希，但从发件人就能看出来源。
- **时刻是真实的。** 能看出你什么时候在工作。研究同一时刻的负载需要真实时刻，所以没有做平移。介意的话，可以用 `--since` 和 `--until` 只交一段时间。
- **公开模型名以明文保留。** 内部模型只有在名字完全由公开系列名、版本号和固定词表组成时才会以明文出现。`summary.txt` 里能看到全部模型名，介意就加 `--hash-models`。

## 给组织者

收到的文件合并成一套表。每个文件前面可以加上成员标签，同一个人从不同机器发来的文件就会归到一起。

```bash
python3 merge.py alice=a1.tar.gz alice=a2.tar.gz bob=b.tar.gz --to merged/
python3 scan.py merged/
```

`merge.py` 在 calls 和 sessions 表里加上 `person` 和 `source` 两列。解压用了 `tarfile` 的安全模式，在较早的 3.9 和 3.10 版本上会改用逐个检查成员路径的方式。

---

# English

TraceSanitization turns Claude Code, Codex and Antigravity session logs into de-identified tables. The output holds only numbers, keyed hashes and a few kinds of allowlisted names. It contains no prompt, code, file content, path, command argument or project name.

The data is for research on the inference load of small developer teams using coding agents: when requests arrive, how long contexts are, how many requests generate at the same time, and how much content each person's sessions share. Taking part is voluntary, and you can share only a time window.

## Install

Python 3.9 or newer, on Linux, macOS or Windows.

```bash
git clone https://github.com/Crys-Chen/TraceSanitization.git
cd TraceSanitization
```

Then install the dependencies in one of the following ways. System Pythons (Ubuntu 23.04+, Debian 12, Homebrew) refuse a plain `pip install`, so do not use the system pip.

| Setup | Command |
|---|---|
| conda | `conda install -c conda-forge pandas pyarrow tiktoken zstandard` |
| uv | nothing to install; run with `uv run --with-requirements requirements.txt python tracesan.py ...` |
| anything else | `python3 -m venv .env && .env/bin/pip install -r requirements.txt`, then run with `.env/bin/python` (on Windows: `.env\Scripts\python`). Ubuntu and Debian need the `python3-venv` package first |

On macOS and most Linux systems the command is `python3`; on Windows it is `python` or `py`.

## Use

```bash
python3 tracesan.py --person <your-name>
```

`--person` is your name or handle. It is only hashed, locally. Use the same name on every machine.

**Key.** On the first run the tool creates your personal key at `~/.tracesan/key`, and every hash is keyed with it. Keep it on your machines. Do not send it to anyone, including the organiser. The key file must hold 64 hex characters, and the tool refuses an empty or malformed one. If you lose it, a new one is created. Your old and new submissions then have unrelated hashes, and the organiser groups them by sender. People who share one system account also share this key; each should then pass their own file with `--key`.

**Servers.** The tool reads the hosts in `~/.ssh/config`, logs into each with your ssh key to look for logs, copies the logs it finds to this machine and processes them together with the local ones. It asks no questions, never prompts for a password and changes nothing on the server. The screen shows each host with the login account, log size and what was done. Notes:
- **Avoid shared accounts.** If several people use one server account, its logs include their sessions. In that case list only your own hosts with `--servers`, or skip servers with `--no-servers`.
- **Servers that share a home are pulled once.** For example, cluster nodes that mount the same home over NFS. The tool compares log file names and skips a host whose files match this machine or a host already chosen. If that misses, two more checks follow: identical files are parsed once, and a model call found in several files is kept once.
- **Copies are always deleted.** Pulled logs go to `tracesan_out/.tracesan-raw-*`, which is deleted when the run ends, also on an error, Ctrl-C or kill. If the machine loses power, the next run deletes them first.
- **Code hosting sites are never contacted.** For example GitHub, GitLab and Hugging Face.
- **Run separately on machines that are not in `~/.ssh/config`.** Copy `~/.tracesan/key` there first and use the same name.

**Check and send.** When the run ends, `tracesan_out/` holds three things:

| File | Contents | Sent? |
|---|---|---|
| `<id>_review.txt` | every working directory in plain text, whether it went in, how many calls, first and last day | no, it is for you to check |
| `<id>/` | four parquet tables, `manifest.json`, `summary.txt` | inside the archive below |
| `<id>.tar.gz` | that folder, packed | send this to the organiser |

`<id>` is made from hashes of your name and machine, with `_all` added when servers were included. Read `_review.txt` first and check that the working directories and dates are what you expect. Then read `summary.txt`, which explains every column and lists every value of every clear-text column. If all is fine, send the `.tar.gz` to the organiser in a private message.

The tool looks in these places:
- **Claude Code:** `~/.claude*/projects`, which includes extra config dirs such as `~/.claude-account2`, and `$CLAUDE_CONFIG_DIR/projects`.
- **Codex:** `~/.codex/sessions` and `~/.codex/archived_sessions`, or under `$CODEX_HOME` when it is set.
- **Antigravity:** `~/.gemini/antigravity*` (covering both CLI `~/.gemini/antigravity-cli` and IDE/app `~/.gemini/antigravity`), plus `$ANTIGRAVITY_DATA_DIR` if set. It reads `brain/<id>/.system_generated/logs/transcript_full.jsonl` (falling back to `transcript.jsonl`) and enriches calls with companion `conversations/<id>.db` metadata (exact timestamps, `reasoning_tok`, working dir, subagent links) when present.

### Options

| Option | Effect |
|---|---|
| `--since 2026-11-01` | keep only calls on or after this day (local time) |
| `--until 2026-11-30` | keep only calls on or before this day |
| `--hash-models` | hash every model name, public ones too |
| `--claude DIR`, `--codex DIR`, `--antigravity DIR` | set the log dirs by hand; a bare flag skips that tool |
| `--host NAME` | label of this machine, default hostname, only hashed |
| `--no-servers` | only this machine; do not look at ssh hosts |
| `--servers HOST ...` | look only on these hosts |
| `--keep-raw` | keep the pulled raw logs for you to inspect; delete them yourself |
| `--key FILE` | key file, default `~/.tracesan/key` |
| `--out DIR` | output folder, default `tracesan_out` |
| `--workers N` | parallel processes, default CPUs minus one, at most 8. A very long session can take about 1 GB per process |

When `--since` cuts a session, the first call kept no longer points to earlier calls. Its whole context counts as new, and the `cut` column marks it. Earlier messages still in that context are sent as token counts and hashes, without their times.

On the first run tiktoken downloads the o200k tokenizer (about 4 MB) into the system temp folder. On a machine without internet, run once on a machine that has it, copy the cache folder over and point `TIKTOKEN_CACHE_DIR` at it. Codex `.jsonl.zst` files need the `zstandard` package or the `zstd` command on Python below 3.14; the install commands above include the package.

## What is sent

Four parquet tables, plus `manifest.json` and `summary.txt`.

| Table | One row per | Fields |
|---|---|---|
| calls | model call | person, machine, tool, tool version, model, session links; time sent, first output and end; what triggered it (user message, tool result, compact); input, cache-read, cache-write, output and reasoning tokens as reported by the provider; how the context is built from earlier calls |
| items | distinct message block | kind (user message, tool call, tool result, model reply, ...), token count, keyed hash of every 16 tokens |
| tools | tool call | category (read, edit, bash, web, ...), tool name, program name, path hash, extension, call and result time, result tokens, error flag |
| sessions | session | person, parent session, subagent flag, hashes of working dir, branch and remote URL, first and last call time, call count |

Kept in clear text, each checked against an allowlist:
- **Numbers and times.** Times to the millisecond, tokens exact.
- **Public model names.** A name that starts with a public family (claude, gpt, gemini, qwen, deepseek, ...) followed only by version numbers, sizes, dates and words from a fixed list (mini, pro, coder, instruct, thinking, ...) stays readable, without prefixes like `Qwen/` and suffixes like `@date`. Any other model name, such as a fine-tune, an internal model or a name with a custom word, is hashed.
- **Tool version numbers** of the form `2.1.300` or `0.171.0-alpha.13`; anything else is hashed.
- **Built-in tool names** of Claude Code, Codex and Antigravity. Other tool names, custom and MCP ones included, are hashed.
- **About 230 common program names**, e.g. `git`, `python3`, `pytest`, after removing prefixes such as `sudo` and `timeout`. Other programs become `other`. Arguments are always dropped.
- **About 150 common file extensions.** Others become `other`.

Every other identifier and all content goes through keyed BLAKE2b, 8 bytes: your name, machine name, session ids, paths, remote URLs, and every 16 tokens of content. File owner fields in the archive are blanked, so it does not carry your login name.

Before packing, the tool scans its output. Every column must be numeric, a list of hashes, or one of the clear-text kinds above, and every clear-text value must be on its allowlist. If any value fails, nothing is packed. The failing values are shown on your screen only and are not written to any file. In that case do not send the folder; tell the organiser the column names shown. If the column is `model`, you can rerun with `--hash-models`.

## Privacy limits

- **Only you have your key.** Without it nobody, the organiser included, can test a guess against your hashes. For example, nobody can check whether a given repo URL, file path or known text appears in your logs, let alone recover content.
- **The cost: hashes cannot be compared across people.** The same text gets different hashes for two people, so the data shows content reuse within each person's sessions but not sharing between people.
- **The organiser knows who sent each file.** The name inside is hashed, but the sender is visible.
- **Times are real.** They show when you worked. Studying load at the same moment needs real times, so they are not shifted. Use `--since` and `--until` to share only a window.
- **Public model names stay in clear.** An internal model stays readable only if its name consists entirely of a public family name, version numbers and words from the fixed list. `summary.txt` lists every model name; use `--hash-models` if you mind.

## For the organiser

Merge the files you receive into one set of tables. Put a member label in front of each file, so files from one person's machines are grouped together:

```bash
python3 merge.py alice=a1.tar.gz alice=a2.tar.gz bob=b.tar.gz --to merged/
python3 scan.py merged/
```

`merge.py` adds `person` and `source` columns to calls and sessions. It unpacks with `tarfile`'s safe filter; on early 3.9 and 3.10 releases that lack it, it checks each member path instead.
