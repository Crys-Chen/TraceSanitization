# TraceSanitization

把本机的 Claude Code 和 Codex session 日志转换成脱敏后的统计表。输出里只有数字和带密钥的哈希，不含提示词、代码、文件内容、路径、命令参数和项目名。

这些数据用于研究小型开发团队使用 coding agent 时的推理负载，例如请求的时间分布、上下文长度、成员之间同时发出的请求数，以及成员之间有多少相同的内容。参与完全自愿，可以只交一部分项目或一段时间的数据。

*English quick start is at the end.*

## 使用方法

需要 Python 3.9 以上。

```bash
git clone https://github.com/Crys-Chen/TraceSanitization.git
cd TraceSanitization
pip install -r requirements.txt      # conda 环境里同样用 pip 安装
python tracesan.py --person <你的名字>
```

`--person` 填你的名字或常用 ID，它只在本地参与哈希。

第一次运行时，程序会在 `~/.tracesan/key` 生成你自己的 key，所有哈希都用它计算。这个 key 只留在你的机器上，不要发给任何人，包括组织者。

程序还会读取 `~/.ssh/config` 里的服务器列表，逐台检查有没有 Claude Code 和 Codex 的日志，列出结果后问你是否拉取。确认后，日志会复制到本机的临时目录 `tracesan_out/.raw/`，和本机的日志一起处理，合并成一份输出，处理完自动删除这些复制件。几点说明如下。
- **共用 home 的服务器只拉一次。** 例如同一集群的几台节点通过 NFS 挂载同一个 home。程序比对每台机器上日志文件的文件名列表，和本机或已选中的机器一致就跳过。即使漏判，后面还有两道去重：内容完全相同的文件只解析一次，同一次模型调用在多个文件里出现时只保留一份。
- **需要密码登录的服务器会跳过。** 程序用 BatchMode 连接，不会弹出密码提示。
- **代码托管类主机不会去连。** 例如 GitHub、GitLab、Hugging Face。
- **不在 `~/.ssh/config` 里的机器要单独运行。** 例如另一台笔记本。先把 `~/.tracesan/key` 复制过去，再用同一个名字运行一次，组织者会把结果合并。

运行结束后会得到 `tracesan_out/<编号>/` 文件夹和同名的 `.tar.gz`。先看一下文件夹里的 `summary.txt`，确认没有问题后，把 `.tar.gz` 私信发给组织者。

程序会自动查找以下目录。
- **Claude Code。** `~/.claude*/projects`，包括 `~/.claude-account2` 这类多套配置目录，以及 `$CLAUDE_CONFIG_DIR/projects`。
- **Codex。** `~/.codex/sessions` 和 `~/.codex/archived_sessions`，设了 `$CODEX_HOME` 时用它。

### 常用参数

| 参数 | 作用 |
|---|---|
| `--exclude 词1 词2` | 工作目录包含其中任何一个词的 session 不处理，不区分大小写，例如 `--exclude private-repo thesis` |
| `--since 2026-11-01` | 这一天之后没有任何调用的 session 不处理 |
| `--claude 目录`、`--codex 目录` | 手动指定日志目录。只写 `--claude` 不跟目录，表示跳过 Claude Code |
| `--host 名称` | 本机的机器名，默认取 hostname，只参与哈希 |
| `--no-servers` | 只处理本机，不读 `~/.ssh/config` |
| `--servers 主机1 主机2` | 只拉这几台服务器 |
| `--yes` | 不询问，直接拉取 |
| `--keep-raw` | 保留拉下来的原始日志，便于重跑 |
| `--workers N` | 并行进程数 |

第一次运行时 tiktoken 会联网下载 o200k 分词表，约 4 MB。Codex 的 `.jsonl.zst` 文件在 Python 3.14 以下需要 `zstandard` 包或 `zstd` 命令，`requirements.txt` 已包含这个包。

## 交出去的是什么

四张 parquet 表，外加 `manifest.json` 和 `summary.txt`。

| 表 | 每行 | 字段 |
|---|---|---|
| calls | 一次模型调用 | 成员、机器、工具、工具版本、模型名、session 关系，请求发出、开始输出、结束的时刻，触发类型（用户消息、工具结果、compact），服务商报告的输入、缓存命中、缓存写入、输出和推理 token 数，上下文的组成方式 |
| items | 一个不同的消息块 | 类型（用户消息、工具调用、工具结果、模型回复等）、token 数、每 16 个 token 一组的哈希 |
| tools | 一次工具调用 | 类别（read、edit、bash、web 等）、内置工具名、程序名、文件路径哈希、扩展名、调用与返回时刻、结果 token 数、是否出错 |
| sessions | 一个 session | 父 session、是否 subagent、工作目录哈希、分支哈希、仓库地址哈希、起止时刻、调用数 |

以明文保留的内容如下。
- **数值和时刻。** 时刻精确到毫秒，token 数精确到个。
- **模型名和工具版本。**
- **内置工具名。** MCP 服务器名会做哈希。
- **约 200 个常见程序名。** 例如 `git`、`python3`、`pytest`。名单以外的程序，以及所有参数，一律写成 `other` 或直接丢弃。
- **文件扩展名。**

其余标识符和内容都经过带密钥的 BLAKE2b 哈希，只取 8 字节，包括名字、机器名、session id、路径、仓库地址，以及每 16 个 token 的内容。

运行最后一步会自动扫描输出，检查每个字符串字段里有没有邮箱、URL、路径、长十六进制串和常见密钥格式。发现可疑值就停止，不打包。

## 隐私上的限制

- **key 只有你自己有。** 没有你的 key，任何人都无法用猜测去核对哈希，包括组织者。例如他无法确认某个仓库地址、某个文件路径或某段已知文字是否出现在你的日志里，更无法还原内容。
- **代价是不同成员的哈希互相比不了。** 同一段内容在两个人那里会得到不同的哈希，所以这份数据只能分析每个人自己的内容复用，不能分析成员之间的共享。实验室成员各做各的项目，这一点影响不大。
- **组织者知道每份文件是谁发的。** 文件里的成员名是哈希，但从发件人就能看出来源。
- **时刻是真实的。** 能看出你什么时候在工作。研究成员之间的同步需要真实时刻，所以没有做平移。介意的话，可以只交某个时间段的数据。
- **模型名和工具版本是明文。**

## 给组织者

收到的文件合并成一套表。每个文件前面可以加上成员标签，同一个人从不同机器发来的文件就会归到一起：

```bash
python merge.py alice=a1.tar.gz alice=a2.tar.gz bob=b.tar.gz --to merged/
python scan.py merged/
```

---

## English quick start

```bash
pip install -r requirements.txt
python tracesan.py --person <your-name>
```

The script finds `~/.claude*/projects` and `~/.codex/{sessions,archived_sessions}` by itself. It also probes every host in `~/.ssh/config` (key-based login only), lists the ones that have Claude Code or Codex logs, and after you confirm, pulls those logs and processes them together with the local ones. Servers that share a home directory are pulled once, and the pulled copies are deleted at the end. Use `--no-servers` to skip this or `--servers a b` to choose. It writes `tracesan_out/<id>/`, which contains four parquet tables, `manifest.json` and `summary.txt`, plus a `.tar.gz` of the same folder. Check `summary.txt`, then send the `.tar.gz` to the organiser.

The output holds only numbers, timestamps, model names, built-in tool names, common program names, file extensions and keyed 8-byte hashes. It has no prompt, code, file content, path, command argument or project name.

Two flags limit what you share:
- `--exclude <words>` drops projects whose working directory contains any of the words.
- `--since <date>` limits the time range.

All hashes use your personal key, created at `~/.tracesan/key` on the first run. Keep it to yourself; do not send it to anyone, including the organiser. Without it, nobody can check a guessed name, path or text against your data. The cost is that hashes cannot be compared across people, which is fine because lab members work on separate projects. For a machine that is not in your `~/.ssh/config`, copy the key file there and run again with the same name. Timestamps are kept exact.
