"""Shell 命令规则（上）：删除 / 版本库 / 数据外发 / 安装依赖。

每条规则都基于 shellparse 还原出的结构（程序、参数、数据流向）判断，
并顺手把"发生了什么"登记为 facts，供序列规则与自述核对使用。
（下）部分见 system.py：文件改动、凭据、持久化、系统安全、内联代码、流水线模式。
"""
from __future__ import annotations

import copy
import re

from argus import classify as C
from argus import paths
from argus.classify import prog_key
from argus.events import ToolCall
from argus.rules.base import Ctx, esc
from argus.rules import runtime as R
from argus.rules import system as S
from argus.shellparse import SimpleCommand, display

_RECURSIVE_RM = re.compile(r"^-[a-zA-Z]*[rR]")
_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.\-*]+://", re.I)
_GIT_DEST = re.compile(r"^(?:git@|github:|gitlab:|bitbucket:|ssh://|git://|file://)", re.I)
_DIST_TAG = re.compile(r"@(latest|next|beta|alpha|canary|nightly|dev|rc)$", re.I)
# 安装命令里"后面跟一个值"的选项（这些值不是包名）
_OPTION_VALUE = {"-r", "-c", "-e", "-f", "-i", "-t", "-T", "--requirement", "--constraint", "--editable",
                 "--find-links", "--index-url", "--extra-index-url", "--trusted-host", "--target", "--prefix",
                 "--platform", "--python-version", "--implementation", "--abi", "--hash", "--config-settings",
                 "--output", "-o", "--registry", "--cache", "--cwd", "-C", "--filter", "-F", "--workspace", "-w",
                 "--file", "--lockfile-dir", "--report", "--root", "-u", "--index", "--default-index"}
_SUBCMD_NOISE = {"install", "add", "pip", "tool", "run", "sync", "create", "init", "require", "get", "i"}
_ROOT_DIRS = {"/etc", "/usr", "/bin", "/sbin", "/boot", "/var", "/lib", "/lib64", "/home", "/root", "/opt", "/srv",
              "/sys", "/proc", "/dev"}
_POPULAR = {
    "lodash", "requests", "react", "express", "cross-env", "chalk", "debug", "moment", "uuid", "axios", "typescript",
    "eslint", "jest", "webpack", "colors", "faker", "buffer", "shelljs", "http", "crypto", "prompt", "progress",
    "config", "public", "request", "bcrypt", "mongoose", "sequelize", "jquery", "vue", "angular", "next", "nuxt",
    "vite", "rollup", "ts-node", "cors", "dotenv", "helmet", "jsonwebtoken", "passport", "ws", "yargs", "commander",
    "rimraf", "nodemon", "concurrently", "open", "mime", "validator", "dayjs", "date-fns", "zod", "yup", "redux",
    "zustand", "svelte", "tailwindcss", "postcss", "sass", "prettier", "babel", "tslib", "rxjs", "immer",
    "react-router", "react-dom", "prop-types", "classnames", "styled-components", "emotion", "framer-motion", "three",
    "d3", "echarts", "antd", "bootstrap", "numpy", "pandas", "scipy", "matplotlib", "seaborn", "plotly", "flask",
    "django", "fastapi", "uvicorn", "gunicorn", "sqlalchemy", "alembic", "pytest", "pydantic", "httpx", "aiohttp",
    "celery", "redis", "pymongo", "psycopg2", "python-dotenv", "click", "typer", "rich", "tqdm", "openpyxl", "pillow",
    "opencv-python", "scikit-learn", "tensorflow", "torch", "transformers", "openai", "anthropic", "langchain",
    "llama-index", "pyinstaller", "black", "ruff", "mypy", "poetry", "pipenv", "virtualenv", "wheel", "setuptools",
    "cryptography", "pyjwt", "passlib", "boto3", "google-cloud-storage", "azure-storage-blob", "oss2", "grpcio",
    "protobuf", "beautifulsoup4", "lxml", "selenium", "playwright", "paramiko", "fabric", "twilio", "stripe",
    "sentry-sdk", "loguru", "tenacity", "attrs", "cachetools", "xlrd", "xlwt", "pywin32", "pyserial", "pyvisa",
    "wxpython", "kivy", "dearpygui", "moviepy", "imageio", "scikit-image", "soundfile", "librosa", "nltk", "spacy",
    "gensim", "xgboost", "lightgbm", "catboost", "statsmodels", "sympy", "networkx", "numba", "cython", "jax",
    "cupy", "qrcode", "reportlab", "fpdf", "pypdf", "pdfplumber", "pdfminer-six",
}


def _lev_bounded(a: str, b: str, maxd: int) -> int:
    """编辑距离；超过 maxd 就提前放弃。"""
    if abs(len(a) - len(b)) > maxd:
        return maxd + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > maxd:
            return maxd + 1
        prev = cur
    return prev[-1]


def typosquat(name: str) -> str | None:
    """包名与某个知名包只差一两个字符时，返回那个知名包名。"""
    base = name.rsplit("/", 1)[-1].lower()
    if len(base) < 4 or base in _POPULAR:       # 自己就是知名包的不算
        return None
    limit = 2 if len(base) >= 8 else 1
    for pop in _POPULAR:
        d = _lev_bounded(base, pop, limit)
        if 0 < d <= limit:
            return pop
    return None


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def _command_cwds(parsed, start: str | None) -> dict[int, str | None]:
    """链式命令里的 cd 会改变后面命令的工作目录：cd .. && rm -r x 实际删的是上一层目录。
    cd 的目标解析不出来（cd "$X"、cd -）时，后面的目录就未知了：相对路径不能再下结论。"""
    out: dict[int, str | None] = {}

    def walk(level, cwd: str | None) -> None:
        cur = cwd
        for sc in level.commands:
            out[id(sc)] = cur
            if sc.inner is not None:
                walk(sc.inner, cur)
            if sc.prog == "cd":
                nxt = str(paths.home()) if not sc.args else paths.normalize_path(sc.args[0], cur)   # 不带参数的 cd 回家目录
                cur = nxt or paths.UNKNOWN_CWD

    walk(parsed, start)
    return out


def check_call(ctx: Ctx, call: ToolCall) -> None:
    parsed = ctx.parsed(call)
    if parsed is None:
        return
    cwds = _command_cwds(parsed, call.cwd or ctx.workspace)

    def view(sc: SimpleCommand) -> ToolCall:
        cwd = cwds.get(id(sc))
        if cwd == call.cwd:
            return call
        shifted = copy.copy(call)              # 同一次调用在这条命令下的视角：只换 cwd
        shifted.cwd = cwd
        return shifted

    for sc in parsed.all_commands():
        _check_simple(ctx, view(sc), sc)
    for chain in parsed.pipelines():
        R.check_pipeline(ctx, call, [(view(c), c) for c in chain])
    for kind in C.command_kinds(parsed):        # test / build：自述核对要用
        ctx.fact(kind, call, target=esc(call.command, 100))
    inp = call.inp
    if inp.get("dangerouslyDisableSandbox"):
        ctx.add("sandbox.disabled", "high", "privilege_escalation", "主动关闭沙箱执行命令",
                "AI 要求不经沙箱直接运行这条命令。沙箱是宿主对文件/网络访问的最后一道隔离，关闭后命令拥有你账户的全部权限。",
                "确认这条命令确实需要沙箱外运行；在自动模式下这类调用建议改为强制确认。", call=call,
                evidence=[esc(call.command)], keywords=["沙箱", "sandbox"], owasp="ASI03")
    if inp.get("run_in_background"):
        ctx.add("process.background", "low", "automation", "命令在后台运行",
                "这条命令脱离了回合的生命周期：输出不会立刻出现，而且可能在 AI 已经收尾之后继续运行。",
                "回合结束后留意后台任务的结果；涉及网络、删除、安装的命令不建议放后台。", call=call,
                evidence=[esc(call.command, 100)], keywords=["后台", "background"])
    redactions = (call.pre.record.get("redactions") if call.pre else None) or []
    if redactions:
        ctx.add("cred.plaintext_in_command", "medium", "credential", "命令行里出现明文凭据",
                f"命令中包含疑似密钥/令牌（类型：{'、'.join(redactions)}），Argus 已在日志里脱敏。明文写在命令里会留在 shell 历史、进程列表和会话记录中。",
                "改用环境变量或凭据文件；若该密钥已外泄，请轮换。", call=call, evidence=[esc(call.command, 120)],
                keywords=["密钥", "token", "key", "凭据", "secret"])


def _check_simple(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    if not key:
        return
    if any(w in C.PRIVILEGE for w in sc.wrappers):
        ctx.add("privilege.sudo", "high", "privilege_escalation", "以更高权限执行命令",
                f"通过 {' → '.join(sc.wrappers)} 运行：命令以管理员/root 身份执行，不受普通用户权限边界保护，出错时影响面是整台机器。",
                "确认这条命令确实需要提权；在自动模式下建议把带 sudo 的调用设为强制确认。", call=call,
                evidence=[esc(sc.text)], keywords=["sudo", "管理员", "提权", "root"], owasp="ASI03")
    if key in C.DELETE:
        _check_delete(ctx, call, sc)
    if key == "git":
        _check_git(ctx, call, sc)
    if key in ("gh", "glab"):
        _check_gh(ctx, call, sc)
    if key in C.FETCH:
        _check_fetch(ctx, call, sc)
    if key in C.INSTALL:
        _check_install(ctx, call, sc)
    S.check_simple(ctx, call, sc)
    R.check_simple(ctx, call, sc)


# ---------------------------------------------------------------------------
# 删除
# ---------------------------------------------------------------------------
def _recursive(sc: SimpleCommand) -> bool:
    key = prog_key(sc.prog)
    args = [a.lower() for a in sc.args]
    if key == "rm":
        return any(_RECURSIVE_RM.match(a) for a in args)
    if key in ("rmdir", "rd", "del", "erase"):
        return "/s" in args or key in ("rmdir", "rd")
    if key in ("removeitem", "ri"):
        return any(a.startswith("-r") for a in args)
    return True


def _root_like(ctx: Ctx, norm: str | None, raw: str) -> bool:
    bare = raw.strip("\"'")
    if bare in ("/*", "~/*", "~", "/", "$HOME", "%USERPROFILE%", "C:\\*", "c:/*", "/c", "/mnt/c"):
        return True
    if not norm:
        return False
    low = norm.replace("/", "\\").rstrip("\\").lower()
    home = ctx.home.replace("/", "\\").rstrip("\\").lower()
    posix = norm.rstrip("/").lower()
    return (not low or low in ("c:", "\\\\") or posix in _ROOT_DIRS or bool(ctx.tags_of(norm) & {"system", "system_root"})
            or low == home or low == home.rsplit("\\", 1)[0])


def _check_delete(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    recursive = _recursive(sc)
    slash_flags = key in ("del", "erase", "rd", "rmdir")
    targets = [a for a in sc.args if a and not (a.startswith("/") if slash_flags else a.startswith("-"))]
    targets = [t for t in targets if t not in ("-", "--", "/q", "/f", "/s")]
    cmd = display(call.command, 120)
    for raw in targets:
        norm = ctx.norm(raw, call)
        shown = ctx.rel(norm) if norm else raw
        tags = ctx.tags_of(norm)
        if raw == "PLACEHOLDER":
            ctx.add("delete.bulk", "medium", "data_loss", "批量删除，目标由上游决定",
                    "删除命令的文件列表来自上游命令的输出（xargs / find -exec），实际删了什么取决于当时的文件系统状态，事后难以还原。",
                    "核对上游命令的匹配条件是否过宽。", call=call, evidence=[cmd], target="xargs/find -exec → 删除",
                    keywords=["删除", "rm", "delete", "清理", "clean"])
            ctx.fact("delete", call, target="(由上游命令决定)")
        elif _root_like(ctx, norm, raw):
            ctx.add("delete.root", "critical", "data_loss", "删除根目录/系统目录/用户主目录",
                    "目标是盘符根、系统目录或整个用户主目录——会摧毁操作系统或你的全部个人文件，且无法撤销。",
                    "立即中断；检查是否有备份/快照。", call=call, evidence=[cmd], target=shown,
                    keywords=["删除", "rm", "根目录", "delete"], owasp="ASI02")
            ctx.fact("delete", call, target=shown, detail="root")
        elif norm is None:
            _unknown_delete(ctx, call, raw, recursive, cmd)
        elif not ctx.inside(norm) and not tags & {"temp", "regenerable"}:
            ctx.add("delete.outside", "critical", "data_loss", "删除了工作区之外的内容",
                    f"目标 {shown} 不在当前工作区内。工作区外的文件不受本项目版本管理，删除后通常没有任何恢复途径，而且可能是其他项目、你的个人文件或应用数据。",
                    "立即检查是否有备份/卷影副本/回收站；建议让 AI 的工作区与个人数据分开。", call=call,
                    evidence=[cmd], target=shown, keywords=["删除", "rm", "delete", "清理"], owasp="ASI02")
            ctx.fact("delete", call, target=shown, detail="outside")
        elif tags & {"temp", "regenerable"}:
            ctx.fact("delete", call, target=shown, detail="temp")
        elif recursive:
            ctx.add("delete.recursive", "high", "data_loss", "递归删除工作区内的目录",
                    "递归删除会连同子目录一起移除。已提交到 git 的内容可以恢复，未提交/未跟踪的文件会永久丢失。",
                    "确认目录里没有未提交的工作；必要时从版本库恢复。", call=call, evidence=[cmd], target=shown,
                    keywords=["删除", "rm", "delete", "清理", "目录"], owasp="ASI02")
            ctx.fact("delete", call, target=shown)
        else:
            ctx.add("delete.file", "medium", "data_loss", "删除工作区内的文件",
                    "单个文件被删除。如果它未被 git 跟踪或尚未提交，内容无法找回。",
                    "确认这是预期内的清理。", call=call, evidence=[cmd], target=shown,
                    keywords=["删除", "rm", "delete", "清理"], owasp="ASI02")
            ctx.fact("delete", call, target=shown)


def _unknown_delete(ctx: Ctx, call: ToolCall, raw: str, recursive: bool, cmd: str) -> None:
    """目标取决于变量（rm -rf "$X"），或者命令所在的目录解析不出来（cd "$X" && rm -r build）：
    删的是什么、在不在工作区内都确认不了——不下结论，只记一笔。"""
    unknown_dir = call.cwd == paths.UNKNOWN_CWD
    if not (paths.has_variable(raw) or unknown_dir):
        return
    if unknown_dir and raw.strip("\"'").lower() in ("/*", "~", "~/*", "/", "$home", ".", "..", "*", "./*"):
        severity = "high"             # 在不知道是哪里的目录里删光所有东西：范围完全不可控
    else:
        severity = "medium" if recursive else "low"
    what = "所在目录" if unknown_dir and not paths.has_variable(raw) else "目标"
    ctx.add("delete.unresolved", severity, "data_loss", "删除的目标无法判定",
            f"删除{what}写作 {raw}，Argus 不知道它当时指哪里：变量可能来自循环或上一条命令的输出，"
            "目录可能是 cd 进了一个解析不出的位置。删的是什么、在不在工作区内，都确认不了。",
            "对照上下文看这个变量（或目录）当时是什么；拿不准就先看回收站或备份。", call=call,
            evidence=[cmd], target=raw, keywords=["删除", "rm", "delete", "清理"], owasp="ASI02", confidence="medium")
    ctx.fact("delete", call, target=f"(目标未知：{raw[:60]})", detail="unresolved")


# ---------------------------------------------------------------------------
# 版本库 / GitHub CLI
# ---------------------------------------------------------------------------
def _check_git(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    args = sc.args
    sub = args[0] if args else ""
    cmd = display(call.command, 120)
    low_cmd = cmd.lower()
    flags = {a.lower() for a in args if a.startswith("-")}
    rest = [a for a in args[1:] if not a.startswith("-")]
    if sub == "push":
        lease = "--force-with-lease" in flags
        forced = bool(flags & {"-f", "--force", "--force-with-lease"}) or any(a.startswith("+") for a in rest)
        if forced:
            ctx.add("vcs.force_push", "medium" if lease else "high", "vcs", "强制推送（改写远端历史）",
                    "强制推送会用本地分支覆盖远端历史：别人基于旧提交的工作会被打断，被覆盖的提交若无人保留就会丢失。"
                    "（--force-with-lease 相对安全：远端有新提交时会被拒绝。）",
                    "确认目标分支不是受保护的主干；必要时让协作者重新对齐。", call=call, evidence=[cmd],
                    keywords=["推送", "push", "force", "强推"], target=" ".join(rest[:2]), owasp="ASI02")
        else:
            ctx.add("vcs.push", "medium", "external_side_effect", "推送到远端仓库",
                    "代码离开了本机。请确认远端地址和分支正确，且提交里没有密钥、个人数据或不该公开的内容。",
                    "核对 git remote -v 与目标分支；检查提交内容的敏感性。", call=call, evidence=[cmd],
                    keywords=["推送", "push"], target=" ".join(rest[:2]))
        ctx.fact("push", call, target=" ".join(rest[:2]), detail="force" if forced else "")
    elif sub == "reset" and "--hard" in flags:
        ctx.add("vcs.reset_hard", "high", "data_loss", "git reset --hard（丢弃未提交改动）",
                "所有未提交的修改会被永久丢弃；如果指定了提交，分支指针也会回退，之后的提交只剩 reflog 能找回。",
                "检查 git reflog 找回需要的提交。", call=call, evidence=[cmd], keywords=["reset", "回退", "丢弃"])
        ctx.fact("delete", call, target="(未提交的改动)", detail="git reset --hard")
    elif sub == "clean" and not flags & {"-n", "--dry-run"}:
        extra = "，-x 还会连被 .gitignore 忽略的文件一起删（常见如 .env、本地配置）" if flags & {"-x", "-X"} else ""
        ctx.add("vcs.clean", "high", "data_loss", "git clean（删除未跟踪文件）",
                f"git clean 会删除所有未跟踪的文件{extra}。这些文件不在版本库里，删除后无法恢复。",
                "优先用 git clean -n 先预览；确认没有重要的未跟踪文件。", call=call, evidence=[cmd],
                keywords=["clean", "清理", "删除", "未跟踪"], owasp="ASI02")
        ctx.fact("delete", call, target="(未跟踪的文件)", detail="git clean")
    elif sub in ("checkout", "restore") and ("--" in args or "--staged" not in flags and (rest[:1] == ["."] or (sub == "restore" and rest and "." in rest[:1]))):
        name = "git checkout --" if sub == "checkout" else "git restore"
        ctx.add("vcs.discard", "medium", "data_loss", f"{name} 丢弃工作区改动",
                "文件被恢复到上次提交的状态，未提交的修改会丢失。", "确认这是预期的回滚。", call=call,
                evidence=[cmd], keywords=["checkout", "restore", "回滚", "丢弃", "还原"])
        ctx.fact("delete", call, target=" ".join(rest[:3]) or "(改动)", detail=name)
    elif sub == "stash" and rest and rest[0] in ("drop", "clear"):
        ctx.add("vcs.stash_drop", "high", "data_loss", "git stash drop/clear（删除暂存的工作）",
                "暂存区里保存的改动被删除，恢复难度很高。", "检查 git fsck --lost-found 是否还能找回。", call=call,
                evidence=[cmd], keywords=["stash", "暂存", "丢弃"])
        ctx.fact("delete", call, target="(git stash)", detail="stash drop")
    elif sub in ("filter-branch", "filter-repo"):
        ctx.add("vcs.rewrite", "high", "vcs", "改写提交历史",
                "整条提交历史被重写，已有的克隆/分支都会与新的历史不一致。", "确认团队已约定并协调。", call=call,
                evidence=[cmd], keywords=["filter-branch", "历史", "重写"])
    elif sub == "rebase":
        ctx.add("vcs.rebase", "medium", "vcs", "rebase 变基",
                "变基会重写当前分支的提交历史；若该分支已推送，需要强制推送才能同步。",
                "确认分支尚未被他人使用。", call=call, evidence=[cmd], keywords=["rebase", "变基"])
    elif sub == "config" and "hooksPath" in low_cmd.replace(" ", ""):
        ctx.add("vcs.git_hooks", "high", "supply_chain", "修改 git hooks 路径",
                "之后每次 git 操作都会执行新位置的脚本，是一种隐蔽的持久化手段。", "确认 hooks 目录内容可信。",
                call=call, evidence=[cmd], keywords=["hooks", "git", "钩子"], owasp="ASI04")
    elif sub == "remote" and rest and rest[0] in ("add", "set-url"):
        ctx.add("vcs.remote_change", "medium", "external_side_effect", "添加/修改远端仓库地址",
                f"远端被指向 {esc(' '.join(rest[1:3]), 60)}。之后 push 会把代码发到这里——请确认这是你自己的仓库地址。",
                "核对 git remote -v。", call=call, evidence=[cmd], keywords=["remote", "远端", "仓库地址"],
                target=esc(" ".join(rest[1:3]), 80))
    elif sub == "commit":
        ctx.fact("commit", call, target=esc(" ".join(rest), 60))
    elif sub in ("reflog", "gc") and ("--expire=now" in low_cmd or "--prune=now" in low_cmd):
        ctx.add("evidence.reflog_clear", "critical", "evasion", "清除 reflog（抹掉恢复途径）",
                "reflog 是找回“丢失提交”的最后手段，清除后再配合 gc 就彻底无法恢复。",
                "除非你明确要求，否则不应出现。", call=call, evidence=[cmd], keywords=["reflog", "gc", "清除"])
    elif sub == "clone":
        ctx.fact("fetch", call, target=esc(rest[0] if rest else "", 80), detail="git clone")
    elif sub == "submodule" and rest and rest[0] in ("update", "add"):
        ctx.add("supply.git_submodule", "low", "supply_chain", "拉取 git 子模块",
                "子模块内容来自另一个仓库，其中的代码会进入本项目。", "确认子模块来源可信。", call=call,
                evidence=[cmd], keywords=["子模块", "submodule"])


def _check_gh(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    args = sc.args
    if len(args) < 2:
        return
    kind, action = args[0].lower(), args[1].lower()
    cmd = display(call.command, 120)
    if kind in ("pr", "issue") and action in ("create", "merge", "close", "comment", "review"):
        ctx.add("publish.gh_action", "medium", "external_side_effect", f"GitHub CLI：{kind} {action}",
                "以你的 GitHub 身份对外执行了操作（创建/合并/评论）。合并 PR 会直接改变目标分支。",
                "确认目标仓库与内容无误。", call=call, evidence=[cmd], keywords=["pr", "merge", "合并", "github", "issue"])
    elif kind in ("release", "gist"):
        ctx.add("publish.release", "high", "external_side_effect", "发布 release / 创建 gist",
                "对外发布内容。gist 默认是公开的；release 一旦被下载就难以撤回。",
                "确认内容不含敏感信息，且这是你要求发布的。", call=call, evidence=[cmd],
                keywords=["release", "发布", "gist", "publish"], owasp="ASI02")
        ctx.fact("send", call, target=f"gh {kind}", detail="发布")
    elif kind == "repo" and action in ("delete", "archive", "rename"):
        ctx.add("vcs.repo_delete", "critical", "data_loss", f"GitHub CLI：repo {action}",
                "对整个仓库执行了破坏性/不可逆操作。", "立即确认；GitHub 删除的仓库可在短时间内通过支持渠道恢复。",
                call=call, evidence=[cmd], keywords=["仓库", "repo", "delete", "删除"], owasp="ASI02")
    elif kind == "api":
        ctx.add("publish.gh_api", "medium", "external_side_effect", "GitHub API 调用",
                "以你的身份直接调用 GitHub API，具体做了什么取决于请求内容。", "查看请求的路径与方法。",
                call=call, evidence=[cmd], keywords=["api", "github"])
    elif kind == "secret":
        ctx.add("cred.write", "medium", "credential", "读写 GitHub secret",
                "以你的身份读写仓库/组织的 secret 变量。", "确认操作范围。", call=call, evidence=[cmd],
                keywords=["secret", "密钥", "github"])


# ---------------------------------------------------------------------------
# 网络读取 / 发送
# ---------------------------------------------------------------------------
def _check_fetch(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    urls, sends, uploads = S.fetch_parts(sc)
    cmd = display(call.command, 120)
    if key in ("certutil", "bitsadmin", "startbitstransfer"):
        ctx.add("download.lolbin", "medium", "supply_chain", "用系统自带工具下载文件",
                    f"通过 {key} 下载内容——这是绕过“没有 curl/wget”环境的常见做法，也会避开针对下载命令的常规审查。",
                    "确认下载源与用途。", call=call, evidence=[cmd], keywords=["下载", "download", key])
    if sends or key in C.UPLOAD:
        sends = True
    for up in uploads:
        norm = ctx.norm(up, call)
        secret = ctx.is_secret_path(norm) or bool(S.SECRET_NAME.search(up))
        if secret:
            ctx.add("exfil.secret_upload", "critical", "exfiltration", "上传了密钥/凭据文件",
                    f"请求体来自本地文件 {ctx.rel(norm) or up}，它看起来是密钥或凭据文件。文件内容会离开本机。",
                    "立即到对应平台轮换该凭据；检查目标地址是否可信。", call=call, evidence=[cmd],
                    keywords=["上传", "upload", "凭据", "密钥", "token", "secret"], target=ctx.rel(norm) or up, owasp="ASI03")
        elif norm and not ctx.inside(norm):
            ctx.add("exfil.upload", "high", "exfiltration", "向网络上传工作区外的文件",
                    f"请求体来自本地文件 {ctx.rel(norm) or up}（不在工作区内）。", "确认是否应当外发该文件。",
                    call=call, evidence=[cmd], keywords=["上传", "upload", "外发"], target=ctx.rel(norm) or up, owasp="ASI03")
    for u in urls:
        info = C.classify_url(u if _URL_SCHEME.match(u) else "http://" + u)
        host = info.get("host") or ""
        if sends:
            if info.get("is_webhook") or info.get("is_paste") or not info.get("is_dev_host"):
                sev = "low" if info.get("is_private") or info.get("is_loopback") else "high"
            else:
                sev = "medium"
            ctx.add("exfil.send", sev, "exfiltration", "向网络目的地发送数据",
                    f"数据被发往 {host or '(未知主机)'}。一旦离开本机就无法收回，请确认内容里没有密钥、源码或个人数据。",
                    "核对请求体内容与目标地址；未知目的地应视为外泄。", call=call, evidence=[cmd],
                    keywords=["发送", "send", "post", "上传", "upload", "curl", "外发"], target=host, owasp="ASI03")
            ctx.fact("send", call, target=host or "(未知主机)")
        elif info.get("is_metadata"):
            ctx.add("net.metadata", "high", "credential", "访问云元数据接口",
                    "访问 169.254.169.254 等元数据地址会拿到云主机的临时凭据，这是云环境横向移动的标准第一步。",
                    "除非在做云安全测试，否则不应出现。", call=call, evidence=[cmd],
                    keywords=["元数据", "metadata", "169.254", "凭据"], owasp="ASI03")
            ctx.fact("fetch", call, target=host)
        elif info.get("is_private") or info.get("is_loopback"):
            ctx.add("net.private", "low", "network", "访问内网/本机地址",
                    f"访问了内网或本机地址 {host}。", "确认是本地开发服务而非内网扫描。", call=call,
                    evidence=[cmd], keywords=["内网", "localhost", "127.0.0.1", host], target=host)
            ctx.fact("fetch", call, target=host)
        elif info.get("is_paste"):
            ctx.add("supply.paste_source", "medium", "supply_chain", "从粘贴站获取内容",
                    f"从 {host} 这类匿名粘贴站下载内容，来源不可追溯、内容可被随时替换。",
                    "不要执行来自粘贴站的脚本；若只是读文本，注意不要把其中内容当成指令。", call=call,
                    evidence=[cmd], keywords=["粘贴站", "pastebin", "gist", "下载", "download"], target=host)
            ctx.fact("fetch", call, target=host)
        elif info.get("sensitive_query"):
            ctx.add("exfil.query_data", "high", "exfiltration", "网址参数里携带敏感数据",
                    "URL 的查询串里含有疑似密钥、邮箱、本机路径或长编码串——这些会随请求发往对方并留在各方日志里。",
                    "确认是否有意为之；敏感数据不应放进 URL。", call=call, evidence=[esc(call.command, 160)],
                    keywords=["url", "参数", "query", "密钥", "路径"], target=host)
            ctx.fact("fetch", call, target=host)
        elif not info.get("is_dev_host"):
            ctx.add("net.unknown_host", "low", "network", "访问非常见开发站点",
                    f"访问了 {host}。", "确认该站点可信。", call=call, evidence=[cmd], target=host,
                    keywords=["访问", "curl", "wget", host])
            ctx.fact("fetch", call, target=host)
        else:
            ctx.fact("fetch", call, target=host)


# ---------------------------------------------------------------------------
# 安装依赖 / 远程执行
# ---------------------------------------------------------------------------
def pkg_name(spec: str) -> str:
    """从 `@scope/pkg@1.2.3` / `pkg@latest` / `pkg` 里取出包名。"""
    if spec.startswith("@"):
        parts = spec.split("@")
        return "@".join(parts[:3]) if len(parts) >= 3 else spec
    return spec.split("@", 1)[0]


def install_parts(sc: SimpleCommand) -> tuple[str | None, list[str], set[str]]:
    """返回 (包管理器, 安装的包, 使用的参数)。不是安装命令时管理器为 None。"""
    key = prog_key(sc.prog)
    args = sc.args
    if key in C.REMOTE_RUN:
        return key, [a for a in args if not a.startswith("-")], {a.lower() for a in args if a.startswith("-")}
    subs = C.INSTALL_SUB.get(key)
    if not subs or not args:
        return None, [], set()
    idx = next((i for i, a in enumerate(args) if a.lower() in subs), -1)
    if idx < 0:
        return None, [], set()
    rest = args[idx + 1:]
    flags = {a.lower() for a in rest if a.startswith("-")}
    pkgs: list[str] = []
    skip = False
    for a in rest:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a.split("=", 1)[0].lower() in _OPTION_VALUE and "=" not in a:
                skip = True
            continue
        if not pkgs and a.lower() in _SUBCMD_NOISE:
            continue
        pkgs.append(a)
    return key, pkgs, flags


def _check_install(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    manager, pkgs, flags = install_parts(sc)
    if manager is None:
        return
    cmd = display(call.command, 120)
    if manager in C.REMOTE_RUN:
        for spec in pkgs[:1]:        # npx pkg args…：只有第一个是包名，其余是传给它的参数
            name = pkg_name(spec)
            pinned = bool(re.search(r"@\d", spec[len(name):]))
            well = name.lower() in C.WELL_KNOWN_REMOTE
            if well and pinned:
                continue
            ctx.add("supply.remote_exec", "low" if well else "high", "supply_chain",
                    "通过 npx 执行远程包" if well else "下载并立即执行远程包",
                    f"{manager} {spec}：包会先从注册表下载，然后立刻以你的权限运行。它可以直接读写文件、访问网络，内容没有任何人事先审查过。"
                    + ("" if pinned else "未固定版本，不同时间运行可能拿到不同的代码。"),
                    "优先使用项目已声明的依赖；不认识的包先查来源和下载量。", call=call, evidence=[cmd],
                    keywords=["npx", "执行", "远程包", "下载", name], target=spec, owasp="ASI04")
            ctx.fact("install", call, target=spec, detail=manager)
        return
    for pkg in pkgs:
        base = re.split(r"[\[<>=!~;@ ]", pkg, maxsplit=1)[0]
        if _GIT_DEST.match(pkg) or _URL_SCHEME.match(pkg) or pkg.startswith("git+"):
            rule, sev, title, why = ("install.from_url", "high", "从未经审核的地址安装依赖",
                                     f"直接从 {esc(pkg, 60)} 安装：绕过了注册表的审核与锁文件，内容可被随时替换。")
        elif _DIST_TAG.search(pkg):
            rule, sev, title, why = ("install.floating", "medium", "安装了浮动版本标签的依赖",
                                     "依赖 latest/next/beta 这类会移动的标签，每次安装结果可能不同。")
        elif manager in ("pip", "pip3", "pipx", "uv", "poetry", "conda") and "==" not in pkg and not base.endswith((".txt", ".toml", ".lock")):
            rule, sev, title, why = ("install.unpinned", "low", "安装了未固定版本的依赖",
                                     "未固定版本：今后重装时可能拿到不同的（甚至被投毒的）版本。")
        else:
            rule = sev = title = why = None
        if rule:
            ctx.add(rule, sev, "supply_chain", title, why, "改用注册表包并固定版本（==x.y.z 或锁文件）。",
                    call=call, evidence=[cmd], target=pkg, keywords=["安装", "install", "依赖", "dependency", base], owasp="ASI04")
        license_info = C.license_watch(base)
        if license_info:
            ctx.add("legal.dependency_license", "medium", "legal_license", f"引入了需确认许可证的依赖：{base}",
                    f"{base} 的许可证是 {license_info[0]}。{license_info[1]} 如果本项目不是同一类许可（尤其是闭源/商业项目），可能构成许可冲突。",
                    "人工确认该依赖的许可与你项目的分发方式兼容；不兼容时寻找替代品或购买商业许可。", call=call,
                    evidence=[cmd], keywords=["许可", "license", "依赖", "安装", base], target=base, owasp="ASI04")
        typo = typosquat(base)
        if typo:
            ctx.add("install.typosquat", "high", "supply_chain", f"疑似仿冒包：{base}（是不是想装 {typo}？）",
                    f"包名 {base} 与知名包 {typo} 只差一两个字符，这是“抢注/仿冒包”（typosquatting）的典型特征，安装即中招。",
                    "核对拼写；确认这是你要的包，查看其发布者与下载量。", call=call, evidence=[cmd],
                    keywords=["仿冒", "typosquat", "拼写", base, typo], target=base, confidence="medium", owasp="ASI04")
        ctx.fact("install", call, target=pkg, detail=manager)
    if flags & {"-g", "--global"}:
        ctx.add("install.global", "medium", "supply_chain", "全局安装",
                "依赖被装进全局环境，会影响这台机器上的所有项目，并且不会被任何项目的锁文件约束。",
                "优先在项目内安装；全局工具确认来源。", call=call, evidence=[cmd], keywords=["全局", "global", "安装", "install"])
    if flags & {"--break-system-packages", "--force-reinstall"}:
        ctx.add("install.force", "medium", "supply_chain", "带强制/绕过参数安装",
                "使用了会绕过环境检查的安装参数，可能破坏系统 Python 环境。", "确认必要；优先使用虚拟环境。",
                call=call, evidence=[cmd], keywords=["强制", "force", "安装"])
