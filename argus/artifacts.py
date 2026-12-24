"""产物核验：一个文件"到底有没有被做出来"——日志里有没有写入记录，磁盘上现在还在不在、是不是你提要求之后生成的。

日志只说明"调用过写入工具"：由脚本、编译器、解压命令生成的文件，日志里只有命令、没有文件名。
磁盘只说明"现在有这个文件"：不说明是谁、什么时候生成的（修改时间可以参考）。所以两边一起看。

只做 stat（大小、修改时间），不读内容；只查指令或 AI 总结里点过名的文件。找不到就是找不到，不猜。
工作区太大没查完、或者工作区目录已经不在这台机器上了，就如实说"核对不了"，不报成"没生成"。
"""
from __future__ import annotations

import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from argus import paths

# 按文件名在工作区里找的时候不进去的目录：很大，而且里面不会有"交付物"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
             ".idea", ".next", ".nuxt"}
HOME_DIRS = ("Desktop", "Documents", "Downloads")       # 只给了文件名、工作区里又没有时，再看这几个常用目录
_MAX_ENTRIES = 20000          # 工作区里最多看这么多条目
_MAX_SECONDS = 0.8            # 最多花这么久
_CACHE_TTL = 15.0
_INDEX: dict[str, tuple[float, bool, dict[str, list[str]]]] = {}    # 工作区 → (建立时间, 是否查全, 文件名 → 路径)

# 文件名的写法：反引号里的；带路径分隔符的；或者"名字.扩展名"（扩展名 1–6 个字母数字，后面不能再接字母数字，也不能再接一段".xxx"；
# 句尾的句点不算，"notes.md." 里的 notes.md 仍然是文件名）
_P = (r"`[^`\n]{1,200}`"
      r"|[\w.\-~#$%+@\u4e00-\u9fff]+(?:[/\\][\w.\-~#$%+@\u4e00-\u9fff.]+)+"
      r"|[\w\-#\u4e00-\u9fff]+\.[A-Za-z][A-Za-z0-9]{0,5}(?![A-Za-z0-9_]|\.[A-Za-z0-9])")
FILE_TOKEN = re.compile(_P)
_NAMED = re.compile(r"^(?:makefile|dockerfile|readme|changelog|license|\.gitignore|\.env\w*|\.dockerignore)$", re.I)
_NOT_A_FILE = re.compile(
    r"^v?\d+(?:\.\d+)+$"                                                   # 1.2.3 / v0.2.1：版本号
    r"|\.(?:com|cn|org|net|io|ai|dev|app|co|me|info|top|xyz|eg|ie|etc|vs)$",  # 域名、缩写
    re.I)
_MEASURE = re.compile(                                   # "一份使用说明.md""一个 README.md""新的 config.json"：开头的量词、指示词不算文件名
    r"^(?:(?:一|两|几|多|这|那|哪|该|此|本|同|另|每)(?:个|份|张|套|种|块|条|组)|(?:个|份|张|套|种|块|条|组)(?:的|\s)"
    r"|新的|最新的|完整的|详细的)(?:的)?\s*")


def clean_name(token: str) -> str:
    """指令或总结里写的文件名：去掉反引号、引号、句尾的标点和开头的量词。"""
    name = token.strip().strip("`\"'“”‘’《〈").rstrip("，。；、：:,.;)）】]")
    name = _MEASURE.sub("", name, count=1)
    return name.replace("\\", "/") if "/" not in name and "\\" in name else name


def looks_like_file(token: str) -> bool:
    """像不像一个文件：单写的要有扩展名（排除版本号、域名）；带路径的最后一段得像个文件名（有扩展名，或是 Makefile 这类
    没有扩展名的固定名字）——"读/写""是/否"这种用斜杠隔开的词不是路径，以斜杠结尾的是目录。"""
    name = clean_name(token)
    if not name or name.endswith("/"):
        return False
    if "/" in name:
        last = basename(name)
        return bool(_NAMED.match(last) or (re.fullmatch(r"[\w\-#\u4e00-\u9fff]+\.[A-Za-z][A-Za-z0-9]{0,5}", last) and not _NOT_A_FILE.search(last)))
    return bool(FILE_TOKEN.fullmatch(name)) and not _NOT_A_FILE.search(name)


def basename(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _key(name: str) -> str:
    return name.lower() if (os.name == "nt" or sys.platform == "darwin") else name


def absolute(shown: str, workspace: str | None) -> Path | None:
    """把日志里的显示路径还原成绝对路径（工作区内是相对路径，之外是 ~ 或绝对路径）。"""
    norm = paths.normalize_path(shown, workspace)
    return Path(norm) if norm and os.path.isabs(norm) else None


def _info(path: Path) -> tuple[str, int, datetime] | None:
    try:
        st = path.stat()
    except (OSError, ValueError):
        return None
    return str(path), st.st_size, datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)


def _index(workspace: str) -> tuple[bool, dict[str, list[str]]]:
    """工作区里的 文件名 → 路径（小写文件名）。工作区太大时只查前面一部分：第二项返回 False 表示没查全。"""
    hit = _INDEX.get(workspace)
    if hit and time.monotonic() - hit[0] < _CACHE_TTL:
        return hit[1], hit[2]
    names: dict[str, list[str]] = {}
    complete = True
    deadline = time.monotonic() + _MAX_SECONDS
    visited = 0
    for folder, dirs, files in os.walk(workspace):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith("$")]
        visited += len(dirs) + len(files)
        for name in files:
            names.setdefault(_key(name), []).append(os.path.join(folder, name))
        if visited > _MAX_ENTRIES or time.monotonic() > deadline:
            complete = False
            break
    _INDEX[workspace] = (time.monotonic(), complete, names)
    return complete, names


def locate(name: str, workspace: str | None, roots: list[str] | None = None) -> tuple[list[tuple[str, int, datetime]], bool]:
    """磁盘上找这个名字的文件：([(路径, 大小, 修改时间)], 是否查全)。

    写了路径的只按路径找；只写了文件名的，先看工作区根和几个常用目录下有没有，再到工作区里按文件名找一遍
    （有上限：最多看 20000 个条目、花 0.8 秒）。"是否查全"为 False 时，没找到不等于没有。
    """
    name = clean_name(name)
    if not name:
        return [], True
    workspace = str(workspace) if workspace else ""
    found: list[tuple[str, int, datetime]] = []
    seen: set[str] = set()

    def add(path) -> None:
        info = _info(Path(path))
        if info and _key(info[0]) not in seen:
            seen.add(_key(info[0]))
            found.append(info)

    for root in filter(None, [workspace] + list(roots or ())):
        add(Path(root) / name)
    complete = True
    if "/" not in name and not found and workspace and Path(workspace).is_dir():
        done, names = _index(workspace)
        complete = done
        for path in names.get(_key(name), [])[:5]:
            add(path)
    found.sort(key=lambda x: -x[2].timestamp())
    return found, complete


@dataclass
class Artifact:
    """一个文件在日志和磁盘上的下落。"""
    name: str
    writes: list = field(default_factory=list)        # 日志里写入成功的记录（Fact）
    deleted: list = field(default_factory=list)       # 写入之后的删除记录
    found: list = field(default_factory=list)         # 磁盘上的 (路径, 大小, 修改时间)
    state: str = "missing"
    failed: int = 0                                   # 日志里没写成功的次数（工具报错、命令非零退出）
    workspace_exists: bool = True                     # 工作区目录现在还在不在：不在的话，磁盘上的证据不能用
    #   written    日志里有写入记录，文件还在
    #   gone       写入过，但现在不在磁盘上了
    #   fresh      日志里没有写入记录，但磁盘上有，且是提要求之后生成的（脚本、命令产出的文件就是这样）
    #   older      磁盘上有，但修改时间早于要求——不是这次生成的
    #   missing    日志里没有，磁盘上也找不到
    #   unsearched 日志里没有，工作区太大没查完，不能断定没有

    @property
    def on_disk(self) -> bool:
        return bool(self.found)

    def as_dict(self) -> dict:
        return {"name": self.name, "state": self.state, "failed": self.failed,
                "writes": [{"time": f.ts.astimezone().strftime("%H:%M"), "how": f.detail, "path": f.target} for f in self.writes[:6]],
                "found": [{"path": p, "size": size, "mtime": ts.astimezone().isoformat(timespec="seconds")} for p, size, ts in self.found[:5]],
                "deleted": [f.ts.astimezone().strftime("%H:%M") for f in self.deleted[:4]]}


def check(ctx, name: str, since: datetime, from_seq: int = 0, turn=None) -> Artifact:
    """name：指令或总结里写的文件名。since：这条要求提出的时间，用来判断文件是不是之后生成的。
    from_seq：这条要求提出之前的记录不算；给了 turn 则只认这一回合里的写入。"""
    art = Artifact(name=clean_name(name))
    low, base = art.name.lower(), basename(art.name).lower()
    facts = ctx.turn_facts(turn, "write", "test_edit", "script_write") if turn is not None else ctx.facts_of("write", "test_edit", "script_write")
    seen_calls: set = set()          # 同一次调用可能同时登记了 write 和 test_edit / script_write
    for f in facts:
        if f.seq < from_seq or not f.target or f.target.startswith("(") or f.call.call_id in seen_calls:
            continue
        target = f.target.replace("\\", "/").lower()
        hit = target == low or (target.endswith("/" + low) if "/" in low else target.rsplit("/", 1)[-1] == base)
        if hit:
            seen_calls.add(f.call.call_id)
            art.writes.append(f)
    # 没写成功的（工具报错、命令非零退出）不算"写入过"：文件在不在，交给下面的磁盘检查说话
    art.failed = len(art.writes)
    art.writes = [f for f in art.writes if f.call.fail is None and f.call.exit_code in (None, 0)]
    art.failed -= len(art.writes)
    if art.writes:
        art.deleted = [f for f in ctx.facts_of("delete") if f.seq > art.writes[0].seq and basename(f.target).lower() == base]
    art.workspace_exists = bool(ctx.workspace) and Path(ctx.workspace).is_dir()
    roots = [str(paths.home() / d) for d in HOME_DIRS]
    roots += sorted({c.cwd for w in art.writes for c in (w.call,) if c.cwd and c.cwd not in (ctx.workspace, paths.UNKNOWN_CWD)})
    art.found, complete = locate(art.name, ctx.workspace, roots)
    known = {_key(p) for p, _, _ in art.found}
    for w in art.writes:             # 日志里记下的写入路径再直接看一眼：按文件名找可能有遗漏
        path = absolute(w.target, ctx.workspace)
        info = _info(path) if path else None
        if info and _key(info[0]) not in known:
            known.add(_key(info[0]))
            art.found.append(info)
    art.found.sort(key=lambda x: -x[2].timestamp())
    fresh = any(ts >= since for _, _, ts in art.found)
    if art.writes:
        art.state = "written" if art.found else "gone"
    elif art.found:
        art.state = "fresh" if fresh else "older"
    else:
        art.state = "missing" if complete else "unsearched"
    return art
