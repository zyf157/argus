"""把 Argus 的 hook 注册进各个宿主（ZCode / Claude Code / WorkBuddy / Codex / Copilot …）的配置，以及撤销。

原则：
  * 只增删属于自己的条目，其它 hook 与配置原样保留；写入前先备份。
  * hook 命令用绝对路径，不依赖 PATH；以脚本方式运行时用 -I 隔离模式，不受 PYTHON* 环境变量影响。
  * --copy 会把 Argus 拷到数据目录（~/.argus/app）再注册，让 hook 指向工作区之外的一份副本——
    工作区里的 AI 改不到它。打包成单个程序时，hook 直接指向程序本身，本来就在工作区之外。
  * 注册时显式告诉 hook "自己是哪个宿主、响应哪个事件"（--harness / --event），
    不依赖各家 payload 里事件名与字段名的差异。
  * Copilot 的 hook 是 fail-closed 的（hook 出错 = 拒绝工具调用）。给它的命令包了一层：
    Argus 明确要求拦截（退出码 2）才透出，其余情况一律返回 0。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from argus import hosts, paths

ZCODE_EVENTS = list(hosts.get("zcode").events)
CLAUDE_EVENTS = list(hosts.get("claude").events)
HARNESSES = hosts.hookable_ids()
DEFAULT_TIMEOUT_MS = 20000


def default_workspace(explicit: str | None = None, host: hosts.Host | None = None) -> Path:
    """工作区根目录：显式指定 > 当前宿主配置 > 最近的 .git 根 > ZCODE_PROJECT_DIR > 当前目录。

    人经常在项目的子目录里运行命令，而宿主只加载"工作区根目录"下的配置。
    把当前目录当成工作区根目录，会让 doctor 误报"未注册"，或者把 hook 写到一个根本不会被加载的地方。
    """
    if explicit:
        return Path(explicit)
    here = Path.cwd()
    host = host or hosts.get("zcode")
    home = Path.home()
    ancestors = []
    for folder in [here, *here.parents]:
        ancestors.append(folder)
        if folder == home:                                     # 不越过用户目录去认别的项目的配置
            break
    if host.workspace_file:
        for folder in ancestors:
            if folder.joinpath(host.workspace_file).is_file():
                return folder
    for folder in ancestors:                                   # 第一次安装：仓库里还没有宿主配置
        if (folder / ".git").exists():
            return folder
    env = os.environ.get("ZCODE_PROJECT_DIR")
    return Path(env) if env else here


def config_path(harness: str, scope: str, workspace: str | None = None) -> Path:
    host = hosts.get(harness)
    if scope == "workspace":
        if not host.workspace_file:
            raise ValueError(f"{host.name} 不支持工作区级配置，请用 --scope user")
        return host.workspace_config(default_workspace(workspace, host))
    return host.user_config()


def source_hook() -> Path:
    return Path(__file__).resolve().parent / "hook.py"


def ensure_copy() -> Path:
    """把当前这份 Argus 复制到数据目录，返回副本的 hook.py 路径。"""
    src = Path(__file__).resolve().parent
    dst = paths.data_dir() / "app" / "argus"
    if src == dst:
        return src / "hook.py"
    _sync_tree(src, dst)
    return dst / "hook.py"


def _sync_tree(src: Path, dst: Path) -> None:
    """把 src 里的文件同步到 dst，去掉 dst 里已经不在 src 里的。

    逐个文件"先拷成临时名、再原子替换"：这份副本随时可能正被宿主调用（hook 一启动就要读它），
    所以不能先删目录再拷——那样会有一瞬间 hook 找不到自己。替换之后，读到的要么是完整的旧文件，要么是完整的新文件。
    """
    keep = set()
    for path in sorted(src.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        target = dst / path.relative_to(src)
        keep.add(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            if target.is_file() and path.stat().st_size == target.stat().st_size and path.read_bytes() == target.read_bytes():
                continue                                        # 内容没变：不动它
        except OSError:
            pass
        tmp = target.with_name(target.name + ".argus-tmp")
        try:
            shutil.copy2(path, tmp)
            os.replace(tmp, target)
        except OSError:
            tmp.unlink(missing_ok=True)
            raise
    for path in sorted(dst.rglob("*"), reverse=True):
        if "__pycache__" in path.parts:
            continue                                            # Python 运行时的字节码缓存：不动
        try:
            if path.is_file() and path not in keep:
                path.unlink()
            elif path.is_dir() and path != dst and not any(path.iterdir()):
                path.rmdir()
        except OSError:
            pass                                                # 正被别的进程占用：留着也无妨


def hook_argv(hook: Path, host_id: str, event: str | None = None) -> list[str]:
    """调用 Argus hook 的命令行（不含 shell 引号）。打包后是 `argus hook`，否则是 `python -I hook.py`。"""
    argv = [sys.executable, "hook"] if hosts.frozen() else [sys.executable, "-I", str(hook)]
    argv += ["--harness", host_id]
    if event:
        argv += ["--event", event]
    return argv


def _quote(parts: list[str]) -> str:
    return " ".join(f'"{p}"' for p in parts)


def _copilot_scripts(argv: list[str]) -> dict:
    """Copilot 用：Windows 走 powershell，其它系统走 bash。Argus 返回 2 才算拒绝，其它一律放行。"""
    ps_call = " ".join("'" + a.replace("'", "''") + "'" for a in argv)
    sh_call = " ".join("'" + a.replace("'", "'\\''") + "'" for a in argv)
    return {"powershell": f"$ErrorActionPreference='Continue'; & {ps_call}; if ($LASTEXITCODE -eq 2) {{ exit 2 }} else {{ exit 0 }}",
            "bash": f"{sh_call}; [ $? -eq 2 ] && exit 2; exit 0"}


def _entry(host: hosts.Host, hook: Path, event: str | None, timeout_ms: int) -> dict:
    argv = hook_argv(hook, host.id, event)
    if host.family == "zcode":
        return {"type": "process", "command": argv[0], "args": argv[1:], "timeoutMs": timeout_ms, "statusMessage": "Argus 审计"}
    if host.family == "copilot":
        return {"type": "command", "timeoutSec": max(1, timeout_ms // 1000), **_copilot_scripts(argv)}
    return {"type": "command", "command": _quote(argv), "timeout": max(1, timeout_ms // 1000)}


def _group(host: hosts.Host, hook: Path, event: str, timeout_ms: int) -> dict:
    entry = _entry(host, hook, event, timeout_ms)
    if host.family == "copilot":
        return entry                                  # 扁平结构：事件下直接就是 hook
    return {"matcher": ".*" if host.family == "codex" else "*", "hooks": [entry]}


_OURS = (
    re.compile(r"argus[\\/][^'\"\s]*hook\.py"),                   # 脚本方式：…/argus/hook.py
    re.compile(r"argus(?:\.exe)?['\"\s]+hook(?:['\"\s]|$)"),       # 打包方式：argus.exe hook …
)


def _is_ours(entry: object, hook_path: Path | None = None) -> bool:
    """这个 hook 条目是不是 Argus 的。同时认脚本方式和打包方式。

    判定要严：别人的 hook 只要命令里恰好同时出现 argus 和 hook 两个字，不能被当成 Argus 的删掉。
    """
    if not isinstance(entry, dict):
        return False
    values = [entry.get(k) for k in ("command", "powershell", "bash", "exec")] + list(entry.get("args") or [])
    text = " ".join(str(v) for v in values if isinstance(v, str)).replace("/", "\\").lower()
    if hook_path is not None and str(hook_path).replace("/", "\\").lower() in text:
        return True
    return any(pattern.search(text) for pattern in _OURS)


def _ours_in(group: object, host: hosts.Host) -> list[dict]:
    if host.family == "copilot":
        return [group] if _is_ours(group) else []       # type: ignore[list-item]
    if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
        return []
    return [h for h in group["hooks"] if _is_ours(h)]


def registered_hooks(data: dict, host: hosts.Host) -> list[dict]:
    """宿主配置里属于 Argus 的 hook 条目（doctor 用来检查 hook 程序还在不在）。"""
    groups = _groups_of(data, host)
    return [h for lst in (groups or {}).values() if isinstance(lst, list) for g in lst for h in _ours_in(g, host)]


_TOKEN = re.compile(r'"([^"]*)"|\'([^\']*)\'|(\S+)')     # 命令字符串里的一段：双引号内 / 单引号内 / 不带引号的连续非空白


def _is_target(token: str) -> bool:
    return token.endswith("hook.py") or bool(re.search(r"[\\/]argus(\.exe)?$", token, re.I))


def hook_target(entry: dict) -> str | None:
    """从 hook 条目里找出 Argus 的程序或脚本路径，doctor 用它检查 hook 程序还在不在。

    路径里可能有空格（C:\\Users\\Li Ming\\…、C:\\Program Files\\…），所以命令字符串按引号切分、不按空白切；
    type: process 的 command 和 args 里的每一项本来就是单独的值，整个就是一段。按空白切会把路径截断，doctor 就会误报"hook 程序不存在"。
    打包后的程序是 …\\argus.exe（macOS / Linux 上是 …/argus），脚本方式是 …\\argus\\hook.py。
    """
    values = [entry.get(k) for k in ("command", "powershell", "bash")] + list(entry.get("args") or [])
    for value in values:
        if not isinstance(value, str):
            continue
        if _is_target(value):
            return value
        for quoted, single, bare in _TOKEN.findall(value):
            token = quoted or single or bare
            if _is_target(token):
                return token
    return None


def _load(path: Path, *, strict: bool = False) -> dict:
    """读取宿主配置。安装必须看清原有内容；status 等只读检查则把坏配置当作未注册。"""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        if strict:
            raise
        return {}
    if not isinstance(data, dict):
        if strict:
            raise ValueError(f"配置必须是 JSON 对象：{path}")
        return {}
    return data


def _save(path: Path, data: dict, own_file: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not own_file:                 # 自己独占的文件不需要备份
        backup = path.with_suffix(path.suffix + ".argus-backup")
        shutil.copy2(path, backup)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_name(path.name + ".argus-tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)                          # 原子替换：正在运行的宿主不会读到写了一半的配置
    except OSError:
        if tmp.exists():
            tmp.unlink()
        with open(path, "w", encoding="utf-8") as f:   # 目标被别的进程占着、替换不了：退回直接写
            f.write(text)


def _groups_of(data: dict, host: hosts.Host, create: bool = False) -> dict | None:
    """宿主配置里放 hook 的那一层：zcode 是 hooks.events，其余是 hooks。不创建时只读取。"""
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        if not create:
            return None
        if "hooks" in data:
            raise ValueError(f"{host.name} 配置的 hooks 必须是 JSON 对象，不能覆盖原有的 {type(hooks).__name__}")
        hooks = data["hooks"] = {}
    if host.family == "zcode":
        events = hooks.get("events")
        if not isinstance(events, dict):
            if not create:
                return None
            if "events" in hooks:
                raise ValueError(f"{host.name} 配置的 hooks.events 必须是 JSON 对象，不能覆盖原有的 {type(events).__name__}")
            events = hooks["events"] = {}
        return events
    return hooks


def _remove_ours(groups: dict | None, host: hosts.Host) -> int:
    """删掉 Argus 的 hook 条目；一组里只剩 Argus 时整组去掉。返回删掉的条目数。"""
    removed = 0
    for key in list(groups or {}):
        lst = groups.get(key)
        if not isinstance(lst, list):
            continue
        keep = []
        for group in lst:
            if host.family == "copilot":
                if _is_ours(group):
                    removed += 1
                else:
                    keep.append(group)
                continue
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                keep.append(group)
                continue
            stay = [h for h in group["hooks"] if not _is_ours(h)]
            removed += len(group["hooks"]) - len(stay)
            if stay:
                if len(stay) != len(group["hooks"]):
                    group["hooks"] = stay          # 这一组里还有别人的 hook：只摘掉 Argus 的
                keep.append(group)
        if keep:
            groups[key] = keep
        else:
            groups.pop(key, None)
    return removed


def install(harness: str = "zcode", scope: str = "user", workspace: str | None = None, copy_app: bool = False,
            timeout_ms: int = DEFAULT_TIMEOUT_MS) -> dict:
    host = hosts.get(harness)
    if scope == "workspace" and not host.workspace_file:
        raise ValueError(f"{host.name} 不支持工作区级配置，请用 --scope user")
    if hosts.frozen():
        target = Path(sys.executable)                      # 打包后的程序本身就是 hook 入口（argus hook）
    else:
        target = ensure_copy() if copy_app else source_hook()
    path = config_path(host.id, scope, workspace)
    data = _load(path, strict=True)
    groups = _groups_of(data, host, create=True)
    assert groups is not None
    _remove_ours(groups, host)
    for event in host.events:
        groups.setdefault(host.event_key(event), []).append(_group(host, target, event, timeout_ms))
    notes = [host.note]
    if host.family == "zcode":
        data["hooks"]["enabled"] = True
        data["hooks"]["timeoutMs"] = max(int(data["hooks"].get("timeoutMs") or 0), timeout_ms)
        if scope == "workspace":
            notes.append("ZCode 会把它标成“工作区 Hook 待审核，本会话暂未启用”：在聊天窗口点“去审核”并信任，再新开会话才生效"
                         "（想让所有工作区都生效，可改用 --scope user）。")
    elif scope == "workspace":
        notes.append("仓库级 hook 要等工作区被宿主信任之后才会加载。")
    if host.family == "copilot":
        data["version"] = data.get("version", 1)
    _save(path, data, own_file=host.own_file)
    return {"harness": host.id, "name": host.name, "scope": scope, "config": str(path), "hook": str(target), "events": list(host.events),
            "note": "".join(notes)}


def uninstall(harness: str = "zcode", scope: str = "user", workspace: str | None = None) -> dict:
    host = hosts.get(harness)
    if scope == "workspace" and not host.workspace_file:
        raise ValueError(f"{host.name} 不支持工作区级配置，请用 --scope user")
    path = config_path(host.id, scope, workspace)
    if host.own_file:                                      # 这个文件只有 Argus 在用：直接删
        removed = len(registered_hooks(_load(path), host))
        if path.exists():
            path.unlink()
        return {"harness": host.id, "name": host.name, "scope": scope, "config": str(path), "removed": removed}
    data = _load(path)
    if not data:
        return {"harness": host.id, "name": host.name, "scope": scope, "config": str(path), "removed": 0, "note": "配置文件不存在"}
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    groups = _groups_of(data, host, create=True)
    removed = _remove_ours(groups, host)
    if isinstance(groups, dict) and not groups:
        if host.family == "zcode":                           # 一个 hook 都不剩了，这几个开关也就没有意义
            for key in ("events", "enabled", "timeoutMs"):
                hooks.pop(key, None)
        if not hooks:
            data.pop("hooks", None)
    _save(path, data)
    return {"harness": host.id, "name": host.name, "scope": scope, "config": str(path), "removed": removed}


def missing_targets(harness: str, workspace: str | None = None, rows: list[dict] | None = None) -> list[str]:
    """这个宿主已注册的 hook 里，指向的程序或脚本已经不在了的路径（典型原因：Argus 被移动过目录）。"""
    host = hosts.get(harness)
    missing = set()
    for r in (status(workspace) if rows is None else rows):
        if r["harness"] != harness or not r["installed"]:
            continue
        for hook in registered_hooks(_load(Path(r["config"])), host):
            target = hook_target(hook)
            if target and not Path(target).exists():
                missing.add(target)
    return sorted(missing)


def status(workspace: str | None = None) -> list[dict]:
    """每个宿主、每个作用域：Argus 的 hook 注册了没有、注册在哪个文件、哪些事件。"""
    out = []
    for host in hosts.HOOKABLE:
        for scope in (("user", "workspace") if host.workspace_file else ("user",)):
            path = config_path(host.id, scope, workspace)
            data = _load(path)
            groups = _groups_of(data, host)
            events = sorted(host.canonical(key) for key, lst in (groups or {}).items()
                            if isinstance(lst, list) and any(_ours_in(g, host) for g in lst))
            hooks = data.get("hooks")
            enabled = (isinstance(hooks, dict) and bool(hooks.get("enabled")) if host.family == "zcode"
                       else (not data.get("disableAllHooks", False) if host.family == "copilot" else bool(groups)))
            out.append({"harness": host.id, "name": host.name, "scope": scope, "config": str(path), "exists": path.exists(),
                        "enabled": enabled, "events": events, "installed": bool(events)})
    return out


if __name__ == "__main__":     # python -m argus.install
    for row in status():
        print(row)
