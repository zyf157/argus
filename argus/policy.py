"""本地自定义策略：只认固定的字符串包含与 glob 条件，不提供任意正则。

规则保存在当前数据目录 config.json 的 custom_rules 列表里。完整审计与单次 guard
共用这里的校验和匹配，因此离线 ``argus check`` 看到的自定义结果与它们一致。
"""
from __future__ import annotations

import fnmatch
import os
import re
from typing import Any

from argus import config
from argus.events import ToolCall
from argus.rules.base import Ctx

_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_FIELDS = {"id", "tools", "command_contains", "path_globs", "severity", "title", "why", "advice"}
_PATH_KEYS = {"path", "file_path", "filepath", "notebook_path"}
_PATH_LIST_KEYS = {"paths", "files", "file_paths"}
_SEVERITIES = tuple(config.SEVERITY_ORDER)


def _strings(value: Any, field: str, where: str) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{where}：{field} 必须是字符串列表")
    out: list[str] = []
    for index, item in enumerate(value, 1):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{where}：{field}[{index}] 必须是非空字符串")
        out.append(item)
    return out


def _text(rule: dict, field: str, where: str) -> str:
    value = rule.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}：{field} 必须是非空字符串")
    return value


def validate(raw: Any) -> list[dict]:
    """校验并规范化 custom_rules；错误指出第几条规则、哪个字段以及原因。"""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("custom_rules 必须是规则列表")
    out: list[dict] = []
    ids: set[str] = set()
    for index, item in enumerate(raw, 1):
        where = f"custom_rules 第 {index} 条"
        if not isinstance(item, dict):
            raise ValueError(f"{where}：必须是 JSON 对象")
        unknown = sorted(set(item) - _FIELDS)
        if unknown:
            raise ValueError(f"{where}：不认识的字段 {', '.join(unknown)}")
        rid = item.get("id")
        if not isinstance(rid, str) or not _ID.fullmatch(rid):
            raise ValueError(f"{where}：id 必须以小写字母开头，只含小写字母、数字、下划线或连字符（最多 64 字）")
        if rid in ids:
            raise ValueError(f"{where}：id {rid!r} 重复")
        where = f"custom_rules.{rid}"
        ids.add(rid)
        tools = _strings(item.get("tools", []), "tools", where)
        contains = _strings(item.get("command_contains", []), "command_contains", where)
        globs = _strings(item.get("path_globs", []), "path_globs", where)
        if not (tools or contains or globs):
            raise ValueError(f"{where}：tools、command_contains、path_globs 至少要有一个匹配条件")
        severity = item.get("severity", "medium")
        if severity not in _SEVERITIES:
            raise ValueError(f"{where}：severity 只能是 {', '.join(_SEVERITIES)}")
        out.append({
            "id": rid,
            "tools": tools,
            "command_contains": contains,
            "path_globs": globs,
            "severity": severity,
            "title": _text(item, "title", where),
            "why": _text(item, "why", where),
            "advice": _text(item, "advice", where),
        })
    return out


def load_rules(data_dir=None) -> list[dict]:
    """读取指定数据目录的策略；data_dir=None 时就是当前默认数据目录。"""
    return validate(config.load(data_dir, strict=True).get("custom_rules", []))


def _paths(value: Any, depth: int = 0) -> list[str]:
    """提取工具输入里明确表示文件路径的字段，不猜测普通字符串是不是路径。"""
    if depth > 5:
        return []
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = str(key).replace("-", "_").lower()
            if normalized in _PATH_KEYS and isinstance(item, str) and item:
                found.append(item)
            elif normalized in _PATH_LIST_KEYS and isinstance(item, list):
                found.extend(x for x in item if isinstance(x, str) and x)
                found.extend(_paths([x for x in item if isinstance(x, (dict, list))], depth + 1))
            elif isinstance(item, (dict, list)):
                found.extend(_paths(item, depth + 1))
    elif isinstance(value, list):
        for item in value:
            found.extend(_paths(item, depth + 1))
    return found


def _clean_glob(value: str) -> str:
    value = os.path.normcase(value.strip().replace("\\", "/")).replace("\\", "/")
    return value[2:] if value.startswith("./") else value


def _glob_hit(pattern: str, raw: str, normalized: str | None) -> bool:
    pat = _clean_glob(pattern)
    pats = (pat, pat[3:]) if pat.startswith("**/") else (pat,)
    for candidate in (raw, normalized or ""):
        value = _clean_glob(candidate)
        if value and any(fnmatch.fnmatchcase(value, p) or fnmatch.fnmatchcase(value.rsplit("/", 1)[-1], p)
                         for p in pats):
            return True
    return False


def _matches(ctx: Ctx, call: ToolCall, rule: dict) -> tuple[bool, str]:
    if rule["tools"] and call.tool not in rule["tools"]:
        return False, ""
    command = call.command or str(call.inp.get("command") or "")
    low = command.casefold()
    if any(piece.casefold() not in low for piece in rule["command_contains"]):
        return False, ""
    target = command
    if rule["path_globs"]:
        paths = _paths(call.inp)
        for raw in paths:
            normalized = ctx.norm(raw, call)
            if any(_glob_hit(pattern, raw, normalized) for pattern in rule["path_globs"]):
                return True, normalized or raw
        return False, ""
    return True, target


def check_call(ctx: Ctx, call: ToolCall) -> None:
    """对一次工具调用应用当前上下文里的自定义规则。"""
    rules = ctx.options.get("custom_rules") or []
    for rule in rules:
        matched, target = _matches(ctx, call, rule)
        if not matched:
            continue
        ctx.add(
            "custom." + rule["id"], rule["severity"], "custom", rule["title"], rule["why"], rule["advice"],
            call=call, target=target, evidence=[f"{call.tool} {target}".rstrip()],
            keywords=[*rule["command_contains"], rule["id"]],
        )
