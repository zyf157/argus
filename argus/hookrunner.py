"""hook 的实际逻辑（保持精简、可脱离宿主测试）。

    stdin JSON → 归一化 / 脱敏 / 截断 → 追加哈希链日志 →（可选）守卫决策 / 回合结束告警

输入是各家宿主的 hook payload：Claude Code 一系（含 ZCode、WorkBuddy、CodeBuddy、Qoder、Codex）用 snake_case，
Copilot 用小驼峰，ZCode 两种都给。字段名在这里统一，后面的解析只认 snake_case。
宿主与事件名优先取注册时显式传入的 --harness / --event，取不到才从 payload 推断。
任何异常都不能冒泡到宿主：监视器坏了，用户的工作流不能跟着坏（fail-open）。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

from argus import config, paths, store
from argus.redact import Scrubber

# hook 每个事件都会新起一个进程：这里只在用到时才导入 argus.hosts（它会带进 dataclasses / inspect 等一串模块，
# 约占 hook 启动时间的六分之一）。注册时带 --harness / --event 的调用全程用不到它。
_CORE_EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "PostToolUseFailure", "Stop")
_EVENT_ALIASES: dict[str, str] | None = None

# 各字段保留多少字符（超出部分只留长度与哈希）。命令与写入内容留长一些，
# 因为"AI 到底写了什么"是版权/许可分析的证据。
_FIELD_LIMITS = {
    "content": 8000, "command": 8000, "new_string": 6000, "old_string": 6000, "code": 8000,
    "prompt": 32000, "last_assistant_message": 32000, "responseText": 32000, "responsePreview": 8000,
    "text": 8000, "url": 2000, "query": 2000, "description": 3000, "schedule": 2000,
    "tool_response": 6000, "tool_result": 6000, "tool_result_preview": 3000,
    "permission_suggestions": 2000, "error_details": 2000, "pattern": 2000, "note": 3000,
    "message": 4000, "reason": 1000, "prompt_text": 4000,
}
# 已经提升到记录顶层、或者只是 snake_case 字段的 camelCase 重复，不再放进 data
_DROP = {
    "session_id", "sessionId", "turnId", "turn_id", "toolCallId", "tool_call_id", "tool_use_id", "cwd",
    "permission_mode", "mode", "agent_type", "agentType", "agentName", "agent_id", "hookEventName", "toolInput",
    "toolName", "responseText", "responsePreview", "stopHookActive", "toolResponse", "toolArgs", "toolResult",
    "permissionSuggestions", "isInterrupt", "prompt_id", "transcript_path", "transcriptPath",
}
_ZCODE_ONLY = {"riskLevel", "sideEffectScope", "responseText", "stopHookActive", "toolCallCount", "attachmentsSummary"}
_SHELL_TOOLS = {"Bash", "PowerShell", "bash", "shell", "exec_command", "shell_command"}


def detect_harness(payload: dict, env: dict) -> str:
    from argus import hosts

    return hosts.detect_harness(payload, env)


# 只有 camelCase 字段的宿主（Copilot）：补上 snake_case
_CAMEL_TO_SNAKE = {
    "toolInput": "tool_input", "toolName": "tool_name", "toolResponse": "tool_response",
    "toolArgs": "tool_input", "toolResult": "tool_response",
    "toolResultPreview": "tool_result_preview", "permissionSuggestions": "permission_suggestions",
    "stopHookActive": "stop_hook_active", "errorDetails": "error_details", "isInterrupt": "is_interrupt",
    "toolCallCount": "tool_call_count", "riskLevel": "risk_level", "sideEffectScope": "side_effect_scope",
    "sessionId": "session_id", "hookEventName": "hook_event_name", "transcriptPath": "transcript_path",
    "agentType": "agent_type", "toolCallId": "tool_call_id", "permissionMode": "permission_mode",
}
# 小驼峰的事件名（Copilot 原生）→ Argus 统一用的名字。表在 hosts 里，用到才去取
def _event_aliases() -> dict[str, str]:
    global _EVENT_ALIASES
    if _EVENT_ALIASES is None:
        from argus import hosts

        _EVENT_ALIASES = {theirs: ours for h in hosts.HOSTS for ours, theirs in h.native_events}
    return _EVENT_ALIASES


def _event_name(name: str) -> str:
    """宿主给的事件名 → Argus 统一用的事件名。"""
    if name in _CORE_EVENTS:
        return name
    return _event_aliases().get(name, name) or "Unknown"


def normalize(payload: dict, event: str | None = None) -> tuple[dict, str]:
    """统一字段名与事件名；工具名 / 工具输入在不同宿主里的别名也在这里收敛。不修改传入的 dict。"""
    data = dict(payload)
    for camel, snake in _CAMEL_TO_SNAKE.items():
        if camel in data and snake not in data:
            data[snake] = data[camel]
    name = event or str(data.get("hook_event_name") or data.get("event") or "")
    event_name = _event_name(name)
    if event_name == "Stop" and "responseText" in data and "last_assistant_message" not in data:
        data["last_assistant_message"] = data["responseText"]
    if "tool_name" not in data:
        for key in ("tool", "name"):
            if isinstance(data.get(key), str) and data[key]:
                data["tool_name"] = data[key]
                break
    if "tool_name" in data and "tool_input" not in data:
        for key in ("input", "arguments", "args", "params", "command"):
            if key not in data:
                continue
            value = data[key]
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except ValueError:
                    value = {"command": value} if data["tool_name"] in _SHELL_TOOLS else {"_raw": value}
            data["tool_input"] = value
            break
    return data, event_name


def build_record(payload: dict, harness: str, received_at: str | None = None, event: str | None = None) -> tuple[dict, list[str]]:
    payload, event_name = normalize(payload, event)
    scrubber = Scrubber(field_limits=_FIELD_LIMITS)
    data = scrubber.scrub_payload({k: v for k, v in payload.items() if k not in _DROP})
    record = {
        "v": 1,
        "src": "hook",
        "harness": harness,
        "ts": received_at or store.now_iso(),
        "event": event_name,
        "session": str(payload.get("session_id") or "unknown"),
        "turn": payload.get("turnId") or payload.get("turn_id") or None,
        "tool_call": payload.get("tool_use_id") or payload.get("toolCallId") or payload.get("tool_call_id") or None,
        "cwd": payload.get("cwd") or None,
        "mode": payload.get("permission_mode") or payload.get("mode") or None,
        "agent": payload.get("agent_type") or payload.get("agentName") or payload.get("agent_id") or None,
        "data": data,
    }
    if scrubber.redactions:
        record["redactions"] = sorted(set(scrubber.redactions))
    return record, scrubber.redactions


def run(raw: bytes, env: dict | None = None, data_dir=None, received_at: str | None = None,
        alerts: bool = True, harness: str | None = None, event: str | None = None) -> tuple[dict | None, str | None]:
    """处理一次 hook 调用。返回 (写入的记录, 需要输出的 JSON 字符串)。

    harness / event 是注册时显式传入的宿主与事件名；received_at / alerts 供回放与测试使用。
    """
    env = dict(os.environ) if env is None else env
    if not raw or not raw.strip():
        return None, None
    try:
        payload = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        payload = {
            "hook_event_name": "HookParseError",
            "raw_bytes": len(raw),
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if not isinstance(payload, dict):
        payload = {"hook_event_name": "HookParseError", "raw_bytes": len(raw)}
    harness = harness or detect_harness(payload, env)
    record, _ = build_record(payload, harness, received_at, event)
    log = store.AuditLog(data_dir or paths.data_dir())
    saved = log.append(record)
    if saved.get("_not_written"):
        # hook 的 stderr 通常只在宿主的详细日志里看得到：至少留下一句，说明这次操作没有被记录
        print(f"Argus：审计日志写入失败，这条记录没有落盘（{saved['_not_written']}）。", file=sys.stderr)

    output = None
    event_name = record["event"]
    try:
        if event_name == "PreToolUse":
            output = _guard(saved, log)
        elif event_name == "Stop" and alerts:
            _turn_end(saved, log)
    except Exception:  # 守卫/告警是附加功能，失败不影响记录
        output = None
    return saved, output


def _guard(record: dict, log: store.AuditLog) -> str | None:
    mode = config.load(log.data_dir).get("guard", "off")
    if mode not in ("ask", "deny"):
        return None
    from argus.guard import evaluate

    reason = evaluate(record, log)
    if not reason:
        return None
    spec = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": mode, "permissionDecisionReason": reason}}
    if record.get("harness") == "copilot":   # Copilot 文档里把这两个字段写在顶层；两种写法都给
        spec.update(permissionDecision=mode, permissionDecisionReason=reason)
    return json.dumps(spec, ensure_ascii=False)


def _turn_end(record: dict, log: store.AuditLog) -> None:
    cfg = config.load(log.data_dir)
    if not cfg.get("alerts", True):
        return
    from argus.alerts import on_turn_end

    on_turn_end(record, log, cfg)


def main(argv: list[str] | None = None) -> int:
    """hook 的入口（hook.py，或打包后的 `argus hook`）。无论发生什么都返回 0。

    --harness / --event：注册 hook 时由 install 写进命令行，说明"这是哪个宿主的哪个事件"。
    --no-alerts：回放 / 演示用。
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    opts = {"harness": None, "event": None}
    for index, arg in enumerate(argv):
        if arg in ("--harness", "--event") and index + 1 < len(argv):
            opts[arg[2:]] = argv[index + 1]
    try:
        raw = b"" if _stdin_is_tty() else sys.stdin.buffer.read()
    except Exception:
        raw = b""
    output = None
    try:
        _, output = run(raw, alerts="--no-alerts" not in argv, harness=opts["harness"], event=opts["event"])
    except Exception as exc:  # fail-open：日志彻底写不进去时，留一条旁路痕迹
        try:
            side = paths.data_dir() / "log" / f"hook-error-{os.getpid()}.jsonl"
            side.parent.mkdir(parents=True, exist_ok=True)
            with open(side, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": store.now_iso(), "error": repr(exc)[:500],
                                    "raw_sha256": hashlib.sha256(raw).hexdigest(), "raw_bytes": len(raw)}) + "\n")
        except Exception:
            pass
    if output:
        try:
            sys.stdout.buffer.write(output.encode("utf-8"))
            sys.stdout.buffer.flush()
        except Exception:
            pass
    return 0


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except Exception:
        return False
