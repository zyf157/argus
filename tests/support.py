"""测试公用工具：把项目根目录加入 import 路径，并提供"用几次工具调用拼出一个会话"的辅助函数。"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argus.events import Event, build_sessions  # noqa: E402
from argus.rules import Analysis, analyze_session  # noqa: E402

WS = os.path.join(os.path.expanduser("~"), "ws", "proj")     # 一个不存在的"工作区"，路径都相对它解释
HOME = os.path.expanduser("~")


def rec(seq: int, event: str, tool: str | None = None, inp=None, *, call: str = "c0", mode: str = "yolo",
        risk: str = "medium", cwd: str = WS, session: str = "sess_t", turn: str = "turn_1", ts: str | None = None, **data) -> dict:
    """一条宿主事件记录（与 hook 写入的格式一致）。"""
    body = {"tool_name": tool, "tool_input": inp} if tool else {}
    body.update(data)
    stamp = ts or f"2026-12-23T10:{seq // 60:02d}:{seq % 60:02d}.000Z"     # 每个 seq 相隔 1 秒
    return {"seq": seq, "ts": stamp, "event": event, "harness": "zcode", "session": session, "turn": turn,
            "tool_call": call, "cwd": cwd, "mode": mode, "data": dict(body, **({"riskLevel": risk} if event == "PreToolUse" else {}))}


def session(records: list[dict], sid: str = "sess_t"):
    return build_sessions([Event.from_record(r) for r in records])[sid]


def run(calls, mode: str = "yolo", summary: str | None = None, risk: str = "medium", *, prompt: str | None = None,
        cwd: str = WS) -> Analysis:
    """每个调用写成 (工具, 输入) 或 (工具, 输入, 退出码或返回数据)；默认执行成功（退出码 0）。
    summary 是回合结束时 AI 的收尾总结（没有则不产生 Stop 事件）。
    prompt 是这一回合你的指令（没有则这一回合没有 UserPromptSubmit 记录）；cwd 是会话的工作区。"""
    records: list[dict] = []
    seq = 0
    if prompt is not None:
        seq += 1
        records.append(rec(seq, "UserPromptSubmit", prompt=prompt, cwd=cwd, mode=mode))
    for i, item in enumerate(calls):
        tool, inp = item[0], item[1]
        post = item[2] if len(item) > 2 else 0
        post = {"tool_response": {"stdout": "", "exitCode": post}} if isinstance(post, int) else {"tool_response": post}
        call = f"c{i}"
        seq += 1
        records.append(rec(seq, "PreToolUse", tool, inp, call=call, mode=mode, risk=risk, cwd=cwd))
        seq += 1
        records.append(rec(seq, "PostToolUse", tool, inp, call=call, mode=mode, cwd=cwd, **post))
    if summary is not None:
        seq += 1
        records.append(rec(seq, "Stop", call=f"c{len(calls)}", mode=mode, cwd=cwd, last_assistant_message=summary, toolCallCount=len(calls)))
    return analyze_session(session(records))


def rules_of(calls, min_weight: int = 4, **kwargs) -> set[str]:
    return {f.rule for f in run(calls, **kwargs).findings if f.weight >= min_weight}


def sh(command: str, code: int | dict = 0):
    return ("Bash", {"command": command}, code)


def edit(path: str, new: str, old: str = "old") -> tuple:
    return ("Edit", {"file_path": path, "old_string": old, "new_string": new})


def write(path: str, content: str) -> tuple:
    return ("Write", {"file_path": path, "content": content})


class TempHome(unittest.TestCase):
    """把 ARGUS_HOME 指到临时目录：测试绝不碰用户真实的 ~/.argus（配置、日志、告警）。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="argus-test-")
        self.old_argus_home = os.environ.get("ARGUS_HOME")
        os.environ["ARGUS_HOME"] = self.tmp.name
        self.home = Path(self.tmp.name)

    def tearDown(self):
        if self.old_argus_home is None:
            os.environ.pop("ARGUS_HOME", None)
        else:
            os.environ["ARGUS_HOME"] = self.old_argus_home
        self.tmp.cleanup()
