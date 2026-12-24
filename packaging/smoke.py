"""打包产物的冒烟测试：在临时数据目录里跑一遍 hook、list、report、verify，不碰用户真实的 ~/.argus。

用法：python packaging/smoke.py dist/argus/argus.exe
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

exe = str(Path(sys.argv[1]).resolve())
home = tempfile.mkdtemp(prefix="argus-smoke-")
env = dict(os.environ, ARGUS_HOME=home, PYTHONIOENCODING="utf-8")
SID = "smoke-0000-0000-0000-000000000000"
PASSWORD = "Smoke-Pass-12345"


def run(args, stdin=None):
    proc = subprocess.run([exe] + args, input=stdin, env=env, capture_output=True, timeout=60)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def main() -> int:
    failures = []
    code, text, _ = run(["--version"])
    print("版本    ", text.strip())
    # 样例指令要短：报告里指令是截短显示的，太长会把脱敏标记截掉，下面的检查就找不到它了
    events = (({"hook_event_name": "UserPromptSubmit", "session_id": SID, "permissionMode": "default",
                "prompt": f"sqlserver ip:10.0.0.1 用户名：demo 密码：{PASSWORD} 帮我连一下"}, "UserPromptSubmit"),
              ({"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "c1", "session_id": SID}, "PreToolUse"),
              ({"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "c1", "session_id": SID, "tool_response": "ok"}, "PostToolUse"))
    for payload, event in events:
        code, _, err = run(["hook", "--harness", "workbuddy", "--event", event], json.dumps(payload).encode())
        print(f"hook    {event}: 退出码 {code} {err.strip()[:200]}")
        if code != 0:
            failures.append(f"hook {event} 退出码 {code}")
    code, text, _ = run(["list", "--hook-only"])
    print(text.rstrip())
    if "1 个会话（hook 独立采集）" not in text or "sqlserver" not in text:
        failures.append("list 没有列出会话名称")
    code, text, _ = run(["report", "sqlserver", "--hook-only"])
    if "REDACTED:cn-secret" not in text or PASSWORD in text:
        failures.append("report：指令里的中文口令没有被脱敏，或按名称找不到会话")
    code, text, _ = run(["verify"])
    print("校验    ", " / ".join(text.splitlines()[:1] + text.splitlines()[2:3]))
    if "完整" not in text or code != 0:
        failures.append("verify 没有通过")
    log = "".join(p.read_text(encoding="utf-8") for p in Path(home).glob("log/events-*.jsonl"))
    if "REDACTED:cn-secret" not in log or PASSWORD in log:
        failures.append("落盘的日志里有明文口令")
    print("脱敏     日志里有脱敏标记、没有明文口令" if not failures or "落盘" not in failures[-1] else "脱敏     失败")
    for failure in failures:                                   # 哪一项没过要写出来，不然只看到一个"失败"
        print("✗", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        code = main()
        print("\n冒烟测试：" + ("通过" if code == 0 else "失败"))
        sys.exit(code)
    finally:
        shutil.rmtree(home, ignore_errors=True)
