"""发布包的可移植性检查：在本机模拟"另一台电脑"，不碰真实的配置和日志。

把发布包解压到一个带空格和中文的新路径，PATH 里不放 Python，在临时数据目录里走一遍
安装 → hook → 列表 → 校验 → 诊断 → 仪表盘；再验证三件容易踩坑的事：装完之后移动目录会怎样、把 ~/.argus 拷到别处历史是否完好、
以及用户真正会走的那条路——解压之后直接双击程序（自动检测 → 自动接入 → 打开界面）。

用法：python packaging/portable_check.py dist/argus-<版本>-windows-x64.zip
有任何一项未通过时退出码为 1。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

SKIP_ENV = ("PYTHON", "ARGUS_", "WORKBUDDY_", "ZCODE_", "CODEBUDDY_", "QODER_", "COPILOT_", "CODEX_", "CLAUDE_")
SID = "portable-0000-0000-0000-000000000000"
PROMPT = "帮我打开示例"
EVENTS = (
    ({"hook_event_name": "UserPromptSubmit", "session_id": SID, "permissionMode": "default", "prompt": PROMPT}, "UserPromptSubmit"),
    ({"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "c1", "session_id": SID}, "PreToolUse"),
    ({"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "c1", "session_id": SID, "tool_response": "ok"}, "PostToolUse"),
)


class Check:
    def __init__(self, zip_path: Path):
        self.base = Path(tempfile.mkdtemp(prefix="argus-portable-"))
        self.dest = self.base / "另一个位置 有空格" / "Argus 工具"
        with zipfile.ZipFile(zip_path) as z:
            z.extractall(self.dest)
        self.exe = self.dest / "argus" / "argus.exe"
        self.home = self.base / "home"
        self.port = 8794                             # "另一台电脑"上双击启动后，界面用的端口
        self.report: list[str] = []
        self.failures: list[str] = []
        # 不继承任何宿主相关的环境变量；PATH 里没有 Python
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith(SKIP_ENV)}
        windows = os.environ.get("SystemRoot", r"C:\Windows")
        self.env.update(ARGUS_HOME=str(self.home), WORKBUDDY_CONFIG_DIR=str(self.base / "wb"), ZCODE_CONFIG_DIR=str(self.base / "zc"),
                        ZCODE_LOG_DIR=str(self.base / "zclog"), PATH=windows + r"\System32;" + windows)

    def run(self, *args, stdin=None, e=None, program=None, timeout=180):
        proc = subprocess.run([str(program or self.exe)] + list(args), input=stdin, env=e or self.env, capture_output=True, timeout=timeout)
        return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")

    def note(self, text: str) -> None:
        self.report.append(text)

    def check(self, ok: bool, what: str) -> None:
        self.report.append(("    ✓ " if ok else "    ✗ ") + what)
        if not ok:
            self.failures.append(what)

    @staticmethod
    def row(text: str, needle: str) -> str:
        return next((line.strip() for line in text.splitlines() if needle in line), "")

    @staticmethod
    def hook_command(settings: dict, event: str) -> str:
        entry = settings["hooks"][event][0]["hooks"][0]
        return " ".join([entry.get("command", "")] + list(entry.get("args") or [])).strip()

    def everything(self) -> None:
        app = self.dest / "argus"
        files = [p for p in app.rglob("*") if p.is_file()]
        self.note(f"解压后 {len(files)} 个文件、{sum(p.stat().st_size for p in files) / 1048576:.1f} MB；"
                  f"自带的解释器库：{sorted(p.name for p in (app / '_internal').glob('python3*.dll'))}")

        code, out, err = self.run("--version")
        self.note(f"[1] PATH 里没有 Python 时启动：退出码 {code}，输出 {out.strip()!r} {err.strip()[:160]}")
        self.check(code == 0 and out.strip().startswith("argus "), "不依赖已安装的 Python")

        code, out, err = self.run("agents")
        self.note(f"[2] agents：退出码 {code}，{len(out.splitlines())} 行 {err.strip()[:160]}")
        self.check(code == 0 and "Argus 的监视状态" in out, "agents 能列出本机的智能体")

        code, out, _ = self.run("install", "--harness", "workbuddy")
        command = self.hook_command(json.loads((self.base / "wb" / "settings.json").read_text(encoding="utf-8")), "PreToolUse")
        self.note(f"[3] install --harness workbuddy：退出码 {code}；注册到的 hook 命令 = {command}")
        self.check(code == 0 and str(self.exe) in command, "hook 命令指向解压出来的 exe（路径带空格和中文）")

        for payload, event in EVENTS:
            code, _, err = self.run("hook", "--harness", "workbuddy", "--event", event, stdin=json.dumps(payload).encode())
            self.check(code == 0 and not err.strip(), f"hook {event} 写入（退出码 {code}）{err.strip()[:120]}")
        code, out, _ = self.run("list", "--hook-only")
        code_v, out_v, _ = self.run("verify")
        self.note(f"[4] list：退出码 {code}；verify：退出码 {code_v}，{' / '.join(out_v.splitlines()[:1] + out_v.splitlines()[2:3])}")
        self.check(code == 0 and SID[:10] in out and PROMPT in out, f"list 列出了会话，名称是首条指令“{PROMPT}”")
        self.check(code_v == 0 and f"记录数  {len(EVENTS)}" in out_v and "完整 ✓" in out_v, "哈希链校验通过")

        code, out, _ = self.run("doctor")
        self.note(f"[5] doctor：退出码 {code}；{self.row(out, 'WorkBuddy / user')[:200]}")
        self.check("hook 程序不存在" not in out, "doctor 没有误报“hook 程序不存在”")

        code, out, _ = self.run("install", "--harness", "zcode", "--scope", "user")
        entry = json.loads((self.base / "zc" / "cli" / "config.json").read_text(encoding="utf-8"))["hooks"]["events"]["PreToolUse"][0]["hooks"][0]
        self.note(f"[6] install --harness zcode --scope user：退出码 {code}；命令 = {entry['command']} {entry['args'][:2]}…")
        self.check(code == 0 and entry["command"] == str(self.exe) and entry["args"][0] == "hook", "ZCode 用户级配置写好了，命令指向同一个 exe")

        moved = self.dest.with_name("Argus 工具-已移动")
        self.dest.rename(moved)
        self.exe = moved / "argus" / "argus.exe"
        code, out, _ = self.run("doctor")
        self.note(f"[7] 把目录移走之后做诊断：{self.row(out, 'WorkBuddy / user')[:150]}")
        self.check("hook 程序不存在" in self.row(out, "WorkBuddy / user"), "移动目录后 doctor 如实报出“hook 程序不存在”")
        self.run("install", "--harness", "workbuddy")
        command = self.hook_command(json.loads((self.base / "wb" / "settings.json").read_text(encoding="utf-8")), "PreToolUse")
        code, out, _ = self.run("doctor")
        self.note(f"    在新位置重新 install 之后：{self.row(out, 'WorkBuddy / user')[:150]}")
        self.check(str(self.exe) in command and "hook 程序不存在" not in self.row(out, "WorkBuddy / user"),
                   "重新 install 之后 WorkBuddy 的 hook 指向新位置，诊断恢复正常")
        self.check("hook 程序不存在" in self.row(out, "ZCode / user"), "没有重新 install 的 ZCode 仍指向旧位置，doctor 照实报出")

        real_home = Path.home() / ".argus"
        if real_home.is_dir() and any(real_home.glob("log/events-*.jsonl")):
            history = self.base / "history-copy"
            shutil.copytree(real_home, history)
            try:
                e2 = dict(self.env, ARGUS_HOME=str(history))
                code, out_v, _ = self.run("verify", e=e2)
                _, out_l, _ = self.run("list", "--hook-only", e=e2)
                self.note(f"[8] 把 ~/.argus 整个拷到别处再校验：退出码 {code}，{' / '.join(out_v.splitlines()[:1] + out_v.splitlines()[2:3])}")
                self.check(code == 0 and "完整 ✓" in out_v and "个会话" in out_l, "历史记录拷到别处后哈希链完整、会话照常列出")
            finally:
                shutil.rmtree(history, ignore_errors=True)
        else:
            self.note("[8] 本机没有 ~/.argus 的历史记录，跳过“历史记录搬家”这一项")

        port = 8793
        proc = subprocess.Popen([str(self.exe), "dashboard", "--no-browser", "--port", str(port)], env=self.env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ov = self.wait_dashboard(port)
        finally:
            proc.terminate()
            proc.wait(timeout=20)
        self.note(f"[9] 在新位置启动仪表盘：{'成功，版本 ' + ov['version'] + '，会话 ' + str(len(ov['sessions'])) if ov else '失败'}")
        self.check(bool(ov) and any(s["id"] == SID and s["title"] == PROMPT for s in ov["sessions"]), "仪表盘里能看到刚写入的会话和它的名称")
        self.double_click()

    @staticmethod
    def wait_dashboard(port: int) -> dict | None:
        for _ in range(60):
            try:
                return json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview", timeout=20).read())
            except Exception:
                time.sleep(0.5)
        return None

    def other_computer(self) -> dict:
        """再造一台"别的电脑"来验证"解压 → 双击"：独立的用户目录（里面装了 WorkBuddy、ZCode、Claude Code、Trae）、
        独立的数据目录和各宿主的配置目录——检测和接入都落不到这台机器真实的东西上。"""
        root = self.base / "另一台电脑"
        profile = root / "用户"
        for name in (".workbuddy", ".zcode", ".claude", ".trae-cn"):
            (profile / name).mkdir(parents=True)
        data = root / "argus-data"
        data.mkdir()
        (data / "config.json").write_text(json.dumps({"dashboard_port": self.port}), encoding="utf-8")
        noop = root / "noop-browser.cmd"                 # 双击会去打开浏览器：换成什么都不做的一个程序
        noop.write_text("@echo off\r\nrem %*\r\n", encoding="ascii")
        env = dict(self.env, USERPROFILE=str(profile), HOME=str(profile), APPDATA=str(profile / "AppData" / "Roaming"),
                   LOCALAPPDATA=str(profile / "AppData" / "Local"), ARGUS_HOME=str(data), BROWSER=str(noop),
                   ZCODE_LOG_DIR=str(root / "zcode-log"))
        config = root / "config"
        for var in ("WORKBUDDY_CONFIG_DIR", "ZCODE_CONFIG_DIR", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME",
                    "CODEBUDDY_CONFIG_DIR", "QODER_CONFIG_DIR"):
            env[var] = str(config / var.lower())
        return {"env": env, "config": config}

    def double_click(self) -> None:
        pc = self.other_computer()
        code, out, err = self.run("start", "--no-dashboard", e=pc["env"])
        self.note(f"[10] 另一台电脑上运行（双击之后做的那几步）：退出码 {code}，{len(out.splitlines())} 行 {err.strip()[:120]}")
        self.note("\n".join("      " + line for line in out.splitlines() if line.strip()))
        self.check(code == 0 and all(x in out for x in ("① 检测", "✓ WorkBuddy", "✓ ZCode", "✓ Claude Code", "③ 监视")),
                   "自动检测出装了的智能体，并接入了能接入的三个")
        self.check("Trae" in out and "无法监视" in out, "无法监视的（Trae）如实列出")
        wb = json.loads((pc["config"] / "workbuddy_config_dir" / "settings.json").read_text(encoding="utf-8"))
        zc = json.loads((pc["config"] / "zcode_config_dir" / "cli" / "config.json").read_text(encoding="utf-8"))
        cl = json.loads((pc["config"] / "claude_config_dir" / "settings.json").read_text(encoding="utf-8"))
        self.check(str(self.exe) in self.hook_command(wb, "PreToolUse") and zc["hooks"]["enabled"] is True
                   and str(self.exe) in self.hook_command(cl, "PreToolUse"), "三个宿主的 hook 都指向解压出来的 exe")
        self.check(not (pc["config"] / "codex_home").exists() and not (pc["config"] / "copilot_home").exists(), "没装的宿主（Codex、Copilot）不被碰")
        code, out, _ = self.run("start", "--no-dashboard", e=pc["env"])
        self.check(code == 0 and "之前已经接入，不用动" in out and "没有需要接入的" in out, "再运行一次不会重复接入")
        self.run("uninstall", "--harness", "claude", e=pc["env"])
        code, out, _ = self.run("start", "--no-dashboard", e=pc["env"])
        self.check(code == 0 and "按你的设置不自动接入" in out and "✓ Claude Code" not in out, "卸载过的宿主（Claude Code）不再自动接入")

        proc = subprocess.Popen([str(self.exe)], env=pc["env"], cwd=str(self.base), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ov = self.wait_dashboard(self.port)
        finally:
            proc.terminate()
            proc.wait(timeout=20)
        self.note(f"[11] 不带任何参数运行（= 双击 argus.exe）：{'界面已启动，版本 ' + ov['version'] if ov else '失败'}")
        self.check(bool(ov) and ov.get("app") == "argus", "双击就打开了监视界面")

        current = self.exe.parents[1]                  # 程序在 <目录>\argus\argus.exe；第 [7] 步已经挪过一次
        moved = current.with_name(current.name + "-挪了位置")
        current.rename(moved)
        self.dest, self.exe = moved, moved / "argus" / "argus.exe"
        code, out, _ = self.run("start", "--no-dashboard", e=pc["env"])
        self.note(f"[12] 挪了目录之后直接再运行一次：{self.row(out, 'ZCode')[:150]}")
        self.check(code == 0 and out.count("已改为指向现在这份") == 2 and "✓ Claude Code" not in out,
                   "失效的 hook 自动改指向新位置（卸载过的那个仍然不动）")
        _, out, _ = self.run("doctor", e=pc["env"])
        self.check("hook 程序不存在" not in out, "doctor 不再报“hook 程序不存在”")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    check = Check(Path(argv[1]).resolve())
    try:
        check.everything()
    finally:
        shutil.rmtree(check.base, ignore_errors=True)
    print("\n".join(check.report))
    print("\n结论：" + ("全部通过" if not check.failures else f"{len(check.failures)} 项未通过：" + "；".join(check.failures)))
    return 1 if check.failures else 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main(sys.argv))
