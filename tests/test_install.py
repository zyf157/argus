"""hook 注册 / 卸载：只增删自己的条目，别人的配置原样保留，写入前备份。各家宿主的配置格式也在这里验证。"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import TempHome  # noqa: E402

from argus import install  # noqa: E402
from argus import hosts as argus_hosts  # noqa: E402
from argus.store import AuditLog  # noqa: E402

OTHER_HOOK = {"matcher": "Bash", "hooks": [{"type": "process", "command": "python", "args": ["C:/tools/other-hook.py"]}]}


class InstallTests(TempHome):
    def setUp(self):
        super().setUp()
        self.ws = self.home / "proj"
        (self.ws / ".zcode").mkdir(parents=True)
        self.paths = {
            ("zcode", "user"): self.home / "zcode-user.json",
            ("zcode", "workspace"): self.ws / ".zcode" / "config.json",
            ("claude", "user"): self.home / "claude-user.json",
            ("claude", "workspace"): self.ws / ".claude" / "settings.json",
        }
        patcher = mock.patch.object(install, "config_path", side_effect=lambda harness, scope, workspace=None: self.paths.get(
            (harness, scope), self.home / f"{harness}-{scope}.json"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def read(self, key) -> dict:
        path = self.paths.get(key, self.home / f"{key[0]}-{key[1]}.json")   # 新增宿主：默认路径与 config_path 的替身一致
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def test_install_registers_all_seven_events(self):
        info = install.install("zcode", "user")
        hooks = self.read(("zcode", "user"))["hooks"]
        self.assertTrue(hooks["enabled"])
        self.assertEqual(sorted(hooks["events"]), sorted(install.ZCODE_EVENTS))
        self.assertEqual(len(install.ZCODE_EVENTS), 7)
        entry = hooks["events"]["PreToolUse"][0]["hooks"][0]
        self.assertEqual(entry["type"], "process")
        self.assertTrue(Path(entry["command"]).is_absolute())             # 用绝对路径的 Python，不依赖 PATH
        self.assertEqual(entry["args"][0], "-I")                           # 隔离模式：不受 PYTHON* 环境变量影响
        self.assertTrue(Path(entry["args"][1]).is_absolute())
        self.assertTrue(entry["args"][1].endswith("hook.py"))
        self.assertEqual(info["events"], install.ZCODE_EVENTS)
        self.assertIn("新开一个会话", info["note"])

    def test_existing_hooks_and_settings_are_preserved(self):
        key = ("zcode", "workspace")
        self.paths[key].write_text(json.dumps({"model": "some-model", "hooks": {"enabled": True, "events": {"PreToolUse": [OTHER_HOOK]}}}), encoding="utf-8")
        install.install("zcode", "workspace")
        data = self.read(key)
        self.assertEqual(data["model"], "some-model")
        pre = data["hooks"]["events"]["PreToolUse"]
        self.assertIn(OTHER_HOOK, pre)                                     # 别人的 hook 原样保留
        self.assertEqual(sum("argus" in json.dumps(g).lower() for g in pre), 1)
        self.assertTrue(self.paths[key].with_suffix(".json.argus-backup").exists())   # 写入前备份

    def test_install_fails_on_an_unreadable_or_invalid_config_without_changing_its_bytes(self):
        path = self.paths[("zcode", "user")]
        original = '{"model":"keep", 不是合法 JSON\n'.encode("utf-8")
        path.write_bytes(original)
        with self.assertRaises(ValueError):
            install.install("zcode", "user")
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(path.with_suffix(".json.argus-backup").exists())       # 没读清楚就不能备份后重写
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            with self.assertRaises(OSError):
                install.install("zcode", "user")
        self.assertEqual(path.read_bytes(), original)

    def test_install_does_not_replace_hooks_or_events_that_have_the_wrong_type(self):
        path = self.paths[("zcode", "user")]
        for data in ({"hooks": ["not", "an", "object"]}, {"hooks": {"events": ["not", "an", "object"]}}, ["not", "an", "object"]):
            with self.subTest(data=data):
                original = json.dumps(data).encode("utf-8")
                path.write_bytes(original)
                with self.assertRaises(ValueError):
                    install.install("zcode", "user")
                self.assertEqual(path.read_bytes(), original)

    def test_status_tolerates_a_broken_config(self):
        path = self.paths[("zcode", "user")]
        for original in (b"{not json", b'{"hooks": []}', b'{"hooks": {"events": []}}'):
            with self.subTest(original=original):
                path.write_bytes(original)
                rows = {(r["harness"], r["scope"]): r for r in install.status(self.ws)}
                self.assertTrue(rows[("zcode", "user")]["exists"])
                self.assertFalse(rows[("zcode", "user")]["installed"])

    def test_install_is_idempotent(self):
        install.install("zcode", "user")
        install.install("zcode", "user")
        install.install("zcode", "user")
        events = self.read(("zcode", "user"))["hooks"]["events"]
        self.assertTrue(all(len(lst) == 1 for lst in events.values()))

    def test_uninstall_removes_only_ours(self):
        key = ("zcode", "workspace")
        self.paths[key].write_text(json.dumps({"model": "some-model", "hooks": {"enabled": True, "events": {"PreToolUse": [OTHER_HOOK]}}}), encoding="utf-8")
        install.install("zcode", "workspace")
        info = install.uninstall("zcode", "workspace")
        self.assertEqual(info["removed"], 7)
        data = self.read(key)
        self.assertEqual(data["model"], "some-model")
        self.assertEqual(data["hooks"]["events"], {"PreToolUse": [OTHER_HOOK]})

    def test_uninstall_leaves_no_empty_hooks_key(self):
        install.install("zcode", "user")
        self.assertEqual(install.uninstall("zcode", "user")["removed"], 7)
        self.assertEqual(self.read(("zcode", "user")), {})                   # 不留下 hooks.timeoutMs 这种空壳：
        #                                                                    # 留着的话，ZCode 对工作区配置还会照样报"有待审核的 hook"
        self.paths[("zcode", "user")].write_text(json.dumps({"hooks": {"enabled": True, "maxOutputBytes": 4096, "events": {}}}), encoding="utf-8")
        install.install("zcode", "user")
        install.uninstall("zcode", "user")
        self.assertEqual(self.read(("zcode", "user")), {"hooks": {"maxOutputBytes": 4096}})   # 用户自己设的其它键原样保留

    def test_uninstall_when_nothing_is_installed(self):
        self.assertEqual(install.uninstall("zcode", "user")["removed"], 0)

    def test_claude_code_format(self):
        install.install("claude", "user")
        hooks = self.read(("claude", "user"))["hooks"]                    # Claude Code：事件直接挂在 hooks 下
        self.assertEqual(sorted(hooks), sorted(install.CLAUDE_EVENTS))
        self.assertGreater(len(install.CLAUDE_EVENTS), 7)                  # SubagentStop / SessionEnd …
        entry = hooks["PreToolUse"][0]
        self.assertEqual(entry["matcher"], "*")
        self.assertIn("hook.py", entry["hooks"][0]["command"])
        install.uninstall("claude", "user")
        self.assertEqual(self.read(("claude", "user")), {})

    def test_refreshing_the_copy_never_removes_the_hook(self):
        """重新同步副本时 hook 可能正被宿主调用：不能先删目录再拷，要逐个文件原子替换。"""
        src = self.home / "source" / "argus"
        src.mkdir(parents=True)
        (src / "hook.py").write_text("# version 1", encoding="utf-8")
        (src / "gone.py").write_text("x = 1", encoding="utf-8")
        with mock.patch.object(install, "__file__", str(src / "install.py")):
            hook = install.ensure_copy()
            self.assertEqual(hook, self.home / "app" / "argus" / "hook.py")
            stale, cache = hook.parent / "gone.py", hook.parent / "__pycache__"
            cache.mkdir()
            (cache / "hook.cpython-313.pyc").write_bytes(b"cache")
            (src / "hook.py").write_text("# version 2", encoding="utf-8")
            (src / "gone.py").unlink()
            with mock.patch.object(install.os, "replace", side_effect=OSError("locked")):
                with self.assertRaises(OSError):
                    install.ensure_copy()
            self.assertEqual(hook.read_text(encoding="utf-8"), "# version 1")       # 替换没成功：旧文件原样还在
            self.assertEqual(list(hook.parent.glob("*.argus-tmp")), [])
            install.ensure_copy()
        self.assertEqual(hook.read_text(encoding="utf-8"), "# version 2")
        self.assertFalse(stale.exists())                                           # 源码里已经没有的文件被清掉
        self.assertTrue((cache / "hook.cpython-313.pyc").exists())                  # 运行时缓存不动

    def test_copy_installs_from_outside_the_workspace(self):
        info = install.install("zcode", "workspace", copy_app=True)
        self.assertTrue(Path(info["hook"]).is_absolute())
        self.assertTrue(Path(info["hook"]).is_relative_to(self.home / "app"))   # ~/.argus/app/…：工作区里的 AI 改不到
        self.assertTrue(Path(info["hook"]).exists())
        self.assertTrue((Path(info["hook"]).parent / "rules" / "shell.py").exists())
        self.assertFalse(list(Path(info["hook"]).parent.rglob("__pycache__")))

    def test_status_reports_installation(self):
        install.install("zcode", "workspace")
        rows = {(r["harness"], r["scope"]): r for r in install.status(self.ws)}
        self.assertTrue(rows[("zcode", "workspace")]["installed"])
        self.assertEqual(rows[("zcode", "workspace")]["events"], sorted(install.ZCODE_EVENTS))
        self.assertFalse(rows[("zcode", "user")]["installed"])
        self.assertFalse(rows[("claude", "workspace")]["installed"])

    # ---- ZCode / Claude Code 之外的宿主 ----
    def test_workbuddy_uses_the_claude_format_in_its_own_settings(self):
        path = self.home / "workbuddy-user.json"                              # ~/.workbuddy/settings.json
        path.write_text(json.dumps({"sandbox": {"networkDenyAllMigrated": True}, "enabledPlugins": {"a@b": True}}),
                        encoding="utf-8")
        info = install.install("workbuddy", "user")
        data = self.read(("workbuddy", "user"))
        self.assertTrue(path.with_suffix(".json.argus-backup").exists())     # 改别人家的配置之前先备份
        self.assertEqual(data["sandbox"], {"networkDenyAllMigrated": True})       # WorkBuddy 自己的设置原样保留
        hooks = data["hooks"]
        self.assertEqual(sorted(hooks), sorted(argus_hosts.get("workbuddy").events))
        command = hooks["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn('"--harness" "workbuddy"', command)                       # 显式告诉 hook 自己是哪个宿主、哪个事件
        self.assertIn('"--event" "PreToolUse"', command)
        self.assertIn("hook.py", command)
        self.assertIn("重启 WorkBuddy", info["note"])
        install.install("workbuddy", "user")
        self.assertTrue(all(len(lst) == 1 for lst in self.read(("workbuddy", "user"))["hooks"].values()))

    def test_codex_writes_a_standalone_hooks_file(self):
        install.install("codex", "user")
        data = self.read(("codex", "user"))
        self.assertEqual(list(data), ["hooks"])
        self.assertEqual(data["hooks"]["PreToolUse"][0]["matcher"], ".*")
        self.assertEqual(data["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"], 20)
        install.uninstall("codex", "user")
        self.assertEqual(self.read(("codex", "user")), {})

    def test_copilot_flat_structure_and_exit_code_wrapper(self):
        host = argus_hosts.get("copilot")
        install.install("copilot", "user")
        data = self.read(("copilot", "user"))
        self.assertEqual(data["version"], 1)
        self.assertEqual(sorted(data["hooks"]), sorted(host.event_key(e) for e in host.events))   # Copilot 自己的事件名
        hook = data["hooks"]["preToolUse"][0]                                    # 扁平结构：事件下直接就是 hook
        self.assertEqual(hook["type"], "command")
        self.assertIn("'--event' 'PreToolUse'", hook["powershell"])
        self.assertIn("exit 2 } else { exit 0 }", hook["powershell"])             # Copilot 是 fail-closed 的：只有明确拒绝才非 0
        self.assertTrue(hook["bash"].endswith("[ $? -eq 2 ] && exit 2; exit 0"))
        rows = {(r["harness"], r["scope"]): r for r in install.status(self.ws)}
        self.assertEqual(rows[("copilot", "user")]["events"], sorted(host.events))          # 对外统一用 Argus 的事件名
        self.assertTrue(rows[("copilot", "user")]["enabled"])
        info = install.uninstall("copilot", "user")
        self.assertEqual(info["removed"], 7)
        self.assertFalse((self.home / "copilot-user.json").exists())             # 这个文件只有 Argus 在用：整个删掉

    def test_workspace_scope_is_rejected_for_desktop_only_hosts(self):
        with self.assertRaises(ValueError):
            install.install("workbuddy", "workspace")

    def test_our_entries_are_recognised_in_both_packaging_forms(self):
        script = {"type": "command", "command": '"C:\\Python\\python.exe" -I "C:\\Users\\u\\.argus\\app\\argus\\hook.py"'}
        frozen = {"type": "process", "command": "C:\\Tools\\argus.exe", "args": ["hook", "--harness", "zcode"]}
        foreign = {"type": "command", "command": "python C:/tools/other-hook.py --name argus-check"}
        self.assertTrue(install._is_ours(script))
        self.assertTrue(install._is_ours(frozen))
        self.assertFalse(install._is_ours(foreign))
        self.assertEqual(install.hook_target(script), "C:\\Users\\u\\.argus\\app\\argus\\hook.py")
        self.assertEqual(install.hook_target(frozen), "C:\\Tools\\argus.exe")

    def test_hook_target_keeps_paths_that_contain_spaces(self):
        """回归：安装目录或用户目录带空格时（C:\\Program Files、C:\\Users\\Li Ming），曾按空白切命令、把路径截断，
        doctor 误报"hook 程序不存在"——注册是好的，却被说成坏了。四种配置格式都要认得。"""
        exe = r"C:\Program Files\Argus 工具\argus.exe"
        script = r"C:\Users\Li Ming\.argus\app\argus\hook.py"
        cases = [
            ({"type": "command", "command": install._quote([r"D:\py3.13\python.exe", "-I", script, "--harness", "workbuddy", "--event", "PreToolUse"])}, script),
            ({"type": "process", "command": exe, "args": ["hook", "--harness", "zcode", "--event", "PreToolUse"]}, exe),
            ({"type": "command", "command": install._quote([exe, "hook", "--harness", "codex", "--event", "Stop"]), "timeout": 20}, exe),
            ({"type": "command", "timeoutSec": 20, **install._copilot_scripts([exe, "hook", "--harness", "copilot", "--event", "preToolUse"])}, exe),
        ]
        for entry, expected in cases:
            with self.subTest(keys=sorted(entry)):
                self.assertTrue(install._is_ours(entry))                      # 还认得出这是 Argus 的条目
                self.assertEqual(install.hook_target(entry), expected)

    def test_doctor_does_not_report_a_missing_program_when_the_path_has_spaces(self):
        """打包后的程序放在带空格的目录里：注册之后 doctor 不能说 hook 程序不存在。"""
        import os

        from argus import doctor

        exe = self.home / "Program Files" / "Argus 工具" / "argus.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"")
        env = mock.patch.dict(os.environ, {"ZCODE_LOG_DIR": str(self.home / "zcode-log")})      # 不去读这台机器上真实的宿主日志
        env.start()
        self.addCleanup(env.stop)
        with mock.patch.object(argus_hosts, "frozen", return_value=True), mock.patch.object(sys, "executable", str(exe)):
            info = install.install("workbuddy", "user")
            self.assertEqual(info["hook"], str(exe))
            row = next(c for c in doctor.run(self.home) if c[1] == "WorkBuddy / user")
        self.assertNotIn("hook 程序不存在", row[2])

    @unittest.skipUnless(shutil.which("powershell"), "需要 PowerShell")
    def test_copilot_wrapper_is_fail_open_in_a_real_powershell(self):
        """Copilot 的 preToolUse hook 出错就拒绝工具调用。真实地跑一遍包装：Argus 不存在时必须返回 0。"""
        hook = install.source_hook()
        argv = [sys.executable, "-I", str(hook), "--harness", "copilot", "--event", "PreToolUse"]
        scripts = install._copilot_scripts(argv)
        payload = json.dumps({"sessionId": "sess_ps", "cwd": str(self.ws), "toolName": "Bash", "toolArgs": {"command": "echo hi"}}).encode()
        proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", scripts["powershell"]],
                              input=payload, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        records = AuditLog(self.home).read_all()
        self.assertEqual([r["event"] for r in records], ["PreToolUse"])          # stdin 原样传到了 Argus
        self.assertEqual(records[0]["harness"], "copilot")
        self.assertEqual(records[0]["data"]["tool_input"], {"command": "echo hi"})
        missing = install._copilot_scripts([str(self.home / "nope" / "python.exe"), "-I", str(hook)])
        proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", missing["powershell"]],
                              input=b"{}", capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))   # 找不到 Argus：放行，不卡住用户


class DefaultWorkspaceTests(TempHome):
    """回归：在项目的子目录里运行 doctor，曾把子目录当成工作区根目录，误报"未注册 hook"。"""

    def setUp(self):
        super().setUp()
        self.root = self.home / "proj"
        self.sub = self.root / "packages" / "tool"
        self.sub.mkdir(parents=True)
        patcher = mock.patch.object(install.Path, "cwd", return_value=self.sub)
        patcher.start()
        self.addCleanup(patcher.stop)
        home = mock.patch.object(install.Path, "home", return_value=self.home)   # 向上搜索不能越出沙盒、碰到真实用户配置
        home.start()
        self.addCleanup(home.stop)
        env = mock.patch.dict("os.environ", {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        import os
        os.environ.pop("ZCODE_PROJECT_DIR", None)

    def test_explicit_wins(self):
        self.assertEqual(install.default_workspace(str(self.home / "elsewhere")), self.home / "elsewhere")

    def test_walks_up_to_the_nearest_workspace_config(self):
        (self.root / ".zcode").mkdir()
        (self.root / ".zcode" / "config.json").write_text("{}", encoding="utf-8")
        self.assertEqual(install.default_workspace(), self.root)                 # 当前目录是子目录 tool/
        self.assertEqual(install.default_workspace(), self.root)

    def test_nearest_ancestor_wins_over_a_higher_one(self):
        for folder in (self.root, self.home):
            (folder / ".zcode").mkdir()
            (folder / ".zcode" / "config.json").write_text("{}", encoding="utf-8")
        self.assertEqual(install.default_workspace(), self.root)

    def test_walks_up_to_the_current_hosts_workspace_file(self):
        claude = argus_hosts.get("claude")
        (self.root / ".claude").mkdir()
        (self.root / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
        (self.sub / ".zcode").mkdir()
        (self.sub / ".zcode" / "config.json").write_text("{}", encoding="utf-8")
        self.assertEqual(install.default_workspace(host=claude), self.root)        # 别的宿主的配置不能抢先把子目录当成根
        self.assertEqual(install.default_workspace(), self.sub)

    def test_first_install_uses_the_nearest_git_root_before_environment_fallback(self):
        import os
        (self.root / ".git").mkdir()
        os.environ["ZCODE_PROJECT_DIR"] = str(self.home / "elsewhere")
        self.assertEqual(install.default_workspace(host=argus_hosts.get("claude")), self.root)

    def test_falls_back_to_host_environment_then_cwd(self):
        import os
        self.assertEqual(install.default_workspace(), self.sub)                  # 什么都没找到：当前目录
        os.environ["ZCODE_PROJECT_DIR"] = str(self.root)
        self.assertEqual(install.default_workspace(), self.root)                 # 宿主告诉了工作区在哪


if __name__ == "__main__":
    sys.exit(unittest.main())
