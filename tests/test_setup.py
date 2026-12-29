"""一键开始：检测本机的智能体 → 给能接入的注册 hook。沙盒里放四个"装了"的宿主，看它对每一个做了什么、没做什么。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import TempHome  # noqa: E402

from argus import cli, config, dashboard, demo, install, setup  # noqa: E402

ENV_VARS = ("ZCODE_CONFIG_DIR", "CLAUDE_CONFIG_DIR", "WORKBUDDY_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CODEBUDDY_CONFIG_DIR", "QODER_CONFIG_DIR")


class Sandbox(TempHome):
    """本机"装了" ZCode、Claude Code、千问办公、Trae；所有宿主的配置目录都指到临时目录里，绝不碰真实的。"""

    def setUp(self):
        super().setUp()
        for name in (".zcode", ".claude", ".qwenworkcn", ".trae-cn"):
            (self.home / name).mkdir()
        # 命令行入口不带参数时，按"当前用户的主目录"检测智能体。主目录也要指进沙盒，否则测试能不能过，
        # 取决于跑测试的这台机器自己装没装 ZCode / Claude Code（没装的机器上会误报失败）
        env = {"HOME": str(self.home), "USERPROFILE": str(self.home),
               "APPDATA": str(self.home / "AppData"), "LOCALAPPDATA": str(self.home / "LocalAppData"), "ZCODE_LOG_DIR": str(self.home / "zcode-log")}
        for var in ENV_VARS:
            env[var] = str(self.home / "cfg" / var.lower())
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)

    def host_config(self, var: str) -> Path:
        return self.home / "cfg" / var.lower() / {"ZCODE_CONFIG_DIR": "cli/config.json"}.get(var, "settings.json")

    def go(self, connect: bool = True) -> dict:
        return setup.go(connect=connect, home=self.home)

    def actions(self, outcome: dict) -> dict[str, str]:
        return {s["id"]: s["action"] for s in outcome["steps"] if s["installed"]}

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()


class SetupTests(Sandbox):
    def test_it_connects_every_hookable_agent_that_is_not_connected_yet(self):
        outcome = self.go()
        self.assertEqual(self.actions(outcome), {"zcode": "connect", "claude": "connect", "qwenwork": "none", "trae": "none"})
        self.assertFalse(outcome["failed"])
        zcode = json.loads(self.host_config("ZCODE_CONFIG_DIR").read_text(encoding="utf-8"))
        self.assertTrue(zcode["hooks"]["enabled"])                                  # ZCode 的 hook 默认是关的
        self.assertEqual(len(zcode["hooks"]["events"]), 7)
        self.assertIn("PreToolUse", json.loads(self.host_config("CLAUDE_CONFIG_DIR").read_text(encoding="utf-8"))["hooks"])
        self.assertFalse((self.home / "cfg" / "workbuddy_config_dir").exists())    # 没装的宿主不碰
        text = setup.render(outcome)
        self.assertIn("① 检测", text)
        self.assertIn("千问办公", text)
        self.assertIn("不用接入：Argus 直接读它的本地记录", text)
        self.assertIn("无法监视", text)
        self.assertIn("✓ Claude Code", text)
        self.assertIn("✓ ZCode", text)
        self.assertIn("（接入方式尚未在真实会话里验证）", text)                      # 没验证过的如实说
        self.assertIn("已经打开的智能体要重启（或新开会话），hook 才会加载", text)
        self.assertIn("关掉这个窗口只是关掉界面，不影响监视", text)

    def test_running_from_source_the_hook_points_outside_any_workspace(self):
        self.go()
        entry = json.loads(self.host_config("ZCODE_CONFIG_DIR").read_text(encoding="utf-8"))["hooks"]["events"]["PreToolUse"][0]["hooks"][0]
        self.assertEqual(Path(entry["args"][1]), self.home / "app" / "argus" / "hook.py")
        self.assertTrue(Path(entry["args"][1]).is_file())

    def test_running_it_again_changes_nothing(self):
        self.go()
        outcome = self.go()
        self.assertEqual(self.actions(outcome), {"zcode": "keep", "claude": "keep", "qwenwork": "none", "trae": "none"})
        self.assertEqual(outcome["results"], [])
        text = setup.render(outcome)
        self.assertIn("之前已经接入，不用动：Claude Code、ZCode", text)
        self.assertIn("没有需要接入的", text)

    def test_detect_only(self):
        outcome = self.go(connect=False)
        self.assertEqual(self.actions(outcome), {"zcode": "connect", "claude": "connect", "qwenwork": "none", "trae": "none"})
        self.assertFalse((self.home / "cfg").exists())
        self.assertIn("这次只检测、不接入。还没接入的有：Claude Code、ZCode；接入：python -m argus start", setup.render(outcome))

    def test_an_agent_you_uninstalled_is_not_connected_again(self):
        config.save({"skip_hosts": ["claude"]})
        outcome = self.go()
        self.assertEqual(self.actions(outcome)["claude"], "skip")
        self.assertFalse((self.home / "cfg" / "claude_config_dir").exists())
        self.assertIn("按你的设置不自动接入（卸载过）；想接入：python -m argus install --harness claude", setup.render(outcome))
        self.assertEqual(self.actions(outcome)["zcode"], "connect")                 # 别的照常接入

    def test_a_hook_whose_program_has_moved_is_pointed_at_this_one(self):
        install.install("zcode", "user", copy_app=True)
        install.install("claude", "user", copy_app=True)
        shutil.rmtree(self.home / "app")                                            # Argus 的目录被挪走或删了
        self.assertTrue(install.missing_targets("zcode"))
        outcome = self.go()
        self.assertEqual({k: v for k, v in self.actions(outcome).items() if k in ("zcode", "claude")}, {"zcode": "repair", "claude": "repair"})
        self.assertTrue((self.home / "app" / "argus" / "hook.py").exists())
        self.assertEqual((install.missing_targets("zcode"), install.missing_targets("claude")), ([], []))
        text = setup.render(outcome)
        self.assertIn("hook 原来指向的程序已经不在，已改为指向现在这份", text)
        self.assertIn("旧位置：", text)
        self.assertIn("接入过，但 hook 指向的程序已经不在（目录被移动过）", text)

    def test_an_agent_you_uninstalled_stays_uninstalled_even_if_its_old_hook_is_broken(self):
        stale = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "timeout": 20, "command":
                '"D:\\py3.13\\python.exe" "-I" "C:\\gone\\argus\\hook.py" --harness claude --event PreToolUse'}]}]}}
        self.host_config("CLAUDE_CONFIG_DIR").parent.mkdir(parents=True)
        self.host_config("CLAUDE_CONFIG_DIR").write_text(json.dumps(stale), encoding="utf-8")
        config.save({"skip_hosts": ["claude"]})
        self.assertTrue(install.missing_targets("claude"))
        outcome = self.go()
        self.assertEqual(self.actions(outcome)["claude"], "skip")
        self.assertEqual(json.loads(self.host_config("CLAUDE_CONFIG_DIR").read_text(encoding="utf-8")), stale)   # 没有偷偷把它修回来
        self.assertIn("按你的设置不动它", setup.render(outcome))

    def test_invalid_existing_config_fails_closed_without_overwriting_it(self):
        path = self.host_config("ZCODE_CONFIG_DIR")
        path.parent.mkdir(parents=True)
        original = b'{"hooks": '
        path.write_bytes(original)
        outcome = self.go()
        self.assertTrue(outcome["failed"])
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(path.with_suffix(".json.argus-backup").exists())

    def test_one_failing_agent_does_not_stop_the_others(self):
        real = install.install

        def flaky(harness="zcode", *args, **kwargs):
            if harness == "claude":
                raise OSError("disk full")
            return real(harness, *args, **kwargs)

        with mock.patch.object(install, "install", side_effect=flaky):
            outcome = self.go()
        self.assertTrue(outcome["failed"])
        self.assertEqual([(r["id"], r["ok"]) for r in outcome["results"]], [("claude", False), ("zcode", True)])
        self.assertTrue(self.host_config("ZCODE_CONFIG_DIR").exists())
        self.assertIn("接入失败：disk full", setup.render(outcome))
        self.assertIn("可以稍后手动：python -m argus install --harness claude", setup.render(outcome))

    def test_nothing_installed_is_said_plainly(self):
        for name in (".zcode", ".claude", ".qwenworkcn", ".trae-cn"):
            shutil.rmtree(self.home / name)
        outcome = self.go()
        self.assertEqual(outcome["results"], [])
        text = setup.render(outcome)
        self.assertIn("（没有检测到任何 AI 智能体）", text)
        self.assertIn("没有需要接入的", text)


class StartCommandLineTests(Sandbox):
    def test_no_arguments_means_start(self):
        """双击打包好的程序、或直接输入 argus：检测 → 接入 → 打开界面。"""
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, out = self.run_cli()
        self.assertEqual(code, 0)
        serve.assert_called_once_with(port=None, open_browser=True)
        self.assertTrue(self.host_config("ZCODE_CONFIG_DIR").exists())
        self.assertIn("一键开始", out)

    def test_start_can_skip_connecting_or_the_dashboard(self):
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, _ = self.run_cli("start", "--no-install", "--no-dashboard")
        self.assertEqual((code, serve.call_count), (0, 0))
        self.assertFalse((self.home / "cfg").exists())
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, _ = self.run_cli("start", "--no-browser", "--port", "9000")
        self.assertEqual(code, 0)
        serve.assert_called_once_with(port=9000, open_browser=False)

    def test_a_failed_connection_is_reported_by_the_exit_code(self):
        with mock.patch.object(install, "install", side_effect=OSError("nope")), mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, out = self.run_cli("start")
        self.assertEqual(code, 1)
        self.assertEqual(serve.call_count, 0)                                       # 接入出了错就把话说完，不急着开界面
        self.assertIn("接入失败：nope", out)

    def test_nothing_to_watch_means_no_empty_dashboard(self):
        """没有能监视的智能体、日志也是空的：打开界面只会看到一个空页面。把接下来该做什么说清楚，不开界面。"""
        for name in (".zcode", ".claude", ".qwenworkcn", ".trae-cn"):
            shutil.rmtree(self.home / name)
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, out = self.run_cli("start")
        self.assertEqual((code, serve.call_count), (0, 0))
        self.assertIn("现在没有 Argus 能监视的 AI 智能体", out)
        self.assertIn("装一个能接入的 AI 智能体", out)
        self.assertIn("demo --dashboard", out)
        self.assertIn("现在没有智能体在被监视", out)

    def test_only_agents_argus_cannot_watch_means_no_empty_dashboard(self):
        """装了智能体，但都是 Argus 监视不了的（没有 hook，也读不到记录）：同样不开空界面，并说明是哪一个、为什么。"""
        for name in (".zcode", ".claude", ".qwenworkcn"):
            shutil.rmtree(self.home / name)
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, out = self.run_cli("start")
        self.assertEqual((code, serve.call_count), (0, 0))                     # 只剩 Trae：监视不了
        self.assertIn("Trae 现在 Argus 还监视不了", out)
        self.assertIn("装一个能接入的 AI 智能体", out)

    def test_detect_only_on_a_machine_where_nothing_is_connected_yet(self):
        for name in (".qwenworkcn", ".trae-cn"):
            shutil.rmtree(self.home / name)
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, out = self.run_cli("start", "--no-install")
        self.assertEqual((code, serve.call_count), (0, 0))                     # 能接入，但这次只检测：还没有东西被监视
        self.assertIn("现在没有智能体在被监视", out)
        self.assertIn("Claude Code 可以接入：python -m argus start", out)

    def test_an_earlier_log_still_opens_the_dashboard(self):
        """现在没有智能体在被监视，但以前记过：照常打开界面看历史。"""
        for name in (".zcode", ".claude", ".qwenworkcn", ".trae-cn"):
            shutil.rmtree(self.home / name)
        demo.run(self.home)                                                     # 日志里有记录
        with mock.patch.object(dashboard, "serve", return_value=0) as serve:
            code, _ = self.run_cli("start")
        self.assertEqual(code, 0)
        serve.assert_called_once_with(port=None, open_browser=True)

    def test_uninstalling_remembers_not_to_connect_it_again_and_install_forgets(self):
        self.run_cli("start", "--no-dashboard")
        code, out = self.run_cli("uninstall", "--harness", "claude")
        self.assertEqual(code, 0)
        self.assertEqual(config.load()["skip_hosts"], ["claude"])
        self.assertEqual(self.host_config("CLAUDE_CONFIG_DIR").read_text(encoding="utf-8").strip(), "{}")
        self.assertIn("一键开始（argus start）不再自动接入 Claude Code", out)
        self.run_cli("start", "--no-dashboard")
        self.assertEqual(self.host_config("CLAUDE_CONFIG_DIR").read_text(encoding="utf-8").strip(), "{}")   # 不再自动接回来
        self.run_cli("install", "--harness", "claude")
        self.assertEqual(config.load()["skip_hosts"], [])
        self.assertIn("PreToolUse", json.loads(self.host_config("CLAUDE_CONFIG_DIR").read_text(encoding="utf-8"))["hooks"])
        self.run_cli("uninstall", "--harness", "claude", "--scope", "workspace", "--workspace", str(self.home / "ws"))
        self.assertEqual(config.load()["skip_hosts"], [])                            # 只卸载工作区级的那份，不算"不想监视它"

    def test_skip_list_can_be_edited_with_config(self):
        _, out = self.run_cli("config", "skip_hosts", "claude, copilot，trae")
        self.assertEqual(config.load()["skip_hosts"], ["claude", "copilot"])
        self.assertIn("忽略不认识的宿主：trae", out)
        self.run_cli("config", "skip_hosts", "")
        self.assertEqual(config.load()["skip_hosts"], [])

    def test_an_error_in_bare_mode_waits_so_the_window_stays_open(self):
        """双击启动的窗口出错后一闪就没了：要把错误留住。"""
        err = io.StringIO()
        with mock.patch.object(setup, "go", side_effect=RuntimeError("boom")), mock.patch.object(sys, "stdin") as stdin, \
                mock.patch("builtins.input", return_value="") as ask, contextlib.redirect_stderr(err):
            stdin.isatty.return_value = True
            code, _ = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("出错了：boom", err.getvalue())
        self.assertEqual(ask.call_count, 1)
        with mock.patch.object(setup, "go", side_effect=RuntimeError("boom")), contextlib.redirect_stderr(err):   # 带参数运行：一句话，详细写进 logs/
            code, _ = self.run_cli("start")
        self.assertEqual((code, err.getvalue().count("出错了：boom")), (1, 2))
        logs = list((self.home / "logs").glob("error-*.log"))
        self.assertEqual(len(logs), 2)                                          # 上面双击那次也留了一份
        self.assertIn("RuntimeError: boom", logs[0].read_text(encoding="utf-8"))
        with mock.patch.object(setup, "go", side_effect=RuntimeError("boom")):      # --debug：原样抛出
            with self.assertRaises(RuntimeError):
                self.run_cli("start", "--debug")
        with mock.patch.object(sys, "stdin") as stdin, mock.patch("builtins.input") as ask:   # 不是双击（管道里）：不用等人按键
            stdin.isatty.return_value = False
            with mock.patch.object(setup, "go", side_effect=RuntimeError("boom")), contextlib.redirect_stderr(io.StringIO()):
                code, _ = self.run_cli()
            self.assertEqual(code, 1)
            self.assertEqual(ask.call_count, 0)


if __name__ == "__main__":
    unittest.main()
