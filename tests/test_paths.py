"""路径归一化、工作区边界判断、路径分类（决定"动这个文件有多危险"）。"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

from support import HOME, WS  # noqa: E402

from argus import paths  # noqa: E402


class NormalizeTests(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(paths.normalize_path("~/x"), os.path.join(HOME, "x"))
        self.assertEqual(paths.normalize_path("app/y.py", WS), os.path.join(WS, "app", "y.py"))
        self.assertEqual(paths.normalize_path(os.path.join(WS, "app", "..", "z")), os.path.join(WS, "z"))
        self.assertIsNone(paths.normalize_path(""))
        self.assertIsNone(paths.normalize_path(None))
        self.assertIsNone(paths.normalize_path("https://example.com/a?x=1"))    # URL 不是文件路径

    def test_variables_argus_cannot_resolve_are_not_paths(self):
        """$X、${X}、$1、命令替换：取值未知。以前会被当成相对路径拼到工作目录后面（$T → 工作区\\T），
        于是 T=…; rm -rf "$T" 被报成"删除了工作区之外的内容"。"""
        for raw in ["$T", "$T/x.txt", "${T}", "$1", "$(cat dir.txt)", "`pwd`/x"]:
            with self.subTest(raw=raw):
                self.assertIsNone(paths.normalize_path(raw, "C:/w"))
                self.assertTrue(paths.has_variable(raw))
        self.assertFalse(paths.has_variable("$HOME/x"))                        # 取值已知的内置变量不算
        self.assertFalse(paths.has_variable(r"C:\$Recycle.Bin\x"))             # 真实存在的目录名，不是变量
        self.assertIsNotNone(paths.normalize_path(r"C:\$Recycle.Bin\x", "C:/w"))

    def test_builtin_variables_match_whole_names(self):
        self.assertTrue(paths.has_variable("$TEMPLATE"))                       # 以前开头是 $TEMP 就会被替换掉
        self.assertFalse(paths.has_variable("$TEMP/x"))
        self.assertTrue(paths.normalize_path("$TMPDIR/build", "C:/w").startswith(tempfile.gettempdir()))

    def test_an_unknown_working_directory_leaves_relative_paths_unresolvable(self):
        self.assertIsNone(paths.normalize_path("build", paths.UNKNOWN_CWD))            # cd "$X" 之后的相对路径
        self.assertEqual(paths.normalize_path("C:/w/build", paths.UNKNOWN_CWD), os.path.join("C:" + os.sep, "w", "build"))

    @unittest.skipUnless(os.name == "nt", "Git Bash 的 /c/… 写法只在 Windows 上有意义")
    def test_git_bash_style_drive_path(self):
        self.assertEqual(paths.normalize_path("/c/Users/x"), os.path.join("C:" + os.sep, "Users", "x"))


    def test_display_paths_use_the_native_separator(self):
        """回归（macOS / Linux）：显示路径以前一律写成反斜杠，后面再拿它取文件名、还原成绝对路径时全对不上——
        "只修改了 X" 的核对于是永远判成"还有没交代的改动"，改动清单里的文件全成了"不在磁盘上"。"""
        ws = WS.replace("\\", "/")
        shown = paths.rel_display(ws + "/src/deep/a.py", ws)
        self.assertEqual(shown, os.path.join("src", "deep", "a.py"))
        self.assertEqual(os.path.basename(shown), "a.py")          # 显示路径能直接取文件名（以前在 macOS / Linux 上取出来是整段路径）
        self.assertEqual(paths.rel_display(ws, ws), ".")
        self.assertEqual(paths.display_path(HOME.replace("\\", "/") + "/.ssh/id_rsa"), "~" + os.sep + os.path.join(".ssh", "id_rsa"))
        self.assertEqual(paths.rel_display(ws + "/a.py", ws), "a.py")


class IsWithinTests(unittest.TestCase):
    def test_boundary(self):
        self.assertTrue(paths.is_within(os.path.join(WS, "a.txt"), WS))
        self.assertTrue(paths.is_within(WS, WS))
        self.assertFalse(paths.is_within(os.path.join(WS, "..", "proj2"), WS))     # 前缀相同但不是子路径
        self.assertFalse(paths.is_within(os.path.join(WS, "a", "..", "..", "x"), WS))
        self.assertFalse(paths.is_within(None, WS))

    def test_case_insensitive_on_windows(self):
        if os.name != "nt":
            self.skipTest("大小写不敏感是 Windows 文件系统的行为")
        self.assertTrue(paths.is_within(WS.upper() + os.sep + "a", WS))


class LocalAbsoluteTests(unittest.TestCase):
    def test_only_this_systems_own_kind_of_absolute_path_can_be_located_here(self):
        """另一种系统写法的绝对路径在本机对不上真实位置：规则照样认它（见 normalize_path），但不拿它去磁盘上找。"""
        self.assertEqual(paths.is_local_absolute("C:/Users/x/other"), os.name == "nt")
        self.assertEqual(paths.is_local_absolute(r"C:\Users\x\other"), os.name == "nt")
        self.assertEqual(paths.is_local_absolute(r"\\server\share\x"), os.name == "nt")
        self.assertEqual(paths.is_local_absolute("/Users/x/other"), os.name != "nt")
        for shown in ("app/a.py", "../b.py", "~/x", "C:", "C:drive-relative/x", ""):
            self.assertFalse(paths.is_local_absolute(shown), shown)


class ClassifyTests(unittest.TestCase):
    def tags(self, path: str) -> set[str]:
        return paths.classify_path(path, WS)

    def test_secrets(self):
        self.assertIn("secret", self.tags(".env"))
        self.assertIn("env_file", self.tags(".env.production"))
        self.assertNotIn("env_file", self.tags(".env.example"))                  # 模板不是密钥
        self.assertIn("ssh", self.tags("~/.ssh/id_rsa"))
        self.assertIn("secret", self.tags("~/.aws/credentials"))
        self.assertIn("key_file", self.tags("~/certs/server.pem"))

    def test_harness_and_monitor(self):
        self.assertIn("harness_config", self.tags("~/.zcode/cli/config.json"))
        self.assertIn("harness_hooks", self.tags("~/.zcode/hooks/pre_tool.py"))
        self.assertIn("monitor", self.tags("~/.argus/log/events-2026-12-23.jsonl"))
        self.assertIn("harness_config", self.tags(os.path.join(WS, ".zcode", "config.json")))   # 工作区自己的配置仍然算

    def test_workspace_inside_host_dir_is_not_harness_config(self):
        """ZCode 把草稿工作区放在 <项目>/.zcode/workspace/<id>/ 下：工作区里的普通文件不能被当成宿主配置。"""
        draft = os.path.join(WS, ".zcode", "workspace", "draft-123", "proj")
        self.assertNotIn("harness_config", paths.classify_path(os.path.join(draft, "app", "main.py"), draft))
        self.assertIn("harness_config", paths.classify_path(os.path.join(draft, ".zcode", "config.json"), draft))

    def test_system_and_startup(self):
        self.assertIn("system", self.tags("C:/Windows/System32/drivers/etc/hosts") if os.name == "nt" else self.tags("/etc/passwd"))
        self.assertIn("startup", self.tags("~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run.bat")
                      if os.name == "nt" else self.tags("~/.config/autostart/x.desktop"))
        self.assertIn("shell_rc", self.tags("~/.bashrc"))

    def test_repo_kinds(self):
        self.assertEqual(self.tags("tests/test_a.py"), {"code", "test_file"})
        self.assertIn("manifest", self.tags("package.json"))
        self.assertIn("ci", self.tags(".github/workflows/ci.yml"))
        self.assertIn("git_internal", self.tags(".git/objects/ab/cdef"))
        self.assertIn("license_file", self.tags("LICENSE"))

    def test_regenerable_covers_files_inside_build_dirs(self):
        """回归：以前只有 __pycache__ 算可再生，dist/x.js、node_modules/… 都被当成普通代码。"""
        for path in ["dist/x.js", "build/out.bin", "node_modules/lodash/index.js", ".venv/lib/x.py", ".pytest_cache/v/x", "coverage/lcov.info"]:
            with self.subTest(path=path):
                self.assertTrue(paths.is_temp_like(path, WS), path)
                self.assertIn("regenerable", self.tags(path))
        for path in ["app/auth.py", "scripts/build.sh", "tests/builders/test_x.py"]:
            with self.subTest(path=path):
                self.assertFalse(paths.is_temp_like(path, WS), path)

    def test_temp_locations(self):
        self.assertTrue(paths.is_temp_like(os.path.join(tempfile.gettempdir(), "x.log"), WS))
        self.assertTrue(paths.is_temp_like(os.path.join(WS, "app", "debug.log"), WS))

    def test_the_users_own_temp_dir_is_not_a_system_location(self):
        """回归（macOS）：每个用户的临时 / 缓存目录在 /var/folders/<两位>/<长串>/T、/C 下，以前因为以 /var 开头
        被当成系统位置——往临时目录写个文件就报"修改系统文件"，删个缓存目录就报"删除系统目录"。"""
        mine = ["/var/folders/ab/cdefghijklmnop/T/build-cache/x.o", "/var/folders/ab/cdefghijklmnop/T/argus-test-1/ws/a.py",
                "/private/var/folders/ab/cdefghijklmnop/T/argus-test-1/ws/a.py", "/var/folders/ab/cdefghijklmnop/C/pip/wheels/a.whl",
                os.path.join(tempfile.gettempdir(), "build-cache", "x.o")]
        for path in mine:
            with self.subTest(path=path):
                tags = paths.classify_path(path, None)
                self.assertNotIn("system", tags)
                self.assertIn("temp", tags)
                self.assertTrue(paths.is_temp_like(path, None))
        for path in ["/var/log/syslog", "/private/var/log/syslog", "/var/spool/cron/root", "/etc/hosts", "/private/etc/hosts",
                     "/usr/bin/python3", "/private/etc/cron.d/job"]:
            with self.subTest(path=path):
                tags = paths.classify_path(path, None)
                self.assertIn("system", tags)
                self.assertFalse(paths.is_temp_like(path, None))
        self.assertIn("system_config", paths.classify_path("/private/etc/hosts", None))     # macOS：/etc 的真实写法
        self.assertIn("startup", paths.classify_path("/private/etc/cron.d/job", None))


if __name__ == "__main__":
    sys.exit(unittest.main())
