"""打包流程里的脚本：许可文本收集、Release 说明、变更记录和 README 与版本号是否对得上。"""
from __future__ import annotations

import importlib.metadata as metadata
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from support import ROOT  # noqa: E402

from argus import __version__  # noqa: E402

PACKAGING = ROOT / "packaging"


def run(script: str, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run([sys.executable, "-X", "utf8", str(PACKAGING / script), *args],
                          capture_output=True, text=True, encoding="utf-8", timeout=180)
    return proc


def pyinstaller_installed() -> bool:
    try:
        metadata.distribution("pyinstaller")
    except metadata.PackageNotFoundError:
        return False
    return True


class LicenseCollectionTests(unittest.TestCase):
    @unittest.skipUnless(pyinstaller_installed(), "要装了 pyinstaller 才能收集它的许可文本（打包时才装）")
    def test_the_bundled_components_license_texts_are_collected(self):
        """预编译包里带着 CPython 和 PyInstaller 的引导程序：它们的许可条款要求再分发时附上许可文本。"""
        with tempfile.TemporaryDirectory(prefix="argus-licenses-") as tmp:
            result = run("collect_licenses.py", tmp)
            self.assertEqual((result.returncode, result.stderr.strip()), (0, ""), result.stdout + result.stderr)
            files = {p.name: p.read_text(encoding="utf-8", errors="replace") for p in (Path(tmp) / "LICENSES").iterdir()}
        self.assertEqual(set(files), {"Argus-MITNC.txt", "Python-LICENSE.txt", "PyInstaller-COPYING.txt", "README.txt"})
        self.assertEqual(files["Argus-MITNC.txt"], (ROOT / "LICENSE").read_text(encoding="utf-8"))    # Argus 自己的许可证原样带上
        self.assertIn("PYTHON SOFTWARE FOUNDATION", files["Python-LICENSE.txt"].upper())          # 且确认是 PSF 的那一份
        self.assertIn("GNU GENERAL PUBLIC LICENSE", files["PyInstaller-COPYING.txt"])
        self.assertIn("MITNC-1.0", files["README.txt"])                                          # 说明里写的是 Argus 现在用的许可证

    def test_without_a_target_directory_it_prints_the_usage_and_writes_nothing(self):
        result = run("collect_licenses.py")
        self.assertEqual(result.returncode, 2)
        self.assertIn("用法", result.stdout)


class LicenseTextTests(unittest.TestCase):
    """LICENSE 是上游 MITNC-1.0 的标准原文，只换了版权行：标题、标识、三节条文都得在，不能是半份或者被改写过的。"""

    def setUp(self):
        self.text = (ROOT / "LICENSE").read_text(encoding="utf-8")

    def test_it_is_the_standard_mitnc_10_text_with_our_copyright_line(self):
        self.assertTrue(self.text.startswith("MIT + NO CLAUDE License (MITNC-1.0)\nSPDX-License-Identifier: LicenseRef-MITNC-1.0\n"))
        self.assertIn("Copyright (c) 2026 zyf157", self.text)
        for section in ("1. NOTICE AND FLOW-DOWN.", "2. NO CLAUDE EXCLUSION AND RESERVATION OF RIGHTS.", "3. DISCLAIMER."):
            self.assertIn(section, self.text)
        self.assertNotIn("The Shop", self.text)                              # 上游的版权行换掉了
        self.assertNotIn("\nMIT License\n", self.text)                       # 不是从前的 MIT 了

    def test_readme_and_release_notes_name_the_same_license(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("License-MITNC", readme)                               # 徽标
        self.assertIn("MITNC-1.0", (PACKAGING / "release-header.md").read_text(encoding="utf-8"))


class ReleaseNotesTests(unittest.TestCase):
    def test_notes_are_the_fixed_header_plus_that_versions_changelog_section(self):
        result = run("release_notes.py", __version__)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"argus-{__version__}-windows-x64.zip", result.stdout)
        self.assertIn(f"argus-{__version__}-macos-arm64.zip", result.stdout)
        self.assertNotIn("{VERSION}", result.stdout)                                     # 占位符都换掉了
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        heading = f"## {__version__}"
        self.assertIn(heading, changelog)                                                # 当前版本在变更记录里有条目
        first_line = changelog.split(heading, 1)[1].strip().splitlines()[0]
        self.assertIn(first_line, result.stdout)                                         # 说明里带着这一段
        older = changelog.split(heading, 1)[0] + changelog.split(heading, 2)[-1]         # 别的版本的段落不混进来
        for line in {ln.strip() for ln in older.splitlines() if ln.strip().startswith("## ") and ln.strip() != heading}:
            self.assertNotIn(line, result.stdout)

    def test_a_version_without_a_changelog_entry_cannot_be_released(self):
        result = run("release_notes.py", "99.99.99")
        self.assertEqual(result.returncode, 1)
        self.assertIn("CHANGELOG.md", result.stderr)


class VersionMentionsTests(unittest.TestCase):
    def test_readme_mentions_the_current_version(self):
        """版本号改了而 README 没跟着改，是发版时最常漏的一步。"""
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"当前版本 {__version__}", readme)
        self.assertIn(f"argus-{__version__}-windows-x64.zip", readme)
        self.assertIn(f"argus-{__version__}-macos-arm64.zip", readme)


SH = shutil.which("sh") or shutil.which("bash")


@unittest.skipUnless(SH, "需要 POSIX shell")
class ShellLauncherTests(unittest.TestCase):
    """启动器只用临时目录里的假解释器：验证参数怎么传，不启动 Argus、不读真实宿主配置。"""

    @staticmethod
    def executable(path: Path, body: str) -> None:
        path.write_text("#!/usr/bin/env sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)

    def run_launcher(self, env: dict, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([SH, str(ROOT / "argus.sh"), *args], capture_output=True, text=True,
                              encoding="utf-8", env=env, timeout=30)

    def test_automatic_py_selection_passes_dash_3_as_an_argument(self):
        with tempfile.TemporaryDirectory(prefix="argus-launcher-") as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for name in ("python", "python3"):
                self.executable(bin_dir / name, "exit 1")                    # 前两个候选不可用，必须继续试 py
            self.executable(bin_dir / "py", "printf '%s\\n' \"$@\"")
            env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
            env.pop("PYTHON", None)
            result = self.run_launcher(env, "list")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["-3", "-X", "utf8", "-m", "argus", "list"])

    def test_explicit_python_path_may_contain_spaces(self):
        with tempfile.TemporaryDirectory(prefix="argus-launcher-") as tmp:
            runtime = Path(tmp) / "Python Runtime"
            runtime.mkdir()
            python = runtime / "python 3"
            self.executable(python, "printf '%s\\n' \"$@\"")
            env = dict(os.environ, PYTHON=str(python))
            result = self.run_launcher(env, "report", "session id")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["-X", "utf8", "-m", "argus", "report", "session id"])


if __name__ == "__main__":
    sys.exit(unittest.main())
