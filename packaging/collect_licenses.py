"""把预编译包里带的外部组件的许可文本收进 dist/argus/LICENSES/。

包里除了 Argus（MITNC-1.0 许可证），还有 CPython（Python 软件基金会许可证）和 PyInstaller 的引导程序
（GPL v2 + 引导程序例外）。它们的许可条款要求再分发时附上许可文本，所以发布包里必须带着。
哪一份找不到就直接报错退出：宁可构建失败，也不发一个不合规的包。

用法：python packaging/collect_licenses.py dist/argus
"""
import importlib.metadata as metadata
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "PYTHON SOFTWARE FOUNDATION"

NOTICE = """这个目录里是预编译包自带的第三方组件的许可文本。Argus 本身以 MITNC-1.0 许可证发布（Argus-MITNC.txt）：
和 MIT 一样可以自由使用、修改、商用，唯独 Anthropic 及其关联方、它们拥有或控制的模型和产品不在授权范围内。

Python-LICENSE.txt       CPython —— Python 软件基金会许可证（PSF License Version 2.0）。
                         Windows / macOS 上的 CPython 发行版还带有或链接了别的第三方组件（例如 OpenSSL、libffi、
                         bzip2、xz、zlib、SQLite、expat），它们各自适用其项目的许可证。
PyInstaller-COPYING.txt  PyInstaller 的引导程序和加载模块 —— GPL v2 或更新版本，附带"引导程序例外"：
                         用 PyInstaller 打包出来的程序可以按它自己的许可证分发。

The files in this directory are the license texts of third-party components bundled with the prebuilt
package. Argus itself is released under the MIT + No Claude License, MITNC-1.0 (Argus-MITNC.txt).
"""


def _named(name: str, *folders: Path) -> list[Path]:
    """这些目录下叫这个名字的文件（不分大小写）。"""
    found = []
    for folder in folders:
        try:
            found += [item for item in folder.iterdir() if item.is_file() and item.name.lower() == name]
        except OSError:
            continue
    return found


def _is_psf_license(path: Path) -> bool:
    try:
        return MARKER in path.read_text(encoding="utf-8", errors="replace")[:6000].upper()
    except OSError:
        return False


def python_license() -> Path | None:
    """CPython 的许可文本：Windows / macOS 的安装包放在安装目录，源码编译的放在标准库目录。"""
    stdlib = Path(os.path.dirname(os.__file__))
    prefixes = {Path(sys.base_prefix), Path(sys.prefix)}
    for name in ("license.txt", "license"):
        for found in _named(name, *sorted(prefixes), stdlib):
            if _is_psf_license(found):
                return found
    return None


def pyinstaller_license() -> Path | None:
    try:
        dist = metadata.distribution("pyinstaller")
    except metadata.PackageNotFoundError:
        return None
    for file in dist.files or []:
        name = str(file).replace("\\", "/").lower()
        if name.endswith(("copying.txt", "copying")) and "/licenses/" in name:
            return Path(dist.locate_file(file))
    return None


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    target = Path(argv[1]).resolve() / "LICENSES"
    sources = {"Argus-MITNC.txt": ROOT / "LICENSE", "Python-LICENSE.txt": python_license(),
               "PyInstaller-COPYING.txt": pyinstaller_license()}
    missing = [name for name, path in sources.items() if path is None or not Path(path).is_file()]
    if missing:
        print(f"找不到许可文本：{'、'.join(missing)}。CPython 的在它的安装目录下（LICENSE.txt），"
              f"PyInstaller 的在它的包里（pip show -f pyinstaller 可查）。", file=sys.stderr)
        return 1
    target.mkdir(parents=True, exist_ok=True)
    for name, path in sources.items():
        shutil.copyfile(path, target / name)
    (target / "README.txt").write_text(NOTICE, encoding="utf-8")
    print(f"许可文本已放进 {target}：" + "、".join(f"{name}（{Path(path).name}）" for name, path in sources.items()))
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main(sys.argv))
