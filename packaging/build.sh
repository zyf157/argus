#!/usr/bin/env bash
# 打包 Argus：在哪个系统上运行，就产出哪个系统的程序。
#
#   Windows（Git Bash / PowerShell 里用 bash packaging/build.sh）
#       → dist/argus/argus.exe
#   macOS / Linux
#       → dist/argus/argus
#
# 需要 Python 3.10+ 与 pyinstaller（脚本会自动安装）。产物是一个自包含的目录，拷到别的机器上不需要装 Python。
# 注意：PyInstaller 不能跨平台打包——Windows 的程序必须在 Windows 上构建，macOS 的必须在 macOS 上构建
# （CI 配置见 .github/workflows/release.yml）。
set -euo pipefail

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python          # Windows 上通常只有 python，没有 python3

"$PYTHON" -m pip install --quiet --upgrade pyinstaller
"$PYTHON" -m PyInstaller packaging/Argus.spec --noconfirm --clean --distpath dist --workpath build

echo
echo "打包完成："
case "$(uname -s)" in
  CYGWIN*|MINGW*|MSYS*) echo "  dist/argus/argus.exe" ;;
  *) echo "  dist/argus/argus" ;;
esac
echo "验证："
if [ -x dist/argus/argus.exe ]; then dist/argus/argus.exe --version; else dist/argus/argus --version; fi
