#!/usr/bin/env sh
# Argus 启动器（Git Bash / Linux / macOS）：./argus.sh list / report / watch / dashboard ...
# 等价于  PYTHONPATH=<本目录> python -X utf8 -m argus "$@"
here="$(cd "$(dirname "$0")" && pwd)"

# 选一个"真的能跑"的 Python 3：Windows 上的 python3 常常只是应用商店的占位程序（退出码 49），所以必须实际试一下。
PYTHON_ARGS=""
if [ -z "$PYTHON" ]; then
    for candidate in python python3 py; do
        if ! command -v "$candidate" >/dev/null 2>&1; then
            continue
        fi
        PYTHON="$candidate"
        if [ "$candidate" = py ]; then
            PYTHON_ARGS="-3"                         # 程序与参数分开：最后不能把 "py -3" 当成一个可执行文件名
        else
            PYTHON_ARGS=""
        fi
        # PYTHON_ARGS 只会是空或固定的 -3，需要按参数拆分；PYTHON 本身必须加引号以支持带空格的路径。
        # shellcheck disable=SC2086
        if "$PYTHON" $PYTHON_ARGS -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" >/dev/null 2>&1; then
            break
        fi
        PYTHON=""
        PYTHON_ARGS=""
    done
fi
if [ -z "$PYTHON" ]; then
    echo "argus: 找不到可用的 Python 3（需要 python / python3 / py）。也可以用环境变量 PYTHON 指定解释器。" >&2
    exit 127
fi
# shellcheck disable=SC2086
PYTHONPATH="$here${PYTHONPATH:+:$PYTHONPATH}" exec "$PYTHON" $PYTHON_ARGS -X utf8 -m argus "$@"
