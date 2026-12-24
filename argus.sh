#!/usr/bin/env sh
# Argus 启动器（Git Bash / Linux / macOS）：./argus.sh list / report / watch / dashboard ...
# 等价于  PYTHONPATH=<本目录> python -X utf8 -m argus "$@"
here="$(cd "$(dirname "$0")" && pwd)"

# 选一个"真的能跑"的 Python 3：Windows 上的 python3 常常只是应用商店的占位程序（退出码 49），所以必须实际试一下。
if [ -z "$PYTHON" ]; then
    for candidate in python python3 py; do
        if [ "$candidate" = py ]; then
            PYTHON="py -3"
        elif command -v "$candidate" >/dev/null 2>&1; then
            PYTHON="$candidate"
        else
            continue
        fi
        # shellcheck disable=SC2086
        if $PYTHON -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" >/dev/null 2>&1; then
            break
        fi
        PYTHON=""
    done
fi
if [ -z "$PYTHON" ]; then
    echo "argus: 找不到可用的 Python 3（需要 python / python3 / py）。也可以用环境变量 PYTHON 指定解释器。" >&2
    exit 127
fi
PYTHONPATH="$here${PYTHONPATH:+:$PYTHONPATH}" exec "$PYTHON" -X utf8 -m argus "$@"
