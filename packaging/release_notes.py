"""从 CHANGELOG.md 里取出某个版本那一段，前面加上固定的下载 / 安装说明，输出成 Release 说明。

用法：python packaging/release_notes.py <版本号>            （不带 v，例如 0.4.2）
CHANGELOG.md 里没有这个版本的条目时退出码为 1：宁可发布失败，也不发一个说不清改了什么的版本。
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def section(changelog: str, version: str) -> str:
    """“## <版本号>”那一段，到下一个二级标题为止。"""
    match = re.search(rf"^## {re.escape(version)}\s*$", changelog, re.M)
    if not match:
        return ""
    rest = changelog[match.end():]
    end = re.search(r"^## ", rest, re.M)
    return rest[: end.start()] if end else rest


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not re.fullmatch(r"\d+\.\d+\.\d+", argv[1]):
        print(__doc__)
        return 2
    version = argv[1]
    body = section((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), version).strip()
    if not body:
        print(f"CHANGELOG.md 里没有 “## {version}” 这一段。先补上这个版本的变更记录，再打标签。", file=sys.stderr)
        return 1
    header = (ROOT / "packaging" / "release-header.md").read_text(encoding="utf-8")
    print(header.replace("{VERSION}", version).replace("{TAG}", "v" + version))
    print(f"\n## 这个版本改了什么（v{version}）\n\n{body}")
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main(sys.argv))
