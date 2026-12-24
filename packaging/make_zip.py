"""把 dist/argus 压成发布用的 zip（顶层目录是 argus/）。用法：python make_zip.py <dist/argus> <输出.zip>"""
import os
import sys
import zipfile
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])
count = 0
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(src, "argus/")
    for folder, dirs, files in os.walk(src):
        dirs.sort()
        for name in sorted(files):
            path = Path(folder) / name
            z.write(path, "argus/" + path.relative_to(src).as_posix())
            count += 1
print(f"{count} files -> {out} ({out.stat().st_size / 1048576:.1f} MB)")
