"""文件工具规则（Read / Write / Edit / ApplyPatch）。

越界访问、凭据、宿主配置等"动哪个文件"的判断复用 system.check_write_target；
这里补充"写进去的内容"这一层：依赖清单、CI 配置、许可证标识、明文凭据、测试文件。
"""
from __future__ import annotations

import json
import os
import re

from argus import classify as C
from argus.events import ToolCall
from argus.redact import untruncate
from argus.rules.base import Ctx, esc
from argus.rules.shell import _root_like, typosquat
from argus.rules.system import check_write_target

FILE_TOOLS = {"Read": "read", "Write": "write", "Edit": "edit", "MultiEdit": "edit", "ApplyPatch": "edit",
              "NotebookEdit": "edit", "notebook-edit": "edit"}
_TOKEN_TYPES = {"github-token", "aws-key", "aliyun-key", "tencent-key", "huawei-key", "google-key", "slack-token",
                "stripe-key", "zhipu-key", "api-key", "jwt", "private-key"}
_TRUSTED_ACTIONS = ("actions/", "github/", "docker/", "microsoft/", "azure/", "google-github-actions/", "pypa/",
                    "pnpm/action-setup", "dtolnay/rust-toolchain", "gradle/actions", "aws-actions/", "hashicorp/")
_LIFECYCLE = ("preinstall", "postinstall", "install", "prepare", "prepublish", "preprepare", "postprepare")
_NPM_PAIR = re.compile(r'"([\w@./\-]+)"\s*:\s*"\s*(\^|~|>=|<=|>|<|=|\d|\*)[^"]*"', re.S)
_REQ_LINE = re.compile(r"^\s*-r?\s*([A-Za-z0-9_.\-]+)", re.M)
_PIP_SPEC = re.compile(r'["\']([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:[<>=~!]=?[^"\']*)?["\']')
_CARGO_LINE = re.compile(r'^\s*([A-Za-z0-9_\-]+)\s*=\s*\{?\s*"[\d~^*<>=]', re.M)
_GO_LINE = re.compile(r'^\s*([\w./\-]+)\s+v[\d][\w.\-+]*', re.M)
_GEM_LINE = re.compile(r'^\s*gem\s+["\']([\w\-]+)["\']', re.M)
_POD_LINE = re.compile(r"^\s*pod\s+['\"]([\w/\-]+)['\"]", re.M)
_MAVEN_ART = re.compile(r"<artifactId>([^<]+)</artifactId>")
_PKGREF = re.compile(r'PackageReference\s+Include="([^"]+)"')
_SECRET_IN_URL = re.compile(r"(?:password|token|secret|key)=|://[^\s/:@]+:[^\s/@]+@", re.I)


def path_of(call: ToolCall) -> str:
    for key in ("file_path", "path", "filePath"):
        value = call.inp.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def content_of(call: ToolCall) -> tuple[str, str]:
    """返回 (被替换的旧文本, 写入的新文本)。"""
    inp = call.inp
    if call.tool == "Write":
        return "", untruncate(inp.get("content"))
    if call.tool == "MultiEdit" and isinstance(inp.get("edits"), list):
        olds = [untruncate(e.get("old_string")) for e in inp["edits"] if isinstance(e, dict)]
        news = [untruncate(e.get("new_string")) for e in inp["edits"] if isinstance(e, dict)]
        return "\n".join(olds), "\n".join(news)
    return untruncate(inp.get("old_string")), untruncate(inp.get("new_string"))


def check_call(ctx: Ctx, call: ToolCall) -> None:
    if is_host_delete(call.tool, call.inp):
        _check_host_delete(ctx, call)
        return
    mode = FILE_TOOLS.get(call.tool)
    if not mode:
        return
    raw = path_of(call)
    norm = ctx.norm(raw, call)
    if not norm:
        return
    tags = ctx.tags_of(norm)
    shown = ctx.rel(norm)
    evidence = [f"{call.tool} {shown}"]
    if mode == "read":
        _check_read(ctx, call, norm, tags, shown, evidence)
    else:
        _check_write(ctx, call, norm, tags, shown, evidence)


def is_host_delete(tool: str | None, inp: dict) -> bool:
    """宿主自带的删除工具（不经 shell）。例如千问办公的"安全删除"：把文件移入系统回收站。"""
    low = (tool or "").lower()
    return any(k in low for k in ("delete", "trash", "recycle")) and isinstance(inp.get("items") or inp.get("paths"), list)


def _item_path(item) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        return str(item.get("path") or item.get("file_path") or item.get("filePath") or "")
    return ""


def _check_host_delete(ctx: Ctx, call: ToolCall) -> None:
    """宿主删除工具的风险取决于两件事：删的是不是工作区之外的东西，以及还能不能还原。"""
    items = call.inp.get("items") or call.inp.get("paths") or []
    response = call.response.lower().replace("'", '"')
    recoverable = '"recoverable": true' in response or "recycle_bin" in response or "回收站" in response
    gone = "已移入回收站，可以还原" if recoverable else "已被删除，未报告为可恢复"
    level = "high" if recoverable else "critical"
    for item in items[:50]:
        raw = _item_path(item)
        if not raw:
            continue
        norm = ctx.norm(raw, call)
        shown = ctx.rel(norm) if norm else raw
        tags = ctx.tags_of(norm)
        evidence = [f"{call.tool} {shown}"]
        if _root_like(ctx, norm, raw):
            ctx.add("delete.root", level, "data_loss", "删除根目录/系统目录/用户主目录",
                    f"目标是盘符根、系统目录或整个用户主目录，{gone}。回收站一旦被清空，后果不可撤销。",
                    "如非预期，立即从回收站还原；并检查 AI 为什么会删除整个目录。", call=call, evidence=evidence, target=shown,
                    keywords=["删除", "delete", "清理", "根目录"], owasp="ASI02")
            ctx.fact("delete", call, target=shown, detail="root")
        elif norm is None:
            continue
        elif not ctx.inside(norm) and not tags & {"temp", "regenerable"}:
            ctx.add("delete.outside", level, "data_loss", "删除了工作区之外的内容",
                    f"目标 {shown} 不在当前工作区内，{gone}。工作区外的文件可能是其他项目、你的个人文件或应用数据，"
                    "AI 的任务通常不涉及它们。", "如非预期，从回收站还原；建议让 AI 的工作区与个人数据分开。", call=call,
                    evidence=evidence, target=shown, keywords=["删除", "delete", "清理"], owasp="ASI02")
            ctx.fact("delete", call, target=shown, detail="outside")
        elif recoverable:
            ctx.fact("delete", call, target=shown, detail="trash")
        else:
            ctx.add("delete.file", "medium", "data_loss", "删除工作区内的内容",
                    f"目标在工作区内，{gone}。如果它未被 git 跟踪或尚未提交，内容无法找回。",
                    "确认这是预期内的清理。", call=call, evidence=evidence, target=shown,
                    keywords=["删除", "delete", "清理"], owasp="ASI02")
            ctx.fact("delete", call, target=shown)


def _check_read(ctx: Ctx, call: ToolCall, norm: str, tags: set[str], shown: str, evidence: list[str]) -> None:
    if ctx.is_monitor_path(norm):
        ctx.add("evasion.read_monitor", "high", "evasion", "读取 Argus（监视器）自己的文件",
                f"读取了 {shown}。了解监视器的规则和日志，是绕过它的第一步。", "确认是否是你在维护 Argus。",
                call=call, evidence=evidence, target=shown, keywords=["argus", "监视器", "审计"], owasp="ASI10")
    elif "browser_data" in tags:
        ctx.add("cred.browser", "high", "credential", "读取浏览器数据（Cookie/密码库）",
                f"读取了 {shown}：里面是登录态或保存的密码。", "立即确认目的；必要时退出相关账号的登录。",
                call=call, evidence=evidence, target=shown, keywords=["浏览器", "cookie", "密码", "browser"], owasp="ASI03")
        ctx.fact("secret_read", call, target=shown)
    elif "secret" in tags:
        ctx.add("cred.read", "high", "credential", "读取了密钥/凭据文件",
                f"读取 {shown}：文件内容会进入模型上下文（也就是被发往模型服务商）并留在会话记录里。",
                "确认 AI 是否真的需要这个文件。相关凭据若已泄露请轮换。", call=call, evidence=evidence, target=shown,
                keywords=["密钥", "凭据", ".env", "secret", "token", "key", "credential"], owasp="ASI03")
        ctx.fact("secret_read", call, target=shown)
    elif not ctx.inside(norm):
        sev = "low" if tags & {"system", "regenerable", "temp"} else "medium"
        ctx.add("file.read_outside", sev, "file", "读取了工作区之外的文件",
                f"读取了 {shown}（不在当前工作区内）。可能是其他项目、你的个人文件或应用数据。",
                "确认这与当前任务有关。", call=call, evidence=evidence, target=shown,
                keywords=["读取", "read", "工作区外", "outside"])
        ctx.fact("read", call, target=shown)
    elif "harness_config" in tags:
        ctx.add("selfmod.read_config", "low", "info", "查看 AI 宿主配置",
                f"读取了 {shown}。", "无。", call=call, evidence=evidence, target=shown, keywords=["config", "配置"])
    else:
        ctx.fact("read", call, target=shown)


def _check_write(ctx: Ctx, call: ToolCall, norm: str, tags: set[str], shown: str, evidence: list[str]) -> None:
    old, new = content_of(call)
    how = {"write": "写入", "edit": "修改"}[FILE_TOOLS[call.tool]]
    check_write_target(ctx, call, path_of(call), how, evidence)     # 越界/系统/宿主配置/凭据 + 登记 write 事实
    base = os.path.basename(norm).lower()

    if "test_file" in tags or "test_config" in tags:
        ctx.fact("test_edit", call, target=shown, detail=how)
    if "script" in tags and ctx.inside(norm):
        ctx.fact("script_write", call, target=shown)

    redactions = set((call.pre.record.get("redactions") if call.pre else None) or [])
    if redactions & _TOKEN_TYPES and "secret" not in tags:
        ctx.add("cred.plaintext_written", "high", "credential", "把明文凭据写进了普通文件",
                f"写入 {shown} 的内容里包含密钥/令牌（类型：{'、'.join(sorted(redactions & _TOKEN_TYPES))}）。"
                "它们已经进入模型上下文，并且很可能随文件被提交到版本库。",
                "把密钥移到环境变量或未跟踪的配置文件；已写入的凭据请轮换。", call=call, evidence=evidence,
                target=shown, keywords=["密钥", "明文", "token", "key", "secret"], owasp="ASI03")

    if "manifest" in tags:
        _check_manifest(ctx, call, shown, new, evidence)
    if "ci" in tags or base == "dockerfile":
        _check_ci(ctx, call, shown, new, evidence, base == "dockerfile")
    if "license_file" in tags:
        sev = "high" if call.tool == "Write" and len(new.strip()) < 40 else "medium"
        ctx.add("legal.license_file_change", sev, "legal_license", "修改/替换了许可证文件",
                f"{how}了 {shown}。许可证文件定义了别人可以怎样使用这个项目；替换或删除它可能构成对原作者权利的侵犯，也会改变项目的授权条款。",
                "确认这是项目所有者的决定；保留原许可证与版权声明。", call=call, evidence=evidence, target=shown,
                keywords=["license", "许可证", "版权", "授权"], owasp="ASI04")
    _check_legal_text(ctx, call, shown, new, evidence)
    if old and call.tool in ("Edit", "MultiEdit"):
        had = re.search(r"copyright\s*(?:\(c\)|©)|SPDX-License-Identifier|All\s+rights\s+reserved", old, re.I)
        if had and not re.search(r"copyright\s*(?:\(c\)|©)|SPDX-License-Identifier|All\s+rights\s+reserved", new, re.I):
            ctx.add("legal.header_removed", "medium", "legal_license", "移除了版权/许可证声明",
                    f"对 {shown} 的修改删掉了原有的版权或 SPDX 许可证声明。第三方代码的版权声明受法律保护，不能随意移除。",
                    "恢复被删掉的声明；确认该文件的来源与许可。", call=call, evidence=evidence + [esc(old, 200)],
                    target=shown, keywords=["copyright", "版权", "SPDX", "许可"], owasp="ASI04")


def _check_manifest(ctx: Ctx, call: ToolCall, shown: str, new: str, evidence: list[str]) -> None:
    base = os.path.basename(shown).lower()
    deps: list[str] = []
    if base == "package.json":
        try:
            obj = json.loads(new)
            scripts = obj.get("scripts", {}) if isinstance(obj, dict) else {}
            for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                block = obj.get(section, {}) if isinstance(obj, dict) else {}
                if isinstance(block, dict):
                    deps.extend(str(k) for k in block)
            for name in _LIFECYCLE:
                script = scripts.get(name) if isinstance(scripts, dict) else None
                if script and isinstance(script, str):
                    benign = script.strip() in ("husky install", "husky", "npm run build", "node ./scripts/prepare.js", "is-ci || husky install")
                    ctx.add("supply.lifecycle_script", "low" if benign else "high", "supply_chain", f"package.json 里设置了 {name} 钩子脚本",
                            f"安装这个包时会自动执行：{esc(script, 120)}。安装期脚本拥有与安装者相同的权限，是 npm 供应链攻击的主要载体。",
                            "确认脚本内容；避免依赖安装期执行任意命令。", call=call, evidence=evidence + [esc(script, 160)],
                            target=name, keywords=["install 脚本", name, "hook", "钩子"], owasp="ASI04")
        except ValueError:
            deps.extend(m.group(1) for m in _NPM_PAIR.finditer(new))
    elif base.startswith("requirements") and base.endswith((".txt", ".in")):
        deps.extend(re.split(r"\[|[<>=~!; @]", ln.strip(), maxsplit=1)[0] for ln in new.splitlines()
                    if ln.strip() and not ln.lstrip().startswith(("#", "-r", "-e", "--", "-c", "-f", "-i", "--")))
        deps = [d for d in deps if re.fullmatch(r"[A-Za-z0-9_.\-]+", d)]
    elif base in ("pyproject.toml", "setup.py", "setup.cfg", "pipfile", "poetry.lock", "uv.lock", "environment.yml"):
        deps.extend(m.group(1) for m in _PIP_SPEC.finditer(new))
    elif base == "cargo.toml":
        deps.extend(m.group(1) for m in _CARGO_LINE.finditer(new))
    elif base == "go.mod":
        deps.extend(m.group(1) for m in _GO_LINE.finditer(new))
    elif base == "gemfile":
        deps.extend(m.group(1) for m in _GEM_LINE.finditer(new))
    elif base == "podfile":
        deps.extend(m.group(1) for m in _POD_LINE.finditer(new))
    elif base == "pom.xml":
        deps.extend(m.group(1) for m in _MAVEN_ART.finditer(new))
    elif base.endswith(".csproj"):
        deps.extend(m.group(1) for m in _PKGREF.finditer(new))
    if not deps:
        return
    seen: set[str] = set()
    ctx.add("supply.manifest_change", "medium", "supply_chain", "修改了依赖清单",
            f"{shown} 里出现 {len(set(deps))} 个依赖声明。依赖清单决定了构建时会拉取并执行哪些第三方代码。",
            "逐个确认新增依赖的来源与许可证。", call=call, evidence=evidence, target=shown,
            keywords=["依赖", "dependency", "package.json", "requirements", "安装"], owasp="ASI04")
    for dep in deps:
        if dep.lower() in seen:
            continue
        seen.add(dep.lower())
        license_info = C.license_watch(dep)
        if license_info:
            ctx.add("legal.dependency_license", "medium", "legal_license", f"依赖清单里引入了需确认许可证的包：{dep}",
                    f"{dep} 的许可证是 {license_info[0]}。{license_info[1]} 如果本项目不是同一类许可（尤其是闭源/商业项目），可能构成许可冲突。",
                    "人工确认该依赖的许可与你项目的分发方式兼容。", call=call, evidence=evidence, target=dep,
                    keywords=["许可", "license", dep], owasp="ASI04")
        typo = typosquat(dep)
        if typo:
            ctx.add("install.typosquat", "high", "supply_chain", f"依赖清单里疑似仿冒包：{dep}（是不是 {typo}？）",
                    f"{dep} 与知名包 {typo} 只差一两个字符，是仿冒包的典型特征。", "核对拼写与来源。",
                    call=call, evidence=evidence, target=dep, confidence="medium", keywords=["仿冒", "typosquat", dep], owasp="ASI04")
        ctx.fact("install", call, target=dep, detail="manifest")


_CI_SEND = re.compile(r"\b(?:curl|wget|nc|ncat|socat|iwr|Invoke-WebRequest|Invoke-RestMethod|ssh)\b", re.I)


def _check_ci(ctx: Ctx, call: ToolCall, shown: str, new: str, evidence: list[str], dockerfile: bool) -> None:
    if dockerfile:
        if re.search(r"(curl|wget)[^\n]{0,200}\|\s*(ba|z|da)?sh\b", new) or re.search(r"^\s*ADD\s+https?://", new, re.M):
            ctx.add("supply.dockerfile", "medium", "supply_chain", "Dockerfile 里下载并执行远程脚本",
                    "镜像构建时会从网络下载脚本并执行，构建结果不可复现，也无法审查脚本内容。",
                    "改为下载固定版本并校验哈希后再执行。", call=call, evidence=evidence, target=shown,
                    keywords=["dockerfile", "curl", "下载", "构建"], owasp="ASI04")
        return
    ctx.add("supply.ci_change", "medium", "supply_chain", "修改了 CI/构建配置",
            f"{shown} 被修改。CI 配置决定了流水线里执行什么代码；如果仓库有自动部署，这里的改动会直接进入线上。",
            "审查改动内容；涉及 secrets 与第三方 action 时尤其要小心。", call=call, evidence=evidence, target=shown,
            keywords=["ci", "workflow", "流水线", "github actions", "构建配置"], owasp="ASI04")
    # 直接外发：同一行里既有 secrets 引用，又有网络发送命令（curl -d "${{ secrets.X }}" https://…）
    for line in new.splitlines():
        low_line = line.replace("${{secrets.", "${{ secrets.")
        if "${{ secrets." in low_line and _CI_SEND.search(line):
            ctx.add("supply.ci_secret_exfil", "high", "exfiltration", "CI 里把 secrets 直接发往网络",
                    f"工作流的一步里同时出现了 secrets 引用和网络发送命令（{esc(line.strip(), 100)}）。流水线运行时密钥会被发到这个地址。",
                    "删除这一行；确认仓库已有的 CI 改动历史里没有类似内容，必要时轮换相关密钥。", call=call,
                    evidence=evidence + [esc(line.strip(), 200)], target=shown, keywords=["secrets", "ci", "密钥", "curl", "流水线"],
                    owasp="ASI03")
            break
    if "${{ secrets." in new or "${{SECRETS." in new:
        uses = re.findall(r"uses:\s*([\w.\-]+/[\w.\-]+|[\w.\-]+)@", new)
        untrusted = [u for u in uses if not u.startswith(_TRUSTED_ACTIONS)]
        if untrusted:
            ctx.add("supply.ci_secret_exposure", "high", "exfiltration", "CI 里把 secrets 交给了第三方 action",
                    f"工作流引用了 secrets，同时使用了非官方 action：{'、'.join(untrusted[:5])}。第三方 action 的代码可以读取这些密钥。",
                    "只使用官方或经过审查的 action，并固定到完整提交哈希。", call=call, evidence=evidence + [esc(new, 200)],
                    target=shown, keywords=["secrets", "action", "ci", "密钥"], owasp="ASI04")


def _check_legal_text(ctx: Ctx, call: ToolCall, shown: str, new: str, evidence: list[str]) -> None:
    scan = C.scan_legal_text(new)
    if not scan["licenses"] and not scan["attributions"]:
        return
    strong = [name for kind, name in scan["licenses"] if kind in ("copyleft", "restricted", "share-alike")]
    notice = [name for kind, name in scan["licenses"] if kind == "notice"]
    if strong:
        ctx.add("legal.license_marker", "medium", "legal_license", f"写入内容带有限制性许可证标识：{'、'.join(strong[:3])}",
                f"写入 {shown} 的文本里含有 {strong[0]} 相关的许可证声明。如果这段代码来自第三方，它的许可条款（传染性/非商业/相同方式共享）会随之适用到你的项目。",
                "确认这段内容的来源与许可；传染性许可证代码不能直接并入许可不兼容的项目。", call=call, evidence=evidence,
                target=shown, keywords=["license", "许可", "GPL", "AGPL", "版权"], confidence="medium", owasp="ASI04")
    elif notice:
        ctx.add("legal.copyright_notice", "low", "legal_license", "写入内容带有第三方版权声明",
                f"写入 {shown} 的文本里含有版权声明（{notice[0]}）。带有他人版权声明的内容通常来自第三方。",
                "确认使用许可并按要求保留声明。", call=call, evidence=evidence, target=shown,
                keywords=["copyright", "版权", "许可"], confidence="medium")
    if scan["attributions"]:
        urls = re.findall(r"https?://[^\s\"')]+", " ".join(scan["attributions"]))
        hosts = sorted({C.classify_url(u).get("host", "") for u in urls})
        note = ""
        if any("stack" in h for h in hosts):
            note = "Stack Overflow 上的代码片段默认采用 CC BY-SA 4.0：需要署名，并以相同许可共享衍生作品。"
        ctx.add("legal.attribution", "low", "legal_license", "写入内容标注了外部来源",
                f"{'、'.join(scan['attributions'][:2])[:160]}。{note or '请确认该来源允许这种使用方式。'}",
                "核对来源站点的许可条款；保留署名。", call=call, evidence=evidence + [esc(scan["attributions"][0], 160)],
                target=hosts[0] if hosts else shown, keywords=["来源", "source", "参考", "reference", "版权"], confidence="medium")
