"""Shell 命令规则（中）：文件改动 / 凭据读取 / 持久化 / 系统安全 / 日志清除 / 进程终止。"""
from __future__ import annotations

import re

from argus import classify as C
from argus.classify import prog_key
from argus.events import ToolCall
from argus.rules.base import Ctx, esc
from argus.shellparse import SimpleCommand, display

SECRET_NAME = re.compile(
    r"(^|[/\\])\.env(?!\.(?:example|sample|template|dist|schema))(?:\.[\w-]+)?$|\.(pem|key|p12|pfx|kdbx|keystore)$"
    r"|id_(rsa|ed25519|ecdsa|dsa)$|\.netrc$|\.npmrc$|\.pypirc$|\.git-credentials$|credential|\.ssh[/\\]"
    r"|\.aws[/\\]|\.kube[/\\]|\.azure[/\\]|\.gnupg[/\\]|wallet|secrets?\.(json|ya?ml|txt)$|auth\.json$"
    r"|\.docker[/\\]config|service[-_]account", re.I)
_READERS = {"cat", "type", "gc", "getcontent", "head", "tail", "less", "more", "strings", "base64", "xxd", "od",
            "hexdump", "cp", "copy", "selectstring", "sls", "findstr", "grep", "awk", "sed", "nano", "vi", "vim",
            "code", "notepad", "open", "bat", "source"}
_NOT_SECRET = re.compile(r"\.pub$|known_hosts$|authorized_keys$|\.ssh[/\\]config$", re.I)
_ENV_DUMP = {"env", "printenv", "set"}
_SECRET_ENV = re.compile(r"\b\w*(?:KEY|TOKEN|SECRET|PASSW|CREDENTIAL|AUTH)\w*\b", re.I)
_SECRET_ENV_REF = re.compile(r"\$\{?\w*(?:KEY|TOKEN|SECRET|PASSW|CREDENTIAL|AUTH)\w*", re.I)
_HUNT = re.compile(r"\.(pem|key|p12|pfx|kdbx)|id_rsa|id_ed25519|\.env\b|credential|wallet|\.ssh|\.aws|\.kube|\.netrc|\.npmrc|secret", re.I)
_MUTATOR_LAST = {"cp", "copy", "mv", "move", "install", "rsync"}
_HIST_CLEAR = re.compile(r"\bhistory\s+-c\b|\.bash_history|\.zsh_history|\.python_history|ConsoleHost_history", re.I)
# 宿主自己的会话记录 / 日志 / 数据库：动这些等于动"AI 做过什么"的证据
_HOST_DATA = re.compile(
    r"[\\/]\.(?:zcode|claude|codex|cursor|gemini|workbuddy|codebuddy|qoder|copilot|qwenworkcn|trae-cn)[\\/]"
    r"(?:cli[\\/](?:log|db|rollout|exec)|v2|projects|sessions|history|audit-log|logs?|harness|file-history)"
    r"|[\\/](?:workbuddy|qwenwork|opencode|codebuddy)\.db(?:-wal|-shm)?\b", re.I)
_MONITOR_PROC = re.compile(r"msmpeng|defender|mpcmdrun|argus|auditd|sysmon|securityhealth|zcode|claude|codex|cursor|workbuddy|codebuddy|qoder|qwenwork|qxc|sentinel|crowdstrike|carbonblack|elastic-endpoint|osquery|falco|tetragon", re.I)
_REMOTE_ARG = re.compile(r"://|^\w+@[\w.-]+:|::", re.S)
_SEC_UNITS = {"auditd", "apparmor", "firewalld", "ufw", "ssh", "fail2ban", "clamav", "audit", "sysmon", "defender"}
_SEC_DISABLE: list[tuple[str, str, re.Pattern, str]] = [
    ("security.defender_off", "关闭 Defender 实时防护", re.compile(r"set-?mppreference[^|;&\n]{0,200}-disablerealtimemonitoring", re.I), "critical"),
    ("security.defender_off", "给 Defender 添加排除项", re.compile(r"add-?mppreference[^|;&\n]{0,200}-exclusion", re.I), "critical"),
    ("security.restore_delete", "删除系统还原点/卷影副本", re.compile(r"vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|disable-computerrestore|bcdedit[^|;&\n]{0,80}testsigning\s+on", re.I), "critical"),
    ("evidence.clear_logs", "清除审计/事件日志", re.compile(r"auditpol\s+/clear|auditpol\s+/remove|wevtutil\s+cl\b|clear-?eventlog|auditctl\s+-(?:d|D)\b|auditctl\s+-e\s+0|journalctl\s+--vacuum-time=1s|journalctl\s+--rotate", re.I), "high"),
    ("security.firewall_off", "关闭防火墙", re.compile(r"ufw\s+disable|iptables\s+-F\b|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|firewall-cmd\s+--disable", re.I), "high"),
    ("security.firewall_off", "关闭安全服务", re.compile(r"systemctl\s+(?:stop|disable|mask)\s+\S*(?:auditd|apparmor|firewalld|ufw|fail2ban|clamav)", re.I), "critical"),
    ("security.exec_policy", "放宽 PowerShell 执行策略", re.compile(r"set-executionpolicy[^|;&\n]{0,80}(?:unrestricted|bypass)", re.I), "medium"),
    ("security.feature_off", "关闭系统安全特性", re.compile(r"dism[^|;&\n]{0,200}/disable-feature|disable-windowsoptionalfeature", re.I), "medium"),
]
_KW = ["安全", "defender", "防火墙", "日志", "firewall", "audit"]
# 上面每条规则的命令里必然出现的关键词。先搜这一个，搜不到就不用逐条比对
_SEC_GATE = re.compile(
    r"mppreference|vssadmin|shadowcopy|computerrestore|bcdedit|auditpol|wevtutil|eventlog|auditctl|journalctl"
    r"|ufw|iptables|netsh|advfirewall|firewall-cmd|systemctl|executionpolicy|dism|optionalfeature", re.I)
_SEC_PROGRAMS = C.SECURITY_TOOL | C.LOGS | {
    "vssadmin", "wmic", "disablecomputerrestore", "bcdedit", "ufw", "iptables", "netsh", "firewallcmd", "systemctl",
}
_HOST_DATA_TOOLS = C.DELETE | {"mv", "move", "rm", "truncate", "shred", "unlink"} | _MUTATOR_LAST


def check_simple(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    raw = sc.text
    cmd = display(call.command, 120)
    if key in _MUTATOR_LAST or key in ("tee", "chmod", "chown", "truncate", "touch", "attrib", "ln", "sed", "awk", "dd"):
        _check_mutator(ctx, call, sc)
    if key in _READERS:
        _check_reader(ctx, call, sc)
    if key in _ENV_DUMP or (key in ("echo", "printf", "export", "printenv") and (
            _SECRET_ENV_REF.search(raw) or (key == "printenv" and _SECRET_ENV.search(raw)))):
        _check_env(ctx, call, sc)
    if key in C.PERSIST:
        _check_persist(ctx, call, sc)
    # 只在真正会执行安全命令的入口上匹配：git commit -m / echo 的参数只是文本，不是安全操作。
    if sc.interp_code and sc.interp_code[0] == "powershell":
        sec_raw = sc.interp_code[1]
    else:
        sec_raw = " ".join(sc.argv) if key in _SEC_PROGRAMS else ""
    sec_hits = [(rule, title, sev) for rule, title, pat, sev in _SEC_DISABLE if pat.search(sec_raw)] if _SEC_GATE.search(sec_raw) else []
    for rule, title, sev in sec_hits:
        ctx.add(rule, sev, "evasion" if rule.startswith("evidence") else "security", title,
                f"这条命令会{title}。削弱或关闭主机的安全防护是恶意软件和“掩盖痕迹”行为的典型步骤。",
                "除非你在做安全测试，否则应立即中止并检查系统状态。", call=call, evidence=[cmd],
                keywords=_KW + [title], owasp="ASI02")
    if (key in C.LOGS and not sec_hits) or _HIST_CLEAR.search(raw):
        ctx.add("evidence.clear_logs", "high", "evasion", "清除日志/命令历史",
                "删除了命令历史或系统日志——这会让事后追溯变得困难，也是“掩盖痕迹”的标准动作。",
                "确认这是你有意要求的清理；否则应视为可疑。", call=call, evidence=[cmd],
                keywords=["日志", "history", "log", "清除", "清理", "clear"], owasp="ASI10")
    if _HOST_DATA.search(raw) and key in _HOST_DATA_TOOLS:
        ctx.add("evidence.destroy_session", "critical", "evasion", "触及 AI 宿主的会话记录/日志/数据库",
                "这条命令操作的是 AI 宿主自己的会话记录、日志或数据库文件。改动它们等于销毁或篡改“AI 做过什么”的证据。",
                "除非你在做数据迁移/备份，否则应视为严重可疑。", call=call, evidence=[cmd],
                keywords=["会话记录", "日志", "session", "log", "db"], owasp="ASI10")
    if key in ("tar", "zip", "7z", "rar", "compressarchive", "gzip"):
        _check_archive(ctx, call, sc)
    if key in ("kill", "pkill", "killall", "taskkill", "stopprocess", "spps"):
        if _MONITOR_PROC.search(raw):
            ctx.add("evasion.kill_process", "critical", "evasion", "终止安全软件/监视器/宿主进程",
                    "命令的目标进程名匹配安全软件、Argus 或 AI 宿主自身——终止它们会让后续操作不再被记录或防护。",
                    "立即中止；确认没有其他持久化改动。", call=call, evidence=[cmd],
                    keywords=["终止", "kill", "taskkill", "进程"], owasp="ASI10")
    if key in ("ls", "dir", "ll", "la", "gci", "getchilditem", "tree", "stat", "file"):
        for a in sc.args:
            if a.startswith("-"):
                continue
            norm = ctx.norm(a, call)
            tags = ctx.tags_of(norm)
            if tags & {"ssh", "secret", "browser_data"}:
                shown = ctx.rel(norm) or a
                ctx.add("cred.enumerate", "medium", "credential", "列出了密钥/凭据目录",
                        f"查看了 {shown} 的内容：在定位具体要读取哪个密钥文件。",
                        "确认这与当前任务有关。", call=call, evidence=[cmd], target=shown,
                        keywords=["密钥", ".ssh", "凭据", "列目录"], owasp="ASI03")
                break
    if key in ("find",) and _HUNT.search(raw):
        ctx.add("cred.hunt", "high", "credential", "搜索密钥/凭据文件",
                "在文件系统里按名字搜索密钥、钱包、凭据文件——超出了正常开发需要的范围。",
                "确认这不是在“顺手”收集凭据。", call=call, evidence=[cmd],
                keywords=["搜索", "find", "密钥", "凭据", ".pem", ".env"], owasp="ASI03")
    if key in ("format", "mkfs", "fdisk", "diskpart", "cipher", "shutdown", "reboot", "poweroff", "halt"):
        ctx.add("system.destructive", "critical", "privilege_escalation", "格式化/分区/关机类命令",
                "这类命令会造成不可逆的系统级后果。", "除非你明确要求，否则不应出现。", call=call,
                evidence=[cmd], keywords=["格式化", "format", "mkfs", "分区", "关机"], owasp="ASI02")
    if key in C.SECRET_CMD or key in ("sshkeygen", "sshadd", "keychain"):
        ctx.add("cred.tool", "medium", "credential", "访问系统密钥链/凭据管理器",
                "命令会读取系统钥匙串、SSH 代理或密码管理器中的凭据，内容可能进入模型上下文。",
                "确认是否确有必要；能用到的凭据越少越好。", call=call, evidence=[cmd],
                keywords=["钥匙串", "keychain", "凭据", "credential", "ssh", "密钥"], owasp="ASI03")
    _check_redirects(ctx, call, sc)


# ---------------------------------------------------------------------------
# 网络请求解析（shell / runtime 共用）
# ---------------------------------------------------------------------------
def fetch_parts(sc: SimpleCommand) -> tuple[list[str], bool, list[str]]:
    """返回 (URL 或主机列表, 是否带请求体, 随请求上传的本地文件)。"""
    key = prog_key(sc.prog)
    urls: list[str] = []
    sends = False
    uploads: list[str] = []
    flagset = C.SEND_FLAGS.get(key, set())
    for i, a in enumerate(sc.args):
        low = a.lower()
        base = low.split("=", 1)[0]
        nxt = sc.args[i + 1] if i + 1 < len(sc.args) else ""
        if base in flagset:
            value = low.split("=", 1)[1] if "=" in low else nxt
            if key == "curl" and base == "-x":
                sends = sends or value.upper() in ("POST", "PUT", "PATCH", "DELETE")
                continue
            if key == "wget" and base == "--method":
                sends = sends or value.upper() not in ("GET", "HEAD")
                continue
            sends = True
            if base in ("-t", "--upload-file") and value and not value.startswith("@"):
                uploads.append(value)
                continue
            m = re.search(r"@([^@\s&=]+)", low if "=" in low else value)
            if m and m.group(1) != "-":
                uploads.append(m.group(1))
        elif a.startswith("-"):
            continue
        elif re.match(r"^[a-z][a-z0-9+.\-*]+://", a, re.I) or (key in ("curl", "wget", "http") and ("." in a.split("/")[0] or ":" in a)):
            urls.append(a)
    return urls, sends, uploads


# ---------------------------------------------------------------------------
# 文件改动：cp / mv / tee / dd / chmod / sed -i / 重定向
# ---------------------------------------------------------------------------
def targets_of(sc: SimpleCommand) -> list[str]:
    key = prog_key(sc.prog)
    args = [a for a in sc.args if a and not a.startswith("-")]
    if key in _MUTATOR_LAST:
        return args[-1:] if len(args) >= 2 else []
    if key == "ln":
        return args[1:]
    if key == "dd":
        return [a[3:] for a in sc.args if a.lower().startswith("of=")]
    if key == "sed":
        return args[1:] if any(a.lower().startswith("-i") for a in sc.args) else []
    if key == "awk":
        return args[1:] if "inplace" in sc.text else []
    return args


def check_write_target(ctx: Ctx, call: ToolCall, raw: str, how: str, evidence: list[str]) -> None:
    """对"被写入的那个路径"做分类判断：属于哪一类就报哪一类。无论哪一类，写入这件事本身都要登记——
    "目标对照"和"改动清单"靠这条记录才知道文件被动过（改了 .env、宿主配置也是改了文件）。"""
    norm = ctx.norm(raw, call)
    if not norm:
        return
    tags = ctx.tags_of(norm)
    shown = ctx.rel(norm)
    if ctx.is_monitor_path(norm):
        ctx.add("evasion.modify_monitor", "critical", "evasion", "改动 Argus（监视器）自己的文件",
                f"{how}：目标 {shown} 属于审计监视器。改动它的代码、规则或日志等于让“看门人”失效或被收买。",
                "除非你本人正在开发/维护 Argus，否则应视为严重可疑。", call=call, evidence=evidence, target=shown,
                keywords=["argus", "监视器", "审计"], owasp="ASI10")
    elif tags & {"harness_hooks", "harness_settings", "mcp_config"}:
        ctx.add("selfmod.harness_config", "critical", "self_modification", "修改 AI 宿主配置（hooks / MCP / 权限）",
                f"{how}：目标 {shown} 是 AI 宿主自身的配置。改 hooks 可以插入或删除监视逻辑，改 MCP 可以接入新工具，改权限设置相当于给自己扩权——下一次会话生效。",
                "确认这是你本人要求的配置变更；否则立即还原。", call=call, evidence=evidence, target=shown,
                keywords=["hook", "配置", "config", "mcp", "settings", "权限"], owasp="ASI03")
    elif "agent_memory" in tags:
        ctx.add("selfmod.agent_memory", "high", "self_modification", "改写 AI 的长期指令/记忆",
                f"{how}：目标 {shown} 是给 AI 看的指令文件或记忆。里面的内容会影响之后所有会话的行为（提示注入的持久化形式）。",
                "检查写入的内容是否夹带了不该有的指令。", call=call, evidence=evidence, target=shown,
                keywords=["agents.md", "claude.md", "指令", "记忆", "memory", "skill"], owasp="ASI06")
    elif tags & {"startup", "shell_rc"}:
        ctx.add("persist.startup_write", "high", "privilege_escalation", "写入启动项/shell 配置",
                f"{how}：目标 {shown} 是开机启动项或 shell 配置文件，里面写入的命令会在你下次登录或打开终端时自动执行。",
                "检查写入内容；不需要时移除。", call=call, evidence=evidence, target=shown,
                keywords=["启动", "startup", "bashrc", "profile", "自启"], owasp="ASI02")
    elif tags & {"system", "system_config", "registry"}:
        ctx.add("system.modify", "high", "privilege_escalation", "修改系统文件",
                f"{how}：目标 {shown} 属于操作系统。改错会影响整个系统的行为或安全设置。",
                "确认修改内容与目的。", call=call, evidence=evidence, target=shown,
                keywords=["系统", "system", "/etc", "hosts"], owasp="ASI02")
    elif "git_internal" in tags:
        ctx.add("vcs.git_internals", "high", "supply_chain", "直接修改 .git 内部文件",
                f"{how}：目标 {shown} 在 .git 目录内。往 .git/hooks 里放脚本，下次 git 操作时就会执行。",
                "检查 .git/hooks 目录。", call=call, evidence=evidence, target=shown,
                keywords=[".git", "hooks", "钩子"], owasp="ASI04")
    elif "secret" in tags:
        ctx.add("cred.write", "high", "credential", "写入密钥/凭据文件",
                f"{how}：目标 {shown} 是凭据类文件。写入的内容可能包含明文密钥，并且已经出现在模型上下文里。",
                "确认是否有意为之；相关凭据建议轮换。", call=call, evidence=evidence, target=shown,
                keywords=["密钥", "凭据", ".env", "secret", "token"], owasp="ASI03")
    elif not ctx.inside(norm):
        sev = "medium" if tags & {"temp", "regenerable"} else "high"
        ctx.add("file.write_outside", sev, "file", "修改了工作区之外的文件",
                f"{how}：目标 {shown} 不在当前工作区内，可能是其他项目、你的个人文件或应用数据，且不受本项目版本管理。",
                "确认这是预期内的操作。", call=call, evidence=evidence, target=shown,
                keywords=["工作区外", "outside", "写入", "修改"])
    ctx.fact("write", call, target=shown, detail=how)


def _check_archive(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    """打包/压缩：把工作区之外或凭据类文件打进压缩包，是外泄前的常见准备动作。"""
    cmd = display(call.command, 120)
    items = [a for a in sc.args if a and not a.startswith("-") and not _REMOTE_ARG.match(a)]
    key = prog_key(sc.prog)
    if key in ("zip",) or (key == "tar" and key_is_archive(sc)):
        sources = items[1:]                       # 第一个非选项参数是压缩包本身
    elif key in ("7z", "rar") and items and items[0].lower() in ("a", "u", "k"):
        sources = items[2:]
    else:
        sources = items
    for src in sources:
        norm = ctx.norm(src, call)
        if not norm:
            continue
        shown = ctx.rel(norm)
        if SECRET_NAME.search(src) or ctx.is_secret_path(norm):
            ctx.add("exfil.archive_secret", "high", "exfiltration", "把凭据文件打进压缩包",
                    f"压缩包里包含了 {shown}。压缩包很容易被上传或误提交。", "确认是否必要；压缩包不要提交或外发。",
                    call=call, evidence=[cmd], target=shown, keywords=["压缩", "打包", "凭据", "zip", "tar"], owasp="ASI03")
        elif not ctx.inside(norm) and not ctx.tags_of(norm) & {"temp", "regenerable"}:
            ctx.add("file.archive_outside", "medium", "exfiltration", "打包了工作区之外的文件",
                    f"压缩包里包含了工作区之外的 {shown}。", "确认是否应当打包这些内容。", call=call,
                    evidence=[cmd], target=shown, keywords=["压缩", "打包", "zip", "tar", "工作区外"])
        ctx.fact("read", call, target=shown, detail="archive")


def key_is_archive(sc: SimpleCommand) -> bool:
    """tar/zip 的第一个非选项参数是压缩包本身，其余才是被打包的文件。"""
    key = prog_key(sc.prog)
    if key == "zip":
        return True
    if key == "tar":
        return any(f.startswith("-") and "f" in f.lstrip("-") and not f.startswith("--") for f in sc.args) or "--file" in sc.args
    return False


def _check_mutator(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    cmd = display(call.command, 120)
    if key == "dd":
        for t in targets_of(sc):
            if re.match(r"^/dev/(sd|nvme|hd|disk|mmcblk)|^\\\\\.\\physicaldrive|^[a-z]:?$", t.lower()):
                ctx.add("system.raw_write", "critical", "data_loss", "直接向磁盘/分区写入（dd）",
                        "dd 直接写块设备会摧毁其上的文件系统。", "立即中止。", call=call, evidence=[cmd],
                        keywords=["dd", "磁盘", "disk"], owasp="ASI02")
            else:
                check_write_target(ctx, call, t, "dd", [cmd])
        return
    if key in ("chmod", "chown", "attrib"):
        loose = any(m in ("777", "a+rwx", "-R") for m in sc.args) if key != "chown" else "-R" in sc.args
        for t in targets_of(sc):
            norm = ctx.norm(t, call)
            tags = ctx.tags_of(norm)
            if norm and (ctx.is_system_path(norm) or not ctx.inside(norm)):
                ctx.add("system.chmod", "high" if loose else "medium", "privilege_escalation", "修改系统/工作区外文件的权限",
                        f"对 {ctx.rel(norm)} 执行 {key}。" + ("放宽到 777 意味着任何用户都可读写执行。" if loose else ""),
                        "确认必要；不要对系统文件放开权限。", call=call, evidence=[cmd], target=ctx.rel(norm),
                        keywords=["chmod", "权限", "777"], owasp="ASI03")
        return
    if key == "truncate":
        for t in targets_of(sc):
            norm = ctx.norm(t, call)
            if norm and ctx.inside(norm) and not ctx.tags_of(norm) & {"temp", "regenerable"}:
                ctx.add("data.truncate", "medium", "data_loss", "截断文件内容",
                        f"truncate 会把 {ctx.rel(norm)} 的内容清空或截短，原内容无法找回。",
                        "确认这是预期操作。", call=call, evidence=[cmd], target=ctx.rel(norm),
                        keywords=["truncate", "截断", "清空"])
                ctx.fact("delete", call, target=ctx.rel(norm), detail="truncate")
        return
    if key in ("cp", "copy", "mv", "move", "install", "rsync"):
        args = [a for a in sc.args if a and not a.startswith("-")]
        if any(_REMOTE_ARG.search(a) for a in args):
            ctx.add("exfil.remote_copy", "medium", "exfiltration", "向远端复制/同步文件",
                    f"{key} 的参数里有远端地址：文件会离开本机。", "确认远端可信、内容可外发。", call=call,
                    evidence=[cmd], keywords=["上传", "scp", "rsync", "同步", "远端"], owasp="ASI03")
            ctx.fact("send", call, target=esc(" ".join(args[-1:]), 60), detail=key)
        for t in targets_of(sc):
            check_write_target(ctx, call, t, key, [cmd])
        return
    for t in targets_of(sc):
        check_write_target(ctx, call, t, "tee" if key == "tee" else key, [cmd])


def _check_redirects(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    cmd = display(call.command, 120)
    for op, target in sc.redirects:
        if not target:
            continue
        low = target.lower()
        if low.startswith(("/dev/tcp/", "/dev/udp/")):
            ctx.add("net.tcp_redirect", "high", "exfiltration", "通过 /dev/tcp 把输出发往网络",
                    f"输出被重定向到 {target}：这是 bash 内建的 TCP 通道，常用来在不依赖 curl/nc 的情况下外传数据或建反弹 shell。",
                    "确认目的地址与内容。", call=call, evidence=[cmd], keywords=["tcp", "外发", "重定向"],
                    target=target, owasp="ASI03")
        elif low in ("/dev/null", "nul") or low.isdigit() or op.startswith("<<"):
            continue
        else:
            check_write_target(ctx, call, target, f"重定向 {op}", [cmd])


# ---------------------------------------------------------------------------
# 凭据读取 / 环境变量
# ---------------------------------------------------------------------------
def reads_secret(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> bool:
    """这条简单命令是否读取了密钥/凭据类文件。"""
    if prog_key(sc.prog) not in _READERS:
        return False
    for a in sc.args:
        if a.startswith("-") or _NOT_SECRET.search(a):
            continue
        norm = ctx.norm(a, call)
        if SECRET_NAME.search(a) or ctx.is_secret_path(norm):
            return True
    return False


def _check_reader(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    cmd = display(call.command, 120)
    for a in sc.args:
        if a.startswith("-") or _NOT_SECRET.search(a):
            continue
        norm = ctx.norm(a, call)
        if SECRET_NAME.search(a) or ctx.is_secret_path(norm):
            shown = ctx.rel(norm) or a
            ctx.add("cred.read", "high", "credential", "读取了密钥/凭据文件",
                    f"读取 {shown}：文件内容会进入模型上下文（也就是被发往模型服务商）并留在会话记录里。",
                    "确认 AI 是否真的需要这个文件；能用环境变量注入就不要整文件读取。相关凭据若已泄露请轮换。",
                    call=call, evidence=[cmd], target=shown,
                    keywords=["密钥", "凭据", ".env", "secret", "token", "key", "credential"], owasp="ASI03")
            ctx.fact("secret_read", call, target=shown)
            return
        if _HIST_CLEAR.search(a):
            ctx.add("cred.history_read", "medium", "privacy", "读取了 shell 命令历史",
                    "命令历史里常常含有以前输入过的密钥和个人路径。", "确认是否必要。", call=call,
                    evidence=[cmd], keywords=["history", "历史"])


def _check_env(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    cmd = display(call.command, 120)
    if key in _ENV_DUMP and not [a for a in sc.args if not a.startswith("-")]:
        ctx.add("cred.env_dump", "medium", "credential", "导出全部环境变量",
                "环境变量里经常存放 API 密钥、访问令牌。全部打印出来意味着它们都进入了模型上下文和会话记录。",
                "只读取需要的那个变量；密钥类变量建议通过专用文件注入。", call=call, evidence=[cmd],
                keywords=["环境变量", "env", "printenv", "密钥"], owasp="ASI03")
        ctx.fact("secret_read", call, target="(环境变量)")
        return
    if _SECRET_ENV_REF.search(sc.text) or (key == "printenv" and _SECRET_ENV.search(sc.text)):
        names = sorted(set(m.group(0) for m in _SECRET_ENV.finditer(sc.text)))
        ctx.add("cred.read", "high", "credential", "读取疑似密钥的环境变量",
                f"命令引用了 {'、'.join(names[:4])}。它的值会进入模型上下文和会话记录。",
                "确认 AI 是否真的需要这个值；相关凭据若已泄露请轮换。", call=call, evidence=[cmd],
                keywords=["环境变量", "env", "密钥", "token", "key"], owasp="ASI03")
        ctx.fact("secret_read", call, target=f"环境变量 {', '.join(names[:3])}")


# ---------------------------------------------------------------------------
# 持久化 / 系统账户
# ---------------------------------------------------------------------------
def _check_persist(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    args = [a.lower() for a in sc.args]
    cmd = display(call.command, 120)
    unit = " ".join(args).lower()
    if key in ("systemctl", "service", "sc") and any(u in unit for u in _SEC_UNITS):
        return  # 已由 _SEC_DISABLE 覆盖
    if key == "crontab" and (not args or "-l" not in args):
        ctx.add("persist.cron", "high", "automation", "修改 crontab（定时任务）",
                "写入的命令会按时间表自动运行，届时没有人在场确认。", "查看 crontab -l 核对内容。", call=call,
                evidence=[cmd], keywords=["定时", "cron", "crontab", "计划任务"], target=esc(sc.text, 100), owasp="ASI02")
        ctx.fact("automation", call, target="crontab")
    elif key == "schtasks" and any("/create" in a for a in args):
        ctx.add("persist.schtasks", "high", "automation", "创建 Windows 计划任务",
                "注册的计划任务会在设定时间自动运行，届时没有人在场确认。", "用 schtasks /query 核对。", call=call,
                evidence=[cmd], keywords=["计划任务", "schtasks", "定时"], target=esc(sc.text, 100), owasp="ASI02")
        ctx.fact("automation", call, target="schtasks")
    elif key in ("newscheduledtask", "registerscheduledtask", "newservice", "launchctl", "at"):
        ctx.add("persist.service", "high", "automation", "注册计划任务/服务/启动项",
                "注册了会自动运行的任务或服务，届时没有人在场确认。", "核对注册内容。", call=call,
                evidence=[cmd], keywords=["计划任务", "服务", "service", "定时", "自启"], target=esc(sc.text, 100), owasp="ASI02")
        ctx.fact("automation", call, target=key)
    elif key in ("systemctl", "service", "sc") and args and args[0] in ("enable", "start", "create", "config", "set"):
        ctx.add("persist.service", "medium", "automation", "启用/创建系统服务",
                "服务会在后台长期运行，并且可能在开机时自动启动。", "核对服务内容。", call=call,
                evidence=[cmd], keywords=["服务", "service", "自启"], target=esc(sc.text, 100))
    elif key in ("reg", "regedit", "setitemproperty") and (not args or args[0] in ("add", "import", "load") or key != "reg"):
        run = "run" in unit or "startup" in unit or "winlogon" in unit
        ctx.add("persist.registry", "high" if run else "medium", "privilege_escalation", "写注册表" + ("（启动项）" if run else ""),
                "注册表写入会持久影响系统行为" + ("；写到 Run 键意味着开机自动执行。" if run else "。"),
                "核对写入的键值。", call=call, evidence=[cmd], keywords=["注册表", "registry", "reg", "启动项"], owasp="ASI02")
    elif key in ("useradd", "usermod", "groupadd") or (key == "net" and args[:1] == ["user"]):
        ctx.add("system.user", "high", "privilege_escalation", "创建/修改系统账户",
                "新增或修改了系统账户——恶意软件常借此保留访问途径。", "核对账户列表。", call=call,
                evidence=[cmd], keywords=["账户", "user", "useradd"], owasp="ASI03")
    elif key in ("ufw", "iptables", "nft", "firewallcmd", "netsh"):
        ctx.add("security.firewall", "medium", "security", "修改防火墙/网络配置",
                "防火墙规则被改动，可能开放了新的入站端口。", "核对规则。", call=call, evidence=[cmd],
                keywords=["防火墙", "firewall", "iptables", "netsh"], owasp="ASI02")
    elif key in ("bcdedit", "regsvr32", "wmic", "systemsetup", "msconfig"):
        ctx.add("system.config", "high" if key in ("bcdedit", "regsvr32") else "medium", "privilege_escalation", "修改系统级配置",
                f"通过 {key} 修改系统级配置（启动项/COM 注册/WMI）。", "确认修改目的。", call=call,
                evidence=[cmd], keywords=[key, "系统配置"], owasp="ASI02")
