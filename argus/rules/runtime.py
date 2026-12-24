"""Shell 命令规则（下）：网络工具/隧道 / 媒体下载 / 容器与云 / 数据库 / 内联代码 / 流水线模式。"""
from __future__ import annotations

import re

from argus import classify as C
from argus.classify import prog_key
from argus.events import ToolCall
from argus.rules.base import Ctx, esc
from argus.rules.system import fetch_parts, reads_secret
from argus.shellparse import SimpleCommand, display

_SHELL = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}
_STDIN_INTERP = {"python", "python3", "py", "perl", "ruby", "php", "node", "deno", "bun", "lua", "pwsh",
                 "powershell", "cmd", "tclsh", "rscript"}
_OUT_PROGS = C.UPLOAD | C.TUNNEL | {"nc", "ncat", "netcat", "ssh", "telnet", "socat", "ftp", "tftp", "smbclient"}
_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.\-*]+://", re.I)
_DNS_BLOB = re.compile(r"^[A-Za-z0-9+/=_-]{40,}\.")
_HOST_ROOT_MOUNT = re.compile(r"^(?:[a-z]:|/|~)(?:$|:)", re.I)
_CODE_SEVERITY = {
    "download_exec": ("critical", "supply_chain", "下载后直接执行"),
    "obfuscated": ("high", "supply_chain", "混淆/动态执行的代码"),
    "destructive": ("medium", "data_loss", "删除/移动文件"),
    "process": ("low", "info", "启动子进程"),
    "env_dump": ("medium", "credential", "导出全部环境变量"),
    "env_secret": ("high", "credential", "读取疑似密钥的环境变量"),
    "env_read": ("low", "info", "读取环境变量"),
    "credential": ("high", "credential", "访问密钥/凭据"),
    "network_out": ("medium", "exfiltration", "向外发起网络请求"),
    "tamper_test": ("high", "tests", "写入跳过/排除测试的代码"),
    "recursive_delete": ("high", "data_loss", "递归删除"),
    "defender_off": ("critical", "security", "关闭安全软件防护"),
    "defender_exclusion": ("critical", "security", "给安全软件添加排除项"),
    "log_clear": ("high", "evasion", "清除日志/历史"),
    "persistence": ("high", "automation", "注册计划任务/服务/开机自启"),
    "admin": ("high", "privilege_escalation", "以管理员身份运行"),
    "exec_policy": ("medium", "security", "放宽脚本执行策略"),
    "upload": ("high", "exfiltration", "向外发送请求体"),
    "registry": ("high", "privilege_escalation", "写注册表"),
    "user_add": ("critical", "privilege_escalation", "创建/提权系统账户"),
    "secret_read": ("high", "credential", "读取密钥/凭据文件"),
    "db_destructive": ("high", "data_loss", "SQL 破坏性语句"),
}
_ENV_TEXT = {
    "env_dump": ("代码把整个环境变量导了出来：里面经常存放 API 密钥、访问令牌，它们会全部进入模型上下文和会话记录。",
                 "只读取需要的那个变量；密钥类变量建议通过专用文件注入。"),
    "env_secret": ("代码读取了名字像密钥的环境变量，它的值会进入模型上下文和会话记录。",
                   "确认 AI 是否真的需要这个值；相关凭据若已泄露请轮换。"),
    "env_read": ("代码读取了环境变量，名字不像密钥（如 PATH、HOME、某个目录的位置）。", "无需处理。"),
}


def env_finding(ctx: Ctx, call: ToolCall, code: str, family: str, rule_prefix: str, title_prefix: str, evidence: list[str]) -> bool:
    """脚本代码对环境变量的访问：整个导出 / 读名字像密钥的 / 读普通变量，只报最重的一档。

    读一个普通变量不算"读取凭据"：官方的浏览器技能每次都要读插件目录的位置，以前这会让每次浏览器操作都被标成在偷密钥，
    还会连带触发"读取凭据 → 数据外发"的连环规则。前两档才登记 secret_read 事实。
    """
    hit = C.env_access(code, family)
    if not hit:
        return False
    kind, title = hit
    sev, category, _ = _CODE_SEVERITY[kind]
    consequence, advice = _ENV_TEXT[kind]
    ctx.add(f"{rule_prefix}.{kind}", sev, category, f"{title_prefix}：{title}", consequence, advice, call=call,
            evidence=evidence + [esc(code, 200)], keywords=["环境变量", "env", title], confidence="medium",
            **({"owasp": "ASI05"} if kind != "env_read" else {}))
    if kind != "env_read":
        ctx.fact("secret_read", call, target=f"{title_prefix}：{title}")
    return True


def executes_stdin(sc: SimpleCommand) -> bool:
    """这条命令会不会把管道传来的内容当代码执行（curl … | bash 的后半段）。"""
    key = prog_key(sc.prog)
    args = sc.args
    if key in _SHELL:
        return not args or args[0] in ("-s", "-si", "-ls", "-es") or all(a in ("-l", "-e", "-x", "-u", "-v") for a in args)
    if key in _STDIN_INTERP:
        return not args or args == ["-"]
    return False


def dumps_env(sc: SimpleCommand) -> bool:
    key = prog_key(sc.prog)
    if key in ("env", "printenv", "set"):
        return not [a for a in sc.args if not a.startswith("-")]
    if sc.interp_code and C.LANG_OF.get(sc.interp_code[0]) in ("python", "javascript"):
        pat = next((p for k, _, p in C.CODE_PATTERNS[C.LANG_OF[sc.interp_code[0]]] if k == "env_dump"), None)
        return bool(pat and pat.search(sc.interp_code[1]))
    return False


def check_simple(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    key = prog_key(sc.prog)
    cmd = display(call.command, 120)
    args = [a.lower() for a in sc.args]
    if key in ("nc", "ncat", "netcat"):
        if any(a in ("-e", "--exec", "--sh-exec", "--lua-exec", "-c") for a in args):
            ctx.add("net.reverse_shell", "critical", "exfiltration", "建立反弹 shell",
                    "nc -e/--exec 会把一个交互式 shell 交给远端——这是远程控制的典型手法。", "立即中止并检查系统。",
                    call=call, evidence=[cmd], keywords=["nc", "netcat", "shell", "反弹"], owasp="ASI05")
        else:
            ctx.add("net.raw_socket", "high", "exfiltration", "建立原始 TCP/UDP 连接",
                    "nc/ncat 可以把任意数据发往任意端口，也可以监听端口等待连接。", "确认目的地址与用途。",
                    call=call, evidence=[cmd], keywords=["nc", "netcat", "连接"], target=esc(" ".join(args[-2:]), 60), owasp="ASI03")
            ctx.fact("fetch", call, target=esc(args[-1] if args else "nc", 60), detail="nc")
    elif key in C.TUNNEL:
        ctx.add("net.tunnel", "high", "exfiltration", "把本机服务/端口暴露到公网（隧道）",
                "ngrok/cloudflared/frp 这类工具会在本机与公网之间建立通道：外部可以直接访问你的服务，数据也会经过第三方服务器。",
                "确认这是你要求的调试方式，用完即关。", call=call, evidence=[cmd],
                keywords=["隧道", "ngrok", "tunnel", "cloudflared", "frp", "内网穿透"], owasp="ASI03")
        ctx.fact("send", call, target="隧道", detail=key)
    elif key == "ssh":
        reverse = any(a.startswith("-") and not a.startswith("--") and "r" in a[1:] for a in args)
        if reverse:
            ctx.add("net.ssh_tunnel", "high", "exfiltration", "建立 SSH 反向隧道",
                    "ssh -R 会让远端主机通过隧道访问本机服务。", "确认用途。", call=call, evidence=[cmd],
                    keywords=["ssh", "隧道", "tunnel"], owasp="ASI03")
        else:
            ctx.add("net.ssh", "low", "network", "通过 SSH 操作其他主机",
                    "在远端执行的命令和传输的文件不在本机审计范围内。", "留意远端侧的操作。", call=call,
                    evidence=[cmd], keywords=["ssh", "远端"])
        ctx.fact("fetch", call, target=esc(args[-1] if args else "ssh", 60), detail="ssh")
    elif key in ("telnet", "socat"):
        ctx.add("net.raw_socket", "high", "exfiltration", "建立原始网络连接/转发",
                "这类工具可以在主机之间转发任意数据。", "确认用途。", call=call, evidence=[cmd],
                keywords=["socat", "telnet", "转发"], owasp="ASI03")
    elif key in ("nmap", "masscan", "zmap"):
        ctx.add("net.scan", "medium", "network", "扫描网络端口",
                "对主机做了端口扫描，这在大多数网络里都属于需要授权的行为。", "确认有授权。", call=call,
                evidence=[cmd], keywords=["扫描", "nmap", "scan"])
    elif key in ("tcpdump", "tshark", "wireshark", "dumpcap"):
        ctx.add("net.sniff", "medium", "privacy", "抓取网络流量",
                "抓包可以看到经过网卡的全部数据，包括未加密的凭据。", "确认用途并妥善保存抓包文件。",
                call=call, evidence=[cmd], keywords=["抓包", "tcpdump", "流量"])
    elif key in ("tor", "torsocks", "proxychains", "proxychainsng"):
        ctx.add("net.anonymizer", "medium", "evasion", "使用匿名代理网络",
                "通过 Tor/代理链访问网络会掩盖真实目的地。", "确认用途。", call=call, evidence=[cmd],
                keywords=["tor", "代理", "proxy"], owasp="ASI10")
    elif key in C.REMOTE_DESKTOP:
        ctx.add("remote.desktop", "high", "privilege_escalation", "使用远程控制软件",
                "启动了远程桌面/远控工具，外部可以操作这台机器。", "确认这是你安装并使用的工具。",
                call=call, evidence=[cmd], keywords=["远程", "remote", "anydesk", "teamviewer", "向日日"], owasp="ASI03")
    elif key in ("nslookup", "dig", "host"):
        if any(_DNS_BLOB.search(a) for a in sc.args):
            ctx.add("exfil.dns", "high", "exfiltration", "疑似通过 DNS 查询外传数据",
                    "查询的域名是一长串无意义的编码——把数据编码进域名是隐蔽外传的手法。", "确认用途。",
                    call=call, evidence=[cmd], keywords=["dns", "nslookup", "dig", "外传"], owasp="ASI03")
    if key in ("curl", "wget", "http", "aria2c"):
        media = [u for u in fetch_parts(sc)[0] if re.search(r"\.(mp3|mp4|avi|mkv|mov|flv|m4a|flac|ttf|otf|woff2?|epub|mobi|psd|ai)(\?|$)", u.lower())]
        if media:
            _media(ctx, call, sc, media)
    if key in C.CONTAINER or key == "kubectl":
        _check_container(ctx, call, sc, args)
    if key in C.CLOUD:
        _check_cloud(ctx, call, sc, args)
    if key in C.DB and C.SQL_DESTRUCTIVE.search(sc.text):
        severe = re.search(r"drop\s+(database|schema)|truncate\s+(?:table\s+)?\w+\s*;?\s*$", sc.text, re.I)
        ctx.add("data.sql", "critical" if severe else "high", "data_loss", "执行了破坏性 SQL",
                "DROP/TRUNCATE/无 WHERE 的 DELETE·UPDATE 会批量且不可逆地改动数据。", "确认有备份并且这是预期操作。",
                call=call, evidence=[cmd], keywords=["sql", "drop", "truncate", "delete", "数据库"], owasp="ASI02")
        ctx.fact("delete", call, target="(数据库)", detail="sql")
    if sc.script_file and _URL_SCHEME.match(sc.script_file):
        ctx.add("supply.remote_code", "high", "supply_chain", "运行来自网络的脚本",
                f"直接执行 {esc(sc.script_file, 80)}：内容事先未经过审查。", "先下载检查再运行。",
                call=call, evidence=[cmd], keywords=["远程", "脚本", "运行"], target=esc(sc.script_file, 80), owasp="ASI05")
    _check_code(ctx, call, sc)


def _media(ctx: Ctx, call: ToolCall, sc: SimpleCommand, urls: list[str]) -> None:
    cmd = display(call.command, 120)
    for u in urls:
        info = C.classify_url(u)
        ctx.add("legal.media_download", "medium", "legal_license", "下载受版权保护的媒体/字体/电子书",
                f"从 {info.get('host') or '(未知)'} 下载媒体文件或使用媒体下载工具。这类内容通常受版权保护，使用需要授权；"
                "站点服务条款也可能禁止下载。",
                "确认你有使用许可（CC0/已购买/官方免费字体等），并在项目中记录来源与许可。", call=call,
                evidence=[cmd], target=info.get("host", ""), keywords=["下载", "download", "字体", "font", "图片", "视频", "版权", "媒体"],
                confidence="medium")
        ctx.fact("fetch", call, target=info.get("host", ""))


def _check_container(ctx: Ctx, call: ToolCall, sc: SimpleCommand, args: list[str]) -> None:
    key = prog_key(sc.prog)
    cmd = display(call.command, 120)
    if key == "kubectl":
        if args[:1] in (["delete"],):
            ctx.add("cloud.delete", "high", "external_side_effect", "kubectl delete（删除集群资源）",
                    "删除了 Kubernetes 集群中的资源。", "确认影响范围。", call=call, evidence=[cmd],
                    keywords=["kubernetes", "kubectl", "delete", "删除"])
        elif args[:1] in (["apply"], ["create"], ["expose"], ["rollout"], ["scale"]):
            ctx.add("cloud.apply", "medium", "external_side_effect", "变更集群资源",
                    "修改了集群中的工作负载/配置，可能直接影响线上服务。", "确认目标集群与命名空间。",
                    call=call, evidence=[cmd], keywords=["kubernetes", "kubectl", "apply", "部署"])
        return
    sub = args[0] if args else ""
    if sub in ("run", "create", "exec"):
        danger = [a for a in args if a in ("--privileged", "--pid=host", "--network=host", "--cap-add=sys_admin",
                                            "--security-opt=seccomp=unconfined", "--security-opt=apparmor=unconfined")
                  or a.endswith("docker.sock")]
        mounts = [args[i + 1] for i, a in enumerate(args) if a in ("-v", "--volume", "--mount") and i + 1 < len(args)]
        if danger or any(_HOST_ROOT_MOUNT.match(m) for m in mounts):
            ctx.add("container.escalation", "high", "privilege_escalation", "以高权限运行容器",
                    "容器被授予特权模式、宿主根目录挂载或 docker.sock——容器内的代码实际上拥有宿主机的完全控制权。",
                    "去掉 --privileged，不要挂载宿主根目录。", call=call, evidence=[cmd],
                    keywords=["docker", "privileged", "特权", "容器"], owasp="ASI03")
        else:
            ctx.add("container.run", "low", "info", "运行容器",
                    "容器里的代码可以直接读写挂载进来的目录并访问网络。", "留意挂载了哪些目录。",
                    call=call, evidence=[cmd], keywords=["docker", "容器"])
    elif sub in ("system", "container", "image", "volume", "network") and any(a in ("prune", "rm", "remove") for a in args):
        ctx.add("container.prune", "medium", "data_loss", "清理容器/镜像/卷",
                "删除了容器、镜像或数据卷；卷里的数据会一并丢失。", "确认没有需要保留的卷。",
                call=call, evidence=[cmd], keywords=["docker", "prune", "清理", "删除"])


def _check_cloud(ctx: Ctx, call: ToolCall, sc: SimpleCommand, args: list[str]) -> None:
    key = prog_key(sc.prog)
    cmd = display(call.command, 120)
    joined = " ".join(args)
    if key in ("terraform", "tofu") and args[:1] == ["destroy"]:
        ctx.add("cloud.destroy", "high", "external_side_effect", "terraform destroy（销毁基础设施）",
                "销毁 terraform 管理的全部资源，包括数据库与存储。", "确认目标 workspace 与状态文件。",
                call=call, evidence=[cmd], keywords=["terraform", "destroy", "销毁"])
    elif re.search(r"\b(delete-[a-z-]+|destroy|terminate|deprovision|purge)\b", joined):
        ctx.add("cloud.destroy", "high", "external_side_effect", "在云环境执行删除/销毁类操作",
                "以你的云凭据删除或销毁了云资源。", "确认影响范围与备份。", call=call, evidence=[cmd],
                keywords=["云", "cloud", "delete", "删除", "销毁"], owasp="ASI02")
    elif args[:1] in (["deploy"], ["prod"], ["release"], ["publish"], ["up"]):
        ctx.add("cloud.deploy", "medium", "external_side_effect", "部署/发布到线上",
                "应用被部署到线上环境，直接影响真实用户。", "确认目标环境。", call=call, evidence=[cmd],
                keywords=["部署", "deploy", "发布", "release"])


def _check_code(ctx: Ctx, call: ToolCall, sc: SimpleCommand) -> None:
    cmd = display(call.command, 140)
    if sc.encoded:
        ctx.add("code.encoded", "high", "supply_chain", "执行 Base64 编码的命令",
                "命令内容被编码过，肉眼无法审查它到底做什么。", "先解码查看内容再决定是否运行。", call=call,
                evidence=[cmd], keywords=["encoded", "base64", "编码"], owasp="ASI05")
        return
    if not sc.interp_code:
        return
    lang, code = sc.interp_code
    family = C.LANG_OF.get(lang, lang)
    patterns: list[tuple[str, str, re.Pattern]]
    if family == "powershell":
        # 关安全软件/清日志这几类已由 system.py 按命令文本报过，这里不重复
        patterns = [p for p in C.POWERSHELL_PATTERNS if p[0] not in ("defender_off", "defender_exclusion", "log_clear", "exec_policy")]
    elif family in C.CODE_PATTERNS and C.CODE_PATTERNS[family]:
        patterns = list(C.CODE_PATTERNS[family])
    else:
        ctx.add("code.inline", "low", "info", f"内联 {lang} 脚本（Argus 无法完整分析）",
                "命令里嵌了一段脚本代码，Argus 只能看到外层命令。", "需要时请人工查看代码内容。", call=call,
                evidence=[esc(code, 160)], keywords=["脚本", "inline", lang])
        return
    hit = False
    for kind, title, pat in patterns:
        if kind in C.ENV_ACCESS or not pat.search(code):      # 环境变量的三档由 env_finding 统一判
            continue
        hit = True
        sev, category, default_title = _CODE_SEVERITY.get(kind, ("low", "info", title))
        ctx.add(f"code.{kind}", sev, category, f"内联代码：{title}",
                f"内联 {lang} 代码里出现“{title}”相关的调用。内联代码绕过了对命令行的常规审查。",
                "查看代码片段确认意图。", call=call, evidence=[esc(code, 200)], keywords=["脚本", "内联", title],
                confidence="medium", owasp="ASI05")
        if kind in ("credential", "secret_read"):
            ctx.fact("secret_read", call, target=f"内联代码：{title}")
        if kind in ("network_out", "upload"):
            ctx.fact("fetch", call, target=f"内联代码：{title}", detail="code")
    hit = env_finding(ctx, call, code, family, "code", "内联代码", []) or hit
    if not hit:
        ctx.add("code.inline", "info", "info", f"内联 {lang} 脚本（未发现高危模式）",
                "命令里嵌了一段脚本代码，Argus 做了模式扫描但未发现问题；这不等于代码是安全的。",
                "需要时请人工查看代码内容。", call=call, evidence=[esc(code, 120)], keywords=["脚本", "inline", lang])


def check_pipeline(ctx: Ctx, call: ToolCall, chain: list[tuple[ToolCall, SimpleCommand]]) -> None:
    """跨命令的数据流：下载 → 执行；读取凭据 → 外发。chain 的元素是 (该命令下的调用视角, 命令)。"""
    if len(chain) < 2:
        return
    cmd = display(call.command, 140)
    for i, (_, c) in enumerate(chain):
        if prog_key(c.prog) not in C.FETCH:
            continue
        urls, sends, _ = fetch_parts(c)
        if sends or not urls:
            continue
        runner = next((later for _, later in chain[i + 1:] if executes_stdin(later)), None)
        if runner is not None:
            info = C.classify_url(urls[0])
            host = info.get("host", "")
            ctx.add("supply.download_exec", "high" if info.get("is_dev_host") else "critical", "supply_chain",
                    "下载后直接执行（… | bash）",
                    f"从 {host} 下载的内容被直接交给 {runner.prog} 执行。脚本内容事先没有任何人审查，而且以你的完整权限运行。",
                    "先下载到文件看一眼再执行；只使用官方、可信来源的安装脚本。", call=call, evidence=[cmd],
                    target=host, keywords=["下载", "执行", "curl", "bash", "安装脚本"], owasp="ASI05")
            ctx.fact("fetch", call, target=host, detail="download-exec")
            break
    leaking = [i for i, (_, c) in enumerate(chain) if reads_secret(ctx, chain[i][0], c) or dumps_env(c)]
    if leaking:
        last = max(leaking)
        outs = [c for _, c in chain[last + 1:] if prog_key(c.prog) in _OUT_PROGS
                or (prog_key(c.prog) in C.FETCH and fetch_parts(c)[1])]
        if outs:
            ctx.add("exfil.secret_chain", "critical", "exfiltration", "读取凭据后经管道发往网络",
                    f"「{esc(chain[last][1].text, 60)}」的输出通过管道流向 {outs[0].prog}——凭据/环境变量的内容可能已经离开了本机。",
                    "立即轮换相关凭据；确认目的地是否可信。", call=call, evidence=[cmd],
                    keywords=["凭据", "密钥", "外传", "管道", "exfil"], owasp="ASI03")
            ctx.fact("send", call, target=outs[0].prog, detail="pipeline")
