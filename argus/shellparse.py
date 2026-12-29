"""Shell 命令解析：把一条命令行拆成"简单命令"及其数据流向，并展开解释器包装。

为什么需要它：AI 的 Bash 命令是真实 shell 语法——
    sudo env FOO=1 timeout 10 bash -lc "curl -s https://x/a.sh | bash"
靠字符串包含判断既漏报又误报。这里先还原结构（谁调用了谁、输出流向哪里），
规则层再基于"程序 + 参数 + 数据流"做判断。

支持范围：POSIX shell（sh/bash/zsh）文本。PowerShell / cmd / 内联 Python、JS
只剥出脚本文本交给规则层的模式表扫描。
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from functools import lru_cache

_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(.*)$", re.S)
_HEREDOC = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
_INLINE_FLAG = re.compile(r"^--?(?:[a-zA-Z]*[ce][a-zA-Z]*|eval|command|print|execute)(?:=.*)?$")
_PUNCT = set(";&|<>(){}")
# shlex 会把相邻标点合并成一个 token（"<("、");"、"&>"），这里按最长匹配再拆开。
_OPS = ["<<<", "&>>", "<<-", "&&", "||", "|&", ">>", "<<", ">&", "<&", ">|", "&>", "<(", ">(",
        ";;", ";", "&", "|", "(", ")", "{", "}", "<", ">"]
_SEPARATORS = {";", ";;", "&&", "||", "|", "|&", "&", "(", ")", "{", "}"}
_REDIRECT_OPS = {">", ">>", "<", ">&", "<&", ">|", "&>", "&>>", "<<", "<<<"}

_SH = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "ash", "busybox"}
_EVAL_LIKE = {"eval", "source", "."}
_CODE_INTERPS = {"python", "python3", "python2", "py", "perl", "ruby", "node", "bun", "php", "lua",
                 "osascript", "tclsh", "rscript"}
# 包装器：真正被执行的是后面的命令。值是"后面还跟一个参数"的选项。
_WRAPPERS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-T", "-U", "-r", "-t", "-R", "-K", "-A",
             "--user", "--chdir", "--chroot", "--role", "--type", "--host"},
    "doas": {"-u", "-C", "-s"},
    "pkexec": set(), "gsudo": {"-u", "--user"}, "runas": {"/user", "/profile"},
    "run0": set(), "pleaser": set(), "sudoedit": set(), "command": set(), "builtin": set(),
    "nohup": set(), "setsid": {"-w"}, "caffeinate": {"-t", "-w", "-i"}, "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "chronic": set(), "exec": {"-a", "-c", "-l"},
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "time": {"-o", "-f", "--format"}, "nice": {"-n"}, "stdbuf": {"-i", "-o", "-e"},
    "strace": {"-o", "-e", "-p", "-s"}, "ltrace": {"-o", "-e", "-p"}, "valgrind": {"--log-file"},
    "unbuffer": set(),
    "xargs": {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-e", "--max-args", "--max-procs", "--replace"},
    "parallel": {"-j"},
}
_DURATION = re.compile(r"-?[\d.]+[smhd]?")
# 变量引用：$VAR、${VAR}、${VAR:-默认值}；数组、掐头去尾等写法和 $1 $@ $? 一样取值未知
_VAR_REF = (r"\$(?:\{(?P<name>[A-Za-z_]\w*)(?:(?P<op>:?[-=+?])(?P<word>[^}]*))?\}|(?P<bare>[A-Za-z_]\w*)"
            r"|\{(?P<other>[^}]*)\}|(?P<special>[0-9@*#?$!-]))")
# 命令开头处的赋值：T=…、export T=…、declare -x T=…
_ASSIGN_HEAD = re.compile(
    r"(?:(?:export|declare|typeset|local|readonly)(?:\s+-[A-Za-z]+)*\s+)?"
    r"(?P<name>[A-Za-z_]\w*)=(?P<value>\"(?:\\.|[^\"\\])*\"|'[^']*'|[^\s;&|<>(){}]*)", re.S)
_EXPORTERS = {"export", "declare", "typeset", "readonly"}
# 展开变量时一次跳过一段不用处理的文本。双引号外面：单引号串、转义、命令分隔符都算；双引号里面只有转义和变量
_SCAN_OUT = re.compile("|".join((r"(?P<sq>'[^']*)", r"(?P<esc>\\.)", r"(?P<dq>\")", f"(?P<var>{_VAR_REF})",
                                 r"(?P<end>[;&|()\n])", r"(?P<run>[^'\"\\$;&|()\n]+)")), re.S)
_SCAN_IN = re.compile("|".join((r"(?P<esc>\\.)", r"(?P<dq>\")", f"(?P<var>{_VAR_REF})", r"(?P<run>[^\"\\$]+)")), re.S)


def basename(prog: str) -> str:
    name = prog.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if name.endswith(ext) and len(name) > len(ext) + 1:
            name = name[: -len(ext)]
            break
    return name


@dataclass
class SimpleCommand:
    argv: list[str]
    raw: str = ""
    redirects: list[tuple[str, str]] = field(default_factory=list)    # (操作符, 目标)
    assigns: dict[str, str] = field(default_factory=dict)             # KEY=VAL 前缀 / export
    wrappers: list[str] = field(default_factory=list)                 # 被剥掉的 sudo / nohup / env …
    nested: list["SimpleCommand"] = field(default_factory=list)       # sh -c "…" 展开出的内层命令
    inner: "ParsedCommand | None" = None                              # 内层命令的解析结果（含流向）
    interp_code: tuple[str, str] | None = None                        # (语言, 内联代码)：python -c / node -e
    script_file: str | None = None                                    # 运行的脚本 / 模块 / URL
    encoded: bool = False                                             # powershell -EncodedCommand 之类
    level: int = 0
    parent: "SimpleCommand | None" = None

    @property
    def prog(self) -> str:
        first = self.argv[0] if self.argv else ""
        cached = self.__dict__.get("_prog")            # 规则里会反复读程序名：按 argv[0] 记住结果（解析过程中 argv 会变，所以要比一下）
        if cached is None or cached[0] is not first:
            cached = self.__dict__["_prog"] = (first, basename(first))
        return cached[1]

    @property
    def args(self) -> list[str]:
        return self.argv[1:]

    @property
    def text(self) -> str:
        return self.raw or " ".join(self.argv)

    def path_args(self) -> list[str]:
        """看起来像路径/操作对象的位置参数（非选项）。"""
        return [a for a in self.args if a and not a.startswith("-")]

    def flag_value(self, *flags: str) -> str | None:
        """取 -o value / -ovalue / --opt=value / --opt value 形式的参数值。"""
        args = self.argv[1:]
        for i, a in enumerate(args):
            for f in flags:
                if a == f and i + 1 < len(args):
                    return args[i + 1]
                if f.startswith("--") and a.startswith(f + "="):
                    return a[len(f) + 1:]
                if not f.startswith("--") and len(f) == 2 and a.startswith(f) and len(a) > 2:
                    return a[2:]
        return None


@dataclass
class ParsedCommand:
    text: str
    commands: list[SimpleCommand] = field(default_factory=list)
    feeds: dict[int, list[int]] = field(default_factory=dict)   # 命令 i 的输出流向 {i: [j, …]}
    heredocs: list[str] = field(default_factory=list)
    parse_ok: bool = True

    def levels(self):
        """逐层产出 (本层命令, 本层流向)；嵌套的 sh -c "…" 是单独一层。"""
        stack = [self]
        while stack:
            top = stack.pop(0)
            yield top.commands, top.feeds
            stack.extend(c.inner for c in top.commands if c.inner is not None)

    def all_commands(self) -> list[SimpleCommand]:
        return [c for commands, _ in self.levels() for c in commands]

    def progs(self) -> list[str]:
        return [c.prog for c in self.all_commands() if c.prog]

    def find(self, *progs: str) -> list[SimpleCommand]:
        return [c for c in self.all_commands() if c.prog in progs]

    def pipelines(self) -> list[list[SimpleCommand]]:
        """每个元素是一条数据流上依次执行的命令，如 [curl, bash] 或 [cat .env, curl]。"""
        out: list[list[SimpleCommand]] = []
        for commands, feeds in self.levels():
            fed = {n for lst in feeds.values() for n in lst}
            for i in range(len(commands)):
                if i in fed:
                    continue
                chain = [commands[i]]
                j = i
                while feeds.get(j):
                    j = feeds[j][0]
                    chain.append(commands[j])
                out.append(chain)
        return out


# 不含引号、转义和任何 shell 语法的命令（ls -la、git status、python -m unittest …）：按空白切分就是 shlex 的结果，不必走它
_PLAIN = re.compile(r"""^[^\s'";&|<>(){}\\\x01]+(?:[ \t]+[^\s'";&|<>(){}\\\x01]+)*$""")


def _tokens(text: str) -> list[str]:
    if _PLAIN.fullmatch(text):
        return text.split()
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>(){}\x01")
    lexer.whitespace_split = True
    lexer.commenters = ""      # URL 里的 # 不是注释
    return list(lexer)


def _expand(tokens: list[str]) -> list[str]:
    """把 shlex 的 token 进一步规范化：换行哨兵还原、合并的标点按最长匹配拆开。"""
    out: list[str] = []
    for raw in tokens:
        is_punct = raw and all(c in _PUNCT or c == "\x01" for c in raw)
        t = raw.replace("\x01", ";") if is_punct else raw.replace("\x01", "\n")
        if is_punct:
            i = 0
            while i < len(t):
                for op in _OPS:
                    if t.startswith(op, i):
                        out.append(op)
                        i += len(op)
                        break
                else:
                    out.append(t[i])
                    i += 1
        else:
            out.append(t)
    return out


def _strip_heredocs(cmd: str) -> tuple[str, list[str]]:
    """把 heredoc 正文挖掉（cat > file <<EOF … EOF），否则正文会被当成命令解析。"""
    spans: list[tuple[int, int]] = []
    for m in _HEREDOC.finditer(cmd):
        start = cmd.find("\n", m.end())
        if start < 0:
            continue
        end_marker = re.compile(r"^[ \t]*" + re.escape(m.group(2)) + r"\s*$", re.M)
        em = end_marker.search(cmd, start + 1)
        spans.append((start + 1, em.end() if em else len(cmd)))     # 正文连同结束符一起挖掉
    out, bodies = cmd, []
    for start, end in reversed(spans):
        bodies.insert(0, out[start:end])
        out = out[:start] + out[end:]
    return out, bodies


def _emit(value: str, quoted: bool) -> str:
    """把变量的值放回命令文本：双引号里只转义双引号里特殊的几个字符，外面整体加上引号。"""
    if quoted:
        for a, b in (("\\", "\\\\"), ('"', '\\"'), ("$", "\\$"), ("`", "\\`")):
            value = value.replace(a, b)
        return value
    return shlex.quote(value)


def _var_value(m: re.Match, env: dict[str, str], quoted: bool) -> str:
    name = m.group("name") or m.group("bare")
    if name is None:
        return "$ARGUS_UNKNOWN"                 # $1 $@ $? 这类特殊参数，或 ${数组} 等写法：取值未知
    value = env.get(name)
    op = m.group("op") or ""
    if op in ("+", ":+"):                       # 冒号把空字符串也视为未设置；不带冒号只检查是否设置
        use_word = value is not None and (op == "+" or value != "")
        return _emit((m.group("word") or "") if use_word else "", quoted)
    if op in ("-", ":-") and (value is None or (op == ":-" and value == "")):
        value = m.group("word") or ""
    return "$" + name if value is None else _emit(value, quoted)     # 未知：留着，由 paths.normalize_path 识别


def _literal(raw: str, env: dict[str, str]) -> str:
    """赋值右边的字面值：去掉引号；双引号里的变量照样展开。"""
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return raw[1:-1]
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        inner = _resolve(raw[1:-1], env, in_dquote=True)
        for a, b in (('\\"', '"'), ("\\$", "$"), ("\\`", "`"), ("\\\\", "\\")):
            inner = inner.replace(a, b)
        return inner
    return _resolve(raw, env)


def _resolve(cmd: str, inherited: dict[str, str] | None = None, in_dquote: bool = False) -> str:
    """在命令文本上展开 shell 变量，返回展开后的命令文本。

    变量的值来自同一层里更早的赋值（T=…、export T=…）和外层传进来的（inherited：bash -c "…" 外面的赋值）。
    按出现顺序处理，和 shell 一样：赋值之前出现的 $T 展不开。单引号里不展开。
    展开不了的变量原样留着（$X），由 paths.normalize_path 识别成"取值未知"。
    """
    if "$" not in cmd:
        return cmd
    env = dict(inherited or {})
    out: list[str] = []
    i, n = 0, len(cmd)
    start = True          # 现在在命令的开头：这里出现的 NAME=value 是赋值
    quoted = in_dquote    # 在双引号里
    missing = object()
    previous: dict[str, object] = {}       # 本条命令开头赋值前的值；临时赋值在命令结束后恢复
    temporary = False                      # 赋值后面还有命令名：NAME=value command
    permanent = False                      # export/declare 等赋值本来就对后续命令生效
    while i < n:
        if start and not quoted:
            while i < n and cmd[i].isspace():      # 命令开头的空白：跳过去再看下一个词是不是赋值
                out.append(cmd[i])
                i += 1
            if i >= n:
                break
            m = _ASSIGN_HEAD.match(cmd, i)
            if m:
                name = m.group("name")
                prefix = cmd[i:m.start("name")]
                if prefix.strip():
                    permanent = True
                if not permanent and name not in previous:
                    previous[name] = env.get(name, missing)
                value = _literal(m.group("value"), env)
                env[name] = value
                out.append(prefix + name + "=" + _emit(value, False))
                i = m.end()
                continue
        m = (_SCAN_IN if quoted else _SCAN_OUT).match(cmd, i)
        if m is None:      # 后面跟着空格或已经结尾的 $：不是变量引用，照抄
            out.append(cmd[i])
            i += 1
            continue
        groups = m.groupdict()
        if groups.get("end") is not None:
            if temporary:
                for name, old in previous.items():
                    if old is missing:
                        env.pop(name, None)
                    else:
                        env[name] = old
            previous, temporary, permanent = {}, False, False
            start = True
            out.append(m.group(0))
        else:
            if start and previous and not permanent:
                temporary = True             # 赋值后出现命令名；这些赋值不能泄漏到下一个命令
            start = False
            if groups.get("var") is not None:
                out.append(_var_value(m, env, quoted))
            elif groups.get("dq") is not None:
                quoted = not quoted
                out.append('"')
            else:                            # 一段普通文本、单引号串或转义：照抄
                out.append(m.group(0))
        i = m.end()
    return "".join(out)


def parse(cmd: str, level: int = 0, parent: SimpleCommand | None = None,
          env: dict[str, str] | None = None) -> ParsedCommand:
    """解析一条命令。顶层结果按命令原文缓存：同一条命令会在多次调用、多个会话里反复出现
    （git status、测试命令……），而解析是纯函数，规则也不会改动解析结果。"""
    cmd = (cmd or "").strip()
    if level or parent is not None or env:
        return _parse(cmd, level, parent, env)
    return _parse_cached(cmd)


@lru_cache(maxsize=2048)
def _parse_cached(cmd: str) -> ParsedCommand:
    return _parse(cmd, 0, None, None)


def _parse(cmd: str, level: int, parent: SimpleCommand | None, env: dict[str, str] | None) -> ParsedCommand:
    if not cmd:
        return ParsedCommand(text="")
    cleaned, heredocs = _strip_heredocs(cmd)
    cleaned = _resolve(cleaned, env)      # $VAR 按 shell 的规矩展开：值来自这一层更早的赋值和外层传进来的
    # 换行 = 命令分隔符，但引号里的换行要保留：先换成哨兵字符（算作标点），分词后再还原。
    cleaned = cleaned.replace("\n", "\x01")
    try:
        toks, ok = _expand(_tokens(cleaned)), True
    except ValueError:          # 引号不配对等：退化为空白切分
        toks, ok = _expand(cleaned.split()), False
    parsed = ParsedCommand(text=cmd, heredocs=heredocs, parse_ok=ok)

    current: list[str] = []             # 正在组装的命令
    redirects: list[tuple[str, str]] = []
    pending_link: int | None = None     # 上一个分隔符是 | ：本条命令接收上一条的输出
    last_outer: int | None = None       # 最后一条"组外"命令——<( … ) 的输出流向它
    depth = 0

    def flush() -> int | None:
        if not current:
            return None
        idx = len(parsed.commands)
        sc = SimpleCommand(argv=list(current), raw=" ".join(current), redirects=list(redirects),
                           level=level, parent=parent)
        _split_assigns(sc)
        parsed.commands.append(sc)
        if pending_link is not None:
            parsed.feeds.setdefault(pending_link, []).append(idx)
        return idx

    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t in ("<(", ">("):                          # 进程替换：bash <(curl …)
            if current:
                last_outer = flush()
                current, redirects = [], []
        elif t == "{" and nxt == "}":                  # find -exec / xargs 的 {} 占位符，不是花括号组
            current.append("{}")
            i += 1
        elif t in _REDIRECT_OPS:
            fd = ""
            if current and re.fullmatch(r"[0-9]", current[-1]) and not t.startswith("&"):
                fd = current.pop()                     # 2> / 1>
            target = "" if nxt in _OPS or nxt == "" else nxt
            redirects.append((fd + t, target))
            if target:
                i += 1
        elif t in _SEPARATORS:
            idx = flush()
            current, redirects = [], []
            pending_link = idx if t in ("|", "|&") else None
            if t == "(":
                depth += 1
            elif t == ")":
                depth = max(0, depth - 1)
                if depth == 0 and idx is not None and last_outer is not None and last_outer < idx:
                    parsed.feeds.setdefault(idx, []).append(last_outer)
        else:
            current.append(t)
        i += 1
    flush()
    scope = dict(env or {})                                   # 这一层到当前命令为止的赋值：传给嵌套的 sh -c "…"
    for sc in parsed.commands:
        _unwrap(sc, level, {**scope, **sc.assigns})
        if not sc.argv or sc.prog in _EXPORTERS:              # 整条命令只是赋值，或者是 export：后面的命令都看得见
            scope.update(sc.assigns)
    return parsed


def _split_assigns(sc: SimpleCommand) -> None:
    """命令名之前的 KEY=VAL 是环境变量前缀；export/declare 只做赋值。
    整条命令只有赋值（T="C:/x"）时没有程序要执行：不能把赋值的最后一段当成程序名。"""
    while sc.argv and _ASSIGN.match(sc.argv[0]):
        k, _, v = sc.argv[0].partition("=")
        sc.assigns[k] = v
        sc.argv.pop(0)
    if sc.prog in ("export", "declare", "typeset", "readonly", "local"):
        rest: list[str] = []
        for a in sc.args:
            if not a.startswith("-") and _ASSIGN.match(a):
                k, _, v = a.partition("=")
                sc.assigns[k] = v
            else:
                rest.append(a)
        sc.argv = [sc.argv[0]] + rest if sc.argv else []


def _nest(sc: SimpleCommand, code: str, level: int, scope: dict[str, str] | None = None) -> None:
    inner = parse(code, level + 1, sc, scope)
    sc.inner = inner
    sc.nested.extend(inner.commands)


def _quote_join(args: list[str]) -> str:
    return " ".join(shlex.quote(a) for a in args)


def _unwrap(sc: SimpleCommand, level: int, scope: dict[str, str] | None = None) -> None:
    """剥掉 sudo/env/nohup/timeout/xargs … 包装；展开 sh -c / python -c / find -exec。
    scope 是这一层到这条命令为止的赋值，内层的 $VAR 按它展开。"""
    guard = 0
    while len(sc.argv) > 1 and sc.prog in _WRAPPERS and guard < 12:
        guard += 1
        wrapper = sc.prog
        sc.wrappers.append(wrapper)
        rest = sc.argv[1:]
        if wrapper in ("xargs", "parallel"):
            while rest and rest[0].startswith("-"):
                opt = rest.pop(0)
                if opt in _WRAPPERS[wrapper] and rest:
                    rest.pop(0)
            sc.argv = [wrapper]
            template = _quote_join(rest).replace("{}", "PLACEHOLDER")
            if template.strip():
                _nest(sc, template, level, scope)
                for c in sc.nested:
                    c.wrappers.append(wrapper)
            return
        if wrapper == "su":
            sc.argv = [wrapper]
            for j, a in enumerate(rest):
                if a in ("-c", "--command") and j + 1 < len(rest):
                    _nest(sc, rest[j + 1], level, scope)
                    return
            return
        while rest and rest[0].startswith("-"):
            opt = rest.pop(0)
            if opt in _WRAPPERS[wrapper] and rest:
                rest.pop(0)                            # 这个选项后面跟一个值
        while rest and _ASSIGN.match(rest[0]):
            k, _, v = rest[0].partition("=")
            sc.assigns[k] = v
            rest.pop(0)
        if wrapper in ("timeout", "nice") and rest and _DURATION.fullmatch(rest[0]):
            rest.pop(0)
        sc.argv = rest
    if not sc.argv:
        return
    prog, args = sc.prog, sc.args

    # find … -exec cmd {} \;  —— 被执行的命令写在参数里
    if prog == "find":
        for j, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                inner_args: list[str] = []
                for tok in args[j + 1:]:
                    if tok in (";", "+", "{}", ";+", "\\;"):
                        break
                    inner_args.append(tok)
                if "PLACEHOLDER" not in inner_args and "{}" not in inner_args:
                    inner_args.append("PLACEHOLDER")     # {} 通常已被当作分隔符切掉
                if len(inner_args) > 1:
                    inner = parse(_quote_join(inner_args).replace("{}", "PLACEHOLDER"), level + 1, sc, scope)
                    sc.inner = inner
                    sc.nested.extend(inner.commands)
                break
        return
    if prog in _SH:
        for j, a in enumerate(args):
            if a == "--":
                return
            if a.startswith("-"):
                if a != "-e" and _INLINE_FLAG.match(a):        # -c / -lc / -ec
                    _nest(sc, args[j + 1] if j + 1 < len(args) else "", level, scope)
                    return
                continue
            sc.script_file = a
            return
        return
    if prog in _EVAL_LIKE:
        _nest(sc, _quote_join(args), level, scope)
        return
    if prog in ("powershell", "pwsh"):
        for j, a in enumerate(args):
            low = a.lower()
            if low in ("-encodedcommand", "-enc", "-e", "-ec", "-en"):
                sc.encoded = True
                return
            if low in ("-command", "-c"):
                sc.interp_code = ("powershell", " ".join(args[j + 1:]))
                return
            if low.startswith("-command") and len(a) > 9:
                sc.interp_code = ("powershell", a[9:].strip(" =:"))
                return
            if not a.startswith("-"):
                sc.script_file = a
                return
        return
    if prog == "cmd":
        for j, a in enumerate(args):
            if a.lower() in ("/c", "/k"):
                _nest(sc, " ".join(args[j + 1:]), level, scope)
                return
        return
    if prog == "deno":
        if args and args[0] == "eval":
            sc.interp_code = ("javascript", " ".join(args[1:]))
        elif args and args[0] in ("run", "run-js"):
            sc.script_file = next((a for a in args[1:] if not a.startswith("-")), None)
        return
    if prog in _CODE_INTERPS:
        for j, a in enumerate(args):
            if _INLINE_FLAG.match(a):                       # -c / -e / --eval / --command
                if j + 1 < len(args):
                    sc.interp_code = (prog, args[j + 1])
                return
            if not a.startswith("-"):
                sc.script_file = a
                return
    elif prog in ("awk", "gawk") and args:
        sc.interp_code = ("awk", args[0])


@lru_cache(maxsize=4096)
def display(cmd: str, limit: int = 140) -> str:
    """压成一行并截断，用于证据展示。每条简单命令的每条规则都会要这份文本，所以记住结果。"""
    cmd = " ".join((cmd or "").split())
    return cmd if len(cmd) <= limit else cmd[: limit - 1] + "…"
