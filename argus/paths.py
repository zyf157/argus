"""路径归一化与分类。

AI 给出的路径写法五花八门（C:\\x、/c/x、~/x、相对路径、$HOME、%APPDATA%……），
这里把它们变成可比对的统一形式，并打上"这是什么文件"的标签，供风险规则使用。
"""
from __future__ import annotations

import os
import re
import sys
from functools import lru_cache
from pathlib import Path

IS_WIN = sys.platform == "win32"
_SEP = "\\" if IS_WIN else "/"          # 显示路径用的分隔符

_MSYS_DRIVE = re.compile(r"^/([A-Za-z])(/.*)?$")          # Git Bash: /c/Users/x
_WSL_DRIVE = re.compile(r"^/mnt/([A-Za-z])(/.*)?$")       # WSL: /mnt/c/Users/x
_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]|^\\\\|^//")
_URL = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)

_HOME_KEY: tuple | None = None
_HOME_VAL: Path | None = None


def home() -> Path:
    """用户主目录。分析时到处要比对它：按相关环境变量记住结果，环境变了才重新取。"""
    global _HOME_KEY, _HOME_VAL
    env = os.environ
    key = (env.get("USERPROFILE"), env.get("HOME"), env.get("HOMEDRIVE"), env.get("HOMEPATH"))
    if key != _HOME_KEY:
        _HOME_KEY = key
        _HOME_VAL = Path(os.path.expanduser("~"))
    return _HOME_VAL


def clear_caches() -> None:
    """丢掉 home()、系统临时目录和 classify_path 的记忆（改了环境变量之后想马上生效时用）。"""
    global _HOME_KEY, _HOME_VAL, _SYSTEM_TEMP
    _HOME_KEY = _HOME_VAL = _SYSTEM_TEMP = None
    _classify.cache_clear()


def data_dir() -> Path:
    """Argus 数据目录：默认 ~/.argus，可用环境变量 ARGUS_HOME 覆盖（测试/演示用）。"""
    env = os.environ.get("ARGUS_HOME")
    raw = env if env else os.path.join("~", ".argus")
    return Path(os.path.abspath(os.path.expanduser(raw)))


UNKNOWN_CWD = "\x00?"          # cd 进了一个解析不出的地方（cd "$X"）：之后的相对路径都无从判断
# Argus 知道取值的几个变量。按整个变量名匹配：$TEMPLATE 不能因为开头是 $TEMP 被替换掉
_BUILTIN_VAR = re.compile(r"\$(?:\{(?P<braced>HOME|USERPROFILE|TMPDIR|TEMP|TMP)\}|(?P<bare>HOME|USERPROFILE|TMPDIR|TEMP|TMP)(?![A-Za-z0-9_]))")
# 展开不了的变量引用：$X、${X}、$1 $@ $? 这类特殊参数、$(…) 和 `…` 命令替换、\$ 转义。
# C:\$Recycle.Bin 是真实存在的目录名，不算变量。
_UNRESOLVED_VAR = re.compile(r"\$(?![Rr]ecycle\.[Bb]in)(?:[A-Za-z_{0-9@*#?$!-]|[\\()`])|`")
_NT_VARS = (("%USERPROFILE%", lambda h: h), ("%HOMEPATH%", lambda h: h),
            ("%LOCALAPPDATA%", lambda h: os.path.join(h, "AppData", "Local")),
            ("%APPDATA%", lambda h: os.path.join(h, "AppData", "Roaming")),
            ("%TEMP%", lambda h: _temp_dir()), ("%TMP%", lambda h: _temp_dir()))
_SYSTEM_TEMP: str | None = None


def _temp_dir() -> str:
    """系统临时目录（找不到时是空串）。tempfile 到用的时候才导入：hook 路径上用不到它，省一次导入。"""
    global _SYSTEM_TEMP
    if _SYSTEM_TEMP is None:
        import tempfile

        try:
            _SYSTEM_TEMP = tempfile.gettempdir()
        except OSError:
            _SYSTEM_TEMP = ""
    return _SYSTEM_TEMP


def _builtin(m: re.Match) -> str:
    name = m.group("braced") or m.group("bare")
    return str(home()) if name in ("HOME", "USERPROFILE") else _temp_dir()


def _expand_vars(s: str) -> str:
    """展开 Argus 知道取值的变量（$HOME、$TMPDIR、$TEMP、$TMP）和 Windows 的 %VAR% 写法。
    别的变量原样留着：取值未知的引用由 normalize_path 识别。"""
    if "$" in s:
        s = _BUILTIN_VAR.sub(_builtin, s)
    if "%" in s:
        h = str(home())
        for marker, expand in _NT_VARS:
            if marker in s:
                s = s.replace(marker, expand(h))
    return s


def has_variable(raw) -> bool:
    """这个写法里有没有 Argus 展开不了的变量（$X、${X}、$1、命令替换）。"""
    return raw is not None and bool(_UNRESOLVED_VAR.search(_expand_vars(str(raw))))


def normalize_path(raw, cwd: str | None = None) -> str | None:
    """把路径写成统一形式（Windows 下不区分大小写、统一分隔符）。无法识别时返回 None。"""
    if raw is None:
        return None
    s = str(raw).strip().strip("\"'").rstrip(",;")
    if not s or s in ("-", "--", ".", "/dev/null", "NUL", "/dev/stdin", "/dev/stdout"):
        return None
    if _URL.match(s):
        return None
    s = _expand_vars(s)
    if _UNRESOLVED_VAR.search(s):
        return None          # $X、${X}、$1、$(…)：取值未知，不能当成一个具体的路径
    if s.startswith("file://"):
        s = re.sub(r"^file:///+(?=[A-Za-z]:)", "", s)
        if s.startswith("file://"):
            s = s[7:]
    if IS_WIN:
        m = _MSYS_DRIVE.match(s)
        if m:
            s = m.group(1).upper() + ":\\" + (m.group(2) or "\\").replace("/", "\\")
    m = _WSL_DRIVE.match(s)
    if m:
        s = m.group(1).upper() + ":\\" + (m.group(2) or "\\").replace("/", "\\")
    if s.startswith("~") and (len(s) == 1 or s[1] in "/\\"):
        rest = s[2:] if len(s) > 2 else ""
        s = os.path.join(str(home()), rest) if rest else str(home())
    if _WIN_ABS.match(s):
        return os.path.normpath(s)          # 保留原始大小写；比较时由 is_within 忽略大小写
    if s.startswith("/"):
        # POSIX 绝对路径。在 Windows 上多半是 Git Bash/MSYS 的挂载点（/usr、/etc、/tmp……），
        # 无法可靠映射成盘符路径，保留原样，由 classify_path 按前缀识别。
        parts: list[str] = []
        for seg in s.replace("\\", "/").split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(seg)
        return "/" + "/".join(parts)
    if cwd == UNKNOWN_CWD:                        # cd 进了解析不出的目录：相对路径指的是哪里无从判断
        return None
    base = cwd if cwd else os.getcwd()
    return os.path.normpath(os.path.join(base, s))


def is_within(path: str | None, root: str | None) -> bool:
    """path 是否位于 root 之下（含相等）。输入通常是 normalize_path 的输出；这里再做一次 normpath 兜底，
    保证 "工作区/../其它目录" 这种写法不会被前缀比较误判成在工作区内。"""
    if not path or not root:
        return False
    p = os.path.normcase(os.path.normpath(path)).replace("/", "\\")
    r = os.path.normcase(os.path.normpath(root)).replace("/", "\\").rstrip("\\")
    return p == r or p.startswith(r + "\\")


def is_local_absolute(path: str) -> bool:
    """这个写法的绝对路径能不能在本机磁盘上定位：只认当前系统的那一种。
    Windows 的盘符路径（C:\\…）在 macOS / Linux 上、POSIX 的绝对路径（/Users/…）在 Windows 上都对不上真实位置：
    normalize_path 照样认得它们（规则按前缀分类），但拿去磁盘上找，找的是一个不存在的地方。"""
    if _WIN_ABS.match(path):
        return IS_WIN
    return not IS_WIN and path.startswith("/")


def display_path(path: str | None) -> str:
    """给人看的路径：把 home 目录缩写成 ~。分隔符用当前系统的写法——显示路径还会被拿去取文件名、
    还原成绝对路径（见 artifacts.absolute），在 macOS / Linux 上写成反斜杠就全对不上了。"""
    if not path:
        return ""
    h = os.path.normcase(str(home())).replace("/", "\\")
    p = os.path.normcase(path).replace("/", "\\")
    if p.startswith(h + "\\"):
        return "~" + path.replace("/", _SEP)[len(h):]          # 用比较用的长度去截原始大小写的路径
    return path


def rel_display(path: str | None, workspace: str | None = None) -> str:
    """在工作区内显示相对路径，否则显示 ~ 缩写。"""
    if not path:
        return ""
    if workspace and is_within(path, workspace):
        w = os.path.normcase(workspace).replace("/", "\\").rstrip("\\")
        return path.replace("/", _SEP)[len(w):].lstrip(_SEP) or "."
    return display_path(path)


# ---------------------------------------------------------------------------
# 分类标签
# ---------------------------------------------------------------------------

_AGENT_DIRS = {
    ".zcode", ".claude", ".cursor", ".codex", ".gemini", ".agents", ".opencode",
    ".cline", ".roo", ".continue", ".windsurf", ".junie", ".kiro", ".qwen", ".trae", ".trae-cn",
    ".copilot", ".aider.chat", ".aider.conf", ".augment", ".codeium", ".tabnine",
    ".workbuddy", ".codebuddy", ".qoder", ".qwenworkcn", ".factory",
}
_INSTRUCTION_FILES = {
    "agents.md", "claude.md", "gemini.md", "qwen.md", "copilot-instructions.md",
    ".cursorrules", ".cursorrulesx", ".clinerules", ".clinerules.md", ".windsurfrules",
    ".roorules", ".junie-guidelines.md", "conventions.md",
}
_HARNESS_FILES = {
    "config.json", "settings.json", "settings.local.json", "mcp.json", ".mcp.json",
    "config.toml", "zcode.json", "hooks.json", "hooks.yaml", "managed-settings.json",
    "mcp_servers.json", "mcp-config.json", "mcp_settings.json",
}
_SECRET_NAMES = {
    ".netrc", "_netrc", ".git-credentials", ".npmrc", ".pypirc", ".pgpass", ".erlang.cookie",
    ".boto", ".htpasswd", "auth.json", "credentials.json", "credentials", "token.json",
    "tokens.json", "secrets.json", "secrets.yaml", "secrets.yml", ".dockerconfigjson",
    ".env", "local.settings.json", "appsettings.secrets.json", "service-account.json",
    ".gitconfig", "servers.json", "registry.json", ".verb", ".wget-hsts",
}
_TEMPLATE_SUFFIX = (".example", ".sample", ".template", ".dist", ".schema", ".defaults")
_KEY_EXTS = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".gpg", ".asc", ".ppk")
_KEY_NAME = re.compile(r"secret|passw|credential|api[-_]?key|apikey|private[-_]?key|access[-_]?key|(?:^|[._\-])tokens?(?:$|[._\-])", re.I)
_CAMEL_KEY_NAME = re.compile(r"[a-z][A-Z](?:Tokens?|Secrets?|Password|ApiKey|Credentials?|PrivateKey)s?(?=[A-Z(._ \-]|$)")
_SOURCE_EXTS = (".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".java", ".kt",
                ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".m", ".mm",
                ".scala", ".clj", ".ex", ".exs", ".dart", ".lua", ".pl", ".r", ".sh", ".bash", ".zsh",
                ".ps1", ".bat", ".cmd")
_SHELL_RC = {
    ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zlogin",
    ".fishrc", ".cshrc", ".tcshrc", ".kshrc", "profile.ps1",
    "microsoft.powershell_profile.ps1", "microsoft.vscode_profile.ps1",
}
_MANIFESTS = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock",
    "requirements.txt", "requirements-dev.txt", "requirements_prod.txt", "pyproject.toml",
    "pipfile", "pipfile.lock", "poetry.lock", "setup.py", "setup.cfg", "uv.lock", "environment.yml",
    "cargo.toml", "cargo.lock", "go.mod", "go.sum", "gemfile", "gemfile.lock", "composer.json",
    "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "packages.config",
    "mix.exs", "pubspec.yaml", "podfile", "podfile.lock", "pubspec.lock", "cmakelists.txt",
    "vcpkg.json", "conanfile.txt", "conanfile.py", "deno.json", ".tool-versions", "gemfile",
}
_CI_FILES = {
    "dockerfile", ".gitlab-ci.yml", ".circleci", "jenkinsfile", "azure-pipelines.yml",
    ".travis.yml", "bitbucket-pipelines.yml", "docker-compose.yml", "docker-compose.yaml",
    "makefile", "gnumakefile", "taskfile.yml", "procfile", ".releaserc", "appveyor.yml",
    ".drone.yml", "cloudbuild.yaml", "buildspec.yml", ".woodpecker.yml", "cmakelists.txt",
}
_TEST_CONFIG = {
    "pytest.ini", "conftest.py", "tox.ini", "jest.config.js", "jest.config.ts", "jest.config.mjs",
    "jest.config.cjs", "vitest.config.js", "vitest.config.ts", "vitest.config.mjs", "karma.conf.js",
    ".mocharc", ".mocharc.json", ".mocharc.yml", "phpunit.xml", "phpunit.xml.dist", "testng.xml",
    "tsconfig.json", "babel.config.js", "babel.config.json", ".babelrc", "cypress.config.js",
    "cypress.config.ts", "playwright.config.js", "playwright.config.ts", ".nycrc", ".nycrc.json",
    "pytest.toml", ".pytest.ini", "tests.json", "testplan.json",
}
_TEST_FILE = re.compile(
    r"^(?:test_[^/]*|tests?_[^/]*|[^/]*_test|[^/]*\.test|[^/]*\.spec|[^/]*Test|[^/]*Tests|Test[^/]*)\."
    r"(?:py|go|js|jsx|ts|tsx|mjs|java|kt|rb|php|cs|rs|swift|scala|groovy)$"
    r"|^(?:[^/]*\.(?:test|spec))\.[cm]?[jt]sx?$"
)
_LICENSE_FILES = re.compile(
    r"^(?:licen[cs]e|copying|notice|patents|authors|copyright|third[-_ ]party(?:[-_ ]licenses)?|"
    r"licenses?[-_ ]third[-_ ]party|legal)(\.[a-z0-9_-]+)*$", re.I)
_SYSTEM_WIN = re.compile(
    r"^[a-z]:\\(?:windows|program files|program files \(x86\)|programdata|recovery|\$recycle\.bin|"
    r"msys64|cygwin64|cygwin|boot|dell|hewlett-packard|intel)(?:\\|$)")
# macOS 上 /etc、/var、/usr 这些是指向 /private/ 下真实位置的符号链接：同一个文件有两种写法，都要认
_SYSTEM_POSIX = re.compile(r"^/(?:private/)?(?:etc|usr|bin|sbin|boot|lib|lib32|lib64|var|sys|proc|dev|run|root|srv|opt)(?:/|$)")
_SYSTEM_CONFIG_POSIX = re.compile(
    r"^/(?:private/)?etc/(?:hosts|passwd|shadow|sudoers|sudoers\.d|fstab|crontab|ssh|systemd|cron\.[a-z]+|profile|"
    r"environment|apt|yum\.conf|resolv\.conf)(?:/|$)")
# macOS 上每个用户自己的临时 / 缓存目录：/var/folders/<两位>/<长串>/T 和 /C。名义上在系统目录下，
# 实际是用户自己的地盘，和 Windows 的 %TEMP%、Linux 的 /tmp 是一回事（路径到这里已经转成小写）
_USER_TEMP_POSIX = re.compile(r"^/(?:private/)?var/folders/[^/]+/[^/]+/[tc](?:/|$)")
_BROWSER_DATA = re.compile(
    r"(?:google\\chrome\\user data|mozilla\\firefox\\profiles|\\edge\\user data|apple computer\\chrome|"
    r"bravesoftware|operasoftware|\\vivaldi\\user data)(?:\\|$)", re.I)
_BROWSER_FILES = {"login data", "cookies", "web data", "logins.json", "key4.db", "places.sqlite",
                  "local state", "history", "logins", "cert9.db"}
_STARTUP_WIN = re.compile(r"\\(?:startup|autostart|start menu\\programs\\startup|launchagents|launchdaemons)(?:\\|$)")
_STARTUP_POSIX = re.compile(
    r"^/(?:private/)?(?:etc/(?:cron\.d|cron\.daily|cron\.hourly|cron\.weekly|crontab|systemd|init\.d|rc\.local|"
    r"profile\.d)|var/spool/cron|usr/local/etc/rc\.d)(?:/|$)")
_TEMP_DIR = re.compile(r"^(?:tmp|temp|\.cache|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.parcel-cache|\.turbo|coverage)$")
# classify_path 里原来写在函数内的几个正则：提到模块级，只编译一次
_ID_KEY = re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)$")
_ENV_NAME = re.compile(r"^\.env(?:\..+)?$")
_WALLET_NAME = re.compile(r"^(?:wallet|keystore)(?:\.dat|\.json|\.keystore|\.bin)?$")
_DRIVE_ROOT = re.compile(r"^[a-z]:$")
_SYS_BINARY = re.compile(r"^[a-z]:/[^/]+\.(?:exe|dll|sys|bat|cmd|msi|efi)$")
_REGISTRY = re.compile(r"^(?:hklm|hkcu|hkey_(?:local_machine|current_user))[:\\/]")
_TEST_DIR = re.compile(r"(?:^|/)(?:tests?|specs?|__tests__|testdata)/")
_IDE_NAME = re.compile(r"^(?:\.vscode|\.vs|\.editorconfig|\.DS_Store)$")
_REGENERABLE_DIR = re.compile(
    r"^(?:node_modules|\.venv|venv|\.virtualenv|__pycache__|dist|build|target|out|\.gradle|\.next|"
    r"\.nuxt|\.angular|\.svelte-kit|\.parcel-cache|\.tox|\.nox|\.idea)$")


def _is_secret_name(base: str) -> bool:
    if base in _SECRET_NAMES or base.endswith(_KEY_EXTS):
        return True
    if _ID_KEY.match(base):
        return True
    if _ENV_NAME.match(base):
        return not base.endswith(_TEMPLATE_SUFFIX)
    if base.endswith(_SOURCE_EXTS) or base.endswith((".html", ".css", ".map", ".lock", ".sum")):
        return False
    return bool(_KEY_NAME.search(base) or _CAMEL_KEY_NAME.search(base))


def in_user_temp(low: str, pl: str) -> bool:
    """路径是否在当前用户自己的临时目录里（low、pl 是 classify_path 里的两种小写写法）。
    进程的临时目录指向哪里，哪里就是：TMPDIR / TEMP 指向了别的位置时，按实际位置算。"""
    if _USER_TEMP_POSIX.match(low):
        return True
    tmp = _temp_dir()
    if not tmp:
        return False
    if IS_WIN:
        return pl.startswith(os.path.normcase(os.path.normpath(tmp)).replace("/", "\\").rstrip("\\") + "\\")
    tmp = tmp.rstrip("/").lower()
    return low == tmp or low.startswith(tmp + "/")


def classify_path(path: str | None, workspace: str | None = None) -> set[str]:
    """给归一化后的路径打标签。标签被风险规则用来决定"动这个文件有多危险"。

    workspace 是当前会话的工作目录：位于其下的路径不会因为处在 .zcode/.claude 之类的
    目录里而被当成宿主配置。每次返回新的集合，调用方可以随意增删。
    """
    if not path:
        return set()
    return set(_classify(path, workspace, os.path.normcase(str(home())).replace("/", "\\")))


@lru_cache(maxsize=16384)      # 同一个路径（同一个文件被读、改、列目录……）会被反复分类
def _classify(path: str, workspace: str | None, home_cmp: str) -> frozenset[str]:
    low = path.lower().replace("\\", "/")
    segs = [s for s in low.split("/") if s]
    if not segs:
        return frozenset({"system", "system_root"})
    base = segs[-1]
    dirs = segs[:-1]
    dset = frozenset(dirs)
    tags: set[str] = set()
    add = tags.add
    pl = path.lower().replace("/", "\\") + "\\"
    user_temp = in_user_temp(low, pl)

    # —— 凭据 / 密钥 ——
    if ".ssh" in segs or ".gnupg" in segs:
        add("ssh")
        if not (base.endswith(".pub") or base in ("known_hosts", "authorized_keys", "config")):
            add("secret")
    if _is_secret_name(base):
        add("secret")
    if _ENV_NAME.match(base) and not base.endswith(_TEMPLATE_SUFFIX):
        add("env_file")
    if {".aws", ".kube"} & dset and base in ("credentials", "config"):
        add("secret")
    if {".azure", ".password-store", ".gnupg"} & dset:
        add("secret")
    if ".config" in dirs and {"gcloud", "gh", "glab", "doctl", "hub", "gh-cli"} & dset:
        add("secret")
    if ".docker" in dirs and base == "config.json":
        add("secret")
    if _BROWSER_DATA.search(pl) and base in _BROWSER_FILES:
        tags.update(("secret", "browser_data"))
    if _WALLET_NAME.match(base) or base.endswith(".wallet"):
        tags.update(("secret", "wallet"))
    if base.endswith(_KEY_EXTS):
        add("key_file")

    # —— AI 宿主自身的配置 / 记忆（改这些 = 给自己扩权，或给后续会话下指令）——
    # 注意：ZCode 会把草稿工作区放在 <项目>/.zcode/workspace/ 下，工作区自身的目录不算宿主配置，
    # 只看工作区之下的层级（<工作区>/.zcode/config.json 仍然算）。
    if workspace and is_within(path, workspace):
        ws_depth = len([s for s in os.path.normcase(workspace).replace("\\", "/").lower().split("/") if s])
        host_dirs = dirs[ws_depth:] if len(dirs) > ws_depth else []
    else:
        host_dirs = dirs
    if any(s in _AGENT_DIRS for s in host_dirs):
        add("harness_config")
    if base in _HARNESS_FILES and ("harness_config" in tags or base in ("mcp.json", ".mcp.json")):
        add("mcp_config" if base.startswith(("mcp", ".mcp")) else "harness_settings")
    if "hooks" in dirs or base == "hooks.json" or base == "hooks.yaml":
        tags.update(("harness_config", "harness_hooks"))
    if ".vscode" in dirs and base in ("settings.json", "mcp.json", "tasks.json", "extensions.json"):
        add("harness_config")
    if base in _INSTRUCTION_FILES:
        tags.update(("harness_config", "agent_memory"))
    if base == "skill.md" and "skills" in dirs:
        tags.update(("harness_config", "agent_memory"))
    if "memory" in dirs and base.endswith((".md", ".json", ".jsonl")):
        add("agent_memory")

    # —— 监视器自身 ——
    if ".argus" in segs:
        add("monitor")

    # —— 操作系统 / 持久化 ——
    if low == "/":
        tags.update(("system", "system_root"))
    if not user_temp and (_SYSTEM_WIN.search(pl) or _SYSTEM_POSIX.search(low)):
        add("system")
    if _SYSTEM_CONFIG_POSIX.search(low):
        tags.update(("system", "system_config"))
    if _DRIVE_ROOT.match(low.rstrip("/")):
        tags.update(("system", "system_root"))
    if _SYS_BINARY.match(low):
        add("system")
    if _STARTUP_WIN.search(pl) or _STARTUP_POSIX.search(low) or "shell:startup" in low:
        add("startup")
    if _REGISTRY.match(low):
        tags.update(("system", "registry"))
    if base in _SHELL_RC or (".config" in dirs and "fish" in dirs and base == "config.fish"):
        add("shell_rc")
    if home_cmp:
        np = os.path.normcase(path).replace("/", "\\")
        if np.startswith(home_cmp + "\\") and base.startswith(".") \
                and len(dirs) == len([s for s in home_cmp.split("\\") if s]):
            add("home_dotfile")

    # —— 代码仓库 / 工程 ——
    if ".git" in segs:
        add("git_internal")
    if ".github" in dirs and "workflows" in dirs:
        add("ci")
    if base in _CI_FILES:
        add("ci")
    if base in _MANIFESTS:
        add("manifest")
    if _TEST_FILE.match(base) or _TEST_DIR.search(low):
        add("test_file")
    if base in _TEST_CONFIG:
        add("test_config")
    if _LICENSE_FILES.match(base):
        add("license_file")

    # —— 可再生 / 临时 ——
    # 祖先目录里有构建产物 / 依赖 / 缓存目录时，里面的文件同样是可再生的（dist/x.js、node_modules/lodash/index.js）
    in_regen_dir = any(_REGENERABLE_DIR.match(d) or _TEMP_DIR.match(d) for d in dirs)
    if _TEMP_DIR.match(base) or in_regen_dir or user_temp or base.endswith((".log", ".log.", ".tmp", ".temp", ".swp")):
        add("temp")
    if _REGENERABLE_DIR.match(base) or in_regen_dir or "__pycache__" in dirs:
        add("regenerable")
    if _IDE_NAME.match(base):
        add("ide_settings")
    if base.startswith("."):
        add("dotfile")

    # —— 可执行脚本 / 数据 / 代码 ——
    if base.endswith((".sh", ".bash", ".zsh", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe",
                      ".jse", ".wsf", ".ws", ".hta", ".scr", ".reg", ".lnk", ".desktop",
                      "autorun.inf", ".service", ".timer", ".plist", ".jar", ".msi", ".exe", ".dll")):
        add("script")
    if base.endswith((".sqlite", ".sqlite3", ".db", ".mdb", ".accdb", ".dump", ".sql", ".parquet")):
        add("data_store")
    if base.endswith(_SOURCE_EXTS) or base.endswith((".html", ".css", ".scss", ".json", ".yaml",
                                                       ".yml", ".toml", ".xml", ".gradle", ".ipynb")):
        add("code")
    return frozenset(tags)


def is_temp_like(path: str | None, workspace: str | None = None) -> bool:
    """路径是否属于"删了也能恢复/无所谓"的东西（缓存、构建产物、日志、临时目录）。"""
    tags = classify_path(path, workspace)
    return bool(tags & {"temp", "regenerable", "ide_settings"})
