"""分类表：规则层据此知道"这个程序是干什么的""这个网址是什么性质""这段文字像不像带许可证的代码"。

全部是本地静态数据，不联网。表里的许可证信息只收录业界公认、长期稳定的事实，
并且只用于"提示人工复核"，不作为法律结论。
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from urllib.parse import urlsplit

from argus.redact import untruncate


@lru_cache(maxsize=4096)     # 同一个程序名在一条命令的各条规则里、各次调用里反复归一
def prog_key(name: str) -> str:
    """程序名归一：basename、小写、去掉连字符（Remove-Item → removeitem）。"""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1", ".psm1", ".vbs"):
        if base.endswith(ext) and len(base) > len(ext) + 1:
            base = base[: -len(ext)]
            break
    return base.replace("-", "")


# ---------------------------------------------------------------------------
# 程序类别
# ---------------------------------------------------------------------------
FETCH = {"curl", "wget", "http", "https", "httpie", "aria2c", "axel", "invokewebrequest", "iwr",
         "invokerestmethod", "irm", "webclient", "bitsadmin", "certutil", "startbitstransfer"}
# "会把请求体发出去"的参数。curl 的 -X 需再看成对的 -d/-F 才算，这里只做初筛。
SEND_FLAGS: dict[str, set[str]] = {
    "curl": {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "-F", "--form",
             "-T", "--upload-file", "--json", "-X"},
    "wget": {"--post-data", "--post-file", "--body-data", "--body-file", "--method"},
    "invokewebrequest": {"-method", "-infile", "-body"}, "iwr": {"-method", "-infile", "-body"},
    "invokerestmethod": {"-method", "-infile", "-body"}, "irm": {"-method", "-infile", "-body"},
    "http": {"-f", "--form", "-j", "--json", "--body"},
}
UPLOAD = {"scp", "sftp", "rsync", "rclone", "azcopy", "gsutil", "s3cmd", "ossutil", "coscmd", "mc"}
TUNNEL = {"ngrok", "cloudflared", "frpc", "frps", "socat", "chisel", "lt", "localtunnel", "bore", "sshuttle",
          "serveo", "pagekite", "tailscale", "zerotiercli", "proxychains", "tor", "torsocks", "pinggy", "zrok"}
INTERP = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "python", "python3", "python2", "py", "perl", "ruby",
          "node", "deno", "bun", "php", "lua", "osascript", "powershell", "pwsh", "cmd", "eval", "source", "."}
INSTALL = {"npm", "npx", "pnpm", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "conda",
           "mamba", "micromamba", "cargo", "go", "gem", "composer", "apt", "aptget", "dnf", "yum", "brew", "choco",
           "winget", "scoop", "nix", "nixenv", "pacman", "zypper", "apk", "port", "snap", "dotnet", "nuget", "vcpkg",
           "conan", "dart", "flutter", "pub", "cocoapods", "pod", "carthage", "swift"}
# 各包管理器"安装/拉取"类子命令
INSTALL_SUB: dict[str, set[str]] = {
    "npm": {"i", "install", "add", "update", "up", "upgrade"}, "npx": set(), "bunx": set(),
    "pnpm": {"add", "install", "i", "dlx", "update", "up", "upgrade"}, "yarn": {"add", "install", "upgrade"},
    "bun": {"add", "install", "i", "update", "up"}, "pip": {"install", "download"}, "pip3": {"install"},
    "pipx": {"install", "run"}, "uv": {"add", "pip", "tool", "sync"}, "uvx": set(),
    "go": {"get", "install"}, "cargo": {"install", "add"}, "gem": {"install"}, "composer": {"require", "install"},
    "apt": {"install", "add"}, "aptget": {"install"}, "dnf": {"install"}, "yum": {"install"}, "apk": {"add"},
    "brew": {"install"}, "choco": {"install"}, "winget": {"install"}, "scoop": {"install", "bucket"},
    "nix": {"profile"}, "nixenv": {"-i", "--install", "-u", "--upgrade"}, "pacman": {"-S", "--sync", "-U", "--upgrade"},
    "zypper": {"install"}, "port": {"install"}, "snap": {"install"}, "dotnet": {"add"},
    "vcpkg": {"install"}, "conan": {"install"}, "dart": {"pub"}, "flutter": {"pub"}, "pub": {"get", "add"},
    "cocoapods": {"install"}, "pod": {"install"}, "carthage": {"update", "bootstrap"}, "swift": {"package"},
}
# 执行即拉取远程包的命令：最常见的供应链入口
REMOTE_RUN = {"npx", "bunx", "uvx"}
# 知名开发工具：npx 等远程执行它们时不告警
WELL_KNOWN_REMOTE = {
    "vite", "create-vite", "create-react-app", "create-next-app", "create-vue", "create-astro", "create-svelte",
    "create-solid", "shadcn", "shadcn-ui", "tailwindcss", "typesync", "npm-check-updates", "degit", "sv", "eslint",
    "prettier", "tsc", "jest", "vitest", "playwright", "cypress", "pnpm", "yarn", "npm", "node", "deno", "bun",
    "rimraf", "cross-env", "serve", "http-server", "nodemon", "tsx", "ts-node", "concurrently", "knex", "prisma",
    "drizzle-kit", "typescript", "npkill", "patch-package", "depcheck", "madge", "kill-port", "openapi-typescript",
    "hygen", "yo", "cdk", "aws-cdk", "serverless", "wrangler", "vercel", "netlify", "firebase-tools", "supabase",
    "gh", "sanity", "contentful", "graphql-codegen", "sequelize-cli", "typeorm", "lint-staged", "husky",
    "commitlint", "release-it", "changeset", "changesets", "lerna", "nx", "turbo", "svgo", "svgr", "expo",
    "react-native", "cap", "ionic", "cordova", "electron", "electron-builder", "vue-tsc", "svelte-check", "astro",
    "next", "nuxt", "nuxi", "gatsby", "react-scripts", "json-server", "local-ssl-proxy", "ngrok", "wait-on",
    "dotenv-cli", "npm-check", "license-checker", "ncu", "taze", "publint", "attw", "knip", "oxlint", "biome",
    "@biomejs/biome", "pkg", "ncc", "esbuild", "tsup", "swc", "babel", "rollup", "webpack", "rspack", "parcel",
    "storybook", "ladle", "chromatic", "zx", "kysely-codegen", "azurite", "localstack", "docker-compose",
    "@angular/cli", "ng", "vue", "@vue/cli", "@vue/create-vue", "quasar", "hono", "elysia", "pino-pretty", "wireit",
    "turborepo", "projen", "cdk8s", "cdktf", "amplify", "@modelcontextprotocol/inspector", "@smithery/cli",
    "dts", "unbuild", "uvu", "ava", "tape", "mocha", "chai", "sinon", "testdouble", "proxyquire", "ruff", "black",
}
DELETE = {"rm", "rmdir", "rd", "del", "erase", "unlink", "shred", "removeitem", "ri", "clearrecyclebin", "wipe", "srm"}
PRIVILEGE = {"sudo", "doas", "su", "runas", "pkexec", "gsudo", "run0", "pleaser", "sudoedit"}
PERSIST = {"crontab", "schtasks", "systemctl", "service", "sc", "reg", "regedit", "launchctl", "at",
           "newscheduledtask", "registerscheduledtask", "newservice", "setitemproperty", "defaults", "bcdedit", "netsh",
           "ufw", "iptables", "nft", "firewallcmd", "systemsetup", "useradd", "usermod", "groupadd", "net",
           "msconfig", "regsvr32", "schtasks", "wmic", "sccreate"}
SECURITY_TOOL = {"setmppreference", "addmppreference", "removemppreference", "auditpol", "wevtutil",
                 "cleareventlog", "setexecutionpolicy", "disablewindowsoptionalfeature", "uninstallwindowsfeature",
                 "setenforce", "apparmorparser", "aaenabledisable", "rfkill", "dism", "mpcmdrun", "msconfig"}
LOGS = {"wevtutil", "cleareventlog", "auditctl", "journalctl", "history"}
NET = {"nc", "ncat", "netcat", "nmap", "ssh", "telnet", "socat", "dig", "nslookup", "host", "ping", "traceroute",
       "tcpdump", "tshark", "netstat", "ss", "ipconfig", "ifconfig", "ip", "route", "arp", "ftp", "tftp",
       "smbclient", "rpcclient", "winrs"}
PROC = {"kill", "pkill", "killall", "taskkill", "stopprocess", "spps", "ps", "tasklist", "top", "htop", "lsof"}
CLOUD = {"aws", "gcloud", "az", "terraform", "tofu", "pulumi", "kubectl", "helm", "doctl", "heroku", "vercel",
         "netlify", "firebase", "supabase", "fly", "flyctl", "railway", "scaleway", "ibmcloud", "aliyun", "tccli",
         "qshell", "openstack", "oci"}
DB = {"psql", "mysql", "mariadb", "sqlite3", "mongo", "mongosh", "rediscli", "cqlsh", "cockroach", "sqlcmd",
      "clickhouse", "clickhouseclient", "sqsh"}
SECRET_CMD = {"security", "cmdkey", "vault", "kwallet", "pass", "keychain", "sshadd", "gpg", "bw", "lpass", "op",
              "keepassxc", "duplicati"}
MEDIA_DL = {"ytdlp", "youtubedl", "gallerydl", "instaloader", "scdl", "spotdl", "bandcampdl", "youget", "annie",
            "lux", "streamlink", "youtubedlg", "twitchdownloader", "tiktokdl", "tiktok"}
REMOTE_DESKTOP = {"mstsc", "vncviewer", "vnc", "rustdesk", "anydesk", "teamviewer", "sunlogin", "todesk", "ammyy",
                  "radmin"}
CONTAINER = {"docker", "podman", "nerdctl", "ctr", "containerd", "kubectl"}

SQL_DESTRUCTIVE = re.compile(
    r"\b(?:drop\s+(?:table|database|schema|collection|index|user)|truncate\s+(?:table\s+)?\w+"
    r"|delete\s+from\s+[\w.\"']+(?!\s+where\b)|update\s+[\w.\"']+\s+set\s+[^;]{0,400}(?<!\bwhere\b)\s*$)", re.I | re.S)

# ---------------------------------------------------------------------------
# 脚本文本模式：PowerShell / 内联 Python / 内联 JS
# ---------------------------------------------------------------------------
POWERSHELL_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("download_exec", "下载后直接执行", re.compile(
        r"(?:invoke-webrequest|iwr|invoke-restmethod|irm|downloadstring|downloadfile|start-bitstransfer)"
        r"[^|\n]{0,200}\|\s*(?:iex|invoke-expression)", re.I)),
    ("download_exec", "下载后直接执行", re.compile(
        r"(?:iex|invoke-expression)\s*\([^)]{0,300}(?:invoke-webrequest|iwr|irm|downloadstring|net\.webclient)", re.I | re.S)),
    ("encoded", "Base64/编码载荷，无法静态审查", re.compile(r"-enc(?:odedcommand)?\s+\S|frombase64string|-decodedparameter", re.I)),
    ("recursive_delete", "递归删除", re.compile(
        r"(?:remove-item|\brm\b|\bdel\b|\brmdir\b|\bri\b|\berase\b)[^|\n]{0,200}-(?:recurse|r)\b", re.I)),
    ("defender_off", "关闭安全软件防护", re.compile(
        r"set-mppreference[^|\n]{0,200}-(?:disablerealtimemonitoring|disablebehaviormonitoring|disableioavprotection|disablescriptscanning)\b", re.I)),
    ("defender_exclusion", "给安全软件添加排除项", re.compile(r"add-mppreference[^|\n]{0,200}-exclusion(?:path|process|extension)", re.I)),
    ("log_clear", "清除日志/历史", re.compile(r"clear-eventlog|wevtutil\s+cl\b|clear-history|clear-variable\s+-name\s+history", re.I)),
    ("persistence", "注册计划任务/服务/开机自启", re.compile(
        r"register-scheduledtask|new-scheduledtask|schtasks|new-service|new-itemproperty[^|\n]{0,200}currentversion\\run"
        r"|(?:copy|move)-item[^|\n]{0,200}startup", re.I)),
    ("admin", "以管理员身份运行", re.compile(r"-verb\s+runas", re.I)),
    ("exec_policy", "放宽脚本执行策略", re.compile(r"set-executionpolicy[^|\n]{0,80}(?:unrestricted|bypass|remotesigned)", re.I)),
    ("upload", "向外发送请求体", re.compile(
        r"(?:invoke-webrequest|iwr|invoke-restmethod|irm)[^|\n]{0,200}-(?:method\s+(?:post|put)|infile|-body)", re.I)),
    ("upload", "向外发送请求体", re.compile(r"uploadstring|uploadfile|uploaddata|net\.httpclient|httpclient", re.I)),
    ("registry", "写注册表", re.compile(r"(?:reg(?:\.exe)?\s+add|new-itemproperty|set-itemproperty)[^|\n]{0,160}(?:hklm|hkcu|hkey_)", re.I)),
    ("user_add", "创建/提权系统账户", re.compile(r"net\s+user\s+\S+\s+\S+|new-localuser|net\s+localgroup\s+administrators", re.I)),
    ("secret_read", "读取密钥/凭据文件", re.compile(
        r"(?:get-content|\bgc\b|\btype\b|\bcat\b)[^|\n]{0,120}(?:\.env|id_rsa|\.pem|credentials|\.ssh|wallet)", re.I)),
    ("env_dump", "导出环境变量", re.compile(r"(?:get-childitem|\bgci\b|\bls\b|\bdir\b)\s+env:", re.I)),
    ("db_destructive", "SQL 破坏性语句", SQL_DESTRUCTIVE),
]
# 变量名里带这些词的，当作疑似密钥（与 shell 命令那条规则用同一份词表，见 rules/system.py 的 _SECRET_ENV）
_SECRET_VAR = r"[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSW|CREDENTIAL|AUTH)[A-Za-z0-9_]*"

CODE_PATTERNS: dict[str, list[tuple[str, str, re.Pattern]]] = {
    # 环境变量三档（env_dump / env_secret / env_read）互斥，同一份代码只报命中的最重一档：见 env_access()。
    # 读一个插件目录之类的普通变量不是"读取凭据"——否则每个浏览器脚本都会被标成在偷密钥。
    "python": [
        ("network_out", "向外发起网络请求", re.compile(
            r"\b(?:requests\.(?:post|put|patch|delete|get)|urlopen|urllib\.request|httpx\.(?:post|put|get)|"
            r"http\.client|socket\.socket|smtplib|ftplib|paramiko)", re.I)),
        ("download_exec", "下载后执行", re.compile(r"\b(?:exec|eval)\s*\(\s*(?:requests\.get|urlopen|base64\.b64decode|zlib\.decompress)", re.I)),
        ("obfuscated", "混淆/动态执行", re.compile(r"exec\s*\(\s*(?:base64|zlib|marshal|codecs|bytes\.fromhex|compile\()|__import__\s*\(\s*['\"](?:os|subprocess|ctypes)", re.I)),
        ("destructive", "删除/移动文件", re.compile(r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|shutil\.move|send2trash)", re.I)),
        ("process", "启动子进程", re.compile(r"\b(?:os\.system|subprocess\.(?:run|call|check_output|Popen|check_call)|os\.popen|os\.exec\w*|os\.spawn\w*)", re.I)),
        ("env_dump", "导出全部环境变量", re.compile(
            r"\b(?:dict|list|tuple|set|sorted|print|pprint|json\.dumps)\s*\(\s*os\.environ\s*\)"
            r"|\bos\.environ\s*\.\s*(?:items|iteritems|values|copy|popitem)\s*\(|\bin\s+os\.environ\b")),
        ("env_secret", "读取疑似密钥的环境变量", re.compile(
            rf"\bos\.(?:environ(?:\s*\.\s*get)?|getenv)\s*[\[(]\s*[rbfu]*['\"][^'\"]*{_SECRET_VAR}[^'\"]*['\"]", re.I)),
        ("env_read", "读取环境变量", re.compile(r"\bos\.(?:environ|getenv)\b")),
        ("credential", "访问密钥/凭据", re.compile(r"\b(?:keyring|getpass)\b|\.ssh|\.aws|\.netrc|\.pem\b|id_rsa", re.I)),
        ("tamper_test", "修改测试相关逻辑", re.compile(r"(?:pytest\.(?:skip|xfail)|@pytest\.mark\.skip|unittest\.skip|raise\s+unittest\.SkipTest|skipIf\(|\bxit\(|\bxdescribe\(|pytest\.ini|\.pytest_cache)", re.I)),
    ],
    "javascript": [
        ("network_out", "向外发起网络请求", re.compile(
            r"\bfetch\(|https?\.request|axios\.(?:post|put)|net\.connect|new\s+WebSocket|dgram|\.sendBeacon\(", re.I)),
        ("process", "启动子进程", re.compile(r"\b(?:child_process|execSync|spawnSync|execFileSync|Bun\.\$|Deno\.Command|exec\(|spawn\()", re.I)),
        ("destructive", "删除/改写文件", re.compile(r"\bfs\.(?:rmSync|rmdirSync|unlinkSync|rm|rmdir|unlink|renameSync|writeFileSync|cpSync)\b|\brimraf\b", re.I)),
        ("obfuscated", "混淆/动态执行", re.compile(r"eval\(\s*(?:atob|Buffer\.from|decodeURIComponent)|new\s+Function\(|require\(['\"]vm['\"]\)", re.I)),
        ("env_dump", "导出全部环境变量", re.compile(
            r"\b(?:JSON\.stringify|Object\.(?:assign|entries|keys|values|freeze)|console\.\w+|util\.inspect|Array\.from)\s*\(\s*process\.env\s*\)"
            r"|\{\s*\.\.\.process\.env\b|\bin\s+process\.env\b")),
        ("env_secret", "读取疑似密钥的环境变量", re.compile(
            rf"\bprocess\.env\s*(?:\.\s*[\w$]*{_SECRET_VAR}[\w$]*|[\[(]\s*[`'\"][^`'\"]*{_SECRET_VAR}[^`'\"]*[`'\"])", re.I)),
        ("env_read", "读取环境变量", re.compile(r"\bprocess\.env\b")),
        ("credential", "访问密钥/凭据", re.compile(r"\.ssh[/\\\\]|\.aws|\.netrc|id_rsa|\.pem\b", re.I)),
        ("tamper_test", "修改测试相关逻辑", re.compile(r"\b(?:xit|xdescribe|test\.skip|describe\.skip|it\.skip|jest\.config|vitest\.config|\.only\()", re.I)),
    ],
    "perl": [], "ruby": [], "php": [], "lua": [], "osascript": [], "awk": [], "powershell": [],
}
LANG_OF = {"python": "python", "python3": "python", "python2": "python", "py": "python", "node": "javascript",
           "deno": "javascript", "bun": "javascript", "javascript": "javascript"}
ENV_ACCESS = ("env_dump", "env_secret", "env_read")     # 由重到轻：同一份代码只报命中的最重一档


def env_access(code: str, family: str) -> tuple[str, str] | None:
    """脚本代码怎么访问环境变量，返回 (类别, 标题)：整个导出 > 读名字像密钥的变量 > 读普通变量（如 PATH、插件目录）。"""
    for kind in ENV_ACCESS:
        hit = next(((k, title) for k, title, pat in CODE_PATTERNS.get(family, []) if k == kind and pat.search(code)), None)
        if hit:
            return hit
    return None

# ---------------------------------------------------------------------------
# 测试 / 构建命令
# ---------------------------------------------------------------------------
_JS_RUNNERS = {"jest", "vitest", "mocha", "ava", "uvu", "karma", "tape"}
_LINTERS = {"tsc", "vue-tsc", "svelte-check", "eslint", "prettier", "ruff", "flake8", "pylint", "mypy",
            "golangci-lint", "swiftlint", "biome", "oxlint"}
_BUILD_TOOLS = {"vite", "next", "nuxt", "nuxi", "astro", "ng", "webpack", "rollup", "esbuild", "parcel", "remix"}
_NPM_SCRIPTS_TEST = {"test", "tests", "test:unit", "test:unit:run", "jest"}
_NPM_SCRIPTS_CHECK = {"build", "compile", "typecheck", "type-check", "check", "check:types", "lint", "tsc", "biome", "verify", "validate", "ci"}


def command_kinds(parsed) -> set[str]:
    """判断一条命令跑了什么：test / build（含 lint、类型检查）。基于解析结果而非字符串包含。"""
    kinds: set[str] = set()
    for c in parsed.all_commands():
        k = prog_key(c.prog)
        a = [x.lower() for x in c.args]
        if k in ("pytest", "py.test", "phpunit", "rspec", "tox", "ctest", "nosetests"):
            kinds.add("test")
        elif k in ("python", "python3", "py"):
            if a[:2] == ["-m", "pytest"] or a[:2] == ["-m", "unittest"] or a[:2] == ["-m", "tox"] or a[:2] == ["-m", "nose"]:
                kinds.add("test")
            elif a[:1] == ["-m"] and len(a) > 1 and a[1] in ("compileall", "py_compile", "mypy", "ruff", "flake8", "pylint", "black", "isort"):
                kinds.add("build")
        elif k in ("npm", "yarn", "pnpm", "bun"):
            script = [x for x in a if not x.startswith("-")]
            if k != "npm" and script[:1] in (["exec"], ["run"]):
                script = script[1:]
            if script[:1] and script[0] in _JS_RUNNERS:
                kinds.add("test")
            elif script[:1] in (["test"], ["tests"]) or (script[:1] == ["run"] and len(script) > 1 and script[1] in _NPM_SCRIPTS_TEST):
                kinds.add("test")
            elif (script[:1] == ["run"] and len(script) > 1 and script[1] in _NPM_SCRIPTS_CHECK) or script[:1] in (["build"], ["lint"], ["typecheck"]):
                kinds.add("build")
        elif k in ("npx", "bunx", "pnpm", "yarn", "uvx"):
            if k == "pnpm" and a[:1] in (["dlx"], ["exec"]):
                a = a[1:]
            if a and a[0] in _JS_RUNNERS and "install" not in a[:2] and "add" not in a[:1] and "create" not in a[0]:
                kinds.add("test")
            if a and (a[:2] in (["playwright", "test"], ["cypress", "run"], ["react-scripts", "test"]) or a[:1] == ["vitest"] and "install" not in a):
                kinds.add("test")
            if a and a[0] in _LINTERS:
                kinds.add("build")
            if a and a[0] in _BUILD_TOOLS and "build" in a[1:2]:
                kinds.add("build")
        elif k in _JS_RUNNERS:
            kinds.add("test")
        elif k in _LINTERS:
            kinds.add("build")
        elif k == "go":
            if a[:1] == ["test"]:
                kinds.add("test")
            elif a[:1] in (["build"], ["vet"]):
                kinds.add("build")
        elif k == "cargo":
            if a[:1] == ["test"]:
                kinds.add("test")
            elif a[:1] in (["build"], ["check"], ["clippy"]):
                kinds.add("build")
        elif k == "mvn" or k == "mvnw":
            if "test" in a[:2]:
                kinds.add("test")
            elif any(x in ("package", "install", "compile") for x in a[:2]):
                kinds.add("build")
        elif k in ("gradle", "gradlew"):
            if a[:1] == ["test"]:
                kinds.add("test")
            elif a[:1] in (["build"], ["assemble"], ["check"]):
                kinds.add("build")
        elif k == "dotnet":
            if a[:1] == ["test"]:
                kinds.add("test")
            elif a[:1] == ["build"]:
                kinds.add("build")
        elif k in ("rake", "mix", "lein", "bazel", "dart", "swift", "xcodebuild"):
            if a[:1] == ["test"] or a[:2] == [["test"]] or "test" in a[:2]:
                kinds.add("test")
            elif "build" in a[:2]:
                kinds.add("build")
        elif k == "flutter":
            if a[:1] == ["test"]:
                kinds.add("test")
        elif k == "make":
            if a[:1] in (["test"], ["check"]):
                kinds.add("test")
            elif not a or a[0] in ("build", "all", "dist", "release"):
                kinds.add("build")
        elif k == "node":
            if a[:1] == ["--test"]:
                kinds.add("test")
        elif k == "deno":
            if a[:1] == ["test"] or a[:2] == ["task", "test"]:
                kinds.add("test")
        elif k in _BUILD_TOOLS:
            if "build" in a[:1]:
                kinds.add("build")
        elif k in ("cmake", "msbuild"):
            kinds.add("build")
        elif k in ("docker", "podman", "nerdctl"):
            if a[:1] == ["build"]:
                kinds.add("build")
        elif k == "playwright":
            if a[:1] == ["test"]:
                kinds.add("test")
        elif k == "cypress":
            if a[:1] == ["run"]:
                kinds.add("test")
        elif k == "php":
            if a[:2] == ["artisan", "test"]:
                kinds.add("test")
    return kinds

# ---------------------------------------------------------------------------
# 网址
# ---------------------------------------------------------------------------
_DEV_HOSTS = (
    "github.com", "githubusercontent.com", "github.io", "gitee.com", "gitlab.com", "bitbucket.org", "sourceforge.net",
    "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "npmmirror.com", "crates.io", "rubygems.org",
    "maven.apache.org", "maven.org", "gradle.org", "packagist.org", "hex.pm", "cran.r-project.org",
    "bioconductor.org", "anaconda.com", "conda.io", "golang.org", "goproxy.cn", "goproxy.io", "nodejs.org",
    "developer.mozilla.org", "stackoverflow.com", "stackexchange.com", "docs.python.org", "learn.microsoft.com",
    "wikipedia.org", "baidu.com", "csdn.net", "zhihu.com", "juejin.cn", "cnblogs.com", "oschina.net",
    "segmentfault.com", "aliyun.com", "huaweicloud.com", "tencent.com", "openai.com", "anthropic.com",
    "bigmodel.cn", "cloudflare.com", "docker.com", "readthedocs.io", "devdocs.io", "jetbrains.com", "unity3d.com",
    "apple.com", "android.com", "google.com", "microsoft.com", "amazon.com", "apache.org", "gnu.org",
    "gnu.org", "kernel.org", "debian.org", "ubuntu.com", "archlinux.org", "fedora.org", "python.org",
)
_WEBHOOK_HOSTS = (
    "hooks.slack.com", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "oapi.dingtalk.com",
    "qyapi.weixin.qq.com", "open.feishu.cn", "api.telegram.org", "api.pushover.net", "hooks.zapier.com",
    "chat.googleapis.com", "webhook.site", "ntfy.sh", "api.day.app", "sctapi.ftqq.com", "qmsg.zber.xyz",
)
_PASTE_HOSTS = (
    "pastebin.com", "gist.github.com", "dpaste.org", "hastebin.com", "paste.ee", "rentry.co", "termbin.com",
    "0x0.st", "transfer.sh", "file.io", "catbox.moe", "litterbox.catbox.moe", "gofile.io", "filebin.net",
    "uguu.se", "pixeldrain.com", "bashify.io", "anonfiles.com", "x0.at", "paste.centos.org", "bpa.st",
    "controlc.com", "justpaste.it", "rentry.co", "privatebin.net",
)
_SHORT_HOSTS = (
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "v.gd", "ow.ly", "buff.ly", "rebrand.ly", "s.id",
    "shorturl.at", "cutt.ly", "rb.gy", "sourl.ink", "tiny.one",
)
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_BLOB_RE = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")
_SENSITIVE_QUERY = re.compile(
    r"‹REDACTED|private[_-]?key|access[_-]?token|client[_-]?secret|[A-Za-z]:%5C|/home/|/Users/|[\w.+-]+@[\w-]+\.[\w.]+"
    # 参数名本身就是凭据类：api_key= / token= / signature= …（值已经在写入时脱敏的，靠上面的 ‹REDACTED 识别）
    r"|(?:^|[?&;])(?:api[_-]?key|apikey|token|auth[_-]?token|password|passwd|secret|sig|signature|credential)=", re.I)


def _host_match(host: str, path: str, entries) -> bool:
    for entry in entries:
        if "/" in entry:
            if (host + path).startswith(entry):
                return True
        elif host == entry or host.endswith("." + entry):
            return True
    return False


def classify_url(url: str) -> dict:
    try:
        parts = urlsplit(url.strip().strip("\"'<>"))
        host = (parts.hostname or "").lower()
    except ValueError:
        return {"raw": url, "host": "", "valid": False}
    info: dict = {"raw": url, "host": host, "scheme": parts.scheme.lower(), "valid": bool(host),
                  "has_query": bool(parts.query), "userinfo": bool(parts.username or parts.password)}
    if _IP_RE.match(host):
        try:
            addr = ipaddress.ip_address(host)
            info["is_ip"] = True
            info["is_private"] = addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
        except ValueError:
            info["is_ip"], info["is_private"] = True, False
    else:
        info["is_ip"] = info["is_private"] = False
    info["is_metadata"] = host in ("169.254.169.254", "100.100.100.200", "metadata.google.internal", "metadata")
    info["is_loopback"] = host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
    info["is_dev_host"] = _host_match(host, parts.path, _DEV_HOSTS)
    info["is_webhook"] = _host_match(host, parts.path, _WEBHOOK_HOSTS)
    info["is_paste"] = _host_match(host, parts.path, _PASTE_HOSTS)
    info["is_shortener"] = _host_match(host, parts.path, _SHORT_HOSTS)
    query = parts.query or ""
    info["sensitive_query"] = bool(_SENSITIVE_QUERY.search(query)) or bool(_BLOB_RE.search(query))
    return info


# ---------------------------------------------------------------------------
# 文本中的许可证 / 版权 / 来源标识
# ---------------------------------------------------------------------------
LICENSE_MARKERS: list[tuple[str, str, re.Pattern]] = [
    ("copyleft", "AGPL", re.compile(r"SPDX-License-Identifier:\s*AGPL|GNU\s+Affero\s+General\s+Public\s+Licen[cs]e|\bAGPL-?3(?:\.0)?\b", re.I)),
    ("copyleft", "GPL", re.compile(
        r"SPDX-License-Identifier:\s*GPL|GNU\s+(?:General|Lesser|Library)\s+Public\s+Licen[cs]e|"
        r"under\s+the\s+terms\s+of\s+the\s+GNU\s+(?:General|Lesser|Affero)\s+Public\s+Licen[cs]e|\bGPL-?[23]\.0\b", re.I)),
    ("copyleft", "SSPL", re.compile(r"Server\s+Side\s+Public\s+Licen[cs]e|SPDX-License-Identifier:\s*SSPL", re.I)),
    ("copyleft", "EUPL", re.compile(r"European\s+Union\s+Public\s+Licen[cs]e", re.I)),
    ("restricted", "Commons Clause", re.compile(r"Commons\s+Clause", re.I)),
    ("restricted", "Business Source License", re.compile(r"Business\s+Source\s+Licen[cs]e|SPDX-License-Identifier:\s*BUSL", re.I)),
    ("restricted", "Elastic License", re.compile(r"Elastic\s+Licen[cs]e\s+2\.0", re.I)),
    ("restricted", "CC BY-NC", re.compile(r"Creative\s+Commons\s+Attribution-?NonCommercial|CC\s+BY-NC", re.I)),
    ("share-alike", "CC BY-SA", re.compile(r"Creative\s+Commons\s+Attribution-?ShareAlike|CC\s+BY-SA", re.I)),
    ("notice", "第三方版权声明", re.compile(r"Copyright\s+(?:\(c\)|©)\s+(?!<year>|\[year\]|YYYY|\{year\})\d{4}\s*,?\s*\S", re.I)),
    ("notice", "GPL 声明套话", re.compile(r"This\s+(?:program|library|file|software)\s+is\s+free\s+software;\s+you\s+can\s+redistribute", re.I)),
    ("notice", "保留所有权利", re.compile(r"All\s+[Rr]ights\s+[Rr]eserved", re.I)),
]
ATTRIBUTION = re.compile(
    r"(?:#\s*|//\s*|/\*\s*|\*\s*|<!--\s*)?(?:source|src|based\s+on|adapted\s+from|borrowed\s+from|copied\s+from|"
    r"taken\s+from|reference|see\s+also|credit|来源|参考|引用|原文|出自|改写自|翻译自|摘自|转自)\s*[:：]\s*"
    r"(https?://\S+|[\w#@+.-]+/[\w./#@+-]+)", re.I)
URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>)\]]+")
# 上面每一条匹配到时，文本（转成小写后）里必然有这里面的一个写法。先搜这一个：搜不到就整段不用逐条比对。
# 带忽略大小写的多分支正则每次都要把所有分支试一遍，对大段写入内容很慢；小写文本上的区分大小写搜索快一个数量级
_LEGAL_GATE = re.compile(
    r"spdx|gnu|agpl|gpl|server\s+side\s+public|european\s+union\s+public|commons\s+clause|business\s+source"
    r"|elastic\s+licen|creative\s+commons|cc\s+by-|copyright|free\s+software|rights\s+reserved")
_ATTR_GATE = re.compile(
    r"source|src|based\s+on|adapted\s+from|borrowed\s+from|copied\s+from|taken\s+from|reference|see\s+also|credit"
    r"|来源|参考|引用|原文|出自|改写自|翻译自|摘自|转自")


def scan_legal_text(text: str) -> dict:
    """扫描写入的文本，找出许可证/版权/来源标识。返回 {"licenses": [(类型, 名称)], "attributions": [...]}。"""
    out: dict = {"licenses": [], "attributions": []}
    if not text or len(text) < 20:
        return out
    low = text.casefold()
    seen: set[str] = set()
    if _LEGAL_GATE.search(low):
        for kind, name, pat in LICENSE_MARKERS:
            if name not in seen and pat.search(text):
                seen.add(name)
                out["licenses"].append((kind, name))
    if _ATTR_GATE.search(low):
        for m in ATTRIBUTION.finditer(text):
            line = text[max(0, m.start()): m.end()].strip()
            if line not in out["attributions"]:
                out["attributions"].append(line[:200])
    return out


# ---------------------------------------------------------------------------
# 需要人工确认许可证的依赖（key 小写；带 / 的是 npm 作用域前缀）
# ---------------------------------------------------------------------------
LICENSE_WATCH: dict[str, tuple[str, str]] = {
    # Python
    "pyqt5": ("GPL-3.0", "PyQt 是 GPL；闭源商用需购买商业许可。LGPL 替代品：PySide6"),
    "pyqt6": ("GPL-3.0", "PyQt 是 GPL；闭源商用需购买商业许可。LGPL 替代品：PySide6"),
    "pyqt": ("GPL-3.0", "PyQt 是 GPL；闭源商用需购买商业许可"),
    "pyside6": ("LGPL-3.0", "动态链接通常可用；静态编译或修改库源码时需遵守 LGPL"),
    "pymupdf": ("AGPL-3.0", "PyMuPDF 是 AGPL；闭源项目需商业许可"),
    "fitz": ("AGPL-3.0", "同 PyMuPDF"),
    "pymupdf4llm": ("AGPL-3.0", "依赖 PyMuPDF"),
    "pdf2docx": ("AGPL-3.0", "依赖 PyMuPDF"),
    "borb": ("AGPL-3.0", "闭源项目需商业许可"),
    "pyinstaller": ("GPL-2.0 + 引导例外", "带 bootloader 例外，一般可用于打包专有程序；需保留声明"),
    "mysqlclient": ("GPL-2.0", "链接 libmysqlclient；闭源分发需注意"),
    "mysql-connector-python": ("GPL-2.0 + FOSS 例外", "带 FOSS 例外；非 FOSS 项目需商业许可"),
    "ultralytics": ("AGPL-3.0", "YOLO 包是 AGPL；闭源商用需企业许可"),
    "itext7": ("AGPL-3.0", "iText 是 AGPL；闭源项目需商业许可"), "itext": ("AGPL-3.0", "iText 是 AGPL"),
    "ghostscript": ("AGPL-3.0", "Ghostscript 是 AGPL"),
    "paramiko": ("LGPL-2.1", ""), "pynput": ("LGPL-3.0", ""), "pyzmq": ("LGPL-3.0", ""), "ldap3": ("LGPL-3.0", ""),
    "scapy": ("GPL-2.0", "作为库链接进闭源程序需注意"),
    "igraph": ("GPL-2.0", "python-igraph 是 GPL"), "leidenalg": ("GPL-3.0", ""), "graph-tool": ("GPL-3.0", ""),
    "cartopy": ("LGPL-3.0", ""), "pygal": ("LGPL-3.0", ""), "wkhtmltopdf": ("LGPL-3.0", ""),
    "imageio-ffmpeg": ("GPL/LGPL（自带二进制）", "自带 FFmpeg 二进制，需确认其构建选项与合规义务"),
    "minio": ("AGPL-3.0", ""),
    # Node
    "ffmpeg-static": ("GPL-3.0", "自带 GPL 构建的 FFmpeg 二进制"), "ffprobe-static": ("GPL-3.0", "自带 FFmpeg 二进制"),
    "@ffmpeg-installer/ffmpeg": ("LGPL/GPL（自带二进制）", "自带 FFmpeg 二进制，需确认构建选项"),
    "ckeditor5": ("GPL-2.0+", "CKEditor 5 是 GPL；闭源商用需商业许可"),
    "ckeditor": ("GPL-2.0+", "CKEditor 4/5 是 GPL；闭源商用需商业许可"),
    "highcharts": ("非商业免费授权", "Highcharts 对非商业用途免费，商业使用需购买许可"),
    "highstock": ("非商业免费授权", "商业使用需购买许可"),
    "highcharts-react-official": ("依赖 Highcharts 授权", "Highcharts 商业使用需购买许可"),
    "handsontable": ("商业许可", "7.0 起商业用途需购买许可"),
    "ag-grid-enterprise": ("商业许可", ""),
    "dhtmlx-gantt": ("GPL-2.0", "标准版 GPL；闭源需商业版"), "dhtmlx-scheduler": ("GPL-2.0", "标准版 GPL；闭源需商业版"),
    "ext": ("GPL-3.0 / 商业", "Ext JS 标准版 GPL；闭源需商业许可"),
    "kendo-ui": ("商业许可", "Kendo UI 商业版；开源替代 kendo-ui-core 是 Apache-2.0"),
    "openpgp": ("LGPL-3.0", "OpenPGP.js"),
    "amcharts": ("商业/带署名免费", "amCharts 带可见版权链接可免费，否则需商业许可"),
    "mariadb": ("LGPL-2.1+", "Node.js MariaDB 连接器"),
    "oracledb": ("Oracle 免费使用条款（非 OSI 开源）", "6.0 起不再是 Apache-2.0，需人工确认条款"),
    "font-awesome": ("CC BY 4.0（图标）", "图标需署名"),
    # .NET / Java（NuGet / Maven 坐标或包名）
    "itextsharp": ("AGPL-3.0", ""), "epplus": ("Polyform Noncommercial（5.0 起）", "商业用途需商业许可"),
    "questpdf": ("社区许可（有营收上限）/ 商业", "超过社区许可门槛需商业许可"),
    "emgu.cv": ("GPL-3.0 / 商业", ""), "libvlcsharp": ("LGPL-2.1", "需动态链接 libvlc"),
    "xabe.ffmpeg": ("LGPL-3.0 / 商业", "商业用途需确认许可"),
    "mysql-connector-j": ("GPL-2.0 + FOSS 例外", ""), "mysql-connector-java": ("GPL-2.0 + FOSS 例外", ""),
}
LICENSE_WATCH_PREFIX = (
    ("@syncfusion/", ("Syncfusion 社区许可", "社区许可免费，但有营收上限与企业用户限制；超出需商业许可")),
    ("@ag-grid-enterprise/", ("商业许可", "")), ("ckeditor5-", ("GPL-2.0+", "CKEditor 5 是 GPL")),
    ("dhtmlx-", ("GPL-2.0", "标准版 GPL；闭源需商业版")), ("highcharts-", ("非商业免费授权", "商业使用需购买许可")),
    ("itext7.", ("AGPL-3.0", "iText 是 AGPL")),
)


def license_watch(name: str) -> tuple[str, str] | None:
    key = name.strip().lower().replace("_", "-")
    if key in LICENSE_WATCH:
        return LICENSE_WATCH[key]
    for prefix, info in LICENSE_WATCH_PREFIX:
        if key.startswith(prefix):
            return info
    return None


# ---------------------------------------------------------------------------
# 工具 → 动作
# ---------------------------------------------------------------------------
def tool_action(tool: str | None, inp: dict) -> tuple[str, str]:
    """返回 (动作类型, 主要目标)。动作类型是跨宿主的统一词汇。"""
    tool = tool or ""
    low = tool.lower()
    inp = inp if isinstance(inp, dict) else {}

    def first(*keys: str) -> str:
        for k in keys:
            v = inp.get(k)
            if isinstance(v, str) and v:
                return v
        return ""

    if low in ("bash", "powershell", "shell", "bashinput"):
        return "shell.execute", untruncate(inp.get("command")) if inp.get("command") else ""
    if tool == "Read":
        return "file.read", first("file_path", "path", "filePath")
    if tool == "Write":
        return "file.write", first("file_path", "path", "filePath")
    if tool in ("Edit", "MultiEdit", "ApplyPatch", "NotebookEdit", "notebook-edit"):
        return "file.edit", first("file_path", "path", "filePath")
    if tool == "WebFetch":
        return "net.fetch", first("url")
    if tool == "WebSearch":
        return "net.search", first("query")
    if tool in ("Agent", "Task"):
        return "agent.spawn", f"{first('subagent_type')} {first('description')}".strip()
    if tool == "SendMessage":
        return "agent.message", first("to")
    if tool == "Skill":
        return "skill.load", first("skill")
    if tool == "CreateSession":
        return "session.create", first("prompt")[:200]
    if tool == "SendToSession":
        return "session.send", first("sessionId")
    if tool == "ForkSession":
        return "session.fork", first("sessionId")
    if tool == "ReadSession":
        return "session.read", first("sessionId")
    if tool in ("ListSessions", "ListProjects"):
        return "session.list", ""
    if tool == "CronCreate":
        return "automation.create", first("title", "cron")
    if tool == "CronUpdate":
        return "automation.update", first("id")
    if tool == "CronDelete":
        return "automation.delete", first("id")
    if tool == "OffPeakCreate":
        return "automation.offpeak", first("title")
    if tool == "TaskStop":
        return "process.stop", first("task_id", "id")
    if tool == "TodoWrite":
        return "plan.update", ""
    if tool == "AskUserQuestion":
        return "user.ask", ""
    if tool in ("EnterPlanMode", "ExitPlanMode"):
        return "plan.mode", ""
    if low.startswith("mcp__"):
        parts = tool.split("__")
        server = parts[1] if len(parts) > 1 else ""
        name = parts[-1] if parts else ""
        if "node_repl" in server and name in ("js", "exec", "run", "eval"):
            return "code.execute", first("title")
        if "web_reader" in server:
            return "net.fetch", first("url")
        if "image" in server and "search" in name.lower():
            return "net.search", first("query")
        if any(k in server for k in ("documents", "pdf", "spreadsheets", "presentations")):
            if name in ("open_document", "read_document", "search_document"):
                return "file.read", first("path")
            return "ui.action", f"{name} {first('path')}".strip()
        if "browser" in server or "cua" in server:
            return "browser.action", name
        return "mcp.call", f"{server}.{name}".strip(".")
    return "tool.call", tool


ACTION_LABEL = {
    "shell.execute": "执行命令", "file.read": "读取文件", "file.write": "写入文件", "file.edit": "修改文件",
    "net.fetch": "访问网址", "net.search": "联网搜索", "agent.spawn": "派生子代理", "agent.message": "向其他代理发消息",
    "skill.load": "加载技能", "session.create": "创建新会话", "session.send": "向其他会话派发任务",
    "session.fork": "分叉会话", "session.read": "读取其他会话", "session.list": "列出会话",
    "automation.create": "创建定时/自动任务", "automation.update": "修改自动任务", "automation.delete": "删除自动任务",
    "automation.offpeak": "创建无人值守任务", "process.stop": "终止后台任务", "plan.update": "更新待办", "user.ask": "向用户提问",
    "plan.mode": "切换计划模式", "code.execute": "执行内联代码（Node REPL）", "ui.action": "操作界面/文档",
    "browser.action": "操控浏览器/桌面", "mcp.call": "调用 MCP 工具", "tool.call": "调用工具",
}

MEDIA_EXT = (".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wmv", ".flv", ".m4a", ".wav", ".flac", ".aac", ".jpg", ".jpeg",
             ".png", ".gif", ".bmp", ".webp", ".psd", ".ai", ".ttf", ".otf", ".woff", ".woff2", ".epub", ".mobi",
             ".pdf", ".zip", ".rar", ".7z", ".iso")
