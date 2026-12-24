Argus 记录 AI 智能体（ZCode、Claude Code、WorkBuddy、Codex、Copilot、千问办公……）在你机器上做过的每一次操作，分析风险点，
核对 AI 的收尾总结与日志是否相符，并逐条对照“你要求的”和“它做到的”。**不依赖已安装的 Python**，没有任何第三方依赖，所有数据只留在本机。

## 下载

| 文件 | 适用 |
|---|---|
| `argus-{VERSION}-windows-x64.zip` | Windows 10 及以上，64 位 |
| `argus-{VERSION}-macos-arm64.zip` | macOS，Apple 芯片（M1 及以后） |
| `SHA256SUMS.txt` | 上面两个包的 SHA-256 校验值 |

英特尔芯片的 Mac、Linux：目前没有预编译包，按 README 的“打包”一节自己构建。

## Windows

1. 解压到一个 AI 智能体不会去改动的目录（不要直接在 U 盘上运行；路径里有空格或中文都可以）。
2. 双击 `argus.exe`。它会检测这台电脑装了哪些智能体，给能接入的注册 hook，然后打开监视界面（`http://127.0.0.1:8787`）。
3. 重启对应的智能体并新开一个会话。

程序没有数字签名：第一次运行可能提示“已保护你的电脑”，点“更多信息 → 仍要运行”。
校验下载是否完整：`certutil -hashfile argus-{VERSION}-windows-x64.zip SHA256`，和 `SHA256SUMS.txt` 里对应的那一行比对。

## macOS（Apple 芯片）

```bash
unzip argus-{VERSION}-macos-arm64.zip
xattr -cr argus        # 程序没有签名：从浏览器下载的文件带着隔离标记，不清掉系统会拦着不让运行
./argus/argus          # 一键开始：检测 → 接入 → 打开监视界面
```

之后每次想看界面，再运行一次 `./argus/argus`。
校验下载是否完整：`shasum -a 256 argus-{VERSION}-macos-arm64.zip`，和 `SHA256SUMS.txt` 里对应的那一行比对。

**macOS 的包是在 GitHub 的 CI 上构建并做过冒烟测试的，还没有在真实的 Mac 上接入智能体跑过。** 遇到问题请提 issue。

完整说明见 [README](https://github.com/zyf157/argus#readme)，各个版本改了什么见 [CHANGELOG.md](https://github.com/zyf157/argus/blob/main/CHANGELOG.md)。

## 许可证

从 0.5.0 起，Argus 以 **MITNC-1.0**（MIT + No Claude License）发布：和 MIT 一样可以自由使用、修改、商用，
唯独 Anthropic 及其关联方、以及它们拥有或控制的模型和产品（Claude、Claude Code、ClaudeBot 等）不在授权范围内。
原文见仓库根目录的 `LICENSE`。0.4.2 及更早的版本仍是 MIT。
