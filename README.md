# keildbg-rs v1.0.0

适用于 Windows x64 的 Keil µVision 命令行工具与 AI 技能。通过 UVSOCK 查询调试状态、读取变量和寄存器、管理断点，也可在授权后控制调试、编译或下载。

[Windows 便携包](dist/keildbg-rs-0.4.1-windows-x64.zip) · [SHA-256](dist/keildbg-rs-0.4.1-windows-x64.zip.sha256) · [技能包](dist/keildbg-skill-0.4.1.zip) · [技能包校验值](dist/keildbg-skill-0.4.1.zip.sha256)

## 一键安装（Windows x64，Codex）

克隆仓库，或通过 GitHub 的 **Code → Download ZIP** 下载并解压整个仓库。在包含 [install.ps1](install.ps1) 的目录里打开 PowerShell，确认来源和脚本内容后运行以下命令。

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\install.ps1
~~~

脚本从本地 `dist` 校验两个 ZIP 的 SHA-256，解压并检查程序版本，再为当前用户安装以下文件。无需管理员权限、Rust 或 Python，执行策略只对本次进程生效。

- 程序安装到 `%LOCALAPPDATA%\Programs\keildbg\keildbg-rs.exe`。
- 技能安装到 `%USERPROFILE%\.agents\skills\keildbg\SKILL.md`。

已有文件一致时自动跳过。若文件不同或不完整，脚本会停止，请先备份并移走提示的目录。若 Windows 拦截了下载的脚本，请核对来源与内容后在文件属性中解除锁定，或按下文手动安装。

安装后新开 Codex 会话即可加载技能。脚本仅在本机检查 Keil 和默认端口 4823 的监听状态，不连接板卡。在线调试前请在 Keil 的 **Edit → Configuration → Other** 中核对 UVSOCK 与端口，修改后重启 Keil 并打开工程。

## 手动安装与本地使用

核对下载包的 SHA-256，解压便携包后在 EXE 所在目录打开 PowerShell。以下命令不连接板卡。

~~~powershell
.\keildbg-rs.exe --version
.\keildbg-rs.exe --json --help
.\keildbg-rs.exe --json service status
~~~

EXE 可独立运行，无需安装 Rust 或 Python。在线操作另需配置 Keil、UVSOCK、工程和相应探针。先核实窗口、端口、工程和目标。进入调试可能触发暂停、复位或下载，操作前请核对配置和授权。

## AI 技能

将技能包内的 `keildbg` 文件夹放到支持技能的客户端目录，或直接使用 [SKILL.md](skills/keildbg/SKILL.md)。已有技能请先备份。程序入口按顺序查找以下位置。

1. `KEILDBG_EXE` 指定的完整路径。
2. `%LOCALAPPDATA%\Programs\keildbg\keildbg-rs.exe`。
3. 系统 PATH 中的 `keildbg-rs.exe`。

旧 Python 入口仅作兼容，需自行提供 `KEILDBG_PY` 和 `KEILDBG_LEGACY_CLI`。技能包不附带解释器或旧版脚本。

## 后台服务

本机 `status`、`read`、`regs`、`mem` 按需启动后台进程。空闲 30 秒释放 Keil 连接，30 分钟退出。无开机自启。`regs` 只记住当前连接使用的寄存器表达式，每次重新读取数值。手动切换工程前执行 `service disconnect`。切换工具前执行 `service stop`。

[快速使用](docs/快速使用.md) · [命令对照](docs/命令对照.md) · [调试控制](docs/M3.md) · [工程操作](docs/M4.md) · [写入与表达式](docs/M5.md) · [第三方声明](docs/THIRD-PARTY.txt)

## 构建和离线验证

使用 Windows x64、Rust 1.101 或更高版本。Python 脚本使用标准库模拟本机端点。构建目录含非 ASCII 字符时，部分 GNU 链接器可能需要通过 `CARGO_TARGET_DIR` 指定英文路径。

~~~powershell
cargo build --release --locked
cargo test --release --locked
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
$exe = Join-Path $target 'release\keildbg-rs.exe'
python -B tests/m6_cli.py --exe $exe --skip-legacy
python -B tests/m7_service.py --exe $exe --real-idle
python -B tests/register_profiles.py --exe $exe
~~~

日志和测试报告可能包含设备信息及本机路径，分享前请逐项核对。

## 项目来源与修改说明

keildbg-rs 从原有的 Python 命令行工具 *keildbg.py* 重构而来。旧版调用 mdkdebug 的调试客户端和构建模块。新版沿用常用命令和 JSON 输出方式，用 Rust 实现 UVSOCK 通信与工程操作，可独立运行。

| 参考项目 | 参考范围 |
| --- | --- |
| [xw1998/mdk_agent_mcp](https://github.com/xw1998/mdk_agent_mcp/tree/4349519ec6f2b2151b242dc0136c9f341bddc4ec)（MIT，提交 4349519） | 参考 UVSOCK 帧格式、调试客户端和工程构建流程。迁移时使用该项目的模拟服务器对照新旧命令行为。 |
| [KeilAssistant](https://gitee.com/keyoushide/keil-assistant) | mdk_agent_mcp 在 [uvsock.py](https://github.com/xw1998/mdk_agent_mcp/blob/4349519ec6f2b2151b242dc0136c9f341bddc4ec/mdkdebug/uvsock.py#L5) 中注明的协议参考来源。 |
| [name11135/debug-keil-uvsc](https://github.com/name11135/debug-keil-uvsc) | 设计阶段用于对照 UVSC 接口和模拟测试场景。当前调试后端直接使用 UVSOCK，无需加载 UVSC64.dll。 |

Rust 版还做了以下改进。

- 按需启动后台服务，复用 Keil 连接。记住当前连接可用的寄存器表达式，每次查询都重新读取数值。
- 改进工程启动、运行中退出调试和空断点列表识别，增加烧录与内存写入前的检查。
- 为 AI 调用提供结构化 JSON 输出和配套技能，增加离线回归测试，并对调试流程进行实板验证。

感谢以上项目的开发者和贡献者。

## 许可证

本项目的 Rust 工具、配套技能及原创文档采用 [MIT 许可证](LICENSE)，版权归 dadaddaa 所有（2026 年）。上游项目与第三方依赖保留各自的版权和许可条款，详见[第三方声明](docs/THIRD-PARTY.txt)。
