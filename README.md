# keildbg-rs M7.1

适用于 Windows x64 的 Keil µVision 命令行工具与 AI 技能。Rust 版本为 `0.4.1`。通过 UVSOCK 查询调试状态、读取变量和寄存器、管理断点，也可在授权后控制调试、编译或下载。

[Windows 便携包](dist/keildbg-rs-0.4.1-windows-x64.zip) · [SHA-256](dist/keildbg-rs-0.4.1-windows-x64.zip.sha256) · [技能包](dist/keildbg-skill-0.4.1.zip) · [技能包校验值](dist/keildbg-skill-0.4.1.zip.sha256)

## 本地使用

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
