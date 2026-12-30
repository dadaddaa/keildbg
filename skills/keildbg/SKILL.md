---
name: keildbg
description: 用 keildbg Rust M7.1 控制 Keil µVision（uVision、UV4），调试 STM32 和 Cortex-M。用于查询调试状态、在线读变量、表达式、内存和寄存器、断点、运行、暂停、复位、单步、进入退出 Debug、编译和烧录 Keil 工程。原 Python CLI 仅作备用。
---

# keildbg

## 默认使用 Rust M7.1

使用 PowerShell 调用 M7.1（0.4.1），优先使用 JSON。先确认程序来自可信安装位置。优先使用用户指定的 `KEILDBG_EXE`，其次查找当前用户默认安装目录，最后查找 PATH。若找不到程序，请用户提供 EXE 完整路径。以下命令只检查本地程序。

```powershell
$kd = $env:KEILDBG_EXE
if (-not $kd) {
    $kd = Join-Path $env:LOCALAPPDATA 'Programs\keildbg\keildbg-rs.exe'
    if (-not (Test-Path -LiteralPath $kd -PathType Leaf)) {
        $kd = (Get-Command keildbg-rs.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    }
}
if (-not (Test-Path -LiteralPath $kd -PathType Leaf)) { throw '请核对 KEILDBG_EXE 的完整路径' }
& $kd --version
& $kd --json --help
```

### M7.1 后台服务

本机 `status`、`read`、`regs`、`mem` 按需启动后台进程，默认空闲 30 秒释放连接，30 分钟退出。`regs` 在同一连接中优先尝试已验证的寄存器名称，每次重新读取数值。连续只读查询可通过 `& $kd @endpoint service client` 逐行传入 JSON 参数数组，例如 `["regs"]`，逐条检查 `ok`。

`& $kd --json service status` 只查后台进程，其 `running` 指服务状态。查询 Keil 和目标状态请按下节使用普通 `status`。手动切换工程、目标或调试会话前，用 `& $kd --json service disconnect` 释放旧连接。切换到 Python 前，若 M7.1 可用，先用 `& $kd --json service stop` 停止服务，确认没有并发操作。`service stop` 不等同于暂停芯片的 `stop`。

### 在线操作

先核对用户指定的工程完整路径、Target、UV4 窗口和 UVSOCK 端口归属。Keil 可在 Edit → Configuration → Other 中检查 UVSOCK。默认端口 4823，多实例时使用实际端口，勿只凭同名文件或 Target 判断。确认后用下列形式查询状态，按实际端口替换示例值。

```powershell
$endpoint = @('--host','127.0.0.1','--port','4823','--json')
& $kd @endpoint status
```

同时检查进程退出码、JSON 的 ok、debug.debugging 和 debug.running。异常时保留 kind、stage、sent 和 outcome。读失败或缺字段不能按零处理。连接失败时先确认实例，必要时用 doctor 诊断（包含 status 请求）。未进入调试时不要盲目 enter。

以下命令接在 `& $kd @endpoint` 后。尖括号代表要替换的参数。确认参数用于防误操作，操作权限以用户授权为准。

| 操作 | 命令 |
|---|---|
| 只读 | `status`、`read <变量名>`、`regs`、`mem <十六进制地址> <十进制字节数>`、`console`、`bp list` |
| 打开工程 | `launch <工程.uvprojx> -t <目标> --confirm launch`，已有其他实例时确认隔离后才用 --allow-multi |
| 进入调试 | `enter --project <工程.uvprojx> --target <目标> --confirm enter` |
| 运行控制 | `run`、`stop`、`reset [--run]`、`step [into/over/out/instruction]`、`exit` 均追加 `--target <目标> --confirm <动作名>`，例如 `step instruction --target Demo --confirm step` |
| 执行断点 | `bp set <函数名、地址或文件:行> --target <目标> --confirm bp-set` |
| 清除指定断点 | `bp clear <编号或表达式> --target <目标> --confirm bp-clear` |
| 表达式或命令 | `eval <表达式> --target <目标> --confirm eval`、`cmd <命令> --target <目标> --confirm cmd`，先检查赋值、函数调用及设备副作用 |

- 核对探针、板卡、供电及用户允许的暂停和复位范围。检查 UpdateFlashBeforeDebugging、tLdApp、初始化脚本及下载配置。禁止烧录时关闭自动下载、镜像加载及 Flash 断点，必要时用隔离副本。不要用 --allow-download 绕开限制。加载符号也可能引起驱动复位。进入后检查 ready_stable 和 status。
- 先确认板上固件与 AXF、MAP 匹配。只读有符号、芯片手册或源码宏依据的地址。文件内 static 解析失败时根据 MAP 和类型用 mem 读。可交叉核对向量表、变量地址、字节数及内容。寄存器返回十进制地址，转十六进制时保留实际地址。
- 需要一致快照时先停稳，留意看门狗。记录原断点，只清除本次新增的断点，保留已有项。结束时恢复原现场，勿退出用户原有会话。运行中 exit 会先暂停再退出，退出后芯片是否运行需独立核实。
- RAM 写入要求授权和暂停。按实际地址、宽度、边界及符号使用 `write <地址> <值> <宽度> --ram <基址:长度> --map <MAP文件> --symbol <符号> --target <目标> --confirm write`。避开堆栈、活动缓冲和未知地址。测试前保存原值，写后核对回读，按要求恢复并复读。外设寄存器另查 --help 的专用规则，考虑读写副作用，不要整字覆盖其他位。

### 本地工程操作

使用 `& $kd --json` 加以下命令，build 和 flash 使用本机默认端点。仅编译时执行 build，不进入 Debug 或下载。核对退出码、日志汇总、产物及警告。

- `build <工程.uvprojx> -t <目标> --confirm build`
- 仅在用户明确授权烧录后使用 `flash <工程.uvprojx> -t <目标> --device <器件> --probe <pMon标识> --board <实际板卡标识> --sha256 <AXF的SHA256> --confirm flash`。核实物理板卡、芯片容量、擦除范围、实际 AXF 和工程指纹。flash 不自动编译。device_verify_reported 表示工具日志报告校验通过，独立回读和运行情况另行确认。

## 可选的 Python 兼容入口

仅当用户已经安装并配置旧版 Python CLI 和解释器时才可使用。发布包不含这两个文件。当用户指定 Python、需要兼容旧脚本或 M7.1 确实不可用时使用，告知原因。先查旧版帮助，参数不完全兼容。不要用备用入口绕过安全检查。控制、写入、烧录遇到超时、断连或结果未知时先核实现场，不自动重发，不切换版本重做。不要把会清除断点的 smoke.py 用作连接自检。

```powershell
$py = $env:KEILDBG_PY
$legacy = $env:KEILDBG_LEGACY_CLI
if (-not $py -or -not $legacy -or
    -not (Test-Path -LiteralPath $py -PathType Leaf) -or
    -not (Test-Path -LiteralPath $legacy -PathType Leaf)) {
    throw '请提供已有 Python 解释器和旧版 CLI 的路径'
}
& $py -B $legacy --help
```

旧版使用 `& $py -B $legacy --json --port <端口> status` 查询状态。原有直接导入 UVClient 的脚本继续使用原环境。
