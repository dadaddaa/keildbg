//! keildbg-rs 的 CLI 解析、显式确认与目标门禁、跨进程互斥、输出归一化与 doctor 入口。
//! 外部调用方只能通过 run_cli / EXE 使用受控命令；control/project/actions/wire 均为私有模块。

mod actions;
mod control;
pub mod doctor;
mod memory;
mod project;
pub mod session;
mod values;
mod wire;

#[cfg(windows)]
mod service;
#[cfg(not(windows))]
pub use run_cli as run_desktop;
#[cfg(windows)]
pub use service::run_desktop;

use doctor::DoctorOptions;
use serde_json::{json, Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 4823;

pub const HELP_TEXT: &str = concat!(
    "keildbg-rs ",
    env!("CARGO_PKG_VERSION"),
    r#" - Keil UVSOCK 调试命令行（只读、调试控制、工程编译与高影响操作）

用法:
  keildbg-rs [全局选项] <命令> [命令参数] [命令选项]

Windows M7.1（按需启动，无开机启动项）:
  本机 status / read / regs / mem 首次调用自动启动，复用 TCP 连接。同一连接优先尝试已验证的寄存器名称，每次重新读取数值。
  空闲 30 秒断开，30 分钟退出。前台控制及工程命令仍在本进程执行。
  service status | start | disconnect | stop    查看服务、仅启动服务、断开连接、停止服务
  service client    从标准输入逐行读取只读命令参数 JSON 数组，每行返回一条 JSON
  --direct          放在首位，直接使用单次连接，不启动服务

全局选项（可放在子命令前面或后面）:
  --host <地址>       UVSOCK 主机，默认 127.0.0.1
  --port <端口>       UVSOCK 端口（1-65535），默认 4823
  --json              标准输出只输出一份 JSON（成功、失败、帮助均适用）
  -h, --help          显示中文帮助
  -V, --version       显示版本

受控命令强门禁（在连接 Keil / 启动 UV4 之前检查，不满足即退出码 2 提前拒绝）:
  --confirm <动作名>  需确认的命令必填：bp set 对应 bp-set，bp clear 对应 bp-clear，
                      其余命令等于命令名本身（如 write 必须 --confirm write，eval 必须 --confirm eval）。
                      缺少或字符串不匹配一律提前拒绝；--confirm yes、跨命令借用确认均无效。
  --target <名称>     调试控制（enter/exit/run/stop/reset/step/bp set/bp clear）与 write/eval/cmd 必填；
                      连接后用 0x1017 查询当前 Target 严格比对，不一致或无法确认即拒绝。
  跨进程互斥          受控命令从模块执行到结束全程持有全局独占文件锁（锁文件名不含 host/port，
                      防止 localhost 与 127.0.0.1 等端点别名绕过互斥）。只读命令不需要 --confirm。

只读命令行与诊断（无需 --confirm）:
  doctor [--keil-dir 目录] [--uv4 路径] [--uvsc 路径]
                      静态检查 UV4.exe 和 UVSC64.dll 并独立执行一次 status 连接检查（不加载 DLL、不启动 UV4）
  status              查询 UVSOCK 版本和调试状态
  read <C标识符>      读变量；只接受 C 标识符，拒绝赋值、函数调用和任意表达式
  mem <十六进制地址> <十进制字节数>   读内存，不隐式暂停目标
  regs                读 CPU 寄存器（PC/LR/SP）
  console             观察本次连接收到的控制台消息
  bp list             查询断点表，不增删断点

调试控制（需 --target 及对应 --confirm）:
  enter --project <工程.uvprojx> --target <名称> [--allow-download] --confirm enter
                      进入前静态核对工程与自动下载风险（UpdateFlashBeforeDebugging）；有风险须显式 --allow-download
  exit --target <名称> --confirm exit
                      运行中会先暂停并确认停稳，再退出调试。退出后芯片运行状态需独立核实。
  run --target <名称> --confirm run
  stop --target <名称> --confirm stop
  reset [--run] --target <名称> --confirm reset    --run 为布尔开关（复位后确认状态再运行）
  step [into|over|out|instruction] --target <名称> --confirm step   默认 into，也支持 --mode <模式>
  bp set <表达式> --target <名称> --confirm bp-set
  bp set 支持 C 标识符、0x 地址、文件:行（如 main、0x08000DB4、main.c:20）
  bp clear <表达式|0x地址|文件:行|断点编号> --target <名称> --confirm bp-clear
                      只清除指定的单个断点（断点参数可为精确数字编号）；不支持 * 或任何通配符全清，绝不发送 BK *。

工程、编译与烧录（需 --confirm launch / build / flash）:
  launch <工程.uvprojx> [-t 目标 | --target 目标] [--uv4 路径] [--timeout 秒] [--allow-multi] --confirm launch
                      <工程.uvprojx> 工程路径必填；可选 -t/--target 校验工程内 Target。
                      仅允许本机回环 --host（127.0.0.1 / localhost / ::1）；用 --port 核对/绑定该实例 UVSOCK。
                      已有同工程窗口则复用（校验端口归属），有其他 Keil 窗口时默认拒绝再开，须显式 --allow-multi；
                      端口已被非本工程实例监听时拒绝（port_conflict），绝不关闭其他实例。
  build <工程.uvprojx> [-t 目标 | --target 目标] [--uv4 路径] [--timeout 秒] [--allow-user-programs] --confirm build
                      <工程.uvprojx> 路径必填；不指定 -t 时解析工程默认 Target（多目标歧义则拒绝）；
                      工程启用或状态不明用户脚本（RunUserProg）时默认拒绝，须显式 --allow-user-programs 才允许继续。
  flash <工程.uvprojx> (-t 目标 | --target 目标) --device <期望器件> --probe <当前探针驱动精确标识> --board <独立板卡标识> --sha256 <AXF的64位SHA256> [--project-sha256 <uvprojx的SHA256>] [--artifact AXF路径] [--uv4 路径] [--timeout 秒] --confirm flash
                      必填：工程路径、-t/--target、--device、--probe、--board、--sha256（AXF 的 64 位十六进制 SHA-256）与 --confirm flash。
                      --device 须与 Target <Device> 一致；--probe 须匹配当前有效探针驱动精确路径/文件名/标识（拒绝子串）。
                      --probe 仅认 .uvoptx 所选 Target（uSim=0）的 pMon，不拿 Flash2/FlashDriverDll 作备选。
                      --board 是人工确认的实际板卡标识，必填且禁止填写芯片型号（不得与 Device 相同）或空值/控制字符。
                      --project-sha256 可选，为 64 位十六进制工程指纹，给出时严格比对当前 .uvprojx。
                      --artifact 若给出必须是本 Target 实际下载 AXF（拒绝 HEX 替代）。flash 独立执行不自动编译；启用/状态不明的用户脚本、
                      外部烧录工具、模拟器模式均拒绝（--allow-user-programs 不能绕过 flash 的用户脚本拒绝）。
                      build/flash 为本地 UV4 进程操作，要求本机回环 host 与默认端口 4823（拒绝非默认 --port）。

高影响在线操作（需 --target 与独立 --confirm write / eval / cmd）:
  write <addr> <value> [w|h|b] --target <名称> --ram <基址:长度> --map <map文件> --confirm write
        地址按 16 进制解析（0x 前缀可选），value 按 0x 十六进制或十进制解析；默认宽度 w(4字节)，h=2字节，b=1字节。
        要求目标已暂停，宽度对齐、数值不越宽度，写入后严格回读逐字节比对。
        RAM 来源防越界：写入区间 [addr, addr+n) 必须完整落在 --ram 区间内，且完整落在 --map 中
        唯一一个非堆栈 Data 符号范围内；无匹配符号、同名不同对象/范围、冲突符号或越过符号末尾一律拒绝。
        MAP 自动排除 HEAP/STACK 段及 Heap_Mem/Stack_Mem（即使它们是 Data 类型）和只读段。
        --symbol <名称> 可额外指定符号名校验；--project <uvprojx> 可选，提供时核对 Target 严格匹配且其 RAM 区间覆盖写入范围。
        板级系统区域默认拒绝（不提供 write 覆盖开关）：0xE0000000 系统段（含 NVIC/SysTick/SCB/AIRCR/DWT/调试组件）、
        Flash/自举ROM/OTP/选项字节（0x08000000..0x20000000）、低地址启动别名 0x00000000..0x00010000。
        外设地址段 0x40000000..0x60000000 禁止用 RAM 规则，必须另给独立明确规则：
          write <addr> <value> [w|h|b] --target <名称> --periph-range <基址:长度> --periph-mode <readback|write-only> --periph-source <出处> --confirm write
          readback 模式严格回读；write-only 模式（只写或读改变状态寄存器）禁止自动回读，结果明确标注 readback=false。
  eval <C表达式> --target <名称> --confirm eval
        通过 0x200A 求值 C 表达式（可能含赋值或函数调用，不能当只读入口）。
        非空、无 NUL/换行/控制字符、UTF-8 不超过 255 字节（不截断）；要求暂停；核对同步状态与后续异步/窗口回包。
  cmd <Keil命令> --target <名称> --confirm cmd
        通过 0x2020 EXECCMD 原样执行单条 Keil 命令（非只读，可用性独立由 --confirm cmd 授权）。
        非空、无 NUL/CR/LF、UTF-8 不超过 255 字节；同时检查 r_status、本次命令窗口 0x5020 与异步 0x4000 文本中的 *** error。

提前拒绝（不连接 Keil、不启动进程，退出码 2）:
  缺少或不匹配 --confirm 的受控命令、缺少 --target 的在线命令、未通过参数/证据静态校验的命令，
  以及 close / erase / download / program / kill 和一切未知命令。

安全说明:
  - 后端固定为 Rust 原生 UVSOCK；不加载 UVSC64.dll，不在失败后切换后端重发。
  - 所有副作用绝不自动重试：write/eval/cmd 超时、断线、回读失败或结果不确定时，返回 ok=false（exit_code=1），
    保留原始 UVSOCK 状态码 status（若有）及 sent（副作用请求是否已发出，true 表示可能已生效）。请先人工核实现场。
  - MAP/工程/符号证据用于核对地址来源与边界，不能单独证明板上运行固件版本与文件一致。
  - exit 对运行中的目标先暂停再退出。write/eval 在运行中仍会拒绝。其他命令不会自动退出调试。

退出码:
  0  成功（write 的 write-only 外设模式代表命令被确认接收且未回读，见返回字段说明）
  1  执行失败（状态码非 0、窗口/异步报错、回读不符、结果不确定、执行超时等）
  2  参数错误、--confirm/--target 门禁拒绝、来源/地址策略拒绝、互斥锁获取超时或连接失败

示例:
  keildbg-rs --help
  keildbg-rs --json status
  keildbg-rs --json run --target Demo --confirm run
  keildbg-rs --json write 0x20000000 0x12 w --target Demo --ram 0x20000000:0x10000 --map build/Demo.map --confirm write
  keildbg-rs --json eval "uwTick + 1" --target Demo --confirm eval
  keildbg-rs --json cmd "WS uwTick" --target Demo --confirm cmd
"#
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalOptions {
    pub host: String,
    pub port: u16,
    pub json: bool,
}

impl Default for GlobalOptions {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.into(),
            port: DEFAULT_PORT,
            json: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DisplayKind {
    Status,
    Read,
    Mem,
    Regs,
    Console,
    BpList,
}

impl DisplayKind {
    fn label(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Read => "read",
            Self::Mem => "mem",
            Self::Regs => "regs",
            Self::Console => "console",
            Self::BpList => "bp list",
        }
    }
}

#[derive(Clone, Debug)]
struct SessionCall {
    display: DisplayKind,
    wire_cmd: &'static str,
    args: Vec<String>,
}

#[derive(Clone, Debug)]
struct CliError {
    kind: &'static str,
    message: String,
    exit_code: i32,
}

impl CliError {
    fn param(message: impl Into<String>) -> Self {
        Self {
            kind: "invalid_argument",
            message: message.into(),
            exit_code: 2,
        }
    }

    fn dangerous(message: impl Into<String>) -> Self {
        Self {
            kind: "dangerous_command",
            message: message.into(),
            exit_code: 2,
        }
    }

    fn unsupported(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            exit_code: 2,
        }
    }

    fn to_json(&self) -> Value {
        make_error(self.kind, "cli", &self.message, self.exit_code)
    }
}

enum EarlyAction {
    Help,
    Version,
}

pub fn run_cli<I, S>(args: I) -> CliOutput
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    let deps = DispatchDeps {
        session: &|h, p, c, a| session::execute(h, p, c, a),
        control: &|h, p, c, a| control::execute(h, p, c, a),
        project: &|h, p, c, a| project::execute(h, p, c, a),
        actions: &|h, p, c, a| actions::execute(h, p, c, a),
    };
    run_cli_dispatch(&args, &deps, &LockConfig::from_env())
}

pub fn run_cli_with<F>(args: &[String], session_exec: F) -> CliOutput
where
    F: Fn(&str, u16, &str, &[String]) -> Result<Value, Value>,
{
    let deps = DispatchDeps {
        session: &session_exec,
        control: &|h, p, c, a| control::execute(h, p, c, a),
        project: &|h, p, c, a| project::execute(h, p, c, a),
        actions: &|h, p, c, a| actions::execute(h, p, c, a),
    };
    run_cli_dispatch(args, &deps, &LockConfig::from_env())
}

type ModuleExec<'a> = dyn Fn(&str, u16, &str, &[String]) -> Result<Value, Value> + 'a;

struct DispatchDeps<'a> {
    session: &'a ModuleExec<'a>,
    control: &'a ModuleExec<'a>,
    project: &'a ModuleExec<'a>,
    actions: &'a ModuleExec<'a>,
}

struct ParsedGlobal {
    global: GlobalOptions,
    rest: Vec<String>,
    early: Option<EarlyAction>,
    confirm: Option<String>,
}

enum NewRoute {
    Control {
        label: String,
        confirm: &'static str,
        cmd: String,
        args: Vec<String>,
        needs_target: bool,
    },
    Project {
        label: String,
        confirm: &'static str,
        cmd: String,
        args: Vec<String>,
    },
    Actions {
        label: String,
        confirm: &'static str,
        cmd: String,
        args: Vec<String>,
    },
}

fn run_cli_dispatch(args: &[String], deps: &DispatchDeps<'_>, lock_cfg: &LockConfig) -> CliOutput {
    let wants_json = json_requested(args);
    let parsed = match parse_global_options(args) {
        Ok(parsed) => parsed,
        Err(err) => return cli_error_output(&err, wants_json),
    };
    let ParsedGlobal {
        mut global,
        rest,
        early,
        confirm,
    } = parsed;
    global.json |= wants_json;

    if let Some(action) = early {
        return match action {
            EarlyAction::Help if global.json => json_output(help_json(), 0),
            EarlyAction::Help => text_output(HELP_TEXT.to_string(), 0),
            EarlyAction::Version if global.json => json_output(
                json!({
                    "ok": true,
                    "kind": "version",
                    "name": "keildbg-rs",
                    "version": env!("CARGO_PKG_VERSION"),
                    "exit_code": 0
                }),
                0,
            ),
            EarlyAction::Version => {
                text_output(format!("keildbg-rs {}", env!("CARGO_PKG_VERSION")), 0)
            }
        };
    }

    let Some(cmd_name) = rest.first().map(String::as_str) else {
        return cli_error_output(
            &CliError::param(
                "缺少子命令；支持只读命令及 enter/exit/run/stop/reset/step/bp set/bp clear/launch/build/flash/write/eval/cmd（受控命令须 --confirm）",
            ),
            global.json,
        );
    };
    let tail: Vec<String> = rest[1..].to_vec();

    if cmd_name == "doctor" {
        let options = match parse_doctor_options(&tail) {
            Ok(o) => o,
            Err(err) => return cli_error_output(&err, global.json),
        };
        let report = doctor::run_with(&global.host, global.port, &options, |h, p, c, a| {
            (deps.session)(h, p, c, a)
        });
        let code = report.get("exit_code").and_then(Value::as_i64).unwrap_or(
            if report.get("ok").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            },
        ) as i32;
        if global.json {
            return json_output(report, code);
        }
        let text = doctor::format_text(&report);
        return if code == 0 {
            text_output(text, 0)
        } else {
            stderr_output(text, code)
        };
    }

    let new_route = match classify_new_command(cmd_name, &tail) {
        Ok(r) => r,
        Err(err) => return cli_error_output(&err, global.json),
    };
    if let Some(route) = new_route {
        let (label, expected_confirm, needs_target, m_args) = match &route {
            NewRoute::Control {
                label,
                confirm,
                args,
                needs_target,
                ..
            } => (label.as_str(), *confirm, *needs_target, args.as_slice()),
            NewRoute::Project {
                label,
                confirm,
                args,
                ..
            } => (label.as_str(), *confirm, false, args.as_slice()),
            NewRoute::Actions {
                label,
                confirm,
                args,
                ..
            } => (label.as_str(), *confirm, true, args.as_slice()),
        };

        // 1) 强确认门禁：任何连接、进程启动、加锁等待之前完成。
        match confirm.as_deref() {
            None => {
                return cli_error_output(
                    &CliError {
                        kind: "confirmation_required",
                        message: format!(
                            "命令 {label} 必须显式确认：请加 --confirm {expected_confirm}。缺少确认已提前拒绝（未连接 Keil、未启动 UV4、未执行写操作）"
                        ),
                        exit_code: 2,
                    },
                    global.json,
                );
            }
            Some(got) if got != expected_confirm => {
                return cli_error_output(
                    &CliError {
                        kind: "confirmation_mismatch",
                        message: format!(
                            "--confirm 不匹配：命令 {label} 要求 --confirm {expected_confirm}，实收 --confirm {got:?}。已提前拒绝（未连接 Keil、未启动进程）"
                        ),
                        exit_code: 2,
                    },
                    global.json,
                );
            }
            _ => {}
        }

        // 2) 在线命令 --target 前置存在性/语法门禁（值仍保留在 args 中传给模块做严格校验与 0x1017 核对）。
        if needs_target {
            match target_arg_value(m_args) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return cli_error_output(
                        &CliError {
                            kind: "target_required",
                            message: format!(
                                "命令 {label} 必须提供 --target <名称> 以通过 0x1017 核对当前 Target；缺少 --target 已提前拒绝（未连接 Keil、未启动进程）"
                            ),
                            exit_code: 2,
                        },
                        global.json,
                    );
                }
                Err(err) => return cli_error_output(&err, global.json),
            }
        }

        // 3) 全程独占跨进程互斥锁（模块调用期间持续持锁，防止端点别名绕过）。
        let m_cmd = match &route {
            NewRoute::Control { cmd, .. }
            | NewRoute::Project { cmd, .. }
            | NewRoute::Actions { cmd, .. } => cmd.as_str(),
        };
        let result = run_exclusive(lock_cfg, || match &route {
            NewRoute::Control { .. } => (deps.control)(&global.host, global.port, m_cmd, m_args),
            NewRoute::Project { .. } => (deps.project)(&global.host, global.port, m_cmd, m_args),
            NewRoute::Actions { .. } => (deps.actions)(&global.host, global.port, m_cmd, m_args),
        });
        return finish_module_result(label, result, global.json);
    }

    // 只读会话调用与默认拒绝命令走 build_session_call 校验与分派。
    let call = match build_session_call(cmd_name, &tail) {
        Ok(call) => call,
        Err(err) => return cli_error_output(&err, global.json),
    };
    let result = (deps.session)(&global.host, global.port, call.wire_cmd, &call.args);
    finish_session_result(&call, result, global.json)
}

fn classify_new_command(cmd_name: &str, tail: &[String]) -> Result<Option<NewRoute>, CliError> {
    match cmd_name {
        "enter" | "exit" | "run" | "stop" | "reset" | "step" => {
            let confirm: &'static str = match cmd_name {
                "enter" => "enter",
                "exit" => "exit",
                "run" => "run",
                "stop" => "stop",
                "reset" => "reset",
                _ => "step",
            };
            Ok(Some(NewRoute::Control {
                label: cmd_name.to_string(),
                confirm,
                cmd: cmd_name.to_string(),
                args: tail.to_vec(),
                needs_target: true,
            }))
        }
        "bp" => {
            let mut j = 0usize;
            let mut found: Option<(usize, &str)> = None;
            while j < tail.len() {
                let t = tail[j].as_str();
                if t == "--target" {
                    j += 2;
                    continue;
                }
                if t.starts_with("--target=") {
                    j += 1;
                    continue;
                }
                if matches!(t, "list" | "set" | "clear") || !t.starts_with('-') {
                    found = Some((j, t));
                    break;
                }
                j += 1;
            }
            let Some((idx, op)) = found else {
                return Err(CliError::param(
                    "bp 缺少子命令；支持 bp list（只读）或 bp set / bp clear（需 --confirm bp-set / bp-clear）",
                ));
            };
            match op {
                "list" => {
                    if tail.len() != 1 {
                        return Err(CliError::param("bp list 不接受额外参数"));
                    }
                    Ok(None) // 落入 build_session_call -> session_exec("bp", ["list"])
                }
                "set" | "clear" => {
                    let mut m_args = vec![op.to_string()];
                    for (k, v) in tail.iter().enumerate() {
                        if k != idx {
                            m_args.push(v.clone());
                        }
                    }
                    let expr = first_positional_after_op(&m_args[1..]);
                    if op == "clear" {
                        if let Some(e) = expr {
                            if e.contains('*') {
                                return Err(CliError {
                                    kind: "wildcard_clear_denied",
                                    message: format!(
                                        "bp clear 不支持 {e:?} 或任何 * 通配全清，已提前拒绝（绝不发送 BK *，保护已有断点）；请指定精确断点编号、C 标识符、0x 地址或 文件:行"
                                    ),
                                    exit_code: 2,
                                });
                            }
                        }
                    }
                    if expr.is_none() {
                        return Err(CliError::param(format!(
                            "bp {op} 缺少断点参数（bp set 支持 C 标识符/0x 地址/文件:行；bp clear 另支持精确数字编号，不支持 *）"
                        )));
                    }
                    Ok(Some(NewRoute::Control {
                        label: format!("bp {op}"),
                        confirm: if op == "set" { "bp-set" } else { "bp-clear" },
                        cmd: "bp".to_string(),
                        args: m_args,
                        needs_target: true,
                    }))
                }
                other => Err(CliError::param(format!(
                    "未知 bp 子命令 {other:?}；支持 list（只读）、set（--confirm bp-set）、clear（--confirm bp-clear）"
                ))),
            }
        }
        "launch" | "build" | "flash" => Ok(Some(NewRoute::Project {
            label: cmd_name.to_string(),
            confirm: match cmd_name {
                "launch" => "launch",
                "build" => "build",
                _ => "flash",
            },
            cmd: cmd_name.to_string(),
            args: tail.to_vec(),
        })),
        "write" | "eval" | "cmd" => Ok(Some(NewRoute::Actions {
            label: cmd_name.to_string(),
            confirm: match cmd_name {
                "write" => "write",
                "eval" => "eval",
                _ => "cmd",
            },
            cmd: cmd_name.to_string(),
            args: tail.to_vec(),
        })),
        _ => Ok(None),
    }
}

fn first_positional_after_op(args: &[String]) -> Option<&str> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--target" {
            i += 2;
            continue;
        }
        if a.starts_with("--target=") || a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

fn target_arg_value(args: &[String]) -> Result<Option<String>, CliError> {
    let mut found: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--target" {
            if found.is_some() {
                return Err(CliError::param("重复指定 --target"));
            }
            let next = args
                .get(i + 1)
                .ok_or_else(|| CliError::param("--target 缺少目标名称参数值"))?;
            if next.is_empty() || next.starts_with('-') {
                return Err(CliError::param(format!(
                    "--target 名称非法或缺失（收到 {next:?}）"
                )));
            }
            found = Some(next.clone());
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--target=") {
            if found.is_some() {
                return Err(CliError::param("重复指定 --target"));
            }
            if v.is_empty() || v.starts_with('-') {
                return Err(CliError::param(format!("--target 名称非法: {v:?}")));
            }
            found = Some(v.to_string());
        }
        i += 1;
    }
    Ok(found)
}

#[derive(Clone, Debug)]
struct LockConfig {
    dir: PathBuf,
    wait_ms: u64,
}

impl LockConfig {
    fn from_env() -> Self {
        let dir = std::env::var_os("KEILDBG_RS_LOCK_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("keildbg_rs_guard"));
        let wait_ms = std::env::var("KEILDBG_RS_LOCK_WAIT_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map(|v| v.min(3_600_000))
            .unwrap_or(120_000);
        Self { dir, wait_ms }
    }
}

fn process_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// 受控命令全程全局独占互斥：锁文件名固定，不包含 host/port，因此 localhost、127.0.0.1、机器名等端点别名
/// 指向同一实例时也无法绕过同一把锁。进程内用静态 Mutex 串行，跨进程用 fs2 文件锁串行。
fn run_exclusive<F>(cfg: &LockConfig, body: F) -> Result<Value, Value>
where
    F: FnOnce() -> Result<Value, Value>,
{
    let _proc_guard = process_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    fs::create_dir_all(&cfg.dir).map_err(|e| {
        json!({
            "ok": false,
            "kind": "lock_error",
            "stage": "mutex",
            "error": format!("创建互斥锁目录失败 {}：{e}", cfg.dir.display()),
            "exit_code": 2,
            "sent": false,
        })
    })?;
    let lock_path = cfg.dir.join("keildbg-rs-global-exclusive.lock");
    let file = open_lock_file(&lock_path)?;
    let start = Instant::now();
    loop {
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => break,
            Err(e) if is_lock_contention(&e) => {
                if start.elapsed() >= Duration::from_millis(cfg.wait_ms) {
                    return Err(json!({
                        "ok": false,
                        "kind": "mutex_timeout",
                        "stage": "mutex",
                        "error": format!(
                            "跨进程全局互斥锁等待超时（{} ms）：另一进程正在执行受控命令。已拒绝并发执行，本次未连接 Keil、未启动 UV4",
                            cfg.wait_ms
                        ),
                        "exit_code": 2,
                        "sent": false,
                    }));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(json!({
                    "ok": false,
                    "kind": "lock_error",
                    "stage": "mutex",
                    "error": format!("获取跨进程互斥锁失败 {}：{e}", lock_path.display()),
                    "exit_code": 2,
                    "sent": false,
                }));
            }
        }
    }

    let result = body();
    let _ = fs2::FileExt::unlock(&file);
    result
}

fn open_lock_file(path: &Path) -> Result<File, Value> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| {
            json!({
                "ok": false,
                "kind": "lock_error",
                "stage": "mutex",
                "error": format!("打开互斥锁文件失败 {}：{e}", path.display()),
                "exit_code": 2,
                "sent": false,
            })
        })
}

fn is_lock_contention(e: &std::io::Error) -> bool {
    e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(33) // Windows ERROR_LOCK_VIOLATION
}

fn finish_module_result(label: &str, result: Result<Value, Value>, json_mode: bool) -> CliOutput {
    match result {
        Ok(value) if value.get("ok").and_then(Value::as_bool) != Some(false) => {
            if json_mode {
                json_output(value, 0)
            } else {
                text_output(format_module_text(label, &value), 0)
            }
        }
        Ok(value) | Err(value) => {
            let err = normalize_error_value(value, label, 1);
            error_value_output(err, json_mode)
        }
    }
}

fn format_module_text(label: &str, value: &Value) -> String {
    match label {
        "write" => {
            let mut s = format!(
                "ok={} write addr={} value={} width={} readback={} readback_verified={}",
                value_display(&value["ok"]),
                value
                    .get("address")
                    .or_else(|| value.get("addr"))
                    .map(value_display)
                    .unwrap_or_default(),
                value_display(&value["value"]),
                value_display(&value["width"]),
                value_display(&value["readback"]),
                value_display(&value["readback_verified"]),
            );
            if let Some(w) = value.get("warning").and_then(Value::as_str) {
                s.push_str(&format!("\n警告: {w}"));
            }
            s
        }
        "eval" => format!(
            "value={} type={} value_raw={}",
            value_display(&value["value"]),
            value_display(&value["value_type"]),
            value_display(&value["value_raw"])
        ),
        "cmd" => {
            let mut parts = Vec::new();
            if let Some(arr) = value.get("console").and_then(Value::as_array) {
                for item in arr {
                    parts.push(value_display(item));
                }
            }
            if let Some(out) = value.get("output").and_then(Value::as_str) {
                if !out.is_empty() && !parts.iter().any(|p| p == out) {
                    parts.push(out.to_string());
                }
            }
            if parts.is_empty() {
                parts.push(format!(
                    "ok=true status={}",
                    value_display(&value["status"])
                ));
            }
            parts.join("\n")
        }
        _ => serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
    }
}

fn json_requested(args: &[String]) -> bool {
    let mut after_double_dash = false;
    for arg in args {
        if after_double_dash {
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
        } else if arg == "--json" {
            return true;
        }
    }
    false
}

fn parse_global_options(args: &[String]) -> Result<ParsedGlobal, CliError> {
    let mut global = GlobalOptions::default();
    let mut rest = Vec::new();
    let mut confirm: Option<String> = None;
    let mut after_double_dash = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = &args[i];
        if after_double_dash {
            rest.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => {
                after_double_dash = true;
                i += 1;
            }
            "--json" => {
                global.json = true;
                i += 1;
            }
            "-h" | "--help" => {
                global.json |= json_requested(&args[i..]);
                return Ok(ParsedGlobal {
                    global,
                    rest,
                    early: Some(EarlyAction::Help),
                    confirm,
                });
            }
            "-V" | "--version" => {
                global.json |= json_requested(&args[i..]);
                return Ok(ParsedGlobal {
                    global,
                    rest,
                    early: Some(EarlyAction::Version),
                    confirm,
                });
            }
            "--confirm" => {
                if confirm.is_some() {
                    return Err(CliError::param("重复指定 --confirm"));
                }
                let value = option_value(args, i, "--confirm")?;
                if value.is_empty() {
                    return Err(CliError::param("--confirm 值不能为空"));
                }
                confirm = Some(value.to_string());
                i += 2;
            }
            _ if arg.starts_with("--confirm=") => {
                if confirm.is_some() {
                    return Err(CliError::param("重复指定 --confirm"));
                }
                let value = &arg["--confirm=".len()..];
                if value.is_empty() {
                    return Err(CliError::param("--confirm 值不能为空"));
                }
                confirm = Some(value.to_string());
                i += 1;
            }
            "--host" => {
                let value = option_value(args, i, "--host")?;
                global.host = value.to_string();
                i += 2;
            }
            "--port" => {
                let value = option_value(args, i, "--port")?;
                global.port = parse_port(value)?;
                i += 2;
            }
            _ if arg.starts_with("--host=") => {
                global.host = arg["--host=".len()..].to_string();
                i += 1;
            }
            _ if arg.starts_with("--port=") => {
                global.port = parse_port(&arg["--port=".len()..])?;
                i += 1;
            }
            _ => {
                rest.push(arg.clone());
                i += 1;
            }
        }
    }

    validate_host(&global.host)?;
    Ok(ParsedGlobal {
        global,
        rest,
        early: None,
        confirm,
    })
}

fn option_value<'a>(args: &'a [String], index: usize, option: &str) -> Result<&'a str, CliError> {
    let next = args
        .get(index + 1)
        .ok_or_else(|| CliError::param(format!("选项 {option} 缺少参数值")))?;
    if matches!(
        next.as_str(),
        "--host" | "--port" | "--json" | "--help" | "-h" | "--version" | "-V" | "--" | "--confirm"
    ) {
        return Err(CliError::param(format!("选项 {option} 缺少参数值")));
    }
    if option == "--confirm" && next.starts_with("--") {
        return Err(CliError::param(format!("选项 {option} 缺少参数值")));
    }
    Ok(next.as_str())
}

fn parse_port(value: &str) -> Result<u16, CliError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::param(format!(
            "非法端口 {value:?}：端口须为 1-65535 的十进制整数"
        )));
    }
    let parsed = value
        .parse::<u32>()
        .map_err(|_| CliError::param(format!("端口超出范围: {value:?}")))?;
    if !(1..=65535).contains(&parsed) {
        return Err(CliError::param(format!(
            "端口超出范围 {parsed}：允许范围为 1-65535"
        )));
    }
    Ok(parsed as u16)
}

fn validate_host(host: &str) -> Result<(), CliError> {
    if host.is_empty() {
        return Err(CliError::param("主机地址不能为空"));
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CliError::param(format!(
            "主机地址不能包含空白或控制字符: {host:?}"
        )));
    }
    Ok(())
}

fn build_session_call(cmd_name: &str, tail: &[String]) -> Result<SessionCall, CliError> {
    match cmd_name {
        "status" => {
            require_no_args(cmd_name, tail)?;
            Ok(SessionCall {
                display: DisplayKind::Status,
                wire_cmd: "status",
                args: Vec::new(),
            })
        }
        "read" => {
            if tail.len() != 1 {
                return Err(CliError::param("read 需要一个参数：C 标识符变量名"));
            }
            if !is_c_identifier(&tail[0]) {
                return Err(CliError::param(format!(
                    "非法变量名 {:?}：read 只接受 C 标识符（字母/下划线开头，后接字母、数字或下划线），拒绝赋值、函数调用和任意表达式",
                    tail[0]
                )));
            }
            Ok(SessionCall {
                display: DisplayKind::Read,
                wire_cmd: "read",
                args: vec![tail[0].clone()],
            })
        }
        "mem" => {
            if tail.len() != 2 {
                return Err(CliError::param(
                    "mem 需要两个参数：<十六进制地址> <十进制字节数>",
                ));
            }
            let addr = memory::parse_hex_addr(&tail[0])
                .map_err(|e| CliError::param(format!("内存地址错误：{e}")))?;
            let len = memory::parse_dec_len(&tail[1])
                .map_err(|e| CliError::param(format!("内存长度错误：{e}")))?;
            memory::validate_range(addr, len)
                .map_err(|e| CliError::param(format!("内存范围错误：{e}")))?;
            Ok(SessionCall {
                display: DisplayKind::Mem,
                wire_cmd: "mem",
                args: vec![format!("0x{addr:08X}"), len.to_string()],
            })
        }
        "regs" => {
            require_no_args(cmd_name, tail)?;
            Ok(SessionCall {
                display: DisplayKind::Regs,
                wire_cmd: "regs",
                args: Vec::new(),
            })
        }
        "console" => {
            require_no_args(cmd_name, tail)?;
            Ok(SessionCall {
                display: DisplayKind::Console,
                wire_cmd: "console",
                args: Vec::new(),
            })
        }
        "bp" => {
            let Some(op) = tail.first().map(String::as_str) else {
                return Err(CliError::param("bp 缺少子命令；此处只支持 bp list"));
            };
            match op {
                "list" => {
                    if tail.len() != 1 {
                        return Err(CliError::param("bp list 不接受额外参数"));
                    }
                    Ok(SessionCall {
                        display: DisplayKind::BpList,
                        wire_cmd: "bp",
                        args: vec!["list".into()],
                    })
                }
                "set" | "clear" => Err(CliError::dangerous(format!(
                    "bp {op} 会修改断点，此处仅开放只读 bp list，已提前拒绝（未连接 Keil）"
                ))),
                other => Err(CliError::param(format!(
                    "未知 bp 子命令 {other:?}；此处只支持 bp list"
                ))),
            }
        }
        "enter" | "exit" | "run" | "stop" | "reset" | "step" | "write" | "flash"
        | "eval" | "cmd" => Err(CliError::dangerous(format!(
            "命令 {cmd_name} 会控制目标、写入状态或执行任意表达式/命令，只读会话路径已提前拒绝（未连接 Keil）"
        ))),
        "launch" | "build" => Err(CliError::unsupported(
            "unsupported_command",
            format!("命令 {cmd_name} 属于工程/进程操作，只读会话路径不会启动 UV4（未连接 Keil）"),
        )),
        "close" | "erase" | "download" | "program" | "kill" => Err(CliError::dangerous(format!(
            "命令 {cmd_name} 具有高影响副作用，只读版本已提前拒绝（未连接 Keil）"
        ))),
        _ => Err(CliError::unsupported(
            "unknown_command",
            format!("未知命令 {cmd_name:?}；输入 --help 查看支持的命令"),
        )),
    }
}

fn require_no_args(cmd: &str, tail: &[String]) -> Result<(), CliError> {
    if tail.is_empty() {
        Ok(())
    } else {
        Err(CliError::param(format!(
            "{cmd} 不接受额外参数，实收: {}",
            tail.join(" ")
        )))
    }
}

fn is_c_identifier(s: &str) -> bool {
    if !s.is_ascii() || s.len() > values::MAX_IDENTIFIER_LEN {
        return false;
    }
    let bytes = s.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn parse_doctor_options(args: &[String]) -> Result<DoctorOptions, CliError> {
    let mut options = DoctorOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            if i + 1 < args.len() {
                return Err(CliError::param(
                    "doctor 不接受位置参数；请使用 --keil-dir、--uv4 或 --uvsc 指定路径",
                ));
            }
            break;
        }
        if matches!(
            arg.as_str(),
            "--keil-dir"
                | "--uv4"
                | "--uv4-path"
                | "--uvsc"
                | "--uvsc64"
                | "--uvsc-path"
                | "--uvsc64-path"
                | "--dll"
        ) {
            let value = doctor_option_value(args, i, arg)?;
            set_doctor_path_option(&mut options, arg, value);
            i += 2;
            continue;
        }
        let mut matched_eq = false;
        for key in [
            "--keil-dir",
            "--uv4",
            "--uv4-path",
            "--uvsc",
            "--uvsc64",
            "--uvsc-path",
            "--uvsc64-path",
            "--dll",
        ] {
            let prefix = format!("{key}=");
            if let Some(value) = arg.strip_prefix(&prefix) {
                if value.is_empty() {
                    return Err(CliError::param(format!("doctor 选项 {key} 路径不能为空")));
                }
                set_doctor_path_option(&mut options, key, value);
                matched_eq = true;
                break;
            }
        }
        if matched_eq {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::param(format!("doctor 未知选项 {arg:?}")));
        }
        return Err(CliError::param(format!(
            "doctor 不接受位置参数 {arg:?}；请使用 --keil-dir、--uv4 或 --uvsc"
        )));
    }
    Ok(options)
}

fn doctor_option_value<'a>(
    args: &'a [String],
    index: usize,
    option: &str,
) -> Result<&'a str, CliError> {
    let next = args
        .get(index + 1)
        .ok_or_else(|| CliError::param(format!("doctor 选项 {option} 缺少路径参数")))?;
    if next.is_empty() || next.starts_with('-') {
        return Err(CliError::param(format!(
            "doctor 选项 {option} 路径无效: {next:?}"
        )));
    }
    Ok(next)
}

fn set_doctor_path_option(options: &mut DoctorOptions, option: &str, value: &str) {
    let path = PathBuf::from(value);
    match option {
        "--keil-dir" => options.keil_dir = Some(path),
        "--uv4" | "--uv4-path" => options.uv4_path = Some(path),
        _ => options.uvsc64_path = Some(path),
    }
}

fn make_error(kind: &str, stage: &str, error: &str, exit_code: i32) -> Value {
    json!({
        "ok": false,
        "kind": kind,
        "stage": stage,
        "error": error,
        "exit_code": if exit_code == 2 { 2 } else { 1 },
    })
}

pub fn normalize_error_value(value: Value, default_stage: &str, default_exit_code: i32) -> Value {
    let mut map = match value {
        Value::Object(m) => m,
        Value::String(s) => {
            let mut m = Map::new();
            m.insert("error".into(), Value::String(s));
            m
        }
        other => {
            let mut m = Map::new();
            m.insert("error".into(), Value::String(other.to_string()));
            m
        }
    };

    let explicit_exit = match map.get("exit_code") {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.parse::<i64>().ok(),
        _ => None,
    };

    let kind_text = ["kind", "error_kind"]
        .iter()
        .filter_map(|k| map.get(*k).and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let stage_text = map
        .get("stage")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let error_text_for_hint = extract_error_message(&Value::Object(map.clone()))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let looks_connect = [
        "connect",
        "disconnect",
        "network",
        "socket",
        "refused",
        "transport",
        "dns",
        "endpoint",
        "无法连接",
        "连接失败",
        "连接被拒绝",
        "拒绝连接",
    ]
    .iter()
    .any(|word| {
        kind_text.contains(word) || stage_text.contains(word) || error_text_for_hint.contains(word)
    });

    let exit_code = match explicit_exit {
        Some(2) => 2,
        Some(1) => 1,
        _ if looks_connect => 2,
        _ if default_exit_code == 2 => 2,
        _ => 1,
    };

    let error_message =
        extract_error_message(&Value::Object(map.clone())).unwrap_or_else(|| "操作失败".into());
    let kind = ["kind", "error_kind"]
        .iter()
        .filter_map(|k| map.get(*k).and_then(Value::as_str))
        .find(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if exit_code == 2 {
                "connection_error".into()
            } else {
                "execution_error".into()
            }
        });
    let stage = map
        .get("stage")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if exit_code == 2 && looks_connect {
                "connect".into()
            } else {
                default_stage.to_string()
            }
        });

    map.insert("ok".into(), json!(false));
    map.insert("kind".into(), json!(kind));
    map.insert("stage".into(), json!(stage));
    map.insert("error".into(), json!(error_message));
    map.insert("exit_code".into(), json!(exit_code));
    Value::Object(map)
}

fn extract_error_message(v: &Value) -> Option<String> {
    for key in ["error", "message", "status_text"] {
        if let Some(val) = v.get(key) {
            match val {
                Value::String(s) if !s.trim().is_empty() => return Some(s.clone()),
                Value::Number(n) => return Some(n.to_string()),
                Value::Bool(b) => return Some(b.to_string()),
                _ => {}
            }
        }
    }
    for key in ["uvsock", "debug", "status"] {
        if let Some(nested) = v.get(key).filter(|n| n.is_object()) {
            if let Some(msg) = extract_error_message(nested) {
                return Some(msg);
            }
        }
    }
    None
}

fn session_result_is_failure(display: DisplayKind, value: &Value) -> bool {
    if value.get("ok").and_then(Value::as_bool) == Some(false) {
        return true;
    }
    if display == DisplayKind::Status {
        let scope = value
            .get("status")
            .filter(|s| s.is_object() && (s.get("uvsock").is_some() || s.get("debug").is_some()))
            .unwrap_or(value);
        for key in ["uvsock", "debug"] {
            if scope
                .get(key)
                .and_then(|child| child.get("ok"))
                .and_then(Value::as_bool)
                == Some(false)
            {
                return true;
            }
        }
    }
    false
}

fn finish_session_result(
    call: &SessionCall,
    result: Result<Value, Value>,
    json_mode: bool,
) -> CliOutput {
    match result {
        Ok(value) if !session_result_is_failure(call.display, &value) => {
            if json_mode {
                json_output(value, 0)
            } else {
                text_output(format_session_display(call.display, &value), 0)
            }
        }
        Ok(value) => {
            let err = normalize_error_value(value, call.display.label(), 1);
            error_value_output(err, json_mode)
        }
        Err(value) => {
            let err = normalize_error_value(value, call.display.label(), 1);
            error_value_output(err, json_mode)
        }
    }
}

fn cli_error_output(err: &CliError, json_mode: bool) -> CliOutput {
    error_value_output(err.to_json(), json_mode)
}

fn error_value_output(value: Value, json_mode: bool) -> CliOutput {
    let code = value.get("exit_code").and_then(Value::as_i64).unwrap_or(1) as i32;
    if json_mode {
        return json_output(value, code);
    }
    let msg = extract_error_message(&value).unwrap_or_else(|| "操作失败".into());
    let kind = value.get("kind").and_then(Value::as_str).unwrap_or("error");
    let stage = value
        .get("stage")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    stderr_output(
        format!("ERROR: {msg} (kind={kind}, stage={stage}, exit_code={code})"),
        code,
    )
}

fn json_output(value: Value, exit_code: i32) -> CliOutput {
    let mut text = serde_json::to_string(&value).unwrap_or_else(|_| {
        "{\"ok\":false,\"kind\":\"serialization_error\",\"stage\":\"output\",\"error\":\"JSON 序列化失败\",\"exit_code\":1}"
            .to_string()
    });
    text.push('\n');
    CliOutput {
        stdout: text,
        stderr: String::new(),
        exit_code: if exit_code == 0 {
            0
        } else if exit_code == 2 {
            2
        } else {
            1
        },
    }
}

fn text_output(text: String, exit_code: i32) -> CliOutput {
    CliOutput {
        stdout: format!("{}\n", text.trim_end_matches('\n')),
        stderr: String::new(),
        exit_code,
    }
}

fn stderr_output(text: String, exit_code: i32) -> CliOutput {
    CliOutput {
        stdout: String::new(),
        stderr: format!("{}\n", text.trim_end_matches('\n')),
        exit_code,
    }
}

pub fn format_session_text(kind: &str, value: &Value) -> String {
    let display = match kind {
        "status" => DisplayKind::Status,
        "read" => DisplayKind::Read,
        "mem" => DisplayKind::Mem,
        "regs" => DisplayKind::Regs,
        "console" => DisplayKind::Console,
        "bp list" | "bp" => DisplayKind::BpList,
        _ => return value.to_string(),
    };
    format_session_display(display, value)
}

fn format_session_display(kind: DisplayKind, value: &Value) -> String {
    match kind {
        DisplayKind::Status => format_status_text(value),
        DisplayKind::Read => format_read_text(value),
        DisplayKind::Mem => format_mem_text(value),
        DisplayKind::Regs => format_regs_text(value),
        DisplayKind::Console => format_console_text(value),
        DisplayKind::BpList => format_bp_text(value),
    }
}

fn format_status_text(value: &Value) -> String {
    let scope = value
        .get("status")
        .filter(|s| s.is_object() && (s.get("uvsock").is_some() || s.get("debug").is_some()))
        .unwrap_or(value);
    let uvsock = scope.get("uvsock");
    let debug = scope.get("debug");
    if uvsock.is_none() && debug.is_none() {
        return value.to_string();
    }
    let uv_text = match uvsock {
        Some(Value::Object(_)) => {
            if uvsock.and_then(|u| u.get("ok")).and_then(Value::as_bool) == Some(true) {
                "OK".to_string()
            } else {
                uvsock
                    .and_then(|u| {
                        u.get("status_text")
                            .or_else(|| u.get("error"))
                            .map(value_display)
                    })
                    .unwrap_or_else(|| "异常".into())
            }
        }
        Some(other) => value_display(other),
        None => "OK".into(),
    };
    let dbg_text = debug
        .and_then(|d| {
            ["status_text", "state_text", "state"]
                .iter()
                .find_map(|k| d.get(*k).filter(|v| !v.is_null()).map(value_display))
        })
        .or_else(|| {
            scope
                .get("status_text")
                .or_else(|| scope.get("debug_state"))
                .map(value_display)
        })
        .unwrap_or_else(|| "未知".into());
    let running = debug
        .and_then(|d| d.get("running"))
        .or_else(|| scope.get("running"))
        .map(value_display)
        .unwrap_or_else(|| "?".into());
    let mut line = format!("uvsock={uv_text} debug={dbg_text} running={running}");
    if let Some(debugging) = debug
        .and_then(|d| d.get("debugging"))
        .or_else(|| scope.get("debugging"))
    {
        line.push_str(&format!(" debugging={}", value_display(debugging)));
    }
    line
}

fn format_read_text(value: &Value) -> String {
    let Some(obj) = value.as_object() else {
        return value_display(value);
    };
    if !obj.contains_key("value") && !obj.contains_key("data") {
        return value.to_string();
    }
    let mut parts = Vec::new();
    if let Some(v) = obj.get("name") {
        parts.push(format!("name={}", value_display(v)));
    }
    if let Some(v) = obj.get("value") {
        parts.push(format!("value={}", value_display(v)));
    }
    if let Some(t) = obj.get("value_type").or_else(|| obj.get("type")) {
        parts.push(format!("type={}", value_display(t)));
    }
    if let Some(addr) = obj.get("address").or_else(|| obj.get("addr")) {
        parts.push(format!("address={}", value_display(addr)));
    }
    if let Some(size) = obj.get("size_bytes") {
        parts.push(format!("size_bytes={}", value_display(size)));
    }
    parts.join(" ")
}

fn format_mem_text(value: &Value) -> String {
    let hex_source = ["data_hex", "data", "hex"]
        .iter()
        .find_map(|k| value.get(*k).and_then(Value::as_str))
        .or_else(|| value.get("bytes").and_then(Value::as_str));
    let mut sections = Vec::new();
    if let Some(warning) = value
        .get("warning")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        sections.push(format!("警告（warning）: {warning}"));
    }
    let body = match hex_source.and_then(decode_hex_bytes) {
        Some(bytes) if !bytes.is_empty() => hexdump(&bytes),
        _ => value.to_string(),
    };
    sections.push(body);
    if let Some(note) = value
        .get("note")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        sections.push(format!("note: {note}"));
    }
    sections.join("\n")
}

fn format_regs_text(value: &Value) -> String {
    let regs = value
        .get("registers")
        .and_then(Value::as_object)
        .or_else(|| value.as_object());
    let Some(map) = regs else {
        return value_display(value);
    };
    let mut parts = Vec::new();
    for key in ["pc", "lr", "sp"] {
        if let Some((_, v)) = map.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            parts.push(format!("{key}={}", value_display(v)));
        }
    }
    for (k, v) in map {
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "pc" | "lr" | "sp" | "ok" | "status" | "status_text"
        ) {
            parts.push(format!("{k}={}", value_display(v)));
        }
    }
    if parts.is_empty() {
        value.to_string()
    } else {
        parts.join(" ")
    }
}

fn format_console_text(value: &Value) -> String {
    let items = value
        .as_array()
        .or_else(|| value.get("console").and_then(Value::as_array))
        .or_else(|| value.get("lines").and_then(Value::as_array))
        .or_else(|| value.get("messages").and_then(Value::as_array));
    if let Some(items) = items {
        if items.is_empty() {
            return "本次连接未收到控制台消息（不能据此判断此前没有报错）".into();
        }
        return items
            .iter()
            .map(value_display)
            .collect::<Vec<_>>()
            .join("\n");
    }
    value_display(value)
}

fn format_bp_text(value: &Value) -> String {
    let items = value
        .as_array()
        .or_else(|| value.get("breakpoints").and_then(Value::as_array));
    let Some(items) = items else {
        return value.to_string();
    };
    if items.is_empty() {
        return "count=0 (无断点)".into();
    }
    let mut lines = vec![format!("count={}", items.len())];
    for item in items {
        let Some(obj) = item.as_object() else {
            lines.push(value_display(item));
            continue;
        };
        let mut parts = Vec::new();
        for key in [
            "number", "kind", "expr", "address", "enabled", "access", "length",
        ] {
            if let Some(v) = obj.get(key).filter(|v| !v.is_null()) {
                parts.push(format!("{key}={}", value_display(v)));
            }
        }
        if parts.is_empty() {
            lines.push(item.to_string());
        } else {
            lines.push(parts.join(" "));
        }
    }
    lines.join("\n")
}

fn decode_hex_bytes(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if compact.is_empty()
        || compact.len() % 2 != 0
        || !compact.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    for pair in compact.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn hexdump(bytes: &[u8]) -> String {
    let mut lines = Vec::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let hex = chunk
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = chunk
            .iter()
            .map(|b| {
                if (32..=126).contains(b) {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        lines.push(format!("{:04x}  {hex:<47}  {ascii}", row * 16));
    }
    lines.join("\n")
}

fn value_display(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

fn help_json() -> Value {
    json!({
        "ok": true,
        "kind": "help",
        "name": "keildbg-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "exit_code": 0,
        "usage": "keildbg-rs [全局选项] <命令> [命令参数] [命令选项]",
        "defaults": {"host": DEFAULT_HOST, "port": DEFAULT_PORT},
        "backend": "uvsock",
        "service": {"platform":"windows","auto":["status","read","regs","mem"],"management":["status","start","disconnect","stop","client"],"disconnect_seconds":30,"exit_seconds":1800,"direct":"--direct"},
        "dll_loaded": false,
        "confirmation_rule": "受控命令必须显式提供匹配的 --confirm：bp set=bp-set，bp clear=bp-clear，其余等于命令名（write/eval/cmd 各自独立确认）；缺少或不匹配在连接/开进程前以退出码 2 拒绝",
        "target_rule": "enter/exit/run/stop/reset/step/bp set/bp clear 与 write/eval/cmd 必须提供 --target <名称>，经 0x1017 严格比对当前 Target",
        "mutex": "受控命令全程持有全局跨进程独占互斥锁（固定锁文件，不按 host/port 区分，避免端点别名绕过）；互斥等待超时退出码 2（kind=mutex_timeout）",
        "no_retry": "所有副作用不自动重试；write/eval/cmd 超时、断线或结果不确定时返回 ok=false 并保留原始 status 与 sent",
        "global_options": [
            {"name": "--host", "value": "地址", "default": DEFAULT_HOST, "description": "UVSOCK 主机，可放在子命令前后"},
            {"name": "--port", "value": "端口", "default": DEFAULT_PORT, "description": "1-65535，可放在子命令前后"},
            {"name": "--json", "description": "标准输出只输出一份 JSON（成功、失败、帮助）"},
            {"name": "--confirm", "value": "动作名", "description": "受控命令必填确认令牌（bp-set / bp-clear，其余等于命令名）；只读命令不需要"},
            {"name": "--target", "value": "名称", "description": "enter/exit/run/stop/reset/step/bp set/bp clear 及 write/eval/cmd 必填目标名；build/flash 也可用 -t/--target"},
            {"name": "--help", "description": "中文帮助"},
            {"name": "--version", "description": "版本信息"}
        ],
        "commands": [
            {"name": "doctor", "group": "read", "args": ["[--keil-dir DIR]", "[--uv4 PATH]", "[--uvsc PATH]"], "description": "静态检查 UV4 与 UVSC64.dll 并独立执行 status；不加载 DLL、不启动 UV4", "confirm": null},
            {"name": "status", "group": "read", "args": [], "description": "查询 UVSOCK 版本和调试状态", "confirm": null},
            {"name": "read", "group": "read", "args": ["<C标识符>"], "description": "按 C 标识符读变量，拒绝赋值、调用和任意表达式", "confirm": null},
            {"name": "mem", "group": "read", "args": ["<十六进制地址>", "<十进制字节数 1..=1048576>"], "description": "读内存，不隐式暂停目标", "confirm": null},
            {"name": "regs", "group": "read", "args": [], "description": "读 PC/LR/SP 寄存器", "confirm": null},
            {"name": "console", "group": "read", "args": [], "description": "只观察本次连接收到的控制台消息，空数组不代表此前无报错", "confirm": null},
            {"name": "bp list", "group": "read", "args": [], "description": "查询断点表，不增删断点", "confirm": null},
            {"name": "enter", "group": "control", "confirm": "enter", "requires_target": true, "args": ["--project <工程.uvprojx>", "--target <名称>", "[--allow-download]", "--confirm enter"], "required_options": ["--project", "--target", "--confirm"], "description": "进入调试；前置静态核对工程与自动下载风险（UpdateFlashBeforeDebugging）"},
            {"name": "exit", "group": "control", "confirm": "exit", "requires_target": true, "args": ["--target <名称>", "--confirm exit"], "description": "运行中先暂停并确认停稳，再退出调试。已暂停时直接退出。"},
            {"name": "run", "group": "control", "confirm": "run", "requires_target": true, "args": ["--target <名称>", "--confirm run"], "description": "全速运行目标"},
            {"name": "stop", "group": "control", "confirm": "stop", "requires_target": true, "args": ["--target <名称>", "--confirm stop"], "description": "暂停目标并等待确定停止"},
            {"name": "reset", "group": "control", "confirm": "reset", "requires_target": true, "args": ["[--run]", "--target <名称>", "--confirm reset"], "description": "复位；--run 布尔开关表示复位确认后按状态运行并复查"},
            {"name": "step", "group": "control", "confirm": "step", "requires_target": true, "args": ["[into|over|out|instruction]", "--target <名称>", "--confirm step"], "description": "单步执行（into/over/out/instruction，默认 into）"},
            {"name": "bp set", "group": "control", "confirm": "bp-set", "requires_target": true, "args": ["set", "<表达式>", "--target <名称>", "--confirm bp-set"], "description": "设置断点：C 标识符、0x 地址或 文件:行"},
            {"name": "bp clear", "group": "control", "confirm": "bp-clear", "requires_target": true, "args": ["clear", "<表达式|0x地址|文件:行|断点编号>", "--target <名称>", "--confirm bp-clear"], "description": "清除指定断点（支持精确数字编号）；不支持 * 或任何通配符全清，绝不发送 BK *"},
            {"name": "launch", "group": "project", "confirm": "launch", "requires_target": false, "args": ["<工程.uvprojx>", "[-t TARGET | --target TARGET]", "[--uv4 PATH]", "[--timeout SEC]", "[--allow-multi]", "--confirm launch"], "required_options": ["工程路径位置参数", "--confirm"], "options": ["-t/--target", "--uv4", "--timeout", "--allow-multi"], "description": "拉起/复用本机回环 Keil 并打开指定工程（工程路径必填，不进入 Debug）；仅允许 127.0.0.1/localhost/::1；有其他 Keil 窗口须显式 --allow-multi；端口被他方监听拒绝且不关闭其他实例"},
            {"name": "build", "group": "project", "confirm": "build", "requires_target": false, "args": ["<工程.uvprojx>", "[-t TARGET | --target TARGET]", "[--uv4 PATH]", "[--timeout SEC]", "[--allow-user-programs]", "--confirm build"], "required_options": ["工程路径位置参数", "--confirm"], "options": ["-t/--target", "--uv4", "--timeout", "--allow-user-programs"], "description": "编译工程（UV4 -b）；工程含用户脚本时默认拒绝，须 --allow-user-programs 才放行；本地 UV4 进程操作要求本机回环 host 与默认端口 4823"},
            {"name": "flash", "group": "project", "confirm": "flash", "requires_target": true, "target_flag_forms": ["-t", "--target"], "args": ["<工程.uvprojx>", "(-t TARGET | --target TARGET)", "--device <期望器件>", "--probe <当前探针驱动精确标识>", "--board <独立板卡标识>", "--sha256 <AXF_SHA256>", "[--project-sha256 <uvprojx的SHA256>]", "[--artifact AXF路径]", "[--uv4 PATH]", "[--timeout SEC]", "--confirm flash"], "required_options": ["工程路径位置参数", "-t/--target", "--device", "--probe", "--board", "--sha256", "--confirm"], "optional_checked_options": ["--project-sha256", "--artifact", "--uv4", "--timeout"], "description": "独立烧录（UV4 -f，不自动编译）：--board 必填为人工确认的实际板卡标识，禁止填芯片型号（不得等于 Device）；--probe 严格匹配 .uvoptx 所选 Target（uSim=0）的 pMon；--project-sha256 可选（给出时严格比对当前工程指纹），--artifact 须为实际下载 AXF；拒绝用户脚本、外部烧录工具与模拟器模式；要求本机回环 host 与默认端口 4823"},
            {"name": "write", "group": "high_impact", "confirm": "write", "requires_target": true, "args": ["<addr>", "<value>", "[w|h|b]"], "options": ["--target", "--ram", "--map", "--project", "--symbol", "--periph-range", "--periph-mode", "--periph-source"], "description": "写内存：需暂停；RAM 必须 --ram + --map 且完整落在唯一非堆栈 Data 符号内（排除 HEAP/STACK/Heap_Mem/Stack_Mem），严格回读比对；板级系统/Flash/低别名拒绝；外设 0x40000000..0x60000000 须独立 --periph-range + --periph-mode readback|write-only + --periph-source"},
            {"name": "eval", "group": "high_impact", "confirm": "eval", "requires_target": true, "args": ["<C表达式>", "--target <名称>", "--confirm eval"], "description": "0x200A 求值表达式（可含赋值/函数调用，非只读）；1..=255 UTF-8 字节、无 NUL/换行；需暂停；校验同步状态与异步/窗口报错"},
            {"name": "cmd", "group": "high_impact", "confirm": "cmd", "requires_target": true, "args": ["<Keil命令>", "--target <名称>", "--confirm cmd"], "description": "0x2020 原样执行单条 Keil 命令（非只读）；非空、无 NUL/CR/LF、<=255 字节；同时检查 r_status 与窗口/异步 *** error，不假成功不重发"}
        ],
        "rejected_commands": [
            "close", "erase", "download", "program", "kill"
        ],
        "exit_codes": {
            "0": "成功",
            "1": "命令执行失败、状态非 0、窗口/异步报错、回读不符或结果不确定",
            "2": "参数错误、--confirm/--target/来源证据门禁拒绝、互斥锁超时或连接失败"
        },
        "text": HELP_TEXT
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("keildbg-rs-cli-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type RecordedCall = (String, u16, String, Vec<String>);

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn assert_single_json(text: &str) -> Value {
        serde_json::from_str::<Value>(text).expect("stdout must be exactly one JSON value")
    }

    fn assert_error_contract(v: &Value) {
        assert_eq!(v.get("ok").and_then(Value::as_bool), Some(false));
        assert!(v
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()));
        assert!(v
            .get("stage")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()));
        assert!(v
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()));
        assert!(matches!(
            v.get("exit_code").and_then(Value::as_i64),
            Some(1) | Some(2)
        ));
    }

    fn mock_ok(value: Value) -> impl Fn(&str, u16, &str, &[String]) -> Result<Value, Value> {
        move |_, _, _, _| Ok(value.clone())
    }

    #[test]
    fn global_options_accept_legacy_positions_and_anywhere_placement() {
        let calls = RefCell::new(Vec::<RecordedCall>::new());
        let out = run_cli_with(&strings(&["status", "--json"]), |h, p, c, a| {
            calls.borrow_mut().push((h.into(), p, c.into(), a.to_vec()));
            Ok(json!({"uvsock": {"ok": true}, "debug": {"ok": true, "debugging": false}}))
        });
        assert_eq!(out.exit_code, 0);
        assert!(out.stderr.is_empty());
        let json = assert_single_json(&out.stdout);
        assert_eq!(json["debug"]["debugging"], false);
        assert_eq!(
            calls.borrow().as_slice(),
            &[("127.0.0.1".into(), 4823, "status".into(), vec![])][..]
        );

        let calls2 = RefCell::new(Vec::<RecordedCall>::new());
        let out2 = run_cli_with(
            &strings(&["status", "--host", "10.1.2.3", "--port", "15555", "--json"]),
            |h, p, c, a| {
                calls2
                    .borrow_mut()
                    .push((h.into(), p, c.into(), a.to_vec()));
                Ok(json!({"ok": true, "status": {"uvsock": {"ok": true}, "debug": {"ok": true}}}))
            },
        );
        assert_eq!(out2.exit_code, 0);
        assert_eq!(
            calls2.borrow().as_slice(),
            &[("10.1.2.3".into(), 15555, "status".into(), vec![])][..]
        );

        let calls3 = RefCell::new(Vec::<RecordedCall>::new());
        let out3 = run_cli_with(
            &strings(&["--host=::1", "--port=65535", "--json", "read", "_uwTick1"]),
            |h, p, c, a| {
                calls3
                    .borrow_mut()
                    .push((h.into(), p, c.into(), a.to_vec()));
                Ok(json!({"ok": true, "value": 7}))
            },
        );
        assert_eq!(out3.exit_code, 0);
        assert_eq!(
            calls3.borrow().as_slice(),
            &[("::1".into(), 65535, "read".into(), vec!["_uwTick1".into()])][..]
        );
    }

    #[test]
    fn bp_list_maps_to_bp_with_list_argument() {
        for args in [
            &["bp", "list", "--json"][..],
            &["bp", "--json", "list"][..],
            &["--json", "bp", "list"][..],
        ] {
            let calls = RefCell::new(Vec::<RecordedCall>::new());
            let expected =
                json!({"ok": true, "count": 1, "breakpoints": [{"number": 0, "expr": "main"}]});
            let returned = expected.clone();
            let out = run_cli_with(&strings(args), |h, p, c, a| {
                calls.borrow_mut().push((h.into(), p, c.into(), a.to_vec()));
                Ok(returned.clone())
            });
            assert_eq!(out.exit_code, 0);
            assert_eq!(assert_single_json(&out.stdout), expected);
            assert_eq!(
                calls.borrow().as_slice(),
                &[("127.0.0.1".into(), 4823, "bp".into(), vec!["list".into()])][..]
            );
        }
    }

    #[test]
    fn mem_uses_shared_validation_and_canonical_arguments() {
        let calls = RefCell::new(Vec::<(String, Vec<String>)>::new());
        let out = run_cli_with(
            &strings(&["mem", "20000000", "32", "--json"]),
            |_, _, c, a| {
                calls.borrow_mut().push((c.to_string(), a.to_vec()));
                Ok(json!({"ok": true, "addr": 0x20000000u32, "n_bytes": 32, "data_hex": "00"}))
            },
        );
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            calls.borrow().as_slice(),
            &[("mem".to_string(), vec!["0x20000000".into(), "32".into()])][..]
        );

        for bad in [
            &["mem", "xyz", "4", "--json"][..],
            &["mem", "-1", "4", "--json"][..],
            &["mem", "0x100000000", "4", "--json"][..],
            &["mem", "0x20000000", "0", "--json"][..],
            &["mem", "0x20000000", "0x10", "--json"][..],
            &["mem", "0x20000000", "1048577", "--json"][..],
            &["mem", "0xFFFFFFF0", "32", "--json"][..],
            &["mem", "0x20000000", "--json"][..],
        ] {
            let called = RefCell::new(false);
            let out = run_cli_with(&strings(bad), |_, _, _, _| {
                *called.borrow_mut() = true;
                Ok(json!({"ok": true}))
            });
            assert_eq!(out.exit_code, 2, "{bad:?}");
            assert!(
                !*called.borrow(),
                "invalid mem must not call session: {bad:?}"
            );
            let v = assert_single_json(&out.stdout);
            assert_error_contract(&v);
            assert_eq!(v["exit_code"], 2);
            assert!(out.stderr.is_empty());
        }
    }

    #[test]
    fn read_only_accepts_c_identifiers() {
        let calls = RefCell::new(Vec::new());
        let ok = run_cli_with(&strings(&["read", "uwTick", "--json"]), |_, _, c, a| {
            calls.borrow_mut().push((c.to_string(), a.to_vec()));
            Ok(json!({"ok": true, "name": "uwTick", "value": 123}))
        });
        assert_eq!(ok.exit_code, 0);
        assert_eq!(calls.borrow().len(), 1);

        for bad in [
            "x=1", "foo()", "a+b", "s.x", "arr[0]", "*ptr", "9abc", "", "名字",
        ] {
            let called = RefCell::new(false);
            let out = run_cli_with(&strings(&["read", bad, "--json"]), |_, _, _, _| {
                *called.borrow_mut() = true;
                Ok(json!({"ok": true}))
            });
            assert_eq!(out.exit_code, 2, "read {bad:?}");
            assert!(!*called.borrow());
            assert_error_contract(&assert_single_json(&out.stdout));
        }

        let too_long = "a".repeat(values::MAX_IDENTIFIER_LEN + 1);
        let called = RefCell::new(false);
        let out = run_cli_with(&["read".into(), too_long, "--json".into()], |_, _, _, _| {
            *called.borrow_mut() = true;
            Ok(json!({"ok": true}))
        });
        assert_eq!(out.exit_code, 2);
        assert!(!*called.borrow());
    }

    #[test]
    fn dangerous_and_unsupported_commands_are_rejected_before_session() {
        let cases: Vec<Vec<&str>> = vec![
            vec!["enter", "--json"],
            vec!["exit", "--json"],
            vec!["run", "--json"],
            vec!["stop", "--json"],
            vec!["reset", "--run", "--json"],
            vec!["step", "over", "--json"],
            vec!["write", "0x20000000", "1", "--json"],
            vec!["flash", "x.uvprojx", "--json"],
            vec!["launch", "--json"],
            vec!["build", "x.uvprojx", "--json"],
            vec!["eval", "x=1", "--json"],
            vec!["cmd", "LOG OFF", "--json"],
            vec!["bp", "set", "main", "--json"],
            vec!["bp", "clear", "*", "--json"],
            vec!["close", "--json"],
            vec!["erase", "--json"],
            vec!["not_a_command", "--json"],
        ];
        for args in cases {
            let called = RefCell::new(false);
            let out = run_cli_with(&strings(&args), |_, _, _, _| {
                *called.borrow_mut() = true;
                Ok(json!({"ok": true}))
            });
            assert_eq!(out.exit_code, 2, "{args:?}");
            assert!(!*called.borrow(), "must reject before session: {args:?}");
            assert!(out.stderr.is_empty());
            let v = assert_single_json(&out.stdout);
            assert_error_contract(&v);
            assert_eq!(v["exit_code"], 2);
        }

        let text_out = run_cli_with(&strings(&["bp", "clear", "*"]), |_, _, _, _| {
            panic!("bp clear must never reach session")
        });
        assert_eq!(text_out.exit_code, 2);
        assert!(text_out.stdout.is_empty());
        assert!(text_out.stderr.contains("提前拒绝"));
    }

    #[test]
    fn cli_parameter_errors_with_json_emit_single_error_object() {
        let bad_cases: Vec<Vec<&str>> = vec![
            vec!["--port", "abc", "status", "--json"],
            vec!["--port", "0", "--json", "status"],
            vec!["--port", "65536", "--json", "status"],
            vec!["--host", " ", "--json", "status"],
            vec!["--host", "--port", "1234", "--json", "status"],
            vec!["status", "extra", "--json"],
            vec!["regs", "x", "--json"],
            vec!["console", "--bad", "--json"],
            vec!["--json"],
            vec!["--unknown", "--json", "status"],
            vec!["bp", "--json"],
            vec!["bp", "other", "--json"],
            vec!["bp", "list", "extra", "--json"],
            vec!["doctor", "--bogus", "--json"],
            vec!["doctor", "extra", "--json"],
            vec!["doctor", "--uv4", "--json"],
        ];
        for args in bad_cases {
            let out = run_cli_with(&strings(&args), |_, _, _, _| {
                panic!("parameter failure must not call session: {args:?}")
            });
            assert_eq!(out.exit_code, 2, "{args:?}");
            assert!(out.stderr.is_empty(), "{args:?}: {}", out.stderr);
            let v = assert_single_json(&out.stdout);
            assert_error_contract(&v);
            assert_eq!(v["exit_code"], 2);
            assert_eq!(v.as_object().unwrap().len(), 5, "{args:?}: {v}");
        }
    }

    #[test]
    fn help_and_version_json_are_single_documents() {
        for args in [
            &["--json", "--help"][..],
            &["--help", "--json"][..],
            &["status", "--help", "--json"][..],
            &["doctor", "--help", "--json"][..],
        ] {
            let out = run_cli_with(&strings(args), |_, _, _, _| {
                panic!("help must not call session")
            });
            assert_eq!(out.exit_code, 0);
            assert!(out.stderr.is_empty());
            let v = assert_single_json(&out.stdout);
            assert_eq!(v["ok"], true);
            assert_eq!(v["kind"], "help");
            assert!(v["text"].as_str().unwrap().contains("提前拒绝"));
        }

        let text_help = run_cli_with(&strings(&["--help"]), mock_ok(json!({})));
        assert_eq!(text_help.exit_code, 0);
        assert!(text_help.stdout.contains("只读命令行"));
        assert!(text_help.stdout.contains("C 标识符"));

        let version_json = run_cli_with(&strings(&["--json", "--version"]), mock_ok(json!({})));
        let v = assert_single_json(&version_json.stdout);
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(version_json.exit_code, 0);

        let version_text = run_cli_with(&strings(&["--version"]), mock_ok(json!({})));
        assert!(version_text
            .stdout
            .contains(&format!("keildbg-rs {}", env!("CARGO_PKG_VERSION"))));
        assert_eq!(version_text.exit_code, 0);
    }

    #[test]
    fn session_failures_normalize_error_schema_and_exit_codes() {
        let e1 = run_cli_with(
            &strings(&["read", "missing_var", "--json"]),
            |_, _, _, _| Err(json!({"message": "符号不存在", "status": 34})),
        );
        assert_eq!(e1.exit_code, 1);
        assert!(e1.stderr.is_empty());
        let j1 = assert_single_json(&e1.stdout);
        assert_error_contract(&j1);
        assert_eq!(j1["error"], "符号不存在");
        assert_eq!(j1["status"], 34);

        let e2 = run_cli_with(&strings(&["--json", "status"]), |_, _, _, _| {
            Err(json!({"kind": "connect_failed", "stage": "connect", "error": "拒绝连接"}))
        });
        assert_eq!(e2.exit_code, 2);
        assert_eq!(assert_single_json(&e2.stdout)["exit_code"], 2);

        let e3 = run_cli_with(&strings(&["status", "--json"]), |_, _, _, _| {
            Err(
                json!({"ok": false, "kind": "disconnected", "stage": "recv", "error": "EOF", "exit_code": 1}),
            )
        });
        assert_eq!(e3.exit_code, 1);
        assert_eq!(assert_single_json(&e3.stdout)["exit_code"], 1);

        let e4 = run_cli_with(&strings(&["mem", "0x2000", "4", "--json"]), |_, _, _, _| {
            Ok(json!({"ok": false, "status_text": "短读", "received": 2}))
        });
        assert_eq!(e4.exit_code, 1);
        assert_error_contract(&assert_single_json(&e4.stdout));

        let e5 = run_cli_with(&strings(&["console", "--json"]), |_, _, _, _| {
            Err(json!("读取失败"))
        });
        assert_eq!(e5.exit_code, 1);
        assert_error_contract(&assert_single_json(&e5.stdout));
    }

    #[test]
    fn human_readable_output_covers_all_read_commands() {
        let status = json!({
            "ok": true,
            "status": {
                "uvsock": {"ok": true},
                "debug": {"ok": true, "status_text": "已停止", "running": false, "debugging": true}
            }
        });
        let s = run_cli_with(&strings(&["status"]), mock_ok(status));
        assert!(s.stdout.contains("uvsock=OK debug=已停止 running=false"));

        let r = run_cli_with(
            &strings(&["read", "count"]),
            mock_ok(json!({
                "ok": true, "name": "count", "value": 12, "value_type": "int", "address": "0x20000000"
            })),
        );
        assert!(
            r.stdout.contains("name=count")
                && r.stdout.contains("value=12")
                && r.stdout.contains("address=0x20000000")
        );

        let m = run_cli_with(
            &strings(&["mem", "0x20000000", "16"]),
            mock_ok(json!({
                "ok": true, "data_hex": "00112233445566778899aabbccddeeff"
            })),
        );
        assert!(m.stdout.contains("0000  00 11 22 33"));

        let warned_value = json!({
            "ok": true,
            "data_hex": "00000000",
            "warning": "读回数据全为 0x00；未映射或时钟未使能区域也可能返回全 0，不能据此确认地址有效"
        });
        let warned_text = run_cli_with(
            &strings(&["mem", "0x20000000", "4"]),
            mock_ok(warned_value.clone()),
        );
        assert_eq!(warned_text.exit_code, 0);
        assert!(warned_text.stdout.contains("警告（warning）:"));
        assert!(warned_text.stdout.contains("不能据此确认地址有效"));
        let warn_pos = warned_text.stdout.find("警告").unwrap();
        let data_pos = warned_text.stdout.find("0000  00 00").unwrap();
        assert!(warn_pos < data_pos, "warning must precede hexdump");
        let warned_json = run_cli_with(
            &strings(&["mem", "0x20000000", "4", "--json"]),
            mock_ok(warned_value.clone()),
        );
        assert_eq!(assert_single_json(&warned_json.stdout), warned_value);

        let regs = run_cli_with(
            &strings(&["regs"]),
            mock_ok(json!({
                "ok": true, "registers": {"sp": 3, "pc": 1, "lr": 2}
            })),
        );
        assert!(regs.stdout.starts_with("pc=1 lr=2 sp=3"));

        let con = run_cli_with(&strings(&["console"]), mock_ok(json!(["BL", "line2"])));
        assert_eq!(con.stdout, "BL\nline2\n");
        let empty_con = run_cli_with(&strings(&["console"]), mock_ok(json!([])));
        assert!(empty_con.stdout.contains("本次连接未收到"));

        let bp = run_cli_with(
            &strings(&["bp", "list"]),
            mock_ok(json!({
                "ok": true, "breakpoints": [{"number": 0, "kind": "exec", "expr": "main", "address": "0x08000DB4"}]
            })),
        );
        assert!(bp.stdout.contains("count=1") && bp.stdout.contains("number=0"));
    }

    #[test]
    fn doctor_cli_integration_uses_injected_status_and_relocation_paths() {
        let tmp = TempDir::new();
        let uv4 = tmp.0.join("中文 UV4.exe");
        let dll = tmp.0.join("中文 UVSC64.dll");
        fs::write(&uv4, doctor::build_test_pe(0x014C, "5.24.2.0", None, true)).unwrap();
        fs::write(
            &dll,
            doctor::build_test_pe(
                0x8664,
                "2.29.0.0",
                Some(doctor::REQUIRED_UVSC_EXPORTS),
                true,
            ),
        )
        .unwrap();
        let uv4_s = uv4.to_string_lossy().into_owned();
        let dll_s = dll.to_string_lossy().into_owned();

        let calls = RefCell::new(Vec::<RecordedCall>::new());
        let ok = run_cli_with(
            &strings(&["doctor", "--uv4", &uv4_s, "--uvsc", &dll_s, "--json"]),
            |h, p, c, a| {
                calls.borrow_mut().push((h.into(), p, c.into(), a.to_vec()));
                Ok(json!({"ok": true, "debug": {"debugging": false, "running": false}}))
            },
        );
        assert_eq!(ok.exit_code, 0, "{}", ok.stderr);
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(calls.borrow()[0].2, "status");
        assert!(calls.borrow()[0].3.is_empty());
        let j = assert_single_json(&ok.stdout);
        assert_eq!(j["ok"], true);
        assert_eq!(j["static_ok"], true);
        assert_eq!(j["dll_loaded"], false);
        assert_eq!(j["uv4"]["file_version"], "5.24.2.0");
        assert_eq!(j["uvsc64"]["file_version"], "2.29.0.0");
        assert_eq!(j["connection"]["ok"], true);

        let conn_fail = run_cli_with(
            &strings(&["doctor", "--uv4", &uv4_s, "--uvsc", &dll_s, "--json"]),
            |_, _, c, _| {
                assert_eq!(c, "status");
                Err(json!({"kind": "connect_failed", "stage": "connect", "error": "未启动"}))
            },
        );
        assert_eq!(conn_fail.exit_code, 2);
        let cj = assert_single_json(&conn_fail.stdout);
        assert_error_contract(&cj);
        assert_eq!(cj["static_ok"], true);
        assert_eq!(cj["connection"]["exit_code"], 2);

        let missing_uv4 = tmp.0.join("不存在.exe").to_string_lossy().into_owned();
        let static_fail = run_cli_with(
            &strings(&["doctor", "--uv4", &missing_uv4, "--uvsc", &dll_s, "--json"]),
            |_, _, c, _| {
                assert_eq!(c, "status");
                Ok(json!({"ok": true, "debug": {"ok": true, "debugging": true}}))
            },
        );
        assert_eq!(static_fail.exit_code, 1);
        let sj = assert_single_json(&static_fail.stdout);
        assert_error_contract(&sj);
        assert_eq!(sj["static_ok"], false);
        assert_eq!(sj["connection"]["ok"], true);

        let text_fail = run_cli_with(
            &strings(&["doctor", "--uv4", &missing_uv4, "--uvsc", &dll_s]),
            mock_ok(json!({"ok": true})),
        );
        assert_eq!(text_fail.exit_code, 1);
        assert!(text_fail.stderr.contains("仅静态检查"));
        assert!(text_fail.stderr.contains("独立 UVSOCK status 连接检查"));
    }

    #[test]
    fn new_commands_require_exact_confirm_and_target_before_modules_or_mutex() {
        let tmp = TempDir::new();
        let lock_cfg = LockConfig {
            dir: tmp.0.join("locks"),
            wait_ms: 100,
        };
        let calls = RefCell::new(Vec::<(String, String, Vec<String>)>::new());
        let s = |_: &str, _: u16, cmd: &str, a: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("session".to_string(), cmd.to_string(), a.to_vec()));
            Ok(json!({"ok": true}))
        };
        let c = |_: &str, _: u16, cmd: &str, a: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("control".to_string(), cmd.to_string(), a.to_vec()));
            Ok(json!({"ok": true}))
        };
        let p = |_: &str, _: u16, cmd: &str, a: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("project".to_string(), cmd.to_string(), a.to_vec()));
            Ok(json!({"ok": true}))
        };
        let a = |_: &str, _: u16, cmd: &str, args: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("actions".to_string(), cmd.to_string(), args.to_vec()));
            Ok(json!({"ok": true}))
        };
        let deps = DispatchDeps {
            session: &s,
            control: &c,
            project: &p,
            actions: &a,
        };

        let no_confirm: Vec<Vec<&str>> = vec![
            vec!["enter", "--project", "p.uvprojx", "--target", "T"],
            vec!["exit", "--target", "T"],
            vec!["run", "--target", "T"],
            vec!["stop", "--target", "T"],
            vec!["reset", "--target", "T"],
            vec!["step", "over", "--target", "T"],
            vec!["bp", "set", "main", "--target", "T"],
            vec!["bp", "clear", "3", "--target", "T"],
            vec!["launch", "p.uvprojx"],
            vec!["build", "p.uvprojx"],
            vec!["flash", "p.uvprojx"],
            vec!["write", "0x20000000", "1", "--target", "T"],
            vec!["eval", "x+1", "--target", "T"],
            vec!["cmd", "WS x", "--target", "T"],
        ];
        for mut case in no_confirm {
            case.push("--json");
            let out = run_cli_dispatch(&strings(&case), &deps, &lock_cfg);
            assert_eq!(out.exit_code, 2, "{case:?}: {}", out.stdout);
            let v = assert_single_json(&out.stdout);
            assert_error_contract(&v);
            assert_eq!(v["exit_code"], 2);
            assert!(calls.borrow().is_empty(), "must not call module: {case:?}");
        }

        let wrong_confirm: Vec<Vec<&str>> = vec![
            vec!["run", "--target", "T", "--confirm", "yes"],
            vec!["eval", "1", "--target", "T", "--confirm", "write"],
            vec![
                "write",
                "0x20000000",
                "1",
                "--target",
                "T",
                "--confirm",
                "eval",
            ],
            vec!["cmd", "BL", "--target", "T", "--confirm", "cmd-all"],
            vec!["bp", "set", "main", "--target", "T", "--confirm", "BP-SET"],
            vec!["bp", "clear", "3", "--target", "T", "--confirm", "bp-set"],
        ];
        for case in &wrong_confirm {
            let mut c = case.clone();
            c.push("--json");
            let out = run_cli_dispatch(&strings(&c), &deps, &lock_cfg);
            assert_eq!(out.exit_code, 2, "{c:?}");
            assert_eq!(
                assert_single_json(&out.stdout)["kind"],
                "confirmation_mismatch"
            );
        }
        assert!(calls.borrow().is_empty());

        // --confirm 后紧跟选项而不是值 -> 参数错误 exit 2，不触模块
        let out = run_cli_dispatch(
            &strings(&["run", "--target", "T", "--confirm", "--json"]),
            &deps,
            &lock_cfg,
        );
        assert_eq!(out.exit_code, 2);
        assert!(calls.borrow().is_empty());

        // 确认正确但缺 --target -> 提前拒绝，不触模块
        let no_target: Vec<Vec<&str>> = vec![
            vec!["enter", "--project", "p", "--confirm", "enter"],
            vec!["run", "--confirm", "run"],
            vec!["step", "over", "--confirm", "step"],
            vec!["bp", "set", "main", "--confirm", "bp-set"],
            vec!["bp", "clear", "3", "--confirm", "bp-clear"],
            vec!["write", "0x20000000", "1", "--confirm", "write"],
            vec!["eval", "1", "--confirm", "eval"],
            vec!["cmd", "BL", "--confirm", "cmd"],
        ];
        for case in no_target {
            let mut c = case.clone();
            c.push("--json");
            let out = run_cli_dispatch(&strings(&c), &deps, &lock_cfg);
            assert_eq!(out.exit_code, 2, "{c:?}");
            assert_eq!(assert_single_json(&out.stdout)["kind"], "target_required");
        }
        assert!(calls.borrow().is_empty());

        // bp clear 通配符与缺失参数提前拒绝
        for args in [
            strings(&[
                "bp",
                "clear",
                "*",
                "--target",
                "T",
                "--confirm",
                "bp-clear",
                "--json",
            ]),
            strings(&[
                "bp",
                "clear",
                "main*",
                "--target",
                "T",
                "--confirm",
                "bp-clear",
                "--json",
            ]),
            strings(&[
                "bp",
                "clear",
                "--target",
                "T",
                "--confirm",
                "bp-clear",
                "--json",
            ]),
        ] {
            let out = run_cli_dispatch(&args, &deps, &lock_cfg);
            assert_eq!(out.exit_code, 2, "{args:?}");
        }
        assert!(calls.borrow().is_empty());
        assert!(
            !lock_cfg.dir.exists(),
            "所有门禁拒绝都不得创建互斥锁目录（未进入锁阶段）"
        );

        // 正确确认后 bp clear 3 可进入 control
        let ok = run_cli_dispatch(
            &strings(&[
                "bp",
                "clear",
                "3",
                "--target",
                "T",
                "--confirm",
                "bp-clear",
                "--json",
            ]),
            &deps,
            &lock_cfg,
        );
        assert_eq!(ok.exit_code, 0, "{}", ok.stdout);
        assert_eq!(calls.borrow().len(), 1);
    }

    #[test]
    fn forwarding_strips_globals_and_confirm_keeps_bp_subcommand_and_options() {
        let tmp = TempDir::new();
        let lock_cfg = LockConfig {
            dir: tmp.0.join("locks"),
            wait_ms: 1000,
        };
        let calls = RefCell::new(Vec::<(String, String, u16, String, Vec<String>)>::new());
        let s = |h: &str, p: u16, c: &str, a: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("session".into(), c.into(), p, h.into(), a.to_vec()));
            Ok(json!({"ok": true, "breakpoints": []}))
        };
        let c = |h: &str, p: u16, cmd: &str, a: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("control".into(), cmd.into(), p, h.into(), a.to_vec()));
            Ok(json!({"ok": true}))
        };
        let p = |h: &str, p: u16, cmd: &str, a: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("project".into(), cmd.into(), p, h.into(), a.to_vec()));
            Ok(json!({"ok": true}))
        };
        let a = |h: &str, p: u16, cmd: &str, args: &[String]| -> Result<Value, Value> {
            calls
                .borrow_mut()
                .push(("actions".into(), cmd.into(), p, h.into(), args.to_vec()));
            Ok(json!({"ok": true}))
        };
        let deps = DispatchDeps {
            session: &s,
            control: &c,
            project: &p,
            actions: &a,
        };

        let run_ok = |argv: &[&str]| {
            let out = run_cli_dispatch(&strings(argv), &deps, &lock_cfg);
            assert_eq!(out.exit_code, 0, "{argv:?}: {}", out.stdout);
        };
        run_ok(&[
            "--host",
            "127.0.0.1",
            "--port",
            "23456",
            "enter",
            "--project",
            "p.uvprojx",
            "--target",
            "T1",
            "--allow-download",
            "--confirm",
            "enter",
            "--json",
        ]);
        run_ok(&[
            "bp",
            "set",
            "main",
            "--target",
            "T1",
            "--confirm",
            "bp-set",
            "--json",
        ]);
        run_ok(&[
            "bp",
            "--target",
            "T2",
            "clear",
            "3",
            "--confirm=bp-clear",
            "--json",
        ]);
        run_ok(&["launch", "p.uvprojx", "--confirm", "launch", "--json"]);
        run_ok(&[
            "build",
            "p.uvprojx",
            "-t",
            "T1",
            "--confirm",
            "build",
            "--json",
        ]);
        run_ok(&[
            "write",
            "0x20000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x1000",
            "--map",
            "a.map",
            "--confirm",
            "write",
            "--json",
        ]);
        run_ok(&["bp", "list", "--json"]);

        let got = calls.borrow();
        assert_eq!(got.len(), 7);
        assert_eq!(got[0].0, "control");
        assert_eq!(got[0].1, "enter");
        assert_eq!(got[0].2, 23456);
        assert_eq!(got[0].3, "127.0.0.1");
        assert_eq!(
            got[0].4,
            strings(&[
                "--project",
                "p.uvprojx",
                "--target",
                "T1",
                "--allow-download"
            ])
        );
        assert_eq!(got[1].1, "bp");
        assert_eq!(got[1].4, strings(&["set", "main", "--target", "T1"]));
        assert_eq!(got[2].1, "bp");
        assert_eq!(got[2].4, strings(&["clear", "--target", "T2", "3"]));
        assert_eq!(got[3].0, "project");
        assert_eq!(got[3].1, "launch");
        assert_eq!(got[3].4, strings(&["p.uvprojx"]));
        assert_eq!(got[4].4, strings(&["p.uvprojx", "-t", "T1"]));
        assert_eq!(got[5].0, "actions");
        for s in &got[5].4 {
            assert!(
                !s.starts_with("--confirm")
                    && !matches!(s.as_str(), "--host" | "--port" | "--json")
            );
        }
        assert_eq!(got[6].0, "session");
        assert_eq!(got[6].1, "bp");
        assert_eq!(got[6].4, strings(&["list"]));
    }

    #[test]
    fn cross_process_file_lock_blocks_other_handle_and_endpoint_aliases() {
        let tmp = TempDir::new();
        let lock_dir = tmp.0.join("shared-locks");
        fs::create_dir_all(&lock_dir).unwrap();
        let lock_path = lock_dir.join("keildbg-rs-global-exclusive.lock");

        // 用独立 File 句柄持有 fs2 文件锁，模拟另一个进程占锁（不走本进程静态 Mutex）。
        let external = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        fs2::FileExt::lock_exclusive(&external).unwrap();

        let called = RefCell::new(0usize);
        let s = |_: &str, _: u16, _: &str, _: &[String]| Ok(json!({"ok": true}));
        let a = |_: &str, _: u16, _: &str, _: &[String]| -> Result<Value, Value> {
            *called.borrow_mut() += 1;
            Ok(json!({"ok": true}))
        };
        let deps = DispatchDeps {
            session: &s,
            control: &a,
            project: &a,
            actions: &a,
        };
        let lock_cfg = LockConfig {
            dir: lock_dir.clone(),
            wait_ms: 80,
        };

        for host in ["127.0.0.1", "localhost", "::1"] {
            let out = run_cli_dispatch(
                &strings(&[
                    "--host",
                    host,
                    "--port",
                    "23457",
                    "write",
                    "0x20000000",
                    "1",
                    "--target",
                    "T",
                    "--confirm",
                    "write",
                    "--json",
                ]),
                &deps,
                &lock_cfg,
            );
            assert_eq!(out.exit_code, 2, "{host}: {}", out.stdout);
            let v = assert_single_json(&out.stdout);
            assert_eq!(v["kind"], "mutex_timeout", "{host}: {v}");
            assert_eq!(v["sent"], false);
        }
        assert_eq!(*called.borrow(), 0, "持锁期间模块绝不被调用");

        fs2::FileExt::unlock(&external).unwrap();
        drop(external);

        // 释放锁文件后同一端点可正常执行
        let ok = run_cli_dispatch(
            &strings(&[
                "--host",
                "localhost",
                "--port",
                "23457",
                "write",
                "0x20000000",
                "1",
                "--target",
                "T",
                "--confirm",
                "write",
                "--json",
            ]),
            &deps,
            &LockConfig {
                dir: lock_dir,
                wait_ms: 1000,
            },
        );
        assert_eq!(ok.exit_code, 0, "{}", ok.stdout);
        assert_eq!(*called.borrow(), 1);
    }

    #[test]
    fn concurrent_threads_serialize_inside_global_lock() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let tmp = TempDir::new();
        let lock_dir = tmp.0.join("locks");
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            let barrier = Arc::clone(&barrier);
            let lock_dir = lock_dir.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let s = |_: &str, _: u16, _: &str, _: &[String]| Ok(json!({"ok": true}));
                let c = move |_: &str, _: u16, _: &str, _: &[String]| -> Result<Value, Value> {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(120));
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(json!({"ok": true}))
                };
                let deps = DispatchDeps {
                    session: &s,
                    control: &c,
                    project: &c,
                    actions: &c,
                };
                let out = run_cli_dispatch(
                    &strings(&["run", "--target", "T", "--confirm", "run", "--json"]),
                    &deps,
                    &LockConfig {
                        dir: lock_dir,
                        wait_ms: 3000,
                    },
                );
                assert_eq!(out.exit_code, 0, "{}", out.stdout);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            max_active.load(Ordering::SeqCst),
            1,
            "两个线程不得同时进入模块执行"
        );
    }

    #[test]
    fn module_errors_preserve_status_sent_and_exit_code() {
        let tmp = TempDir::new();
        let lock_cfg = LockConfig {
            dir: tmp.0.join("locks"),
            wait_ms: 500,
        };
        let s = |_: &str, _: u16, _: &str, _: &[String]| Ok(json!({"ok": true}));
        let a = |_: &str, _: u16, _: &str, _: &[String]| -> Result<Value, Value> {
            Err(json!({
                "ok": false, "kind": "readback_mismatch", "stage": "write_readback",
                "error": "回读不一致", "exit_code": 1, "status": 0, "sent": true
            }))
        };
        let deps = DispatchDeps {
            session: &s,
            control: &a,
            project: &a,
            actions: &a,
        };
        let args = strings(&[
            "write",
            "0x20000000",
            "1",
            "--target",
            "T",
            "--confirm",
            "write",
            "--json",
        ]);
        let out = run_cli_dispatch(&args, &deps, &lock_cfg);
        assert_eq!(out.exit_code, 1);
        let v = assert_single_json(&out.stdout);
        assert_eq!(v["ok"], false);
        assert_eq!(v["kind"], "readback_mismatch");
        assert_eq!(v["status"], 0);
        assert_eq!(v["sent"], true);
        assert_eq!(v["exit_code"], 1);

        // 非 --json 时失败走 stderr，退出码保留
        let out_text = run_cli_dispatch(&args[..args.len() - 1], &deps, &lock_cfg);
        assert_eq!(out_text.exit_code, 1);
        assert!(out_text.stdout.is_empty());
        assert!(out_text.stderr.contains("回读不一致"));
    }

    #[test]
    fn help_text_and_json_cover_all_new_commands_without_role_jargon() {
        for needle in [
            "enter", "exit", "run", "stop", "reset", "step", "bp set", "bp clear", "launch",
            "build", "flash", "write", "eval", "cmd", "bp-set", "bp-clear",
        ] {
            assert!(HELP_TEXT.contains(needle), "help missing {needle}");
        }
        for banned in [
            "A 控制命令",
            "C 的",
            "B 模块",
            "A/C",
            "分派 control",
            "分派 project",
            "分派 actions",
            "由 B ",
            "A 提供",
            "M0-",
            "M1",
            "M2",
            "M3",
            "M4",
            "M5",
            "新命令",
            "新增命令",
            "未迁移",
        ] {
            assert!(!HELP_TEXT.contains(banned), "HELP_TEXT 含分工字样 {banned}");
        }
        assert!(HELP_TEXT.starts_with(&format!("keildbg-rs {}", env!("CARGO_PKG_VERSION"))));
        assert!(HELP_TEXT.contains("不支持 * 或任何通配符全清"));
        assert!(!HELP_TEXT.contains("表达式|编号|*"));

        let hj = help_json();
        let names: Vec<&str> = hj["commands"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        for expected in [
            "doctor", "status", "read", "mem", "regs", "console", "bp list", "enter", "exit",
            "run", "stop", "reset", "step", "bp set", "bp clear", "launch", "build", "flash",
            "write", "eval", "cmd",
        ] {
            assert!(names.contains(&expected), "help_json 缺少命令 {expected}");
        }
        let rejected: Vec<&str> = hj["rejected_commands"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for migrated in [
            "write", "eval", "cmd", "flash", "enter", "bp set", "bp clear",
        ] {
            assert!(!rejected.contains(&migrated));
        }
        let hj_text = hj.to_string();
        for banned in ["A 控制命令", "C 的", "B 模块", "A/C"] {
            assert!(!hj_text.contains(banned), "help_json 含分工字样 {banned}");
        }
        for stage in [
            "M0-",
            "M1",
            "M2",
            "M3",
            "M4",
            "M5",
            "新命令",
            "新增命令",
            "未迁移",
        ] {
            assert!(!hj_text.contains(stage), "help_json 含阶段字样 {stage}");
        }
    }
}
