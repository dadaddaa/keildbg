//! 调试控制：enter/exit/run/stop/reset/step/bp set/bp clear。
//! 所有副作用前置参数与状态检查、单次发出、限时回查，失败/断线不重发也不调用 exit。

use std::collections::HashSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::session;
use crate::values;
use crate::wire::Wire;

const UV_PRJ_GET_CUR_TARGET: u32 = 0x1017;
const UV_DBG_ENTER: u32 = 0x2000;
const UV_DBG_EXIT: u32 = 0x2001;
const UV_DBG_RUN: u32 = 0x2002;
const UV_DBG_STOP: u32 = 0x2003;
const UV_DBG_RESET: u32 = 0x2005;
const UV_DBG_STEP_HLL: u32 = 0x2006;
const UV_DBG_STEP_INTO: u32 = 0x2007;
const UV_DBG_STEP_INSTRUCTION: u32 = 0x2008;
const UV_DBG_STEP_OUT: u32 = 0x2009;

const ENTER_READY_TIMEOUT_MS: u64 = 6_000;
const ENTER_STABLE_RECHECKS: usize = 4;
const ENTER_STABLE_INTERVAL_MS: u64 = 300;
const EXIT_VERIFY_TIMEOUT_MS: u64 = 4_000;
const STOP_VERIFY_TIMEOUT_MS: u64 = 3_000;
const RESET_VERIFY_TIMEOUT_MS: u64 = 2_000;
const RUN_VERIFY_TIMEOUT_MS: u64 = 2_500;
const RUN_GRACE_MS: u64 = 400;
const STEP_VERIFY_TIMEOUT_MS: u64 = 3_000;
const STEP_GRACE_MS: u64 = 400;
const BP_CMD_QUIET_MS: u64 = 120;
const BP_CMD_MAX_POLLS: usize = 12;
const INNER_HALT_TIMEOUT: &str = "inner_halt_timeout";

pub fn execute(
    host: &str,
    port: u16,
    cmd: &str,
    args: &[String],
) -> Result<serde_json::Value, serde_json::Value> {
    let result = execute_with(host, port, cmd, args, &mut LiveProjectGate, |h, p| {
        Wire::connect(h, p)
            .map(|wire| {
                Box::new(LiveIo {
                    wire,
                    started: Instant::now(),
                }) as Box<dyn Transport>
            })
            .map_err(|e| {
                with_fields(
                    normalize_err(e, "connect_failed", "connect", 2),
                    json!({"exit_code": 2, "sent": false, "outcome": "not_sent"}),
                )
            })
    });
    result.map_err(ensure_error)
}

pub fn checked_connect(
    host: &str,
    port: u16,
    target: &str,
) -> Result<crate::wire::Wire, serde_json::Value> {
    validate_target(target).map_err(ensure_error)?;
    let mut wire = Wire::connect(host, port).map_err(|e| {
        with_fields(
            normalize_err(e, "connect_failed", "connect", 2),
            json!({"exit_code": 2, "sent": false}),
        )
    })?;
    let reply = wire.request_active(UV_PRJ_GET_CUR_TARGET, &[]);
    check_target_reply(reply, target).map_err(ensure_error)?;
    Ok(wire)
}

pub fn state(io: &mut crate::wire::Wire) -> Result<&'static str, serde_json::Value> {
    let (status, body) = io.request(values::UV_DBG_STATUS, &[]).map_err(|e| {
        with_fields(
            normalize_err(e, "transport", "state", 1),
            json!({"sent": false}),
        )
    })?;
    let info = session::decode_status(status, &body, "state")
        .map_err(|e| with_fields(e, json!({"sent": false})))?;
    Ok(info.state_name())
}

trait Transport {
    fn bl_completed_empty(&self) -> bool {
        false
    }
    fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value>;
    fn request_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value>;
    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value>;
    fn now_ms(&self) -> u64;
    fn sleep_ms(&mut self, ms: u64);
}

struct LiveIo {
    wire: Wire,
    started: Instant,
}

impl Transport for LiveIo {
    fn bl_completed_empty(&self) -> bool {
        self.wire.bl_completed_empty()
    }

    fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.wire.request(cmd, data)
    }

    fn request_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.wire.request_active(cmd, data)
    }

    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
        self.wire.collect(wait_ms)
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn sleep_ms(&mut self, ms: u64) {
        thread::sleep(Duration::from_millis(ms));
    }
}

trait ProjectGate {
    fn check_enter(
        &mut self,
        project: &str,
        target: &str,
        allow_download: bool,
    ) -> Result<Value, Value>;
    fn verify_open(&mut self, project: &str, port: u16) -> Result<(), Value>;
}

struct LiveProjectGate;

impl ProjectGate for LiveProjectGate {
    fn check_enter(
        &mut self,
        project: &str,
        target: &str,
        allow_download: bool,
    ) -> Result<Value, Value> {
        crate::project::check_enter(project, target, allow_download)
    }

    fn verify_open(&mut self, project: &str, port: u16) -> Result<(), Value> {
        crate::project::verify_open(project, port)
    }
}

fn execute_with<G, C>(
    host: &str,
    port: u16,
    cmd: &str,
    args: &[String],
    gate: &mut G,
    connect: C,
) -> Result<Value, Value>
where
    G: ProjectGate,
    C: FnOnce(&str, u16) -> Result<Box<dyn Transport>, Value>,
{
    let parsed = parse_command(cmd, args).map_err(ensure_error)?;
    let mut project_check = None;
    if let CommandSpec::Enter {
        project,
        allow_download,
    } = &parsed.spec
    {
        ensure_local_host(host, port).map_err(ensure_error)?;
        let checked = gate
            .check_enter(project, &parsed.target, *allow_download)
            .map_err(|e| gate_error(e, "check_enter"))?;
        gate.verify_open(project, port)
            .map_err(|e| gate_error(e, "verify_open"))?;
        project_check = Some(checked);
    }

    let mut io = connect(host, port).map_err(|e| {
        with_fields(
            normalize_err(e, "connect_failed", "connect", 2),
            json!({
                "stage": "connect",
                "exit_code": 2,
                "sent": false,
                "outcome": "not_sent"
            }),
        )
    })?;
    execute_connected(io.as_mut(), &parsed.target, &parsed.spec, project_check)
        .map_err(ensure_error)
}

fn execute_connected<T: Transport + ?Sized>(
    io: &mut T,
    target: &str,
    spec: &CommandSpec,
    project_check: Option<Value>,
) -> Result<Value, Value> {
    verify_target_io(io, target)?;
    match spec {
        CommandSpec::Enter { allow_download, .. } => {
            cmd_enter(io, target, *allow_download, project_check)
        }
        CommandSpec::Exit => cmd_exit(io, target),
        CommandSpec::Run => cmd_run(io, target),
        CommandSpec::Stop => cmd_stop(io),
        CommandSpec::Reset { run } => cmd_reset(io, target, *run),
        CommandSpec::Step { mode } => cmd_step(io, *mode),
        CommandSpec::Bp { op } => match op {
            BpOp::Set(expr) => cmd_bp_set(io, expr),
            BpOp::Clear(expr) => cmd_bp_clear(io, expr),
        },
    }
}

// ---------------------------------------------------------------------------
// 参数解析（连接前完成）
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepMode {
    Into,
    Over,
    Out,
    Instruction,
}

impl StepMode {
    fn cmd(self) -> u32 {
        match self {
            Self::Into => UV_DBG_STEP_INTO,
            Self::Over => UV_DBG_STEP_HLL,
            Self::Out => UV_DBG_STEP_OUT,
            Self::Instruction => UV_DBG_STEP_INSTRUCTION,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Into => "into",
            Self::Over => "over",
            Self::Out => "out",
            Self::Instruction => "instruction",
        }
    }
}

#[derive(Debug)]
enum BpOp {
    Set(String),
    Clear(String),
}

#[derive(Debug)]
enum CommandSpec {
    Enter {
        project: String,
        allow_download: bool,
    },
    Exit,
    Run,
    Stop,
    Reset {
        run: bool,
    },
    Step {
        mode: StepMode,
    },
    Bp {
        op: BpOp,
    },
}

struct ParsedCommand {
    target: String,
    spec: CommandSpec,
}

struct RawArgs {
    options: Vec<(String, String)>,
    flags: Vec<String>,
    positionals: Vec<String>,
}

fn parse_raw_args(cmd: &str, args: &[String]) -> Result<RawArgs, Value> {
    let mut out = RawArgs {
        options: Vec::new(),
        flags: Vec::new(),
        positionals: Vec::new(),
    };
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if let Some(rest) = arg.strip_prefix("--") {
            if rest.is_empty() {
                return Err(param_error("不支持裸 -- 分隔符"));
            }
            if let Some((key, value)) = rest.split_once('=') {
                if matches!(key, "run" | "allow-download") {
                    return Err(param_error(format!("选项 --{key} 是布尔标志，不能带值")));
                }
                if value.is_empty() || value.starts_with('-') {
                    return Err(param_error(format!("选项 --{key} 的参数值无效")));
                }
                push_unique_option(&mut out.options, key, value)?;
                i += 1;
            } else if matches!(rest, "run" | "allow-download") {
                if out.flags.iter().any(|f| f == rest) {
                    return Err(param_error(format!("选项 --{rest} 重复")));
                }
                out.flags.push(rest.to_string());
                i += 1;
            } else {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| param_error(format!("命令 {cmd} 选项 --{rest} 缺少参数值")))?;
                if value.is_empty() || value.starts_with('-') {
                    return Err(param_error(format!("选项 --{rest} 缺少有效参数值")));
                }
                push_unique_option(&mut out.options, rest, value)?;
                i += 2;
            }
        } else if arg.starts_with('-') {
            return Err(param_error(format!("不支持的选项 {arg:?}")));
        } else {
            out.positionals.push(arg.clone());
            i += 1;
        }
    }
    Ok(out)
}

fn push_unique_option(
    options: &mut Vec<(String, String)>,
    key: &str,
    value: &str,
) -> Result<(), Value> {
    if options.iter().any(|(k, _)| k == key) {
        return Err(param_error(format!("选项 --{key} 重复")));
    }
    options.push((key.to_string(), value.to_string()));
    Ok(())
}

fn option_value<'a>(options: &'a [(String, String)], key: &str) -> Option<&'a str> {
    options
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn reject_unknown_options(
    cmd: &str,
    raw: &RawArgs,
    value_keys: &[&str],
    flag_keys: &[&str],
) -> Result<(), Value> {
    for (k, _) in &raw.options {
        if !value_keys.contains(&k.as_str()) {
            return Err(param_error(format!("命令 {cmd} 不支持选项 --{k}")));
        }
    }
    for f in &raw.flags {
        if !flag_keys.contains(&f.as_str()) {
            return Err(param_error(format!("命令 {cmd} 不支持选项 --{f}")));
        }
    }
    Ok(())
}

fn require_no_positionals(cmd: &str, raw: &RawArgs) -> Result<(), Value> {
    if raw.positionals.is_empty() {
        Ok(())
    } else {
        Err(param_error(format!(
            "命令 {cmd} 不接受位置参数: {}",
            raw.positionals.join(" ")
        )))
    }
}

fn parse_command(cmd: &str, args: &[String]) -> Result<ParsedCommand, Value> {
    let raw = parse_raw_args(cmd, args)?;
    let target = option_value(&raw.options, "target")
        .ok_or_else(|| param_error(format!("命令 {cmd} 必须提供 --target <名称>")))?;
    validate_target(target)?;
    let target = target.to_string();

    let spec = match cmd {
        "enter" => {
            reject_unknown_options(cmd, &raw, &["target", "project"], &["allow-download"])?;
            require_no_positionals(cmd, &raw)?;
            let project = option_value(&raw.options, "project").ok_or_else(|| {
                param_error("enter 必须提供 --project <工程路径>，不能把 --target 当工程路径")
            })?;
            if project.trim().is_empty() || project.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
            {
                return Err(param_error("enter --project 工程路径不能为空或含换行/NUL"));
            }
            CommandSpec::Enter {
                project: project.to_string(),
                allow_download: raw.flags.iter().any(|f| f == "allow-download"),
            }
        }
        "exit" | "run" | "stop" => {
            reject_unknown_options(cmd, &raw, &["target"], &[])?;
            require_no_positionals(cmd, &raw)?;
            match cmd {
                "exit" => CommandSpec::Exit,
                "run" => CommandSpec::Run,
                _ => CommandSpec::Stop,
            }
        }
        "reset" => {
            reject_unknown_options(cmd, &raw, &["target"], &["run"])?;
            require_no_positionals(cmd, &raw)?;
            CommandSpec::Reset {
                run: raw.flags.iter().any(|f| f == "run"),
            }
        }
        "step" => {
            reject_unknown_options(cmd, &raw, &["target", "mode"], &[])?;
            if raw.positionals.len() > 1 {
                return Err(param_error("step 最多接受一个模式位置参数"));
            }
            if !raw.positionals.is_empty() && option_value(&raw.options, "mode").is_some() {
                return Err(param_error("step 的位置模式与 --mode 不能同时使用"));
            }
            let raw_mode = raw
                .positionals
                .first()
                .map(String::as_str)
                .or_else(|| option_value(&raw.options, "mode"))
                .unwrap_or("into")
                .to_ascii_lowercase();
            let mode = match raw_mode.as_str() {
                "into" => StepMode::Into,
                "over" => StepMode::Over,
                "out" => StepMode::Out,
                "instruction" => StepMode::Instruction,
                _ => {
                    return Err(param_error(format!(
                        "不支持的 step 模式 {raw_mode:?}；可选 into/over/out/instruction"
                    )))
                }
            };
            CommandSpec::Step { mode }
        }
        "bp" => {
            reject_unknown_options(cmd, &raw, &["target"], &[])?;
            let Some(op_name) = raw.positionals.first().map(String::as_str) else {
                return Err(param_error("bp 需要 set 或 clear 子命令"));
            };
            if op_name != "set" && op_name != "clear" {
                return Err(param_error(
                    "control::execute 的 bp 仅处理 set/clear（bp list 走只读入口）",
                ));
            }
            if raw.positionals.len() != 2 {
                return Err(param_error(format!("bp {op_name} 需要一个断点参数")));
            }
            let expr = &raw.positionals[1];
            validate_bp_expr(expr, op_name == "set")?;
            let op = if op_name == "set" {
                BpOp::Set(expr.clone())
            } else {
                BpOp::Clear(expr.clone())
            };
            CommandSpec::Bp { op }
        }
        other => {
            return Err(param_error(format!(
            "control 不处理命令 {other:?}（支持 enter/exit/run/stop/reset/step/bp set/bp clear）"
        )))
        }
    };
    Ok(ParsedCommand { target, spec })
}

fn validate_target(target: &str) -> Result<(), Value> {
    if target.is_empty()
        || target.trim() != target
        || target.len() > 240
        || target.chars().any(|c| c.is_control())
    {
        return Err(param_error(
            "--target 必须是非空、无首尾空白、无控制字符的目标名称",
        ));
    }
    Ok(())
}

fn is_c_identifier(s: &str) -> bool {
    let mut b = s.bytes();
    let Some(first) = b.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn parse_hex_u32(s: &str) -> Option<u32> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if hex.is_empty() || hex.len() > 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

fn is_bp_number(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u32>().is_ok()
}

fn is_location_expr(s: &str) -> bool {
    let Some((prefix, line)) = s.rsplit_once(':') else {
        return false;
    };
    if prefix.is_empty()
        || line.is_empty()
        || !line.bytes().all(|b| b.is_ascii_digit())
        || !matches!(line.parse::<u32>(), Ok(n) if (1..=10_000_000).contains(&n))
    {
        return false;
    }
    let bytes = prefix.as_bytes();
    for (idx, ch) in prefix.char_indices() {
        if ch == ':' {
            let drive_ok = idx == 1
                && bytes[0].is_ascii_alphabetic()
                && bytes
                    .get(idx + 1)
                    .map(|b| *b == b'\\' || *b == b'/')
                    .unwrap_or(false);
            if !drive_ok {
                return false;
            }
            continue;
        }
        let ok = ch.is_ascii_alphanumeric()
            || matches!(ch, '_' | '.' | '\\' | '/' | '-')
            || (!ch.is_ascii() && ch.is_alphanumeric());
        if !ok {
            return false;
        }
    }
    !prefix.starts_with('-')
}

fn validate_bp_expr(expr: &str, for_set: bool) -> Result<(), Value> {
    if expr == "*" {
        return Err(param_error("禁止全清或通配断点参数 *（绝不发送 BK *）"));
    }
    if expr.is_empty()
        || expr.trim() != expr
        || expr.len() > 240
        || expr.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(param_error(
            "断点参数不能为空、含空白/控制字符或超过240字节",
        ));
    }
    let allowed = is_c_identifier(expr)
        || parse_hex_u32(expr).is_some()
        || is_location_expr(expr)
        || (!for_set && is_bp_number(expr));
    if allowed {
        Ok(())
    } else {
        Err(param_error(
            "断点参数不在白名单：支持 C 标识符、0x十六进制地址、文件:行；bp clear 另支持精确数字编号，拒绝通配/引号/分号/命令拼接",
        ))
    }
}

fn ensure_local_host(host: &str, port: u16) -> Result<(), Value> {
    let non_local = || {
        with_fields(
            base_error(
                "enter_non_local",
                "validate",
                "enter 仅允许本机回环端点（127.0.0.0/8、::1 或仅解析到回环地址的本机名）",
                2,
            ),
            json!({"sent": false, "outcome": "not_sent"}),
        )
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if ip.is_loopback() {
            Ok(())
        } else {
            Err(non_local())
        };
    }
    let addrs = (host, port).to_socket_addrs().map_err(|e| {
        with_fields(
            base_error(
                "connect_failed",
                "validate",
                format!("无法解析本机端点 {host}:{port}: {e}"),
                2,
            ),
            json!({"sent": false, "outcome": "not_sent"}),
        )
    })?;
    let mut any = false;
    for addr in addrs {
        any = true;
        if !addr.ip().is_loopback() {
            return Err(non_local());
        }
    }
    if any {
        Ok(())
    } else {
        Err(non_local())
    }
}

// ---------------------------------------------------------------------------
// 统一错误、目标核对与状态/PC 查询
// ---------------------------------------------------------------------------

fn base_error(kind: &str, stage: &str, error: impl Into<String>, exit_code: i32) -> Value {
    json!({
        "ok": false,
        "kind": kind,
        "stage": stage,
        "error": error.into(),
        "exit_code": if exit_code == 2 { 2 } else { 1 },
    })
}

fn param_error(msg: impl Into<String>) -> Value {
    with_fields(
        base_error("param", "param", msg, 2),
        json!({"sent": false, "outcome": "not_sent"}),
    )
}

fn normalize_err(e: Value, default_kind: &str, default_stage: &str, default_exit: i32) -> Value {
    let mut map = match e {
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
    let fallback_text = Value::Object(map.clone()).to_string();
    map.insert("ok".into(), Value::Bool(false));
    if !map.get("kind").map(Value::is_string).unwrap_or(false) {
        map.insert("kind".into(), json!(default_kind));
    }
    if !map.get("stage").map(Value::is_string).unwrap_or(false) {
        map.insert("stage".into(), json!(default_stage));
    }
    if !map
        .get("error")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        map.insert("error".into(), json!(fallback_text));
    }
    if !matches!(map.get("exit_code").and_then(Value::as_i64), Some(1 | 2)) {
        map.insert(
            "exit_code".into(),
            json!(if default_exit == 2 { 2 } else { 1 }),
        );
    }
    Value::Object(map)
}

fn with_fields(mut base: Value, extra: Value) -> Value {
    if let (Value::Object(b), Value::Object(e)) = (&mut base, extra) {
        for (k, v) in e {
            b.insert(k, v);
        }
    }
    base
}

fn ensure_error(e: Value) -> Value {
    let mut n = normalize_err(e, "execution", "execute", 1);
    if let Value::Object(m) = &mut n {
        m.entry("sent").or_insert(Value::Bool(false));
    }
    n
}

fn gate_error(e: Value, stage: &str) -> Value {
    with_fields(
        normalize_err(e, "project_precheck", stage, 1),
        json!({
            "stage": stage,
            "sent": false,
            "outcome": "not_sent",
        }),
    )
}

#[derive(Clone)]
struct Progress {
    sent: bool,
    state_before: &'static str,
    last_state: &'static str,
    last_status: u32,
    command_status: Option<u32>,
}

impl Progress {
    fn new(obs: &Obs) -> Self {
        Self {
            sent: false,
            state_before: obs.state,
            last_state: obs.state,
            last_status: obs.r_status,
            command_status: None,
        }
    }

    fn observe(&mut self, obs: &Obs) {
        self.last_state = obs.state;
        self.last_status = obs.r_status;
    }

    fn err(&self, e: Value, stage: &str, outcome: &str) -> Value {
        let mut n = normalize_err(e, "execution", stage, 1);
        if let Value::Object(m) = &mut n {
            if let Some(Value::String(old)) = m.insert("stage".into(), json!(stage)) {
                if old != stage {
                    m.entry("transport_stage").or_insert(Value::String(old));
                }
            }
            m.entry("state_before").or_insert(json!(self.state_before));
            m.entry("last_state").or_insert(json!(self.last_state));
            m.entry("last_status").or_insert(json!(self.last_status));
            if let Some(cs) = self.command_status {
                m.entry("command_status").or_insert(json!(cs));
            }
        }
        with_fields(n, json!({"sent": self.sent, "outcome": outcome}))
    }
}

fn poll_error(
    kind: &str,
    stage: &str,
    message: impl Into<String>,
    status: Option<u32>,
    last_state: Option<&'static str>,
) -> Value {
    let mut e = base_error(kind, stage, message, 1);
    if let Some(st) = status {
        e = with_fields(
            e,
            json!({"status": st, "status_text": values::uv_status_text(st)}),
        );
    }
    if let Some(s) = last_state {
        e = with_fields(e, json!({"last_state": s}));
    }
    e
}

fn tag_poll_transport(e: Value, last_state: Option<&'static str>, last_status: u32) -> Value {
    let mut extra = json!({"last_status": last_status});
    if let Some(s) = last_state {
        extra = with_fields(extra, json!({"last_state": s}));
    }
    with_fields(e, extra)
}

fn send_once<T: Transport + ?Sized>(
    io: &mut T,
    cmd: u32,
    data: &[u8],
) -> Result<(u32, Vec<u8>), (Value, bool)> {
    io.request_active(cmd, data).map_err(|e| {
        // Wire 总会给出 sent；外部 mock 未给出时按已尝试发出保守处理，绝不据此重发。
        let sent = e.get("sent").and_then(Value::as_bool).unwrap_or(true);
        (e, sent)
    })
}

fn decode_prj_target(data: &[u8]) -> Result<String, String> {
    let mut raw = data;
    if data.len() >= 4 {
        let ln = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if ln > 0
            && ln <= data.len() - 4
            && (ln == data.len() - 4 || data[4 + ln..].iter().all(|&b| b == 0))
        {
            raw = &data[4..4 + ln];
        }
    }
    while raw.last() == Some(&0) {
        raw = &raw[..raw.len() - 1];
    }
    if raw.is_empty() || raw.contains(&0) {
        return Err("0x1017 响应为空或含字符串内部 NUL，无法确认当前 Target".to_string());
    }
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => decode_gbk(raw)
            .ok_or_else(|| "0x1017 响应既不是合法 UTF-8 也不是可解码的 GBK 文本".to_string())?,
    };
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("0x1017 解码后 Target 为空或含控制字符".to_string());
    }
    Ok(trimmed.to_string())
}

fn decode_gbk(bytes: &[u8]) -> Option<String> {
    encoding_rs::GBK
        .decode_without_bom_handling_and_without_replacement(bytes)
        .map(|s| s.into_owned())
}

fn check_target_reply(reply: Result<(u32, Vec<u8>), Value>, expected: &str) -> Result<(), Value> {
    let (status, body) = reply.map_err(|e| {
        let query_sent = e.get("sent").and_then(Value::as_bool).unwrap_or(false);
        with_fields(
            normalize_err(e, "transport", "target", 2),
            json!({
                "stage": "target",
                "exit_code": 2,
                "sent": false,
                "target_query_sent": query_sent,
                "outcome": "not_sent",
                "expected_target": expected,
            }),
        )
    })?;
    if status != values::UV_STATUS_SUCCESS {
        return Err(with_fields(
            base_error(
                "uvsock_status",
                "target",
                format!(
                    "0x1017 查询当前 Target 失败：status={status} ({})",
                    values::uv_status_text(status)
                ),
                1,
            ),
            json!({
                "status": status,
                "status_text": values::uv_status_text(status),
                "data_hex": values::hex_lower(&body),
                "expected_target": expected,
                "sent": false,
                "outcome": "not_sent",
            }),
        ));
    }
    let current = decode_prj_target(&body).map_err(|msg| {
        with_fields(
            base_error("target_unconfirmed", "target", msg, 1),
            json!({
                "status": status,
                "data_hex": values::hex_lower(&body),
                "expected_target": expected,
                "sent": false,
                "outcome": "not_sent",
            }),
        )
    })?;
    if current != expected {
        return Err(with_fields(
            base_error(
                "target_mismatch",
                "target",
                format!("当前 Target {current:?} 与要求 {expected:?} 不一致，拒绝控制"),
                1,
            ),
            json!({
                "status": status,
                "current_target": current,
                "expected_target": expected,
                "sent": false,
                "outcome": "not_sent",
            }),
        ));
    }
    Ok(())
}

fn verify_target_io<T: Transport + ?Sized>(io: &mut T, target: &str) -> Result<(), Value> {
    let reply = io.request_active(UV_PRJ_GET_CUR_TARGET, &[]);
    check_target_reply(reply, target)
}

#[derive(Debug)]
struct Obs {
    state: &'static str,
    r_status: u32,
}

fn query_obs<T: Transport + ?Sized>(io: &mut T, stage: &str) -> Result<Obs, Value> {
    let (status, body) = io
        .request(values::UV_DBG_STATUS, &[])
        .map_err(|e| normalize_err(e, "transport", stage, 1))?;
    let info = session::decode_status(status, &body, stage)?;
    Ok(Obs {
        state: info.state_name(),
        r_status: info.r_status(),
    })
}

fn initial_obs<T: Transport + ?Sized>(io: &mut T) -> Result<Obs, Value> {
    query_obs(io, "status_before")
        .map_err(|e| with_fields(e, json!({"sent": false, "outcome": "not_sent"})))
}

fn precondition_err(obs: &Obs, expected: &str, message: &str) -> Value {
    let kind = if obs.state == "idle" {
        "not_debugging"
    } else {
        "precondition"
    };
    with_fields(
        base_error(kind, "status_before", message, 1),
        json!({
            "status": obs.r_status,
            "status_text": values::uv_status_text(obs.r_status),
            "state_before": obs.state,
            "last_state": obs.state,
            "expected_state": expected,
            "sent": false,
            "outcome": "not_sent",
        }),
    )
}

fn read_pc<T: Transport + ?Sized>(io: &mut T) -> Option<u32> {
    for expr in ["__currentPC()", "PC", "R15"] {
        match io.request(values::UV_DBG_CALC_EXPRESSION, &values::pack_vset(expr)) {
            Ok((0, body)) => {
                if let Ok(v) = values::parse_vset(&body) {
                    if let Some(n) = values::value_as_u64(&v.value) {
                        if let Ok(pc) = u32::try_from(n) {
                            return Some(pc);
                        }
                    }
                }
            }
            Ok((8 | 9 | 13, _)) => continue,
            _ => return None,
        }
    }
    None
}

fn pause_poll<T: Transport + ?Sized>(io: &mut T, deadline: u64, interval_ms: u64) {
    let now = io.now_ms();
    if now >= deadline {
        return;
    }
    let ms = (deadline - now).min(interval_ms).max(1);
    io.sleep_ms(ms);
}

struct HaltInfo {
    pc: Option<u32>,
    r_status: u32,
    waited_ms: u64,
    samples: usize,
    saw_running: bool,
}

fn confirm_halted<T: Transport + ?Sized>(
    io: &mut T,
    timeout_ms: u64,
    interval_ms: u64,
    stage: &str,
    timeout_kind: &str,
) -> Result<HaltInfo, Value> {
    let start = io.now_ms();
    let deadline = start.saturating_add(timeout_ms);
    let mut last_state: Option<&'static str> = None;
    let mut last_r = 0u32;
    let mut prev_pc: Option<Option<u32>> = None;
    let mut same = 0usize;
    let mut paused_streak = 0usize;
    let mut samples = 0usize;
    let mut saw_running = false;

    loop {
        samples += 1;
        let obs = query_obs(io, stage).map_err(|e| tag_poll_transport(e, last_state, last_r))?;
        last_state = Some(obs.state);
        last_r = obs.r_status;
        if obs.state == "idle" {
            return Err(poll_error(
                "not_debugging",
                stage,
                "确认暂停过程中目标已退出调试，停止状态未知",
                Some(obs.r_status),
                Some("idle"),
            ));
        }
        if obs.state == "paused" {
            paused_streak += 1;
            let pc = read_pc(io);
            if prev_pc == Some(pc) && (pc.is_some() || paused_streak >= 3) {
                same += 1;
            } else {
                same = 1;
            }
            prev_pc = Some(pc);
            if paused_streak >= 3 && (pc.is_none() || same >= 2) {
                let fin =
                    query_obs(io, stage).map_err(|e| tag_poll_transport(e, last_state, last_r))?;
                last_r = fin.r_status;
                last_state = Some(fin.state);
                if fin.state == "paused" {
                    return Ok(HaltInfo {
                        pc,
                        r_status: fin.r_status,
                        waited_ms: io.now_ms().saturating_sub(start),
                        samples,
                        saw_running,
                    });
                }
                if fin.state == "idle" {
                    return Err(poll_error(
                        "not_debugging",
                        stage,
                        "停止复核后目标退出调试",
                        Some(fin.r_status),
                        Some("idle"),
                    ));
                }
                saw_running = true;
                paused_streak = 0;
                same = 0;
                prev_pc = None;
            }
        } else {
            saw_running = true;
            paused_streak = 0;
            same = 0;
            prev_pc = None;
        }
        if io.now_ms() >= deadline {
            return Err(with_fields(
                poll_error(
                    timeout_kind,
                    stage,
                    "限时内未确认目标稳定暂停",
                    Some(last_r),
                    last_state,
                ),
                json!({"samples": samples, "saw_running": saw_running}),
            ));
        }
        pause_poll(io, deadline, interval_ms);
    }
}

// ---------------------------------------------------------------------------
// 异步运行/单步回查与运行控制命令
// ---------------------------------------------------------------------------

struct RunEvidence {
    state: &'static str,
    r_status: u32,
    pc: Option<u32>,
    pc_before: Option<u32>,
    saw_running: bool,
    evidence: &'static str,
    waited_ms: u64,
    polls: usize,
}

fn is_inner_timeout(e: &Value) -> bool {
    e.get("kind").and_then(Value::as_str) == Some(INNER_HALT_TIMEOUT)
}

fn verify_run_started<T: Transport + ?Sized>(
    io: &mut T,
    pc_before: Option<u32>,
    timeout_kind: &str,
    stage: &str,
) -> Result<RunEvidence, Value> {
    let start = io.now_ms();
    let deadline = start.saturating_add(RUN_VERIFY_TIMEOUT_MS);
    let grace_until = start.saturating_add(RUN_GRACE_MS);
    let mut saw_running = false;
    let mut last_r = 0u32;
    let mut last_state = "unknown";
    let mut polls = 0usize;
    let mut verified_halt_pc: Option<u32> = None;

    loop {
        polls += 1;
        let obs =
            query_obs(io, stage).map_err(|e| tag_poll_transport(e, Some(last_state), last_r))?;
        last_r = obs.r_status;
        last_state = obs.state;
        match obs.state {
            "idle" => {
                return Err(poll_error(
                    "not_debugging",
                    stage,
                    "运行启动后目标退出调试，结果未确认且未调用 exit",
                    Some(obs.r_status),
                    Some("idle"),
                ));
            }
            "running" => {
                saw_running = true;
                pause_poll(io, deadline, 80);
                let second = query_obs(io, stage)
                    .map_err(|e| tag_poll_transport(e, Some(last_state), last_r))?;
                last_r = second.r_status;
                last_state = second.state;
                if second.state == "running" {
                    return Ok(RunEvidence {
                        state: "running",
                        r_status: second.r_status,
                        pc: None,
                        pc_before,
                        saw_running: true,
                        evidence: "observed_running_repeatedly",
                        waited_ms: io.now_ms().saturating_sub(start),
                        polls,
                    });
                }
                if second.state == "idle" {
                    return Err(poll_error(
                        "not_debugging",
                        stage,
                        "观察到运行后调试会话消失",
                        Some(second.r_status),
                        Some("idle"),
                    ));
                }
                let rem = deadline.saturating_sub(io.now_ms()).min(1_200);
                match confirm_halted(io, rem, 50, stage, INNER_HALT_TIMEOUT) {
                    Ok(halt) => {
                        return Ok(RunEvidence {
                            state: "paused",
                            r_status: halt.r_status,
                            pc: halt.pc,
                            pc_before,
                            saw_running: true,
                            evidence: "observed_running_then_halted",
                            waited_ms: io.now_ms().saturating_sub(start),
                            polls,
                        });
                    }
                    Err(e) if is_inner_timeout(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            _ => {
                if io.now_ms() >= grace_until {
                    let rem = deadline.saturating_sub(io.now_ms()).min(800);
                    if rem >= 50 {
                        match confirm_halted(io, rem, 50, stage, INNER_HALT_TIMEOUT) {
                            Ok(halt) => {
                                let changed = match (pc_before, halt.pc) {
                                    (Some(a), Some(b)) => a != b,
                                    _ => false,
                                };
                                verified_halt_pc = halt.pc;
                                if changed {
                                    return Ok(RunEvidence {
                                        state: "paused",
                                        r_status: halt.r_status,
                                        pc: halt.pc,
                                        pc_before,
                                        saw_running,
                                        evidence: "pc_changed_after_start",
                                        waited_ms: io.now_ms().saturating_sub(start),
                                        polls,
                                    });
                                }
                            }
                            Err(e) if is_inner_timeout(&e) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
        }
        if io.now_ms() >= deadline {
            let mut e = poll_error(
                timeout_kind,
                stage,
                "命令已发出但未在限期内确认进入运行态或新的断点停止，未重发",
                Some(last_r),
                Some(last_state),
            );
            e = with_fields(
                e,
                json!({
                    "saw_running": saw_running,
                    "pc": verified_halt_pc,
                    "pc_before": pc_before,
                    "pc_verified_at_halt": verified_halt_pc.is_some(),
                    "polls": polls,
                }),
            );
            return Err(e);
        }
        pause_poll(io, deadline, 80);
    }
}

fn run_ok_fields(ev: &RunEvidence) -> Value {
    let pc_hex = ev.pc.map(|p| format!("0x{p:08X}"));
    json!({
        "state": ev.state,
        "state_after": ev.state,
        "last_status": ev.r_status,
        "saw_running": ev.saw_running,
        "stop_observed": ev.state == "paused",
        "pc": ev.pc,
        "pc_hex": pc_hex,
        "pc_before": ev.pc_before,
        "pc_changed": match (ev.pc_before, ev.pc) {
            (Some(a), Some(b)) => json!(a != b),
            _ => Value::Null,
        },
        "evidence": ev.evidence,
        "waited_ms": ev.waited_ms,
        "polls": ev.polls,
    })
}

fn cmd_enter<T: Transport + ?Sized>(
    io: &mut T,
    target: &str,
    allow_download: bool,
    project_check: Option<Value>,
) -> Result<Value, Value> {
    let before = initial_obs(io)?;
    if before.state != "idle" {
        return Err(precondition_err(
            &before,
            "idle",
            "enter 前置状态必须未调试（idle）；已在调试中不重复进入",
        ));
    }
    let mut prog = Progress::new(&before);
    let (status, _body) = send_once(io, UV_DBG_ENTER, &[]).map_err(|(e, sent)| {
        prog.sent = sent;
        with_fields(
            prog.err(e, "enter", if sent { "unknown" } else { "not_sent" }),
            json!({"ready": false}),
        )
    })?;
    prog.sent = true;
    prog.command_status = Some(status);
    if status != values::UV_STATUS_SUCCESS {
        return Err(with_fields(
            prog.err(
                with_fields(
                    base_error(
                        "uvsock_status",
                        "enter",
                        format!(
                            "0x2000 返回 status={status} ({})，未重发 enter",
                            values::uv_status_text(status)
                        ),
                        1,
                    ),
                    json!({"status": status, "status_text": values::uv_status_text(status)}),
                ),
                "enter",
                "failed",
            ),
            json!({"ready": false}),
        ));
    }

    let start = io.now_ms();
    let deadline = start.saturating_add(ENTER_READY_TIMEOUT_MS);
    let mut saw_running = false;
    loop {
        let obs = query_obs(io, "enter_verify").map_err(|e| {
            with_fields(
                prog.err(
                    tag_poll_transport(e, Some(prog.last_state), prog.last_status),
                    "enter_verify",
                    "unknown",
                ),
                json!({"ready": false, "ready_stable": "unknown"}),
            )
        })?;
        prog.observe(&obs);
        if obs.state != "idle" {
            if obs.state == "running" {
                saw_running = true;
            }
            break;
        }
        if io.now_ms() >= deadline {
            return Err(with_fields(
                prog.err(
                    poll_error(
                        "enter_timeout",
                        "enter_verify",
                        format!(
                            "0x2000 已发出，但 {ENTER_READY_TIMEOUT_MS}ms 内未进入调试态；未重发 enter，也未调用 exit"
                        ),
                        Some(obs.r_status),
                        Some("idle"),
                    ),
                    "enter_verify",
                    "unknown",
                ),
                json!({"ready": false, "ready_stable": "unknown", "status": obs.r_status}),
            ));
        }
        pause_poll(io, deadline, 100);
    }

    // 连续回查就绪稳定性；一旦从调试态掉回 idle 立即失败，绝不重发可能触发下载的 enter。
    for _ in 0..ENTER_STABLE_RECHECKS {
        io.sleep_ms(ENTER_STABLE_INTERVAL_MS);
        let obs = query_obs(io, "enter_verify").map_err(|e| {
            with_fields(
                prog.err(e, "enter_verify", "unknown"),
                json!({"ready": false, "ready_stable": "unknown", "state_before": "idle"}),
            )
        })?;
        prog.observe(&obs);
        if obs.state == "idle" {
            return Err(with_fields(
                prog.err(
                    base_error(
                        "enter_lost",
                        "enter_verify",
                        "进入调试态后连续回查发现调试态消失（可能存在残留 EXIT 脚本或外部退出）；未重发 enter",
                        1,
                    ),
                    "enter_verify",
                    "unknown",
                ),
                json!({
                    "status": obs.r_status,
                    "ready": false,
                    "ready_stable": "lost",
                    "state_before": "idle",
                    "last_state": "idle",
                }),
            ));
        }
        if obs.state == "running" {
            saw_running = true;
        }
    }

    verify_target_io(io, target).map_err(|e| {
        with_fields(
            prog.err(e, "target", "unknown"),
            json!({"ready": false, "ready_stable": "unknown", "state_before": "idle"}),
        )
    })?;
    let final_obs = query_obs(io, "enter_verify").map_err(|e| {
        with_fields(
            prog.err(e, "enter_verify", "unknown"),
            json!({"ready": false, "ready_stable": "unknown", "state_before": "idle"}),
        )
    })?;
    if final_obs.state == "idle" {
        return Err(with_fields(
            prog.err(
                base_error(
                    "enter_lost",
                    "enter_verify",
                    "最终回查发现调试态已丢失，未重发 enter",
                    1,
                ),
                "enter_verify",
                "unknown",
            ),
            json!({"status": final_obs.r_status, "ready": false, "ready_stable": "lost", "last_state": "idle"}),
        ));
    }
    let current_state = final_obs.state;
    if current_state == "running" {
        saw_running = true;
    }
    let mut out = json!({
        "ok": true,
        "ready": true,
        "ready_stable": "ok",
        "state": current_state,
        "state_after": current_state,
        "state_before": "idle",
        "status": status,
        "status_text": values::uv_status_text(status),
        "command_status": status,
        "sent": true,
        "target": target,
        "allow_download": allow_download,
        "saw_running": saw_running,
        "stability_rechecks": ENTER_STABLE_RECHECKS,
        "waited_ms": io.now_ms().saturating_sub(start),
    });
    if let Some(check) = project_check {
        out = with_fields(out, json!({"project_check": check}));
    }
    Ok(out)
}

fn cmd_exit<T: Transport + ?Sized>(io: &mut T, target: &str) -> Result<Value, Value> {
    let before = initial_obs(io)?;
    if before.state == "idle" {
        return Err(precondition_err(
            &before,
            "paused|running",
            "exit 前置状态须处于调试中（paused 或 running），当前未调试",
        ));
    }
    if before.state == "paused" {
        return exit_paused(io, before);
    }

    // μVision 5.24 rejects EXIT while running (status 11). Never probe with
    // EXIT first: both side effects must be single-shot on this connection.
    let stop = stop_from(io, before).map_err(|mut e| {
        e["stop_sent"] = e["sent"].clone();
        e["exit_sent"] = json!(false);
        e
    })?;
    let result = (|| {
        verify_target_io(io, target)?;
        let current = initial_obs(io)?;
        if current.state != "paused" {
            return Err(precondition_err(
                &current,
                "paused",
                "exit 暂停后目标状态改变，未发送退出命令",
            ));
        }
        exit_paused(io, current)
    })();
    let annotate = |mut v: Value| {
        v["exit_sent"] = v["sent"].clone();
        v["sent"] = json!(true);
        v["state_before"] = json!("running");
        v["stop_sent"] = json!(true);
        v["stop"] = stop.clone();
        v
    };
    result.map(annotate).map_err(|e| {
        let mut e = annotate(e);
        if e["exit_sent"] != true {
            e["outcome"] = json!("partial");
        }
        let msg = e["error"].as_str().unwrap_or("退出未确认");
        e["error"] = json!(format!("已执行暂停，退出未确认。请检查目标状态。{msg}"));
        e
    })
}

fn exit_paused<T: Transport + ?Sized>(io: &mut T, before: Obs) -> Result<Value, Value> {
    let mut prog = Progress::new(&before);
    let (status, _) = send_once(io, UV_DBG_EXIT, &[]).map_err(|(e, sent)| {
        prog.sent = sent;
        prog.err(e, "exit", if sent { "unknown" } else { "not_sent" })
    })?;
    prog.sent = true;
    prog.command_status = Some(status);
    if status != values::UV_STATUS_SUCCESS {
        return Err(prog.err(
            with_fields(
                base_error(
                    "uvsock_status",
                    "exit",
                    format!(
                        "0x2001 返回 status={status} ({})，未重发",
                        values::uv_status_text(status)
                    ),
                    1,
                ),
                json!({"status": status, "status_text": values::uv_status_text(status)}),
            ),
            "exit",
            "failed",
        ));
    }

    let start = io.now_ms();
    let deadline = start.saturating_add(EXIT_VERIFY_TIMEOUT_MS);
    let mut idle_streak = 0usize;
    loop {
        let obs = query_obs(io, "exit_verify").map_err(|e| {
            prog.err(
                tag_poll_transport(e, Some(prog.last_state), prog.last_status),
                "exit_verify",
                "unknown",
            )
        })?;
        prog.observe(&obs);
        if obs.state == "idle" {
            idle_streak += 1;
            if idle_streak >= 2 {
                return Ok(json!({
                    "ok": true,
                    "state": "idle",
                    "state_after": "idle",
                    "state_before": before.state,
                    "status": status,
                    "command_status": status,
                    "last_status": obs.r_status,
                    "sent": true,
                }));
            }
        } else {
            idle_streak = 0;
        }
        if io.now_ms() >= deadline {
            return Err(prog.err(
                poll_error(
                    "exit_timeout",
                    "exit_verify",
                    "0x2001 已发出但未在限期内确认稳定退出调试，未重发",
                    Some(obs.r_status),
                    Some(obs.state),
                ),
                "exit_verify",
                "unknown",
            ));
        }
        pause_poll(io, deadline, 80);
    }
}

fn cmd_run<T: Transport + ?Sized>(io: &mut T, _target: &str) -> Result<Value, Value> {
    let before = initial_obs(io)?;
    if before.state != "paused" {
        return Err(precondition_err(
            &before,
            "paused",
            "run 前置状态必须为已暂停（paused）；未调试或运行中不隐式改变状态",
        ));
    }
    let pc_before = read_pc(io);
    let mut prog = Progress::new(&before);
    let (status, _) = send_once(io, UV_DBG_RUN, &[]).map_err(|(e, sent)| {
        prog.sent = sent;
        prog.err(e, "run", if sent { "unknown" } else { "not_sent" })
    })?;
    prog.sent = true;
    prog.command_status = Some(status);
    if !matches!(status, 0 | 11) {
        return Err(prog.err(
            with_fields(
                base_error(
                    "uvsock_status",
                    "run",
                    format!(
                        "0x2002 返回非接受状态 status={status} ({})，未重发",
                        values::uv_status_text(status)
                    ),
                    1,
                ),
                json!({"status": status, "status_text": values::uv_status_text(status)}),
            ),
            "run",
            "failed",
        ));
    }
    match verify_run_started(io, pc_before, "run_timeout", "run_verify") {
        Ok(ev) => {
            let mut out = with_fields(
                run_ok_fields(&ev),
                json!({
                    "ok": true,
                    "status": status,
                    "status_text": values::uv_status_text(status),
                    "command_status": status,
                    "state_before": "paused",
                    "sent": true,
                }),
            );
            if ev.state == "paused" {
                out = with_fields(
                    out,
                    json!({"note": "启动后很快停止（可能命中断点），已报告实际停点，未重发 run"}),
                );
            }
            Ok(out)
        }
        Err(e) => Err(prog.err(e, "run_verify", "unknown")),
    }
}

fn cmd_stop<T: Transport + ?Sized>(io: &mut T) -> Result<Value, Value> {
    let before = initial_obs(io)?;
    stop_from(io, before)
}

fn stop_from<T: Transport + ?Sized>(io: &mut T, before: Obs) -> Result<Value, Value> {
    if before.state == "idle" {
        return Err(precondition_err(
            &before,
            "running|paused",
            "stop 前置状态须处于调试中，当前未调试",
        ));
    }
    let mut prog = Progress::new(&before);
    let (status, already) = if before.state == "paused" {
        (before.r_status, true)
    } else {
        match send_once(io, UV_DBG_STOP, &[]) {
            Ok((st, _)) => {
                prog.sent = true;
                prog.command_status = Some(st);
                if !matches!(st, 0 | 11 | 12) {
                    return Err(prog.err(
                        with_fields(
                            base_error(
                                "uvsock_status",
                                "stop",
                                format!("0x2003 返回非接受状态 status={st} ({})", values::uv_status_text(st)),
                                1,
                            ),
                            json!({"status": st, "status_text": values::uv_status_text(st), "stopped": false}),
                        ),
                        "stop",
                        "failed",
                    ));
                }
                (st, false)
            }
            Err((e, sent)) => {
                prog.sent = sent;
                return Err(with_fields(
                    prog.err(e, "stop", if sent { "unknown" } else { "not_sent" }),
                    json!({"stopped": false}),
                ));
            }
        }
    };

    match confirm_halted(
        io,
        STOP_VERIFY_TIMEOUT_MS,
        50,
        "stop_verify",
        "stop_timeout",
    ) {
        Ok(halt) => {
            let pc_hex = halt.pc.map(|p| format!("0x{p:08X}"));
            Ok(json!({
                "ok": true,
                "stopped": true,
                "state": "paused",
                "state_after": "paused",
                "state_before": before.state,
                "status": status,
                "command_status": if already { Value::Null } else { json!(status) },
                "last_status": halt.r_status,
                "sent": !already,
                "already_stopped": already,
                "halt_verified": true,
                "pc": halt.pc,
                "pc_hex": pc_hex,
                "samples": halt.samples,
                "waited_ms": halt.waited_ms,
            }))
        }
        Err(e) => Err(with_fields(
            prog.err(e, "stop_verify", "unknown"),
            json!({"stopped": false, "halt_verified": false}),
        )),
    }
}

fn static_state_name(v: &Value) -> Option<&'static str> {
    match v.as_str() {
        Some("idle") => Some("idle"),
        Some("paused") => Some("paused"),
        Some("running") => Some("running"),
        _ => None,
    }
}

struct ResetObs {
    state: &'static str,
    pc: Option<u32>,
    r_status: u32,
    ran_after_reset: bool,
}

fn observe_reset_state<T: Transport + ?Sized>(
    io: &mut T,
    prog: &mut Progress,
) -> Result<ResetObs, Value> {
    let start = io.now_ms();
    let deadline = start.saturating_add(RESET_VERIFY_TIMEOUT_MS);
    let mut saw_running_after_reset = false;
    loop {
        let obs = query_obs(io, "reset_verify").map_err(|e| {
            prog.err(
                tag_poll_transport(e, Some(prog.last_state), prog.last_status),
                "reset_verify",
                "unknown",
            )
        })?;
        prog.observe(&obs);
        let paused_candidate = if obs.state == "running" {
            saw_running_after_reset = true;
            io.sleep_ms(50);
            let second = query_obs(io, "reset_verify").map_err(|e| {
                prog.err(
                    tag_poll_transport(e, Some(prog.last_state), prog.last_status),
                    "reset_verify",
                    "unknown",
                )
            })?;
            prog.observe(&second);
            if second.state == "running" {
                return Ok(ResetObs {
                    state: "running",
                    pc: None,
                    r_status: second.r_status,
                    ran_after_reset: true,
                });
            }
            second.state == "paused"
        } else {
            obs.state == "paused"
        };
        if paused_candidate {
            let rem = deadline.saturating_sub(io.now_ms()).min(1_000);
            if rem >= 50 {
                match confirm_halted(io, rem, 50, "reset_verify", INNER_HALT_TIMEOUT) {
                    Ok(halt) => {
                        saw_running_after_reset |= halt.saw_running;
                        prog.last_status = halt.r_status;
                        return Ok(ResetObs {
                            state: "paused",
                            pc: halt.pc,
                            r_status: halt.r_status,
                            ran_after_reset: saw_running_after_reset,
                        });
                    }
                    Err(e) if is_inner_timeout(&e) => {
                        if e.get("saw_running").and_then(Value::as_bool) == Some(true) {
                            saw_running_after_reset = true;
                        }
                        if let Some(s) = e.get("last_state").and_then(static_state_name) {
                            prog.last_state = s;
                        }
                        if let Some(st) = e.get("last_status").and_then(Value::as_u64) {
                            prog.last_status = st as u32;
                        }
                    }
                    Err(e) => {
                        return Err(prog.err(e, "reset_verify", "unknown"));
                    }
                }
            }
        }
        if io.now_ms() >= deadline {
            return Err(prog.err(
                poll_error(
                    "reset_timeout",
                    "reset_verify",
                    "0x2005 已返回成功，但未在限期内确认复位后的稳定调试状态；未继续发 run",
                    Some(prog.last_status),
                    Some(prog.last_state),
                ),
                "reset_verify",
                "unknown",
            ));
        }
        pause_poll(io, deadline, 50);
    }
}

fn reset_summary(reset_status: u32, ro: &ResetObs) -> Value {
    json!({
        "ok": true,
        "status": reset_status,
        "state_after_reset": ro.state,
        "stopped_after_reset": ro.state == "paused",
        "pc": ro.pc,
        "saw_running_after_reset": ro.ran_after_reset,
    })
}

fn cmd_reset<T: Transport + ?Sized>(
    io: &mut T,
    target: &str,
    run_after: bool,
) -> Result<Value, Value> {
    let before = initial_obs(io)?;
    if before.state == "idle" {
        return Err(precondition_err(
            &before,
            "paused|running",
            "reset 前置状态须处于调试中（paused 或 running）；复位只发一次，运行被拒时如实报告 status",
        ));
    }
    let mut prog = Progress::new(&before);
    let (reset_status, _) = send_once(io, UV_DBG_RESET, &[]).map_err(|(e, sent)| {
        prog.sent = sent;
        with_fields(
            prog.err(e, "reset", if sent { "unknown" } else { "not_sent" }),
            json!({"reset_sent": sent, "run_sent": false, "reset_ok": false}),
        )
    })?;
    prog.sent = true;
    prog.command_status = Some(reset_status);
    if reset_status != values::UV_STATUS_SUCCESS {
        return Err(with_fields(
            prog.err(
                with_fields(
                    base_error(
                        "uvsock_status",
                        "reset",
                        format!(
                            "0x2005 复位返回 status={reset_status} ({})，未重试且未发送 run",
                            values::uv_status_text(reset_status)
                        ),
                        1,
                    ),
                    json!({"status": reset_status, "status_text": values::uv_status_text(reset_status)}),
                ),
                "reset",
                "failed",
            ),
            json!({"reset_sent": true, "run_sent": false, "reset_ok": false}),
        ));
    }

    let ro = observe_reset_state(io, &mut prog).map_err(|e| {
        with_fields(
            e,
            json!({
                "reset_sent": true,
                "run_sent": false,
                "reset_ok": false,
                "reset_status": reset_status
            }),
        )
    })?;
    let summary = reset_summary(reset_status, &ro);

    if !run_after {
        return Ok(with_fields(
            json!({
                "ok": true,
                "state": ro.state,
                "state_after": ro.state,
                "state_after_reset": ro.state,
                "stopped_after_reset": ro.state == "paused",
                "status": reset_status,
                "status_text": values::uv_status_text(reset_status),
                "command_status": reset_status,
                "last_status": ro.r_status,
                "sent": true,
                "reset_sent": true,
                "run_sent": false,
                "reset_ok": true,
                "pc": ro.pc,
                "pc_hex": ro.pc.map(|p| format!("0x{p:08X}")),
            }),
            json!({"reset": summary}),
        ));
    }

    if ro.state == "running" {
        return reset_already_running(
            io,
            prog,
            reset_status,
            summary,
            "复位后目标已处于运行状态，未重复发送 run",
        );
    }

    if ro.ran_after_reset {
        return Ok(with_fields(
            json!({
                "ok": true,
                "state": "paused",
                "state_after": "paused",
                "state_before": before.state,
                "state_after_reset": "paused",
                "stopped_after_reset": true,
                "status": reset_status,
                "status_text": values::uv_status_text(reset_status),
                "command_status": reset_status,
                "last_status": ro.r_status,
                "sent": true,
                "reset_sent": true,
                "run_sent": false,
                "reset_ok": true,
                "already_ran_after_reset": true,
                "saw_running_after_reset": true,
                "stop_observed": true,
                "halt_verified": true,
                "pc": ro.pc,
                "pc_hex": ro.pc.map(|p| format!("0x{p:08X}")),
                "note": "复位后已明确观察到目标运行，随后停止（可能立即命中断点）；如实报告停点且不补发 run",
            }),
            json!({
                "reset": summary,
                "run": {
                    "needed": false,
                    "sent": false,
                    "reason": "observed_running_after_reset_then_stopped",
                    "state": "paused",
                    "pc": ro.pc,
                },
            }),
        ));
    }

    verify_target_io(io, target).map_err(|e| {
        with_fields(
            prog.err(e, "target", "partial"),
            json!({
                "reset_ok": true,
                "reset_status": reset_status,
                "run_sent": false,
                "reset": summary.clone(),
                "run": {"ok": false, "sent": false},
            }),
        )
    })?;

    // 0x1017 核对后再看一次实时状态，避免目标在复位后自行运行时被重复 run。
    let pre_run = query_obs(io, "reset_run_verify").map_err(|e| {
        with_fields(
            prog.err(e, "reset_run_verify", "unknown"),
            json!({
                "reset_ok": true,
                "run_sent": false,
                "reset": summary.clone(),
                "run": {"ok": false, "sent": false},
            }),
        )
    })?;
    prog.observe(&pre_run);
    if pre_run.state == "running" {
        return reset_already_running(
            io,
            prog,
            reset_status,
            summary,
            "启动前回查发现目标已在运行，未重复发送 run",
        );
    }
    if pre_run.state != "paused" {
        return Err(with_fields(
            prog.err(
                precondition_err(&pre_run, "paused", "复位后启动前目标已退出调试，未发送 run"),
                "reset_run_verify",
                "unknown",
            ),
            json!({
                "reset_ok": true,
                "run_sent": false,
                "reset": summary,
                "run": {"ok": false, "sent": false},
            }),
        ));
    }

    let pc_before_run = ro.pc.or_else(|| read_pc(io));
    prog.command_status = None;
    let (run_status, _) = match send_once(io, UV_DBG_RUN, &[]) {
        Ok(v) => v,
        Err((e, run_sent)) => {
            let run_obj = json!({
                "ok": false,
                "sent": run_sent,
                "status": e.get("status").cloned().unwrap_or(Value::Null),
                "error": e.get("error").cloned().unwrap_or(Value::String("run transport error".into())),
            });
            return Err(with_fields(
                prog.err(e, "reset_run", "partial"),
                json!({
                    "reset_ok": true,
                    "reset_status": reset_status,
                    "reset_sent": true,
                    "run_ok": false,
                    "run_sent": run_sent,
                    "reset": summary,
                    "run": run_obj,
                    "outcome": if run_sent { "unknown" } else { "partial" },
                }),
            ));
        }
    };
    prog.command_status = Some(run_status);
    if !matches!(run_status, 0 | 11) {
        if let Ok(obs) = query_obs(io, "reset_run_verify") {
            prog.observe(&obs);
        }
        let run_obj = json!({
            "ok": false,
            "sent": true,
            "status": run_status,
            "status_text": values::uv_status_text(run_status),
            "last_state": prog.last_state,
        });
        return Err(with_fields(
            prog.err(
                with_fields(
                    base_error(
                        "uvsock_status",
                        "reset_run",
                        format!(
                            "复位成功（status={reset_status}），但 run 返回 status={run_status}（{}）；两者分别报告，未重发 run",
                            values::uv_status_text(run_status)
                        ),
                        1,
                    ),
                    json!({"status": run_status, "status_text": values::uv_status_text(run_status)}),
                ),
                "reset_run",
                "partial",
            ),
            json!({
                "reset_ok": true,
                "reset_status": reset_status,
                "reset_sent": true,
                "run_ok": false,
                "run_sent": true,
                "reset": summary,
                "run": run_obj,
            }),
        ));
    }

    match verify_run_started(io, pc_before_run, "reset_run_timeout", "reset_run_verify") {
        Ok(ev) => Ok(with_fields(
            with_fields(
                run_ok_fields(&ev),
                json!({
                    "ok": true,
                    "state": ev.state,
                    "state_after": ev.state,
                    "status": run_status,
                    "command_status": run_status,
                    "reset_status": reset_status,
                    "sent": true,
                    "reset_sent": true,
                    "run_sent": true,
                    "reset_ok": true,
                    "run_ok": true,
                    "state_before": before.state,
                    "state_after_reset": "paused",
                    "stopped_after_reset": true,
                }),
            ),
            json!({
                "reset": summary,
                "run": {
                    "ok": true,
                    "sent": true,
                    "status": run_status,
                    "state": ev.state,
                    "saw_running": ev.saw_running,
                    "pc": ev.pc,
                    "evidence": ev.evidence,
                },
            }),
        )),
        Err(e) => {
            let run_obj = json!({
                "ok": false,
                "sent": true,
                "status": run_status,
                "last_state": e.get("last_state").cloned().unwrap_or(json!(prog.last_state)),
                "pc": e.get("pc").cloned().unwrap_or(Value::Null),
                "saw_running": e.get("saw_running").cloned().unwrap_or(json!(false)),
            });
            Err(with_fields(
                prog.err(e, "reset_run_verify", "unknown"),
                json!({
                    "reset_ok": true,
                    "reset_status": reset_status,
                    "reset_sent": true,
                    "run_ok": false,
                    "run_sent": true,
                    "reset": summary,
                    "run": run_obj,
                }),
            ))
        }
    }
}

fn reset_already_running<T: Transport + ?Sized>(
    io: &mut T,
    mut prog: Progress,
    reset_status: u32,
    summary: Value,
    note: &str,
) -> Result<Value, Value> {
    io.sleep_ms(60);
    let obs = query_obs(io, "reset_run_verify").map_err(|e| {
        with_fields(
            prog.err(e, "reset_run_verify", "unknown"),
            json!({"reset_ok": true, "run_sent": false, "reset": summary, "run": {"ok": false, "sent": false}}),
        )
    })?;
    prog.observe(&obs);
    if obs.state == "running" {
        return Ok(with_fields(
            json!({
                "ok": true,
                "state": "running",
                "state_after": "running",
                "state_before": prog.state_before,
                "state_after_reset": "running",
                "status": reset_status,
                "reset_status": reset_status,
                "last_status": obs.r_status,
                "sent": true,
                "reset_sent": true,
                "run_sent": false,
                "reset_ok": true,
                "already_running": true,
                "note": note,
            }),
            json!({
                "reset": summary,
                "run": {"needed": false, "sent": false, "reason": "already_running", "state": "running"},
            }),
        ));
    }
    if obs.state == "idle" {
        return Err(with_fields(
            prog.err(
                poll_error(
                    "not_debugging",
                    "reset_run_verify",
                    "复位后目标在确认运行前退出调试",
                    Some(obs.r_status),
                    Some("idle"),
                ),
                "reset_run_verify",
                "unknown",
            ),
            json!({"reset_ok": true, "run_sent": false, "reset": summary, "run": {"sent": false}}),
        ));
    }
    match confirm_halted(io, 800, 50, "reset_run_verify", "reset_run_timeout") {
        Ok(halt) => Ok(with_fields(
            json!({
                "ok": true,
                "state": "paused",
                "state_after": "paused",
                "state_before": prog.state_before,
                "state_after_reset": "running",
                "status": reset_status,
                "reset_status": reset_status,
                "last_status": halt.r_status,
                "sent": true,
                "reset_sent": true,
                "run_sent": false,
                "reset_ok": true,
                "already_running": true,
                "stop_observed": true,
                "pc": halt.pc,
                "pc_hex": halt.pc.map(|p| format!("0x{p:08X}")),
                "note": "目标曾自行运行但随后停止（可能命中断点），已报告实际停点且未重发 run",
            }),
            json!({"reset": summary, "run": {"needed": false, "sent": false, "reason": "stopped_before_run"}}),
        )),
        Err(e) => Err(with_fields(
            prog.err(e, "reset_run_verify", "unknown"),
            json!({"reset_ok": true, "run_sent": false, "reset": summary, "run": {"sent": false}}),
        )),
    }
}

fn cmd_step<T: Transport + ?Sized>(io: &mut T, mode: StepMode) -> Result<Value, Value> {
    let before = initial_obs(io)?;
    if before.state != "paused" {
        return Err(precondition_err(
            &before,
            "paused",
            "step 前置状态必须为已暂停（paused），运行中不隐式暂停",
        ));
    }
    let pc_before = read_pc(io);
    let mut prog = Progress::new(&before);
    let (status, _) = send_once(io, mode.cmd(), &[]).map_err(|(e, sent)| {
        prog.sent = sent;
        with_fields(
            prog.err(e, "step", if sent { "unknown" } else { "not_sent" }),
            json!({"mode": mode.label(), "step_completed": false}),
        )
    })?;
    prog.sent = true;
    prog.command_status = Some(status);
    if !matches!(status, 0 | 11 | 12) {
        return Err(with_fields(
            prog.err(
                with_fields(
                    base_error(
                        "uvsock_status",
                        "step",
                        format!(
                            "step({}) 返回非接受状态 status={status} ({})，未重发",
                            mode.label(),
                            values::uv_status_text(status)
                        ),
                        1,
                    ),
                    json!({"status": status, "status_text": values::uv_status_text(status)}),
                ),
                "step",
                "failed",
            ),
            json!({"mode": mode.label(), "step_completed": false}),
        ));
    }

    let start = io.now_ms();
    let deadline = start.saturating_add(STEP_VERIFY_TIMEOUT_MS);
    let grace_until = start.saturating_add(STEP_GRACE_MS);
    let mut saw_running = false;
    let mut verified_halt_pc: Option<u32> = None;
    let mut polls = 0usize;

    loop {
        polls += 1;
        let obs = query_obs(io, "step_verify").map_err(|e| {
            with_fields(
                prog.err(
                    tag_poll_transport(e, Some(prog.last_state), prog.last_status),
                    "step_verify",
                    "unknown",
                ),
                json!({"mode": mode.label(), "step_completed": false}),
            )
        })?;
        prog.observe(&obs);
        if obs.state == "idle" {
            return Err(with_fields(
                prog.err(
                    poll_error(
                        "not_debugging",
                        "step_verify",
                        "step 后目标退出调试，无法确认单步完成",
                        Some(obs.r_status),
                        Some("idle"),
                    ),
                    "step_verify",
                    "unknown",
                ),
                json!({"mode": mode.label(), "step_completed": false}),
            ));
        }
        if obs.state == "running" {
            saw_running = true;
        } else if saw_running || io.now_ms() >= grace_until {
            let rem = deadline.saturating_sub(io.now_ms()).min(800);
            if rem >= 50 {
                match confirm_halted(io, rem, 50, "step_verify", INNER_HALT_TIMEOUT) {
                    Ok(halt) => {
                        let ran_then_halted = saw_running || halt.saw_running;
                        saw_running |= halt.saw_running;
                        let changed = match (pc_before, halt.pc) {
                            (Some(a), Some(b)) => Some(a != b),
                            _ => None,
                        };
                        if ran_then_halted || changed == Some(true) {
                            let evidence = if ran_then_halted {
                                "observed_running_then_halted"
                            } else {
                                "pc_changed_after_step"
                            };
                            return Ok(json!({
                                "ok": true,
                                "mode": mode.label(),
                                "step_completed": true,
                                "state": "paused",
                                "state_after": "paused",
                                "state_before": "paused",
                                "status": status,
                                "status_text": values::uv_status_text(status),
                                "command_status": status,
                                "last_status": halt.r_status,
                                "sent": true,
                                "saw_running": ran_then_halted,
                                "pc": halt.pc,
                                "pc_hex": halt.pc.map(|p| format!("0x{p:08X}")),
                                "pc_before": pc_before,
                                "pc_changed": changed,
                                "halt_verified": true,
                                "evidence": evidence,
                                "samples": halt.samples,
                                "polls": polls,
                                "waited_ms": io.now_ms().saturating_sub(start),
                            }));
                        }
                        verified_halt_pc = halt.pc;
                    }
                    Err(e) if is_inner_timeout(&e) => {
                        if let Some(s) = e.get("last_state").and_then(static_state_name) {
                            prog.last_state = s;
                        }
                    }
                    Err(e) => {
                        return Err(with_fields(
                            prog.err(e, "step_verify", "unknown"),
                            json!({"mode": mode.label(), "step_completed": false}),
                        ));
                    }
                }
            }
        }

        if io.now_ms() >= deadline {
            let pc_changed = match (pc_before, verified_halt_pc) {
                (Some(a), Some(b)) => json!(a != b),
                _ => Value::Null,
            };
            return Err(with_fields(
                prog.err(
                    poll_error(
                        "step_timeout",
                        "step_verify",
                        "step 命令已发出，但限期内未观察到 running->paused 且 PC 未变化/不可得；status=12 单独不足以证明完成，未重发",
                        Some(prog.last_status),
                        Some(prog.last_state),
                    ),
                    "step_verify",
                    "unknown",
                ),
                json!({
                    "status": prog.last_status,
                    "mode": mode.label(),
                    "step_completed": false,
                    "saw_running": saw_running,
                    "pc": verified_halt_pc,
                    "pc_hex": verified_halt_pc.map(|p| format!("0x{p:08X}")),
                    "pc_before": pc_before,
                    "pc_changed": pc_changed,
                    "pc_verified_at_halt": verified_halt_pc.is_some(),
                    "polls": polls,
                }),
            ));
        }
        pause_poll(io, deadline, 60);
    }
}

// ---------------------------------------------------------------------------
// 断点：固定 BL/BS/BK、参数白名单、精确编号清除与前后回查
// ---------------------------------------------------------------------------

fn with_stage(e: Value, stage: &str) -> Value {
    let mut n = normalize_err(e, "execution", stage, 1);
    if let Value::Object(m) = &mut n {
        if let Some(Value::String(old)) = m.insert("stage".into(), json!(stage)) {
            if old != stage {
                m.entry("transport_stage").or_insert(Value::String(old));
            }
        }
    }
    n
}

#[derive(Clone)]
struct BpRow {
    number: u64,
    kind: String,
    address: u64,
    expr: String,
    enabled: bool,
    value: Value,
}

impl BpRow {
    fn from_value(value: Value) -> Option<Self> {
        let number = value.get("number")?.as_u64()?;
        let kind = value.get("kind")?.as_str()?.to_string();
        let address_text = value.get("address")?.as_str()?;
        let address = parse_hex_u32(address_text)? as u64;
        let expr = value
            .get("expr")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let enabled = value
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        Some(Self {
            number,
            kind,
            address,
            expr,
            enabled,
            value,
        })
    }

    fn same_item(&self, other: &Self) -> bool {
        self.number == other.number
            && self.kind == other.kind
            && self.address == other.address
            && self.enabled == other.enabled
    }
}

struct BpSnapshot {
    rows: Vec<BpRow>,
    values: Vec<Value>,
    status: u32,
}

fn row_values(rows: &[BpRow]) -> Vec<Value> {
    rows.iter().map(|r| r.value.clone()).collect()
}

fn extract_cmd_errors(lines: &[String]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in lines {
        if let Some((code, msg)) = session::find_cmd_error(line) {
            if seen.insert((code, msg.clone())) {
                out.push(json!({"code": code, "message": msg, "text": line}));
            }
        }
    }
    out
}

fn read_bps<T: Transport + ?Sized>(io: &mut T) -> Result<BpSnapshot, Value> {
    let st = query_obs(io, "status_before")?;
    if st.state == "idle" {
        return Err(with_fields(
            base_error(
                "not_debugging",
                "status_before",
                "未处于调试状态，不能读取断点表",
                1,
            ),
            json!({"status": st.r_status, "sent": false, "outcome": "not_sent"}),
        ));
    }

    let drained = io.collect(0).map_err(|e| {
        with_fields(
            normalize_err(e, "transport", "bp_list", 1),
            json!({"sent": false, "outcome": "not_sent"}),
        )
    })?;
    let drain_errors = extract_cmd_errors(&drained);
    if !drain_errors.is_empty() {
        return Err(with_fields(
            base_error(
                "command_error",
                "bp_list",
                "BL 前残留命令窗口报错，拒绝忽略",
                1,
            ),
            json!({"errors": drain_errors, "console": drained, "sent": false}),
        ));
    }

    // 复用 Wire::request 的 BL-only 只读门禁；一次 BL 后只 collect，不重发 BL。
    let (bl_status, bl_body) = io
        .request(values::UV_DBG_EXEC_CMD, &values::pack_exec_cmd("BL"))
        .map_err(|e| {
            with_fields(
                normalize_err(e, "transport", "bp_list", 1),
                json!({"sent": false, "outcome": "not_sent"}),
            )
        })?;
    if bl_status != values::UV_STATUS_SUCCESS {
        let mut console = io.collect(session::BP_POLL_MS).unwrap_or_default();
        if let Some(txt) = session::looks_like_text_payload(&bl_body) {
            console.extend(txt.lines().map(|s| s.trim().to_string()));
        }
        let errors = extract_cmd_errors(&console);
        return Err(with_fields(
            base_error(
                "uvsock_status",
                "bp_list",
                format!(
                    "BL 返回 status={bl_status} ({})",
                    values::uv_status_text(bl_status)
                ),
                1,
            ),
            json!({
                "status": bl_status,
                "status_text": values::uv_status_text(bl_status),
                "bl_status": bl_status,
                "errors": errors,
                "console": console,
                "sent": false,
            }),
        ));
    }

    let mut pending: Vec<String> = Vec::new();
    if let Some(txt) = session::looks_like_text_payload(&bl_body) {
        for line in txt.lines().map(str::trim).filter(|s| !s.is_empty()) {
            pending.push(line.to_string());
        }
    }
    let start = io.now_ms();
    let mut last_activity = start;
    let mut quiet_ms = 0u64;
    let mut rows: Vec<BpRow> = Vec::new();
    let mut seen: HashSet<(u64, String, u64, String)> = HashSet::new();
    let mut all_console: Vec<String> = Vec::new();
    let mut unparsed: Vec<String> = Vec::new();
    let mut saw_echo = false;
    let mut saw_empty_notice = false;
    let mut confirmed = false;

    for _ in 0..session::BP_MAX_POLLS {
        let batch = match io.collect(session::BP_POLL_MS) {
            Ok(b) => b,
            Err(e) => {
                return Err(with_fields(
                    normalize_err(e, "transport", "bp_list", 1),
                    json!({
                        "bl_status": bl_status,
                        "sent": false,
                        "console": all_console,
                    }),
                ));
            }
        };
        all_console.extend(batch.iter().cloned());
        let mut round = std::mem::take(&mut pending);
        for item in &batch {
            for piece in item.split('\n') {
                let t = piece.trim();
                if !t.is_empty() {
                    round.push(t.to_string());
                }
            }
        }
        if !round.is_empty() {
            last_activity = io.now_ms();
        }
        quiet_ms = io.now_ms().saturating_sub(last_activity);

        let mut errors = Vec::new();
        for line in round {
            if let Some((code, msg)) = session::find_cmd_error(&line) {
                errors.push(json!({"code": code, "message": msg, "text": line}));
                continue;
            }
            if session::is_bl_echo(&line) {
                saw_echo = true;
                continue;
            }
            if let Some(v) = session::parse_bp_line(&line) {
                if let Some(row) = BpRow::from_value(v) {
                    let key = (row.number, row.kind.clone(), row.address, row.expr.clone());
                    if seen.insert(key) {
                        rows.push(row);
                    }
                }
                continue;
            }
            if session::is_empty_notice(&line) {
                saw_empty_notice = true;
            }
            if session::is_numbered_bp_line(&line) {
                unparsed.push(line);
            }
        }
        if !errors.is_empty() {
            return Err(with_fields(
                base_error("command_error", "bp_list", "BL 命令窗口报错", 1),
                json!({
                    "status": bl_status,
                    "bl_status": bl_status,
                    "errors": errors,
                    "console": all_console,
                    "sent": false,
                }),
            ));
        }
        if quiet_ms >= session::BP_QUIET_REQUIRED_MS
            && (!rows.is_empty()
                || saw_empty_notice
                || (saw_echo && bl_body.is_empty() && io.bl_completed_empty()))
        {
            confirmed = true;
            break;
        }
    }

    if !unparsed.is_empty() {
        return Err(with_fields(
            base_error(
                "bp_list_parse",
                "bp_list",
                format!(
                    "BL 含 {} 行无法解析的编号断点行，拒绝据此增删断点",
                    unparsed.len()
                ),
                1,
            ),
            json!({
                "status": bl_status,
                "bl_status": bl_status,
                "unparsed": unparsed,
                "console": all_console,
                "sent": false,
            }),
        ));
    }

    if !confirmed {
        let reason = if !rows.is_empty() {
            "BL 断点行后静默观察不足，不能排除迟到条目"
        } else if saw_empty_notice {
            "收到无断点提示但静默观察不足"
        } else if saw_echo {
            "仅收到 BL 回显，不能据此认定空断点表"
        } else {
            "BL 无可用确认输出"
        };
        return Err(with_fields(
            base_error("bp_list_timeout", "bp_list", reason, 1),
            json!({
                "status": bl_status,
                "bl_status": bl_status,
                "saw_bl_echo": saw_echo,
                "quiet_ms": quiet_ms,
                "console": all_console,
                "sent": false,
            }),
        ));
    }

    let values = row_values(&rows);
    Ok(BpSnapshot {
        rows,
        values,
        status: bl_status,
    })
}

struct ExecReply {
    status: u32,
    console: Vec<String>,
    errors: Vec<Value>,
}

fn exec_window<T: Transport + ?Sized>(
    io: &mut T,
    command_text: &str,
    stage: &str,
) -> Result<ExecReply, Value> {
    io.collect(0).map_err(|e| {
        with_fields(
            normalize_err(e, "transport", stage, 1),
            json!({"command": command_text, "sent": false, "outcome": "not_sent"}),
        )
    })?;

    let (status, body) = match send_once(
        io,
        values::UV_DBG_EXEC_CMD,
        &values::pack_exec_cmd(command_text),
    ) {
        Ok(v) => v,
        Err((e, sent)) => {
            return Err(with_fields(
                normalize_err(e, "transport", stage, 1),
                json!({
                    "command": command_text,
                    "sent": sent,
                    "outcome": if sent { "unknown" } else { "not_sent" },
                }),
            ));
        }
    };

    let mut console = Vec::new();
    if let Some(txt) = session::looks_like_text_payload(&body) {
        for line in txt.lines().map(str::trim).filter(|s| !s.is_empty()) {
            console.push(line.to_string());
        }
    }
    let mut last_activity = io.now_ms();
    let mut collect_error: Option<Value> = None;
    for _ in 0..BP_CMD_MAX_POLLS {
        match io.collect(50) {
            Ok(batch) => {
                if !batch.is_empty() {
                    last_activity = io.now_ms();
                }
                console.extend(batch);
            }
            Err(e) => {
                collect_error = Some(e);
                break;
            }
        }
        if io.now_ms().saturating_sub(last_activity) >= BP_CMD_QUIET_MS {
            break;
        }
    }
    let errors = extract_cmd_errors(&console);
    if let Some(e) = collect_error {
        return Err(with_fields(
            normalize_err(e, "transport", stage, 1),
            json!({
                "status": status,
                "status_text": values::uv_status_text(status),
                "command_status": status,
                "command": command_text,
                "console": console,
                "errors": errors,
                "sent": true,
                "outcome": "unknown",
            }),
        ));
    }
    Ok(ExecReply {
        status,
        console,
        errors,
    })
}

fn post_bp_error(e: Value, mutation_status: u32, command_text: &str) -> Value {
    with_fields(
        with_stage(e, "bp_verify"),
        json!({
            "stage": "bp_verify",
            "command_status": mutation_status,
            "mutation_status": mutation_status,
            "command": command_text,
            "sent": true,
            "outcome": "unknown",
        }),
    )
}

fn find_set_matches<'a>(rows: &'a [BpRow], expr: &str) -> Vec<&'a BpRow> {
    if let Some(addr) = parse_hex_u32(expr) {
        let want = addr as u64;
        rows.iter()
            .filter(|r| {
                r.address == want
                    || (r.kind == "exec" && (r.address & !1) == (want & !1))
                    || r.expr == expr
            })
            .collect()
    } else {
        rows.iter().filter(|r| r.expr == expr).collect()
    }
}

fn cmd_bp_set<T: Transport + ?Sized>(io: &mut T, expr: &str) -> Result<Value, Value> {
    // 前置必须为调试中；read_bps 也会核对，这里不额外多发状态命令。
    let before = read_bps(io)
        .map_err(|e| with_fields(with_stage(e, "bp_before"), json!({"sent": false})))?;
    let existing = find_set_matches(&before.rows, expr);
    if existing.len() > 1 {
        let candidates: Vec<Value> = existing.iter().map(|r| r.value.clone()).collect();
        return Err(with_fields(
            base_error(
                "bp_ambiguous",
                "bp_before",
                "已有多个断点匹配该表达式/地址，拒绝重复设置；请先按精确编号整理",
                1,
            ),
            json!({
                "candidates": candidates,
                "bl_status": before.status,
                "sent": false,
                "outcome": "not_sent",
            }),
        ));
    }
    if let Some(row) = existing.first() {
        return Ok(json!({
            "ok": true,
            "already_exists": true,
            "created": false,
            "number": row.number,
            "bp_number": row.number,
            "expr": expr,
            "enabled": row.enabled,
            "breakpoint": row.value,
            "breakpoints": before.values,
            "count": before.rows.len(),
            "bl_status": before.status,
            "sent": false,
            "note": "BL 确认同名/同地址断点已存在，为保护已有断点未重复发送 BS",
        }));
    }

    let command_text = format!("BS {expr}");
    let reply = exec_window(io, &command_text, "bp_set")?;
    let only_145 = !reply.errors.is_empty()
        && reply
            .errors
            .iter()
            .all(|e| e.get("code").and_then(Value::as_u64) == Some(145));
    let status_ok = matches!(reply.status, 0 | 20 | 21 | 22 | 23);

    if !reply.errors.is_empty() && !only_145 {
        return Err(with_fields(
            base_error(
                "command_error",
                "bp_set",
                "BS 命令窗口报错（即使 UV_STATUS=0 也判失败）",
                1,
            ),
            json!({
                "status": reply.status,
                "status_text": values::uv_status_text(reply.status),
                "command_status": reply.status,
                "errors": reply.errors,
                "console": reply.console,
                "command": command_text,
                "sent": true,
                "created": false,
                "outcome": "failed",
            }),
        ));
    }
    if !status_ok && !only_145 {
        return Err(with_fields(
            base_error(
                "uvsock_status",
                "bp_set",
                format!(
                    "BS 返回非成功/断点状态 status={} ({})",
                    reply.status,
                    values::uv_status_text(reply.status)
                ),
                1,
            ),
            json!({
                "status": reply.status,
                "status_text": values::uv_status_text(reply.status),
                "command_status": reply.status,
                "console": reply.console,
                "command": command_text,
                "sent": true,
                "created": false,
                "outcome": "failed",
            }),
        ));
    }

    let after = read_bps(io).map_err(|e| post_bp_error(e, reply.status, &command_text))?;

    if only_145 {
        let matches = find_set_matches(&after.rows, expr);
        if matches.len() == 1 && matches[0].enabled {
            let row = matches[0];
            return Ok(json!({
                "ok": true,
                "already_exists": true,
                "created": false,
                "number": row.number,
                "bp_number": row.number,
                "expr": expr,
                "enabled": true,
                "breakpoint": row.value,
                "breakpoints": after.values,
                "count": after.rows.len(),
                "status": reply.status,
                "command_status": reply.status,
                "bl_status": after.status,
                "command": command_text,
                "errors": reply.errors,
                "sent": true,
                "note": "Keil 报 error 145（断点已存在），已用 BL 回查确认且未重发 BS",
            }));
        }
        return Err(with_fields(
            base_error(
                "command_error",
                "bp_set",
                "BS 报已存在但 BL 回查未唯一确认该断点",
                1,
            ),
            json!({
                "status": reply.status,
                "command_status": reply.status,
                "bl_status": after.status,
                "errors": reply.errors,
                "console": reply.console,
                "breakpoints": after.values,
                "command": command_text,
                "sent": true,
                "outcome": "unknown",
            }),
        ));
    }

    let preexisting_preserved = before
        .rows
        .iter()
        .all(|b| after.rows.iter().any(|a| a.same_item(b)));
    let new_rows: Vec<&BpRow> = after
        .rows
        .iter()
        .filter(|a| !before.rows.iter().any(|b| b.number == a.number))
        .collect();
    if !preexisting_preserved || new_rows.len() != 1 {
        return Err(with_fields(
            base_error(
                "bp_verify",
                "bp_verify",
                format!(
                    "BS 后回查未确认恰好新增一个断点且保留全部原断点（原断点保留={preexisting_preserved}，新编号条目={}）",
                    new_rows.len()
                ),
                1,
            ),
            json!({
                "status": reply.status,
                "command_status": reply.status,
                "bl_status": after.status,
                "preexisting_preserved": preexisting_preserved,
                "before_count": before.rows.len(),
                "count": after.rows.len(),
                "breakpoints": after.values,
                "command": command_text,
                "sent": true,
                "outcome": "unknown",
            }),
        ));
    }
    let row = new_rows[0];
    if !row.enabled {
        return Err(with_fields(
            base_error(
                "bp_verify",
                "bp_verify",
                "BL 回查到新断点，但断点处于 disabled 状态",
                1,
            ),
            json!({
                "status": reply.status,
                "command_status": reply.status,
                "bl_status": after.status,
                "bp_number": row.number,
                "breakpoint": row.value,
                "command": command_text,
                "sent": true,
                "outcome": "failed",
            }),
        ));
    }

    let mut out = json!({
        "ok": true,
        "command": command_text,
        "created": true,
        "already_exists": false,
        "number": row.number,
        "bp_number": row.number,
        "expr": expr,
        "enabled": true,
        "address": row.value.get("address").cloned().unwrap_or(Value::Null),
        "breakpoint": row.value,
        "count": after.rows.len(),
        "breakpoints": after.values,
        "status": reply.status,
        "status_text": values::uv_status_text(reply.status),
        "command_status": reply.status,
        "bl_status": after.status,
        "sent": true,
    });
    if reply.status != 0 {
        out = with_fields(
            out,
            json!({"note": format!("BS 返回断点状态码 {}，BL 回查确认断点已建立且启用", reply.status)}),
        );
    }
    Ok(out)
}

fn cmd_bp_clear<T: Transport + ?Sized>(io: &mut T, expr: &str) -> Result<Value, Value> {
    let before = read_bps(io)
        .map_err(|e| with_fields(with_stage(e, "bp_before"), json!({"sent": false})))?;
    let matches: Vec<&BpRow> = if is_bp_number(expr) {
        let n = expr.parse::<u64>().unwrap_or(u64::MAX);
        before.rows.iter().filter(|r| r.number == n).collect()
    } else if let Some(addr) = parse_hex_u32(expr) {
        let want = addr as u64;
        before.rows.iter().filter(|r| r.address == want).collect()
    } else {
        before.rows.iter().filter(|r| r.expr == expr).collect()
    };

    if matches.is_empty() {
        let numbers: Vec<u64> = before.rows.iter().map(|r| r.number).collect();
        return Err(with_fields(
            base_error(
                "bp_not_found",
                "bp_before",
                "BL 中无精确匹配断点，未发送 BK，也不回退按符号/地址直清",
                1,
            ),
            json!({
                "target": expr,
                "available_numbers": numbers,
                "bl_status": before.status,
                "sent": false,
                "outcome": "not_sent",
            }),
        ));
    }
    if matches.len() > 1 {
        let candidates: Vec<Value> = matches.iter().map(|r| r.value.clone()).collect();
        return Err(with_fields(
            base_error(
                "bp_ambiguous",
                "bp_before",
                "多个断点匹配同一表达式/地址，拒绝误清；请改用精确断点编号 bp clear <编号>",
                1,
            ),
            json!({
                "target": expr,
                "candidates": candidates,
                "bl_status": before.status,
                "sent": false,
                "outcome": "not_sent",
            }),
        ));
    }

    let target_row = matches[0].clone();
    // 只发精确编号 BK <number>，绝不按地址/符号直清或 BK *。
    let command_text = format!("BK {}", target_row.number);
    let reply = exec_window(io, &command_text, "bp_clear")?;
    if !reply.errors.is_empty() {
        return Err(with_fields(
            base_error(
                "command_error",
                "bp_clear",
                "BK 命令窗口报错（UV_STATUS=0 也判失败）",
                1,
            ),
            json!({
                "status": reply.status,
                "status_text": values::uv_status_text(reply.status),
                "command_status": reply.status,
                "errors": reply.errors,
                "console": reply.console,
                "command": command_text,
                "bp_number": target_row.number,
                "cleared_by": "number",
                "sent": true,
                "outcome": "failed",
            }),
        ));
    }
    if !matches!(reply.status, 0 | 20 | 21 | 22 | 23 | 24) {
        return Err(with_fields(
            base_error(
                "uvsock_status",
                "bp_clear",
                format!(
                    "BK 返回非接受状态 status={} ({})",
                    reply.status,
                    values::uv_status_text(reply.status)
                ),
                1,
            ),
            json!({
                "status": reply.status,
                "status_text": values::uv_status_text(reply.status),
                "command_status": reply.status,
                "console": reply.console,
                "command": command_text,
                "bp_number": target_row.number,
                "sent": true,
                "outcome": "failed",
            }),
        ));
    }

    let after = read_bps(io).map_err(|e| post_bp_error(e, reply.status, &command_text))?;
    let target_gone = after.rows.iter().all(|r| r.number != target_row.number);
    let others_preserved = before
        .rows
        .iter()
        .filter(|b| b.number != target_row.number)
        .all(|b| after.rows.iter().any(|a| a.same_item(b)));
    let count_ok = after.rows.len() == before.rows.len() - 1;
    if !target_gone || !others_preserved || !count_ok {
        return Err(with_fields(
            base_error(
                "bp_verify",
                "bp_verify",
                format!(
                    "BK {} 后 BL 回查未确认只删除目标编号（目标消失={target_gone}，其他断点保留={others_preserved}）",
                    target_row.number
                ),
                1,
            ),
            json!({
                "status": reply.status,
                "command_status": reply.status,
                "bl_status": after.status,
                "target_gone": target_gone,
                "others_preserved": others_preserved,
                "before_count": before.rows.len(),
                "count": after.rows.len(),
                "breakpoints": after.values,
                "command": command_text,
                "bp_number": target_row.number,
                "cleared_by": "number",
                "sent": true,
                "outcome": "unknown",
            }),
        ));
    }

    let mut out = json!({
        "ok": true,
        "command": command_text,
        "bp_number": target_row.number,
        "cleared_by": "number",
        "removed": 1,
        "removed_item": target_row.value,
        "count": after.rows.len(),
        "breakpoints": after.values,
        "status": reply.status,
        "status_text": values::uv_status_text(reply.status),
        "command_status": reply.status,
        "bl_status": after.status,
        "sent": true,
    });
    if reply.status != 0 {
        out = with_fields(
            out,
            json!({"note": format!("BK 返回状态码 {}，BL 回查确认仅目标编号已移除", reply.status)}),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    include!("control/tests.rs");
}
