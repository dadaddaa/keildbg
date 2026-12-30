//! 高影响在线操作：write / eval / cmd。
//! 调用约定：lib.rs 已完成 --confirm 强门禁、--target 存在性门禁与跨进程互斥锁，
//! 传入本模块的 args 不含 cmd、全局选项（--host/--port/--json）与 --confirm，但保留 --target 等业务选项。
//! 所有参数、区间与来源证据校验均在连接之前完成（exit_code=2, sent=false）。
//! 副作用命令一经发出绝不自动重试；超时、断线、异步报错、回读不符均判失败并保留原始状态码。

mod evidence;

use std::path::PathBuf;

use evidence::{
    parse_range_spec, parse_u32_base0, prepare_write_plan, valid_target_name, Width, WritePlan,
    WriteRequest, MAX_SOURCE_LEN,
};
use serde_json::{json, Map, Value};

use crate::wire::Wire;

const CMD_CALC_EXPRESSION: u32 = 0x200A;
const CMD_MEM_READ: u32 = 0x200B;
const CMD_MEM_WRITE: u32 = 0x200C;
const CMD_EXEC_CMD: u32 = 0x2020;

const MAX_TEXT_BYTES: usize = 255; // EXECCMD SSTR char szStr[256]，含 NUL 最多 255 字节正文
const PRE_DRAIN_MS: u64 = 20;
const CMD_COLLECT_MS: u64 = 220;
const EVAL_COLLECT_MS: u64 = 120;

/// 高影响在线操作统一入口：处理 write / eval / cmd。所有失败均返回 Err(带 ok=false 的结构化 JSON)。
pub fn execute(
    host: &str,
    port: u16,
    cmd: &str,
    args: &[String],
) -> Result<serde_json::Value, serde_json::Value> {
    match cmd {
        "write" => {
            let plan = parse_write_plan_args(args)?;
            let mut wire = connect_checked(host, port, &plan.target)?;
            let mut io = WireIo(&mut wire);
            do_write(&mut io, &plan)
        }
        "eval" => {
            let (expr, target) = parse_eval_args(args)?;
            let mut wire = connect_checked(host, port, &target)?;
            let mut io = WireIo(&mut wire);
            do_eval(&mut io, &expr, &target)
        }
        "cmd" => {
            let (cmdline, target) = parse_cmd_args(args)?;
            let mut wire = connect_checked(host, port, &target)?;
            let mut io = WireIo(&mut wire);
            do_cmd(&mut io, &cmdline, &target)
        }
        other => Err(fail(
            "unknown_command",
            "actions",
            format!("actions 只处理 write/eval/cmd，收到 {other:?}"),
            2,
            false,
            None,
        )),
    }
}

fn connect_checked(host: &str, port: u16, target: &str) -> Result<Wire, Value> {
    crate::control::checked_connect(host, port, target).map_err(|e| {
        let mut norm = normalize_wire_err(e, "connect", 2);
        if let Value::Object(ref mut m) = norm {
            m.insert("sent".into(), json!(false)); // 副作用帧尚未发出
            m.entry("status").or_insert(Value::Null);
        }
        norm
    })
}

// ---------------------------------------------------------------------------
// 内部 I/O 抽象（生产委托 Wire 与 A 的 control::state；单测用脚本化 MockIo，不触网）
// ---------------------------------------------------------------------------

trait Io {
    fn req(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value>;
    fn req_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value>;
    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value>;
    fn state(&mut self) -> Result<&'static str, Value>;
}

struct WireIo<'a>(&'a mut Wire);

impl Io for WireIo<'_> {
    fn req(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.0.request(cmd, data)
    }

    fn req_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.0.request_active(cmd, data)
    }

    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
        self.0.collect(wait_ms)
    }

    fn state(&mut self) -> Result<&'static str, Value> {
        crate::control::state(self.0)
    }
}

// ---------------------------------------------------------------------------
// 错误对象与参数解析（全部在连接前完成）
// ---------------------------------------------------------------------------

fn fail(
    kind: &str,
    stage: &str,
    msg: impl Into<String>,
    exit_code: i32,
    sent: bool,
    status: Option<u32>,
) -> Value {
    json!({
        "ok": false,
        "kind": kind,
        "stage": stage,
        "error": msg.into(),
        "exit_code": if exit_code == 2 { 2 } else { 1 },
        "sent": sent,
        "status": status.map_or(Value::Null, |s| json!(s)),
    })
}

fn with_extra(mut err: Value, pairs: &[(&str, Value)]) -> Value {
    if let Value::Object(ref mut m) = err {
        for (k, v) in pairs {
            if !matches!(*k, "ok" | "kind" | "stage" | "error" | "exit_code") {
                m.insert((*k).to_string(), v.clone());
            }
        }
    }
    err
}

/// 判断 Wire 传输错误对应的请求是否已经把字节发到 socket。
/// Wire 在 pre-send drain 超时未发出时会明确写明 "request was not sent"；其余阶段保守视为已尝试发出。
fn wire_err_sent(e: &Value) -> bool {
    if let Some(s) = e.get("sent").and_then(Value::as_bool) {
        return s;
    }
    let stage = e.get("stage").and_then(Value::as_str).unwrap_or("");
    let msg = e.get("error").and_then(Value::as_str).unwrap_or("");
    !(stage == "send" && (msg.contains("request was not sent") || msg.contains("was not sent")))
}

fn normalize_wire_err(e: Value, default_stage: &str, default_exit: i32) -> Value {
    let mut m = match e {
        Value::Object(m) => m,
        Value::String(s) => {
            let mut m = Map::new();
            m.insert("error".into(), json!(s));
            m
        }
        other => {
            let mut m = Map::new();
            m.insert("error".into(), json!(other.to_string()));
            m
        }
    };
    let kind = m
        .get("kind")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("transport")
        .to_string();
    let stage = m
        .get("stage")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_stage)
        .to_string();
    let msg = ["error", "message"]
        .iter()
        .filter_map(|k| m.get(*k).and_then(Value::as_str))
        .find(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "UVSOCK 请求失败".to_string());
    let exit = match m.get("exit_code").and_then(Value::as_i64) {
        Some(2) => 2,
        Some(1) => 1,
        _ => default_exit,
    };
    m.insert("ok".into(), json!(false));
    m.insert("kind".into(), json!(kind));
    m.insert("stage".into(), json!(stage));
    m.insert("error".into(), json!(msg));
    m.insert("exit_code".into(), json!(exit));
    m.entry("status".to_string()).or_insert(Value::Null);
    Value::Object(m)
}

fn arg_err(msg: impl Into<String>) -> Value {
    fail("param", "param", msg, 2, false, None)
}

fn opt_inline<'a>(arg: &'a str, name: &str) -> Option<&'a str> {
    arg.strip_prefix(name).and_then(|r| r.strip_prefix('='))
}

fn next_opt_value(args: &[String], i: usize, name: &str) -> Result<String, Value> {
    let Some(v) = args.get(i + 1) else {
        return Err(arg_err(format!("选项 {name} 缺少参数值")));
    };
    if v.starts_with("--") || v.is_empty() {
        return Err(arg_err(format!("选项 {name} 的参数值非法或缺失: {v:?}")));
    }
    Ok(v.clone())
}

fn extract_target_and_check_positional(
    args: &[String],
    cmd_label: &str,
) -> Result<(String, Vec<String>), Value> {
    let mut target: Option<String> = None;
    let mut pos = Vec::new();
    let mut after_ddash = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if a == "--target" {
            if target.is_some() {
                return Err(arg_err("重复指定 --target"));
            }
            target = Some(next_opt_value(args, i, "--target")?);
            i += 2;
            continue;
        }
        if let Some(v) = opt_inline(a, "--target") {
            if target.is_some() || v.is_empty() {
                return Err(arg_err("--target 重复或值为空"));
            }
            target = Some(v.to_string());
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return Err(arg_err(format!(
                "{cmd_label} 不支持选项 {a:?}（--host/--port/--json/--confirm 由 CLI 解析，此处不接受未声明参数）"
            )));
        }
        pos.push(a.clone());
        i += 1;
    }
    let t = target.ok_or_else(|| arg_err(format!("{cmd_label} 缺少必需选项 --target <名称>")))?;
    if !valid_target_name(&t) {
        return Err(arg_err(format!(
            "--target 名称非法: {t:?}（不能为空/首尾空白/控制字符，最长128字节）"
        )));
    }
    Ok((t, pos))
}

fn validate_single_line_text(text: &str, max_bytes: usize, what: &str) -> Result<(), Value> {
    if text.trim().is_empty() {
        return Err(arg_err(format!("{what} 不能为空或纯空白")));
    }
    if text.contains('\0') {
        return Err(arg_err(format!("{what} 不能包含 NUL（\\0）字符")));
    }
    if text.chars().any(|c| c == '\r' || c == '\n') {
        return Err(arg_err(format!(
            "{what} 不能包含换行（每次只允许一条命令/单行表达式）"
        )));
    }
    if text.chars().any(|c| c.is_control() && c != '\t') {
        return Err(arg_err(format!("{what} 不能包含控制字符")));
    }
    if text.len() > max_bytes {
        return Err(arg_err(format!(
            "{what} UTF-8 长度为 {} 字节，超过上限 {max_bytes} 字节（SSTR szStr[256] 限制），拒绝静默截断",
            text.len()
        )));
    }
    Ok(())
}

fn parse_write_plan_args(args: &[String]) -> Result<WritePlan, Value> {
    let mut target: Option<String> = None;
    let mut ram_ranges = Vec::new();
    let mut periph_ranges = Vec::new();
    let mut project_path: Option<PathBuf> = None;
    let mut map_path: Option<PathBuf> = None;
    let mut symbol_name: Option<String> = None;
    let mut periph_mode: Option<String> = None;
    let mut periph_source: Option<String> = None;
    let mut pos = Vec::new();
    let mut after_ddash = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if after_ddash {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if a == "--ram" {
            let v = next_opt_value(args, i, "--ram")?;
            ram_ranges.push(parse_range_spec(&v).map_err(arg_err)?);
            i += 2;
            continue;
        }
        if let Some(v) = opt_inline(a, "--ram") {
            if v.is_empty() {
                return Err(arg_err("--ram 值不能为空"));
            }
            ram_ranges.push(parse_range_spec(v).map_err(arg_err)?);
            i += 1;
            continue;
        }
        if a == "--periph-range" {
            let v = next_opt_value(args, i, "--periph-range")?;
            periph_ranges.push(parse_range_spec(&v).map_err(arg_err)?);
            i += 2;
            continue;
        }
        if let Some(v) = opt_inline(a, "--periph-range") {
            if v.is_empty() {
                return Err(arg_err("--periph-range 值不能为空"));
            }
            periph_ranges.push(parse_range_spec(v).map_err(arg_err)?);
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            let name = a.split('=').next().unwrap_or("");
            let takes = matches!(
                name,
                "--target"
                    | "--project"
                    | "--map"
                    | "--symbol"
                    | "--periph-mode"
                    | "--periph-source"
            );
            if !takes {
                return Err(arg_err(format!("write 不支持选项 {name:?}")));
            }
            let val = if let Some(inline) = opt_inline(a, name) {
                if inline.is_empty() {
                    return Err(arg_err(format!("选项 {name} 值不能为空")));
                }
                i += 1;
                inline.to_string()
            } else {
                let v = next_opt_value(args, i, name)?;
                i += 2;
                v
            };
            match name {
                "--target" => set_once(&mut target, val, name)?,
                "--project" => {
                    if project_path.is_some() {
                        return Err(arg_err("重复指定 --project"));
                    }
                    project_path = Some(PathBuf::from(val));
                }
                "--map" => {
                    if map_path.is_some() {
                        return Err(arg_err("重复指定 --map"));
                    }
                    map_path = Some(PathBuf::from(val));
                }
                "--symbol" => set_once(&mut symbol_name, val, name)?,
                "--periph-mode" => set_once(&mut periph_mode, val, name)?,
                "--periph-source" => {
                    if periph_source.is_some() {
                        return Err(arg_err("重复指定 --periph-source"));
                    }
                    periph_source = Some(val);
                }
                _ => {}
            }
            continue;
        }
        if a.starts_with('-') {
            return Err(arg_err(format!("非法选项或负值参数 {a:?}")));
        }
        pos.push(a.clone());
        i += 1;
    }

    if !(2..=3).contains(&pos.len()) {
        return Err(arg_err(
            "write 位置参数应为 <addr> <value> [w|h|b]（共2或3个；--ram、--map、--target、--confirm 用选项传入）",
        ));
    }
    let target = target.ok_or_else(|| arg_err("write 缺少 --target <名称>"))?;
    let addr = crate::memory::parse_hex_addr(&pos[0]).map_err(arg_err)?;
    let value = parse_u32_base0(&pos[1]).map_err(arg_err)?;
    let width = match pos.get(2) {
        Some(w) => Width::parse(w).map_err(arg_err)?,
        None => Width::W,
    };
    if let Some(ref s) = periph_source {
        if s.len() > MAX_SOURCE_LEN {
            return Err(arg_err(format!(
                "--periph-source 超过 {MAX_SOURCE_LEN} 字节"
            )));
        }
    }
    let req = WriteRequest {
        addr,
        value,
        width,
        target,
        symbol_name,
        ram_ranges,
        periph_ranges,
        periph_mode,
        periph_source,
        project_path,
        map_path,
    };
    prepare_write_plan(&req)
}

fn set_once(slot: &mut Option<String>, val: String, name: &str) -> Result<(), Value> {
    if slot.is_some() {
        return Err(arg_err(format!("重复指定 {name}")));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_eval_args(args: &[String]) -> Result<(String, String), Value> {
    let (target, pos) = extract_target_and_check_positional(args, "eval")?;
    if pos.len() != 1 {
        return Err(arg_err(
            "eval 需要一个表达式位置参数（含空格或运算符时请用引号整体包住为一个参数）",
        ));
    }
    validate_single_line_text(&pos[0], MAX_TEXT_BYTES, "eval 表达式")?;
    Ok((pos[0].clone(), target))
}

fn parse_cmd_args(args: &[String]) -> Result<(String, String), Value> {
    let (target, pos) = extract_target_and_check_positional(args, "cmd")?;
    if pos.len() != 1 {
        return Err(arg_err(
            "cmd 需要一个命令行位置参数（Keil 命令含空格时必须整体加引号）",
        ));
    }
    validate_single_line_text(&pos[0], MAX_TEXT_BYTES, "cmd 命令")?;
    Ok((pos[0].clone(), target))
}

fn pack_vset_expr(expr: &str) -> Vec<u8> {
    let bytes = expr.as_bytes();
    let mut out = Vec::with_capacity(16 + bytes.len());
    out.extend_from_slice(&0i32.to_le_bytes()); // VTT_void
    out.extend_from_slice(&0u64.to_le_bytes()); // union 槽置 0
    out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

fn pack_exec_cmd_checked(command: &str) -> Vec<u8> {
    let bytes = command.as_bytes();
    debug_assert!(bytes.len() <= 255);
    let mut out = vec![0u8; 292];
    out[32..36].copy_from_slice(&((bytes.len() + 1) as i32).to_le_bytes());
    out[36..36 + bytes.len()].copy_from_slice(bytes);
    out
}

fn pack_mem_read(addr: u32, n: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&(addr as u64).to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// 暂停状态与异步/控制台错误识别
// ---------------------------------------------------------------------------

fn require_paused<T: Io>(io: &mut T, stage: &str, sent: bool) -> Result<(), Value> {
    match io.state() {
        Ok("paused") => Ok(()),
        Ok("running") => Err(fail(
            "target_running",
            stage,
            "目标正在运行（running），本操作要求已暂停；工具不会隐式暂停目标",
            1,
            sent,
            None,
        )),
        Ok("idle") => Err(fail(
            "not_debugging",
            stage,
            "当前未处于调试状态（idle），本操作要求已进入 Debug 且处于暂停状态",
            1,
            sent,
            None,
        )),
        Ok(other) => Err(fail(
            "status_unknown",
            stage,
            format!("control::state 返回未知状态 {other:?}，拒绝假定为暂停"),
            1,
            sent,
            None,
        )),
        Err(e) => {
            let mut n = normalize_wire_err(e, stage, 1);
            if let Value::Object(ref mut m) = n {
                // state 只是只读状态查询；sent 始终反映副作用帧是否已发出。
                m.insert("sent".into(), json!(sent));
            }
            Err(n)
        }
    }
}

/// 对应 _CMD_ERROR_RE（***\s*error\s+\d+\s*:\s*...，不区分大小写）。
fn find_cmd_error_code(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    let skip_ws = |mut p: usize| -> usize {
        while p < b.len() && b[p].is_ascii_whitespace() {
            p += 1;
        }
        p
    };
    let mut i = 0;
    while i + 3 <= b.len() {
        if &b[i..i + 3] != b"***" {
            i += 1;
            continue;
        }
        let mut j = skip_ws(i + 3);
        if j + 5 > b.len() || !b[j..j + 5].eq_ignore_ascii_case(b"error") {
            i += 3;
            continue;
        }
        j += 5;
        if j >= b.len() || !b[j].is_ascii_whitespace() {
            i += 3;
            continue;
        }
        j = skip_ws(j);
        let d0 = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j == d0 {
            i += 3;
            continue;
        }
        let Ok(code) = text[d0..j].parse::<u64>() else {
            i += 3;
            continue;
        };
        j = skip_ws(j);
        if j >= b.len() || b[j] != b':' {
            i += 3;
            continue;
        }
        return Some(code);
    }
    None
}

fn line_is_error(line: &str) -> Option<Option<u64>> {
    if let Some(code) = find_cmd_error_code(line) {
        return Some(Some(code));
    }
    let low = line.to_ascii_lowercase();
    if low.contains("*** error") || low.trim_start().starts_with("error:") {
        return Some(None);
    }
    None
}

fn collect_errors(lines: &[String]) -> Vec<Value> {
    let mut out = Vec::new();
    for line in lines {
        if let Some(code) = line_is_error(line) {
            out.push(json!({
                "code": code,
                "text": line,
            }));
        }
    }
    out
}

fn printable_body_text(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(body).ok()?;
    let trimmed = s.trim_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }
    let printable = trimmed
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .count();
    if printable * 10 >= trimmed.chars().count() * 9 {
        Some(trimmed.to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// write 执行
// ---------------------------------------------------------------------------

fn do_write<T: Io>(io: &mut T, plan: &WritePlan) -> Result<Value, Value> {
    require_paused(io, "status_before", false)?;

    let n = plan.bytes.len() as u32;
    let (w_status, w_body) = match io.req_active(CMD_MEM_WRITE, &plan.pack_amem()) {
        Ok(v) => v,
        Err(e) => {
            let sent = wire_err_sent(&e);
            return Err(with_extra(
                normalize_wire_err(e, "write", 1),
                &[
                    ("stage", json!("write")),
                    ("sent", json!(sent)),
                    ("outcome", json!(if sent { "unknown" } else { "not_sent" })),
                    ("addr", json!(plan.addr)),
                    ("target", json!(plan.target)),
                    (
                        "note",
                        json!("写内存请求未获有效确认，写入结果未知（可能已部分或全部生效）；禁止自动重发，请先人工核实目标"),
                    ),
                ],
            ));
        }
    };

    if w_status != 0 {
        return Err(fail(
            "uvsock_status",
            "write",
            format!(
                "写内存 0x{:08X} 被 Keil 拒绝：UV_STATUS={} ({})",
                plan.addr,
                w_status,
                crate::values::uv_status_text(w_status)
            ),
            1,
            true,
            Some(w_status),
        )
        .pipe_extra(&[
            ("write_status", json!(w_status)),
            ("target", json!(plan.target)),
            ("outcome", json!("rejected")),
        ]));
    }

    // status=0 时若返回 AMEM 头则严格核对 nErr/nAddr/nBytes；空体由后续回读兜底。
    if !w_body.is_empty() {
        if w_body.len() < 24 {
            return Err(with_extra(
                fail(
                    "write_response_invalid",
                    "write",
                    format!(
                        "0x200C 返回 status=0 但 AMEM 响应头过短：{} 字节（需 >=24）",
                        w_body.len()
                    ),
                    1,
                    true,
                    Some(0),
                ),
                &[("write_status", json!(0)), ("outcome", json!("unknown"))],
            ));
        }
        let n_addr = u64::from_le_bytes(w_body[0..8].try_into().expect("8"));
        let n_bytes = u32::from_le_bytes(w_body[8..12].try_into().expect("4"));
        let err_addr = u64::from_le_bytes(w_body[12..20].try_into().expect("8"));
        let n_err = u32::from_le_bytes(w_body[20..24].try_into().expect("4"));
        if n_err != 0 {
            return Err(with_extra(
                fail(
                    "device_error",
                    "write",
                    format!("写内存设备报错 nErr={n_err} ErrAddr=0x{err_addr:X}，结果未知且不重试"),
                    1,
                    true,
                    Some(0),
                ),
                &[
                    ("write_status", json!(0)),
                    ("n_err", json!(n_err)),
                    ("err_addr", json!(format!("0x{err_addr:X}"))),
                    ("outcome", json!("unknown")),
                ],
            ));
        }
        if n_addr != plan.addr as u64 || n_bytes != n {
            return Err(with_extra(
                fail(
                    "write_response_invalid",
                    "write",
                    format!(
                        "0x200C AMEM 回显不符：请求 0x{:08X}/{} 字节，响应 nAddr=0x{n_addr:X}/nBytes={n_bytes}",
                        plan.addr, n
                    ),
                    1,
                    true,
                    Some(0),
                ),
                &[("write_status", json!(0)), ("outcome", json!("unknown"))],
            ));
        }
    }

    if !plan.readback {
        // write-only 外设独立规则：禁止对目标地址做统一自动回读（读 FIFO/W1C/读清寄存器会改变状态）。
        if let Err(e) = require_paused(io, "status_after", true) {
            return Err(with_extra(
                e,
                &[("write_status", json!(0)), ("readback", json!(false))],
            ));
        }
        return Ok(json!({
            "ok": true,
            "status": 0,
            "command": "write",
            "addr": plan.addr,
            "address": format!("0x{:08X}", plan.addr),
            "value": plan.value,
            "width": plan.width.label(),
            "width_bytes": n,
            "written": n,
            "data_hex": crate::values::hex_lower(&plan.bytes),
            "target": plan.target,
            "state": "paused",
            "readback": false,
            "readback_verified": false,
            "verified_by": "uvsock_status_and_amem_ack",
            "access_rule": plan.access.label(),
            "evidence": plan.evidence,
            "warning": "按 --periph-mode write-only 独立规则未做内存回读；仅确认写入命令返回 status=0 且 AMEM 无设备错误，不能据此宣称已回读核对寄存器值",
        }));
    }

    let (r_status, r_body) = match io.req(CMD_MEM_READ, &pack_mem_read(plan.addr, n)) {
        Ok(v) => v,
        Err(e) => {
            let ne = normalize_wire_err(e, "write_readback", 1);
            return Err(with_extra(
                ne,
                &[
                    ("stage", json!("write_readback")),
                    ("status", json!(w_status)),
                    ("write_status", json!(w_status)),
                    ("sent", json!(true)),
                    ("outcome", json!("written_unverified")),
                    (
                        "note",
                        json!("写入已发出但回读失败/超时；绝不重发写入，请人工核对内存实际值"),
                    ),
                ],
            ));
        }
    };
    if r_status != 0 {
        return Err(with_extra(
            fail(
                "uvsock_status",
                "write_readback",
                format!(
                    "写入后回读失败：UV_STATUS={r_status} ({})",
                    crate::values::uv_status_text(r_status)
                ),
                1,
                true,
                Some(r_status),
            ),
            &[
                ("write_status", json!(w_status)),
                ("outcome", json!("written_unverified")),
            ],
        ));
    }

    let read_bytes = match crate::memory::parse_amem_chunk(&r_body, plan.addr, n) {
        Ok(b) => b,
        Err(ce) => {
            return Err(with_extra(
                fail(
                    ce.kind,
                    "write_readback",
                    ce.message,
                    1,
                    true,
                    Some(r_status),
                ),
                &[
                    ("write_status", json!(w_status)),
                    ("expected", json!(n)),
                    ("received", json!(ce.received_len)),
                    ("outcome", json!("written_unverified")),
                ],
            ))
        }
    };

    if read_bytes != plan.bytes {
        return Err(with_extra(
            fail(
                "readback_mismatch",
                "write_readback",
                format!(
                    "写后严格回读不一致：期望 {}，实读 {}（可能存在写保护、硬件覆盖、D-Cache 或地址异常；绝不自动重写）",
                    crate::values::hex_lower(&plan.bytes),
                    crate::values::hex_lower(&read_bytes)
                ),
                1,
                true,
                Some(r_status),
            ),
            &[
                ("write_status", json!(w_status)),
                ("expected_hex", json!(crate::values::hex_lower(&plan.bytes))),
                ("actual_hex", json!(crate::values::hex_lower(&read_bytes))),
                ("data_hex", json!(crate::values::hex_lower(&read_bytes))),
                ("verified", json!(false)),
                ("readback", json!(true)),
            ],
        ));
    }

    if let Err(e) = require_paused(io, "status_after", true) {
        return Err(with_extra(
            e,
            &[
                ("write_status", json!(w_status)),
                ("readback_hex", json!(crate::values::hex_lower(&read_bytes))),
            ],
        ));
    }

    Ok(json!({
        "ok": true,
        "status": 0,
        "command": "write",
        "addr": plan.addr,
        "address": format!("0x{:08X}", plan.addr),
        "value": plan.value,
        "width": plan.width.label(),
        "width_bytes": n,
        "written": n,
        "data_hex": crate::values::hex_lower(&plan.bytes),
        "readback_hex": crate::values::hex_lower(&read_bytes),
        "verified": true,
        "readback": true,
        "readback_verified": true,
        "target": plan.target,
        "state": "paused",
        "access_rule": plan.access.label(),
        "evidence": plan.evidence,
    }))
}

// 允许 Value 链式附加字段的小工具（避免大段重复构造）。
trait ValueExt {
    fn pipe_extra(self, pairs: &[(&str, Value)]) -> Value;
}
impl ValueExt for Value {
    fn pipe_extra(self, pairs: &[(&str, Value)]) -> Value {
        with_extra(self, pairs)
    }
}

// ---------------------------------------------------------------------------
// eval 执行（0x200A VSET 求值；可能包含赋值或函数调用）
// ---------------------------------------------------------------------------

fn do_eval<T: Io>(io: &mut T, expr: &str, target: &str) -> Result<Value, Value> {
    require_paused(io, "status_before", false)?;
    io.collect(PRE_DRAIN_MS).map_err(|e| {
        let sent = false;
        with_extra(
            normalize_wire_err(e, "eval_pre_drain", 1),
            &[("sent", json!(sent))],
        )
    })?;

    let (status, body) = match io.req_active(CMD_CALC_EXPRESSION, &pack_vset_expr(expr)) {
        Ok(v) => v,
        Err(e) => {
            let sent = wire_err_sent(&e);
            return Err(with_extra(
                normalize_wire_err(e, "eval", 1),
                &[
                    ("stage", json!("eval")),
                    ("sent", json!(sent)),
                    ("expression", json!(expr)),
                    ("outcome", json!(if sent { "unknown" } else { "not_sent" })),
                    (
                        "note",
                        json!("表达式求值/赋值未获确认，结果未知；工具不会自动重发"),
                    ),
                ],
            ));
        }
    };

    let lines = match io.collect(EVAL_COLLECT_MS) {
        Ok(l) => l,
        Err(e) => {
            return Err(with_extra(
                normalize_wire_err(e, "eval_collect", 1),
                &[
                    ("stage", json!("eval_collect")),
                    ("status", json!(status)),
                    ("sent", json!(true)),
                    ("expression", json!(expr)),
                    ("outcome", json!("unknown")),
                    (
                        "note",
                        json!("表达式已发出，但收集后续异步/窗口回包失败；不能按成功处理且不重发"),
                    ),
                ],
            ));
        }
    };
    let errors = collect_errors(&lines);
    if status != 0 {
        return Err(with_extra(
            fail(
                "uvsock_status",
                "eval",
                format!(
                    "表达式 {expr:?} 求值返回 UV_STATUS={status} ({})",
                    crate::values::uv_status_text(status)
                ),
                1,
                true,
                Some(status),
            ),
            &[
                ("status_text", json!(crate::values::uv_status_text(status))),
                ("expression", json!(expr)),
                ("errors", json!(errors)),
                ("console", json!(lines)),
            ],
        ));
    }
    if !errors.is_empty() {
        return Err(with_extra(
            fail(
                "command_error",
                "eval_async",
                format!(
                    "表达式 {expr:?} 虽返回 status=0，但伴随 Keil 窗口/异步报错（共 {} 条）",
                    errors.len()
                ),
                1,
                true,
                Some(0),
            ),
            &[
                ("expression", json!(expr)),
                ("errors", json!(errors)),
                ("console", json!(lines)),
                ("outcome", json!("reported_with_errors")),
            ],
        ));
    }

    let v = parse_eval_vset(&body).map_err(|msg| {
        with_extra(
            fail(
                "protocol",
                "eval_parse",
                format!("表达式 {expr:?} 返回 status=0 但 VSET 数据无效：{msg}"),
                1,
                true,
                Some(0),
            ),
            &[
                ("expression", json!(expr)),
                ("payload_len", json!(body.len())),
                ("outcome", json!("unknown")),
            ],
        )
    })?;

    if let Err(e) = require_paused(io, "status_after", true) {
        return Err(with_extra(
            e,
            &[
                ("status", json!(0)),
                ("expression", json!(expr)),
                ("value", v.value.clone()),
                ("value_type", json!(v.type_name)),
                ("outcome", json!("state_changed_after_eval")),
            ],
        ));
    }

    let mut out = json!({
        "ok": true,
        "status": 0,
        "command": "eval",
        "expression": expr,
        "value": v.value,
        "value_type": v.type_name,
        "value_raw": v.value_raw,
        "scalar": v.scalar,
        "target": target,
        "state": "paused",
        "sent": true,
        "console": lines,
    });
    if !v.scalar {
        out["note"] =
            json!("非标量/void 结果：value 为 null，请结合 value_type/value_raw 判断，勿当作 0 值");
    }
    Ok(out)
}

fn parse_eval_vset(data: &[u8]) -> Result<crate::values::VsetValue, String> {
    if data.len() >= 4 {
        let vtype = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if vtype == 0 {
            // 仅当完整 16 字节头与 SSTR 边界严格有效时才接受 void 返回，union 不作为数值使用。
            if data.len() < 16 {
                return Err(format!("void VSET 响应过短（{} 字节 < 16）", data.len()));
            }
            let nlen = i32::from_le_bytes([data[12], data[13], data[14], data[15]]);
            if nlen < 0 || 16usize.saturating_add(nlen as usize) > data.len() {
                return Err(format!("void VSET SSTR nLen={nlen} 越界或非法"));
            }
            let raw = &data[16..16 + nlen as usize];
            let name = String::from_utf8_lossy(raw)
                .trim_end_matches('\0')
                .to_string();
            return Ok(crate::values::VsetValue {
                type_name: "void".to_string(),
                value: Value::Null,
                value_raw: name,
                scalar: false,
            });
        }
    }
    crate::values::parse_vset(data)
}

// ---------------------------------------------------------------------------
// cmd 执行（0x2020 任意 Keil 命令窗口命令，独立 --confirm cmd 门禁）
// ---------------------------------------------------------------------------

fn do_cmd<T: Io>(io: &mut T, command: &str, target: &str) -> Result<Value, Value> {
    // 先消费历史窗口/异步缓存，避免把上一次命令的旧报错算到本次头上（与 Python _drain_channels 一致）。
    io.collect(PRE_DRAIN_MS).map_err(|e| {
        with_extra(
            normalize_wire_err(e, "cmd_pre_drain", 1),
            &[("sent", json!(false))],
        )
    })?;

    let (status, body) = match io.req_active(CMD_EXEC_CMD, &pack_exec_cmd_checked(command)) {
        Ok(v) => v,
        Err(e) => {
            let sent = wire_err_sent(&e);
            return Err(with_extra(
                normalize_wire_err(e, "cmd", 1),
                &[
                    ("stage", json!("cmd")),
                    ("sent", json!(sent)),
                    ("command", json!(command)),
                    ("outcome", json!(if sent { "unknown" } else { "not_sent" })),
                    (
                        "note",
                        json!("Keil 命令已尝试下发但未获确认响应，实际副作用未知；绝不自动重发"),
                    ),
                ],
            ));
        }
    };

    let lines = match io.collect(CMD_COLLECT_MS) {
        Ok(l) => l,
        Err(e) => {
            return Err(with_extra(
                normalize_wire_err(e, "cmd_collect", 1),
                &[
                    ("stage", json!("cmd_collect")),
                    ("status", json!(status)),
                    ("sent", json!(true)),
                    ("command", json!(command)),
                    ("outcome", json!("unknown")),
                    (
                        "note",
                        json!(
                            "命令已下发但后续异步/窗口回包读取失败，状态不确定；不能假报成功或重发"
                        ),
                    ),
                ],
            ));
        }
    };

    let mut errors = collect_errors(&lines);
    let body_text = printable_body_text(&body);
    if let Some(ref t) = body_text {
        for line in t.lines() {
            if let Some(code) = line_is_error(line) {
                if !errors
                    .iter()
                    .any(|e| e.get("text").and_then(Value::as_str) == Some(line))
                {
                    errors.push(json!({"code": code, "text": line}));
                }
            }
        }
    }

    if status != 0 {
        return Err(with_extra(
            fail(
                "uvsock_status",
                "cmd",
                format!(
                    "Keil 命令 {command:?} 返回非成功状态 UV_STATUS={status} ({}){}",
                    crate::values::uv_status_text(status),
                    if errors.is_empty() {
                        String::new()
                    } else {
                        format!("，窗口/异步同时报错 {} 条", errors.len())
                    }
                ),
                1,
                true,
                Some(status),
            ),
            &[
                ("status_text", json!(crate::values::uv_status_text(status))),
                ("command", json!(command)),
                ("errors", json!(errors)),
                ("console", json!(lines)),
                ("output_hex", json!(crate::values::hex_lower(&body))),
            ],
        ));
    }

    if !errors.is_empty() {
        return Err(with_extra(
            fail(
                "command_error",
                "cmd_console",
                format!(
                    "Keil 命令 {command:?} 在 UVSOCK 返回 status=0，但命令窗口/异步通道报错：{}",
                    errors
                        .iter()
                        .filter_map(|e| e.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join(" | ")
                ),
                1,
                true,
                Some(0),
            ),
            &[
                ("command", json!(command)),
                ("errors", json!(errors)),
                ("console", json!(lines)),
                ("target", json!(target)),
                ("note", json!("UVSOCK status=0 不代表 Keil 命令窗口执行成功；命令可能部分生效，请核实状态且不会自动重发")),
            ],
        ));
    }

    let mut out = json!({
        "ok": true,
        "status": 0,
        "command": command,
        "target": target,
        "sent": true,
        "console": lines,
    });
    if let Some(t) = body_text {
        out["output"] = json!(t);
    } else if !body.is_empty() {
        out["output_hex"] = json!(crate::values::hex_lower(&body));
        out["output_note"] = json!("响应携带非文本二进制数据，已给 output_hex");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "keildbg-m5-act-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const SAMPLE_MAP: &str = "\
Image Symbol Table
    Local Symbols
    Symbol Name                              Value     Ov Type        Size  Object(Section)
    Heap_Mem                                 0x20001000   Data         512  startup.o(HEAP)
    Stack_Mem                                0x20001200   Data         512  startup.o(STACK)
    Global Symbols
    v0                                       0x20000000   Data         4    main.o
    arr                                      0x20000010   Data         16   main.o
Memory Map of the image
    0x20000000   0x08000000   0x00000010   Data   RW            5    .data               main.o
    0x20000010   0x08000010   0x00000010   Zero   RW            6    .bss                main.o
    0x20001000        -       0x00000200   Zero   RW          100    HEAP                startup.o
    0x20001200        -       0x00000200   Zero   RW          101    STACK               startup.o
Image component sizes
";

    fn write_plan_for(map_path: &std::path::Path, addr: u32, val: u32, width: &str) -> WritePlan {
        parse_write_plan_args(&strings(&[
            &format!("0x{addr:X}"),
            &format!("{val}"),
            width,
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_path.to_string_lossy(),
        ]))
        .expect("valid plan")
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn amem_write_resp(addr: u64, n: u32, nerr: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&addr.to_le_bytes());
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend_from_slice(&nerr.to_le_bytes());
        v
    }

    fn amem_read_resp(addr: u32, data: &[u8]) -> Vec<u8> {
        let mut v = amem_write_resp(addr as u64, data.len() as u32, 0);
        v.extend_from_slice(data);
        v
    }

    fn vset_u32(val: u32, name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&5u32.to_le_bytes()); // VTT_uint
        v.extend_from_slice(&val.to_le_bytes());
        v.extend_from_slice(&[0u8; 4]);
        v.extend_from_slice(&(name.len() as i32).to_le_bytes());
        v.extend_from_slice(name.as_bytes());
        v
    }

    #[derive(Default)]
    struct MockIo {
        states: VecDeque<Result<&'static str, Value>>,
        reqs: VecDeque<Result<(u32, Vec<u8>), Value>>,
        active_reqs: VecDeque<Result<(u32, Vec<u8>), Value>>,
        collects: VecDeque<Result<Vec<String>, Value>>,
        req_calls: Vec<(u32, Vec<u8>)>,
        active_calls: Vec<(u32, Vec<u8>)>,
    }

    impl Io for MockIo {
        fn req(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
            self.req_calls.push((cmd, data.to_vec()));
            self.reqs.pop_front().expect("unexpected req in mock")
        }
        fn req_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
            self.active_calls.push((cmd, data.to_vec()));
            self.active_reqs
                .pop_front()
                .expect("unexpected req_active in mock")
        }
        fn collect(&mut self, _wait_ms: u64) -> Result<Vec<String>, Value> {
            self.collects.pop_front().unwrap_or(Ok(Vec::new()))
        }
        fn state(&mut self) -> Result<&'static str, Value> {
            self.states.pop_front().unwrap_or(Ok("paused"))
        }
    }

    #[test]
    fn param_rejects_before_any_network() {
        // 随机挑一个未监听回环端口：若参数校验漏到联网阶段，错误 kind 会是 connect_failed 而不是 param。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let tmp = TempDir::new();
        let mp = tmp.0.join("m.map");
        std::fs::write(&mp, SAMPLE_MAP).unwrap();
        let mp_s = mp.to_string_lossy().into_owned();

        let cases: Vec<Vec<String>> = vec![
            strings(&[
                "0x20000000",
                "1",
                "w",
                "--target",
                "T1",
                "--ram",
                "0x20000000:0x1000",
            ]),
            strings(&[
                "0xE000ED0C",
                "0x05FA0004",
                "w",
                "--target",
                "T1",
                "--ram",
                "0xE0000000:0x1000",
                "--map",
                &mp_s,
            ]),
            strings(&[
                "0x20000002",
                "1",
                "w",
                "--target",
                "T1",
                "--ram",
                "0x20000000:0x1000",
                "--map",
                &mp_s,
            ]),
            strings(&[
                "0x20000000",
                "256",
                "b",
                "--target",
                "T1",
                "--ram",
                "0x20000000:0x1000",
                "--map",
                &mp_s,
            ]),
        ];
        for a in cases {
            let err = execute("127.0.0.1", port, "write", &a).unwrap_err();
            assert_eq!(err["exit_code"], 2, "{err}");
            assert_eq!(err["sent"], false);
            assert_ne!(err["kind"], "connect_failed");
        }

        for a in [
            strings(&["   ", "--target", "T1"]),
            strings(&["x\0y", "--target", "T1"]),
            strings(&["a".repeat(256).as_str(), "--target", "T1"]),
            strings(&["x=1\ny=2", "--target", "T1"]),
        ] {
            let err = execute("127.0.0.1", port, "eval", &a).unwrap_err();
            assert_eq!(err["exit_code"], 2);
            assert_eq!(err["sent"], false);
        }

        for a in [
            strings(&["", "--target", "T1"]),
            strings(&["   ", "--target", "T1"]),
            strings(&["BL\0BK *", "--target", "T1"]),
            strings(&["BL\nRESET", "--target", "T1"]),
            strings(&[&"x".repeat(256), "--target", "T1"]),
        ] {
            let err = execute("127.0.0.1", port, "cmd", &a).unwrap_err();
            assert_eq!(err["exit_code"], 2);
            assert_eq!(err["sent"], false);
        }

        // 不存在的 --map 或 --project 证据文件：离线 exit_code=2 拒绝，绝不联网
        let missing_map = tmp.0.join("不存在的.map").to_string_lossy().into_owned();
        let e_map = execute(
            "127.0.0.1",
            port,
            "write",
            &strings(&[
                "0x20000000",
                "1",
                "w",
                "--target",
                "T1",
                "--ram",
                "0x20000000:0x1000",
                "--map",
                missing_map.as_str(),
            ]),
        )
        .unwrap_err();
        assert_eq!(e_map["exit_code"], 2);
        assert_eq!(e_map["kind"], "map_read_failed");
        assert_eq!(e_map["sent"], false);
    }

    #[test]
    fn write_requires_paused_and_strict_readback() {
        let tmp = TempDir::new();
        let mp = tmp.0.join("m.map");
        std::fs::write(&mp, SAMPLE_MAP).unwrap();
        let plan = write_plan_for(&mp, 0x2000_0000, 0x1122_3344, "w");

        // running / idle 均拒绝且 0 次 0x200C
        for (st, kind) in [("running", "target_running"), ("idle", "not_debugging")] {
            let mut io = MockIo::default();
            io.states.push_back(Ok(st));
            let err = do_write(&mut io, &plan).unwrap_err();
            assert_eq!(err["kind"], kind);
            assert_eq!(err["sent"], false);
            assert!(io.active_calls.is_empty());
        }

        // 正常写入 + 严格回读一致 + 前后暂停
        let mut io = MockIo::default();
        io.active_reqs
            .push_back(Ok((0, amem_write_resp(0x2000_0000, 4, 0))));
        io.reqs.push_back(Ok((
            0,
            amem_read_resp(0x2000_0000, &[0x44, 0x33, 0x22, 0x11]),
        )));
        let ok = do_write(&mut io, &plan).unwrap();
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["verified"], true);
        assert_eq!(ok["readback_hex"], "44332211");
        assert_eq!(ok["data_hex"], "44332211");
        assert_eq!(io.active_calls.len(), 1);
        assert_eq!(io.active_calls[0].0, CMD_MEM_WRITE);
        assert_eq!(io.active_calls[0].1.len(), 28); // 24 + 4
        assert_eq!(io.req_calls.len(), 1);
        assert_eq!(io.req_calls[0].0, CMD_MEM_READ);
    }

    #[test]
    fn write_never_retries_on_timeout_status_error_or_readback_mismatch() {
        let tmp = TempDir::new();
        let mp = tmp.0.join("m.map");
        std::fs::write(&mp, SAMPLE_MAP).unwrap();
        let plan = write_plan_for(&mp, 0x2000_0000, 0x1122_3344, "w");

        // 1) 发送后超时：0x200C 恰好一次，绝不重放，sent=true, outcome=unknown
        let mut io = MockIo::default();
        io.active_reqs.push_back(Err(json!({"ok": false, "kind": "timeout", "stage": "recv", "error": "timed out", "exit_code": 1})));
        let err = do_write(&mut io, &plan).unwrap_err();
        assert_eq!(err["ok"], false);
        assert_eq!(err["kind"], "timeout");
        assert_eq!(err["exit_code"], 1);
        assert_eq!(err["sent"], true);
        assert_eq!(err["outcome"], "unknown");
        assert_eq!(io.active_calls.len(), 1);
        assert!(io.req_calls.is_empty(), "超时后不得继续读或重写");

        // 2) r_status 非 0 保留原始状态码，0x200C 仅一次
        let mut io = MockIo::default();
        io.active_reqs.push_back(Ok((34, Vec::new())));
        let err = do_write(&mut io, &plan).unwrap_err();
        assert_eq!(err["status"], 34);
        assert_eq!(err["kind"], "uvsock_status");
        assert_eq!(io.active_calls.len(), 1);

        // 3) 回读短读（4 字节只回 2 字节）整次失败，不重写
        let mut io = MockIo::default();
        io.active_reqs
            .push_back(Ok((0, amem_write_resp(0x2000_0000, 4, 0))));
        io.reqs
            .push_back(Ok((0, amem_read_resp(0x2000_0000, &[1, 2]))));
        let err = do_write(&mut io, &plan).unwrap_err();
        assert_eq!(err["kind"], "short_read");
        assert_eq!(err["sent"], true);
        assert_eq!(err["outcome"], "written_unverified");
        assert_eq!(io.active_calls.len(), 1);

        // 4) 回读值不符 -> readback_mismatch，不重写
        let mut io = MockIo::default();
        io.active_reqs
            .push_back(Ok((0, amem_write_resp(0x2000_0000, 4, 0))));
        io.reqs
            .push_back(Ok((0, amem_read_resp(0x2000_0000, &[0xFF; 4]))));
        let err = do_write(&mut io, &plan).unwrap_err();
        assert_eq!(err["kind"], "readback_mismatch");
        assert_eq!(err["expected_hex"], "44332211");
        assert_eq!(err["actual_hex"], "ffffffff");
        assert_eq!(io.active_calls.len(), 1);

        // 5) status=0 但 AMEM nErr!=0 -> device_error 失败
        let mut io = MockIo::default();
        io.active_reqs
            .push_back(Ok((0, amem_write_resp(0x2000_0000, 4, 7))));
        let err = do_write(&mut io, &plan).unwrap_err();
        assert_eq!(err["kind"], "device_error");
        assert_eq!(io.active_calls.len(), 1);
    }

    #[test]
    fn write_only_periph_skips_readback_explicitly() {
        let tmp = TempDir::new();
        let _ = &tmp;
        let plan = parse_write_plan_args(&strings(&[
            "0x40020014",
            "5",
            "w",
            "--target",
            "T1",
            "--periph-range",
            "0x40020000:0x400",
            "--periph-mode",
            "write-only",
            "--periph-source",
            "RM0090 GPIOx_ODR",
        ]))
        .unwrap();
        let mut io = MockIo::default();
        io.active_reqs
            .push_back(Ok((0, amem_write_resp(0x4002_0014, 4, 0))));
        let out = do_write(&mut io, &plan).unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["readback"], false);
        assert_eq!(out["readback_verified"], false);
        assert!(out["warning"].as_str().unwrap().contains("未做内存回读"));
        assert!(
            io.req_calls.is_empty(),
            "write-only 规则严禁发起 0x200B 回读"
        );
        assert_eq!(io.active_calls.len(), 1);
    }

    #[test]
    fn eval_handles_values_async_errors_and_no_retry() {
        // 成功标量
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs
            .push_back(Ok((0, vset_u32(0xDEAD_BEEF, "v1"))));
        io.collects.push_back(Ok(Vec::new())); // post-collect
        let out = do_eval(&mut io, "v1", "T1").unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["value"], json!(0xDEAD_BEEFu32));
        assert_eq!(out["value_type"], "unsigned int");
        assert_eq!(io.active_calls.len(), 1);
        assert_eq!(io.active_calls[0].0, CMD_CALC_EXPRESSION);

        // status != 0 保留原始码
        let mut io = MockIo::default();
        io.active_reqs.push_back(Ok((13, Vec::new())));
        io.collects.push_back(Ok(Vec::new()));
        let err = do_eval(&mut io, "bad(", "T1").unwrap_err();
        assert_eq!(err["status"], 13);
        assert_eq!(err["exit_code"], 1);
        assert_eq!(io.active_calls.len(), 1);

        // status=0 但异步窗口报 *** error 34 -> 不可假成功
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs.push_back(Ok((0, vset_u32(0, ""))));
        io.collects
            .push_back(Ok(vec!["*** error 34: undefined identifier 'x'".into()]));
        let err = do_eval(&mut io, "x", "T1").unwrap_err();
        assert_eq!(err["kind"], "command_error");
        assert_eq!(err["status"], 0);
        assert_eq!(err["ok"], false);
        assert_eq!(io.active_calls.len(), 1);

        // post-collect 超时 -> 状态不确定不可假成功，不重发
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs.push_back(Ok((0, vset_u32(7, ""))));
        io.collects.push_back(Err(
            json!({"kind": "timeout", "stage": "collect", "error": "collect timeout"}),
        ));
        let err = do_eval(&mut io, "1+6", "T1").unwrap_err();
        assert_eq!(err["ok"], false);
        assert_eq!(err["sent"], true);
        assert_eq!(io.active_calls.len(), 1);

        // 历史缓存里的旧错误在 pre-drain 被消费，不误伤本次正常 eval
        let mut io = MockIo::default();
        io.collects
            .push_back(Ok(vec!["*** error 99: old stale error".into()]));
        io.active_reqs.push_back(Ok((0, vset_u32(42, "x"))));
        io.collects.push_back(Ok(Vec::new()));
        assert_eq!(do_eval(&mut io, "x", "T1").unwrap()["value"], json!(42));
    }

    #[test]
    fn cmd_catches_status0_console_and_async_errors_without_replay() {
        // 正常命令 + 窗口回显
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs.push_back(Ok((0, Vec::new())));
        io.collects.push_back(Ok(vec![
            "0: (E 0x08000DB4) 'main.c\\10', CNT=0, enabled".into()
        ]));
        let out = do_cmd(&mut io, "BS main", "T1").unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["status"], 0);
        assert_eq!(io.active_calls.len(), 1);
        assert_eq!(io.active_calls[0].0, CMD_EXEC_CMD);
        assert_eq!(io.active_calls[0].1.len(), 292);
        assert_eq!(&io.active_calls[0].1[32..36], &8i32.to_le_bytes());
        assert_eq!(&io.active_calls[0].1[36..44], b"BS main\0");

        // 典型陷阱：BK 99 在 UVSOCK 回 status=0，但窗口回 *** error 72
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs.push_back(Ok((0, Vec::new())));
        io.collects
            .push_back(Ok(vec!["*** error 72: invalid item number".into()]));
        let err = do_cmd(&mut io, "BK 99", "T1").unwrap_err();
        assert_eq!(err["ok"], false);
        assert_eq!(err["kind"], "command_error");
        assert_eq!(err["status"], 0);
        assert_eq!(err["sent"], true);
        assert_eq!(err["errors"][0]["code"], 72);
        assert_eq!(io.active_calls.len(), 1, "失败绝不自动重发");

        // 非零 status 保留原始状态码
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs.push_back(Ok((13, b"parse error".to_vec())));
        let err = do_cmd(&mut io, "badcmd", "T1").unwrap_err();
        assert_eq!(err["status"], 13);
        assert_eq!(err["exit_code"], 1);

        // 下发后断线/超时：sent=true，outcome=unknown，只发一次
        let mut io = MockIo::default();
        io.collects.push_back(Ok(Vec::new())); // pre-drain
        io.active_reqs.push_back(Err(json!({"kind": "disconnected", "stage": "recv", "error": "peer closed UVSOCK connection (EOF)", "exit_code": 1})));
        let err = do_cmd(&mut io, "RESET", "T1").unwrap_err();
        assert_eq!(err["sent"], true);
        assert_eq!(err["outcome"], "unknown");
        assert_eq!(io.active_calls.len(), 1);
    }

    #[test]
    fn write_arg_options_strict_and_periph_write_only_pack() {
        // 重复 --map、未知选项、缺 --target、非法 --ram 均 exit_code=2
        for args in [
            strings(&[
                "0x20000000",
                "1",
                "w",
                "--target",
                "T1",
                "--map",
                "a.map",
                "--map",
                "b.map",
                "--ram",
                "0x20000000:0x100",
            ]),
            strings(&[
                "0x20000000",
                "1",
                "w",
                "--target",
                "T1",
                "--bogus",
                "1",
                "--ram",
                "0x20000000:0x100",
                "--map",
                "a.map",
            ]),
            strings(&["0x20000000", "1", "w", "--ram", "0x20000000:0x100"]),
            strings(&[
                "0x20000000",
                "1",
                "z",
                "--target",
                "T1",
                "--ram",
                "0x20000000:0x100",
                "--map",
                "a.map",
            ]),
        ] {
            let err = parse_write_plan_args(&args).unwrap_err();
            assert_eq!(err["exit_code"], 2);
            assert_eq!(err["sent"], false);
        }
        assert_eq!(evidence::WriteAccess::Ram.label(), "ram");
        assert_eq!(
            evidence::WriteAccess::PeriphReadback.label(),
            "periph_readback"
        );
    }
}
