//! M1-M2 核心业务：status、read、mem、regs、console、bp list。
//! 仅走 Rust 原生 UVSOCK（crate::wire::Wire），只依赖 std 与 serde_json。
//! 参数校验在连网前完成；read/mem/regs 前后核对暂停状态；拒绝一切假成功。

use std::collections::HashSet;

use serde_json::{json, Map, Value};

use crate::wire::Wire;
use crate::{memory, values};

const CONSOLE_COLLECT_MS: u64 = 200;
pub(crate) const BP_POLL_MS: u64 = 100;
pub(crate) const BP_QUIET_REQUIRED_MS: u64 = 600;
pub(crate) const BP_MAX_POLLS: usize = 45;
const BP_LIST_NOTE: &str =
    "解析自 Keil 命令窗口 BL 输出（0x5020 通道）；number 为 Keil 断点编号。只读查询，不增删断点。";

#[derive(Debug)]
enum CommandSpec {
    Status,
    Read { name: String },
    Mem { addr: u32, len: u32 },
    Regs,
    Console,
    BpList,
}

/// 内部传输抽象：生产环境委托给 Wire，单元测试用脚本化 MockIo，不触网。
trait Transport {
    fn bl_completed_empty(&self) -> bool {
        false
    }
    fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value>;
    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value>;
}

impl Transport for Wire {
    fn bl_completed_empty(&self) -> bool {
        Wire::bl_completed_empty(self)
    }

    fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        Wire::request(self, cmd, data)
    }

    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
        Wire::collect(self, wait_ms)
    }
}

pub fn execute(
    host: &str,
    port: u16,
    cmd: &str,
    args: &[String],
) -> Result<serde_json::Value, serde_json::Value> {
    let spec = parse_command(cmd, args)?;
    let mut wire = Wire::connect(host, port).map_err(|e| normalize_wire_error(e, "connect"))?;
    execute_spec(&mut wire, &spec)
}

#[cfg(windows)]
pub(crate) fn validate_query(cmd: &str, args: &[String]) -> Result<(), Value> {
    parse_query(cmd, args).map(drop)
}

#[cfg(windows)]
fn parse_query(cmd: &str, args: &[String]) -> Result<CommandSpec, Value> {
    let spec = parse_command(cmd, args)?;
    match spec {
        CommandSpec::Status
        | CommandSpec::Mem { .. }
        | CommandSpec::Read { .. }
        | CommandSpec::Regs => Ok(spec),
        _ => Err(param_error("后台连接只允许 status/read/regs/mem")),
    }
}

#[cfg(windows)]
struct ActiveConnection {
    port: u16,
    wire: Wire,
    hints: RegisterHints,
}

#[cfg(windows)]
#[derive(Default)]
pub(crate) struct CachedSession {
    active: Option<ActiveConnection>,
    pub opens: u64,
    pub reused: u64,
}

#[cfg(windows)]
impl CachedSession {
    pub fn port(&self) -> Option<u16> {
        self.active.as_ref().map(|v| v.port)
    }
    pub fn release(&mut self) {
        self.active = None;
    }
    pub fn query(&mut self, port: u16, cmd: &str, args: &[String]) -> Result<Value, Value> {
        let spec = parse_query(cmd, args)?;
        // Take ownership until every check has passed. An error drops the session, never replay it.
        let mut connection = match self
            .active
            .take()
            .filter(|c| c.port == port && c.wire.clean_for_reuse())
        {
            Some(c) => {
                self.reused += 1;
                c
            }
            None => {
                let w = Wire::connect("127.0.0.1", port)
                    .map_err(|e| normalize_wire_error(e, "connect"))?;
                self.opens += 1;
                ActiveConnection {
                    port,
                    wire: w,
                    hints: RegisterHints::default(),
                }
            }
        };
        let result = match spec {
            CommandSpec::Regs => regs_with_hints(&mut connection.wire, &mut connection.hints)?,
            _ => execute_spec(&mut connection.wire, &spec)?,
        };
        if matches!(spec, CommandSpec::Status)
            && !(result["debug"]["ok"] == true
                && result["debug"]["debugging"] == true
                && result["debug"]["running"] == false)
        {
            connection.hints = RegisterHints::default();
        }
        if result.get("ok").and_then(Value::as_bool) == Some(true)
            && connection.wire.clean_for_reuse()
        {
            self.active = Some(connection);
        }
        Ok(result)
    }
}

fn execute_spec<T: Transport>(io: &mut T, spec: &CommandSpec) -> Result<Value, Value> {
    match spec {
        CommandSpec::Status => cmd_status(io),
        CommandSpec::Read { name } => cmd_read(io, name),
        CommandSpec::Mem { addr, len } => cmd_mem(io, *addr, *len),
        CommandSpec::Regs => cmd_regs(io),
        CommandSpec::Console => cmd_console(io),
        CommandSpec::BpList => cmd_bp_list(io),
    }
}

// ---------------------------------------------------------------------------
// 错误对象统一与参数校验（连网前）
// ---------------------------------------------------------------------------

fn base_error(kind: &str, stage: &str, error: impl Into<String>, exit_code: i64) -> Value {
    json!({
        "ok": false,
        "kind": kind,
        "stage": stage,
        "error": error.into(),
        "exit_code": exit_code,
    })
}

fn merge_extra(mut err: Value, extra: &[(&str, Value)]) -> Value {
    if let Value::Object(map) = &mut err {
        for (k, v) in extra {
            if !matches!(*k, "ok" | "kind" | "stage" | "error" | "exit_code") {
                map.insert((*k).to_string(), v.clone());
            }
        }
    }
    err
}

fn param_error(msg: impl Into<String>) -> Value {
    base_error("param", "param", msg, 2)
}

/// 规范化 Wire 返回的错误：保证 5 个统一字段存在且类型正确，保留原始诊断字段。
fn normalize_wire_error(e: Value, default_stage: &str) -> Value {
    match e {
        Value::Object(mut map) => {
            let fallback_text = Value::Object(map.clone()).to_string();
            map.insert("ok".to_string(), Value::Bool(false));
            if !map.get("kind").map(|v| v.is_string()).unwrap_or(false) {
                map.insert("kind".to_string(), json!("transport"));
            }
            if !map.get("stage").map(|v| v.is_string()).unwrap_or(false) {
                map.insert("stage".to_string(), json!(default_stage));
            }
            let has_err = map
                .get("error")
                .and_then(Value::as_str)
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if !has_err {
                map.insert("error".to_string(), json!(fallback_text));
            }
            let ec = map.get("exit_code").and_then(Value::as_i64);
            if ec != Some(1) && ec != Some(2) {
                map.insert("exit_code".to_string(), json!(1));
            }
            Value::Object(map)
        }
        other => {
            let text = other
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| other.to_string());
            base_error("transport", default_stage, text, 1)
        }
    }
}

fn is_c_identifier(s: &str) -> bool {
    if s.is_empty() || s.len() > values::MAX_IDENTIFIER_LEN || !s.is_ascii() {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_command(cmd: &str, args: &[String]) -> Result<CommandSpec, Value> {
    match cmd {
        "status" => {
            if args.is_empty() {
                Ok(CommandSpec::Status)
            } else {
                Err(param_error("status 不接受额外参数"))
            }
        }
        "regs" => {
            if args.is_empty() {
                Ok(CommandSpec::Regs)
            } else {
                Err(param_error("regs 不接受额外参数"))
            }
        }
        "console" => {
            if args.is_empty() {
                Ok(CommandSpec::Console)
            } else {
                Err(param_error("console 不接受额外参数"))
            }
        }
        "read" => {
            if args.len() != 1 {
                return Err(param_error("read 需要且仅需要 1 个变量名参数"));
            }
            let name = args[0].trim();
            if !is_c_identifier(name) {
                return Err(param_error(format!(
                    "非法变量名 {:?}：read 仅接受 ASCII C 标识符（字母或下划线开头，仅含字母/数字/下划线，最长 {} 字符）",
                    args[0],
                    values::MAX_IDENTIFIER_LEN
                )));
            }
            Ok(CommandSpec::Read {
                name: name.to_string(),
            })
        }
        "mem" => {
            if args.len() != 2 {
                return Err(param_error(
                    "mem 需要 2 个参数：<十六进制地址> <十进制字节数>",
                ));
            }
            let addr = memory::parse_hex_addr(&args[0]).map_err(param_error)?;
            let len = memory::parse_dec_len(&args[1]).map_err(param_error)?;
            memory::validate_range(addr, len).map_err(param_error)?;
            Ok(CommandSpec::Mem { addr, len })
        }
        "bp" => {
            if args.len() == 1 && args[0] == "list" {
                Ok(CommandSpec::BpList)
            } else {
                Err(param_error("bp 仅支持只读形式 bp list（args=[\"list\"]）"))
            }
        }
        other => Err(param_error(format!(
            "命令 {other:?} 不在只读范围内（仅支持 status/read/mem/regs/console/bp list）"
        ))),
    }
}

// ---------------------------------------------------------------------------
// 状态校验与暂停核对
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct StatusInfo {
    r_status: u32,
    state: Option<u8>,
    running: bool,
    debugging: bool,
    status_text: String,
    data_hex: String,
}

impl StatusInfo {
    pub(crate) fn state_name(&self) -> &'static str {
        if !self.debugging {
            "idle"
        } else if self.running {
            "running"
        } else {
            "paused"
        }
    }

    pub(crate) fn r_status(&self) -> u32 {
        self.r_status
    }

    pub(crate) fn to_debug_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("ok".to_string(), json!(true));
        obj.insert("status".to_string(), json!(self.r_status));
        obj.insert("status_text".to_string(), json!(self.status_text));
        obj.insert("running".to_string(), json!(self.running));
        obj.insert("debugging".to_string(), json!(self.debugging));
        obj.insert("data".to_string(), json!(self.data_hex));
        if let Some(state) = self.state {
            obj.insert("state".to_string(), json!(state));
            obj.insert("state_text".to_string(), json!(self.status_text));
            obj.insert(
                "note".to_string(),
                json!("state 为 UV_DBG_STATUS 响应 data 低字节：0=已停止,1=执行中。"),
            );
        }
        Value::Object(obj)
    }
}

/// 严格解码 UV_DBG_STATUS：
/// - r_status=0 时必须有 data 且低字节为 0(停止) 或 1(执行)，空或未知字节一律拒绝；
/// - r_status=6 为未调试（status 命令正常返回，读取类命令另行拒绝）；
/// - r_status=11/12 为明确的目标执行中/已停止返回码；
/// - 其余 r_status（尤其是 r_status=1 即 UV_STATUS_FAILED）一律报错，绝不当作运行。
fn query_status<T: Transport>(io: &mut T, stage: &str) -> Result<StatusInfo, Value> {
    let (r_status, data) = io
        .request(values::UV_DBG_STATUS, &[])
        .map_err(|e| normalize_wire_error(e, stage))?;
    decode_status(r_status, &data, stage)
}

pub(crate) fn decode_status(r_status: u32, data: &[u8], stage: &str) -> Result<StatusInfo, Value> {
    let data_hex = values::hex_lower(data);
    match r_status {
        values::UV_STATUS_SUCCESS => match data.first().copied() {
            Some(0) => Ok(StatusInfo {
                r_status,
                state: Some(0),
                running: false,
                debugging: true,
                status_text: "已停止".to_string(),
                data_hex,
            }),
            Some(1) => Ok(StatusInfo {
                r_status,
                state: Some(1),
                running: true,
                debugging: true,
                status_text: "执行中".to_string(),
                data_hex,
            }),
            Some(other) => Err(merge_extra(
                base_error(
                    "status",
                    stage,
                    format!(
                        "UV_DBG_STATUS 返回未知状态码 state={other}（仅 0=停止/1=执行 可确认）"
                    ),
                    1,
                ),
                &[("status", json!(r_status)), ("state", json!(other))],
            )),
            None => Err(merge_extra(
                base_error(
                    "status",
                    stage,
                    "UV_DBG_STATUS 返回 status=0 但状态数据为空，运行状态未知，拒绝假定为已停止",
                    1,
                ),
                &[("status", json!(r_status))],
            )),
        },
        values::UV_STATUS_NOT_DEBUGGING => Ok(StatusInfo {
            r_status,
            state: None,
            running: false,
            debugging: false,
            status_text: "未处于调试状态".to_string(),
            data_hex,
        }),
        values::UV_STATUS_TARGET_EXECUTING => Ok(StatusInfo {
            r_status,
            state: Some(1),
            running: true,
            debugging: true,
            status_text: "执行中".to_string(),
            data_hex,
        }),
        values::UV_STATUS_TARGET_STOPPED => Ok(StatusInfo {
            r_status,
            state: Some(0),
            running: false,
            debugging: true,
            status_text: "已停止".to_string(),
            data_hex,
        }),
        other => Err(merge_extra(
            base_error(
                "uvsock_status",
                stage,
                format!(
                    "UV_DBG_STATUS 返回非成功状态 {other}（{}）",
                    values::uv_status_text(other)
                ),
                1,
            ),
            &[
                ("status", json!(other)),
                ("status_text", json!(values::uv_status_text(other))),
                ("data", json!(data_hex)),
            ],
        )),
    }
}

fn require_paused<T: Transport>(io: &mut T, stage: &str) -> Result<StatusInfo, Value> {
    let st = query_status(io, stage)?;
    if !st.debugging {
        return Err(merge_extra(
            base_error(
                "not_debugging",
                stage,
                format!(
                    "目标未处于调试状态（status={}），读取需已进入 Debug 并暂停",
                    st.r_status
                ),
                1,
            ),
            &[
                ("status", json!(st.r_status)),
                ("debugging", json!(false)),
                ("running", json!(false)),
            ],
        ));
    }
    if st.running {
        return Err(merge_extra(
            base_error(
                "target_running",
                stage,
                "目标正在运行，直接读取会得到陈旧或错位数据；工具不会隐式暂停，请先暂停目标",
                1,
            ),
            &[
                ("status", json!(st.r_status)),
                ("debugging", json!(true)),
                ("running", json!(true)),
            ],
        ));
    }
    Ok(st)
}

// ---------------------------------------------------------------------------
// 命令实现
// ---------------------------------------------------------------------------

fn cmd_status<T: Transport>(io: &mut T) -> Result<Value, Value> {
    let (v_status, v_data) = io
        .request(values::UV_GEN_GET_VERSION, &[])
        .map_err(|e| normalize_wire_error(e, "version"))?;
    if v_status != values::UV_STATUS_SUCCESS {
        return Err(merge_extra(
            base_error(
                "uvsock_status",
                "version",
                format!(
                    "UV_GEN_GET_VERSION 失败：status={v_status} ({})",
                    values::uv_status_text(v_status)
                ),
                1,
            ),
            &[
                ("status", json!(v_status)),
                ("status_text", json!(values::uv_status_text(v_status))),
                ("version_hex", json!(values::hex_lower(&v_data))),
            ],
        ));
    }
    let mut end = v_data.len();
    while end > 0 && v_data[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(merge_extra(
            base_error(
                "protocol",
                "version",
                "UV_GEN_GET_VERSION 返回 status=0 但版本数据为空（或全为 NUL）",
                1,
            ),
            &[
                ("status", json!(v_status)),
                ("version_hex", json!(values::hex_lower(&v_data))),
            ],
        ));
    }
    let mut v_obj = Map::new();
    v_obj.insert("status".to_string(), json!(v_status));
    v_obj.insert("ok".to_string(), json!(true));
    v_obj.insert("version_hex".to_string(), json!(values::hex_lower(&v_data)));
    v_obj.insert(
        "status_text".to_string(),
        json!(values::uv_status_text(v_status)),
    );
    if let Ok(s) = std::str::from_utf8(&v_data[..end]) {
        let s = s.trim();
        if !s.is_empty() && s.chars().all(|c| !c.is_control()) {
            v_obj.insert("version".to_string(), json!(s));
        }
    }

    let st = query_status(io, "status")?;
    Ok(json!({
        "ok": true,
        "uvsock": Value::Object(v_obj),
        "debug": st.to_debug_json(),
    }))
}

enum CalcError {
    Transport(Value),
    Status { code: u32, err: Value },
    Protocol(Value),
}

fn calc_err_value(e: CalcError) -> Value {
    match e {
        CalcError::Transport(v) | CalcError::Protocol(v) | CalcError::Status { err: v, .. } => v,
    }
}

/// 只有明确的名称/符号/语法不支持状态码才允许重试候选或省略可选 sizeof 字段。
fn is_symbol_unavailable_status(code: u32) -> bool {
    matches!(
        code,
        values::UV_STATUS_INVALID_NAME
            | values::UV_STATUS_NOT_FOUND
            | values::UV_STATUS_PARSE_ERROR
    )
}

fn calc_expression<T: Transport>(
    io: &mut T,
    expr: &str,
    stage: &str,
) -> Result<values::VsetValue, CalcError> {
    let req = values::pack_vset(expr);
    let (status, payload) = io
        .request(values::UV_DBG_CALC_EXPRESSION, &req)
        .map_err(|e| CalcError::Transport(normalize_wire_error(e, stage)))?;
    if status != values::UV_STATUS_SUCCESS {
        let err = merge_extra(
            base_error(
                "uvsock_status",
                stage,
                format!(
                    "表达式 {expr:?} 求值失败：UV_STATUS={status} ({})",
                    values::uv_status_text(status)
                ),
                1,
            ),
            &[
                ("status", json!(status)),
                ("status_text", json!(values::uv_status_text(status))),
                ("expression", json!(expr)),
            ],
        );
        return Err(CalcError::Status { code: status, err });
    }
    values::parse_vset(&payload).map_err(|msg| {
        CalcError::Protocol(merge_extra(
            base_error(
                "protocol",
                stage,
                format!("表达式 {expr:?} 的 VSET 响应无效：{msg}"),
                1,
            ),
            &[
                ("status", json!(status)),
                ("expression", json!(expr)),
                ("payload_len", json!(payload.len())),
            ],
        ))
    })
}

fn do_mem_read<T: Transport>(io: &mut T, addr: u32, len: u32) -> Result<Vec<u8>, Value> {
    memory::validate_range(addr, len).map_err(param_error)?;
    let mut out = Vec::with_capacity(len as usize);
    let mut offset = 0u32;
    while offset < len {
        let chunk = memory::CHUNK_SIZE.min(len - offset);
        let chunk_addr = addr + offset;
        let req = memory::pack_mem_read(chunk_addr, chunk);
        let (status, payload) = io.request(values::UV_DBG_MEM_READ, &req).map_err(|e| {
            merge_extra(
                normalize_wire_error(e, "mem_read"),
                &[
                    ("addr", json!(addr)),
                    ("n_bytes", json!(len)),
                    ("chunk_addr", json!(chunk_addr)),
                    ("offset", json!(offset)),
                ],
            )
        })?;

        if status != values::UV_STATUS_SUCCESS {
            return Err(merge_extra(
                base_error(
                    "uvsock_status",
                    "mem_read",
                    format!(
                        "读内存失败：块起始 0x{chunk_addr:08X}（偏移 {offset}）请求 {chunk} 字节，UV_STATUS={status} ({})；本块实收 0 字节，整次读取判失败",
                        values::uv_status_text(status)
                    ),
                    1,
                ),
                &[
                    ("status", json!(status)),
                    ("status_text", json!(values::uv_status_text(status))),
                    ("addr", json!(addr)),
                    ("n_bytes", json!(len)),
                    ("chunk_addr", json!(chunk_addr)),
                    ("offset", json!(offset)),
                    ("expected", json!(chunk)),
                    ("received", json!(0)),
                    ("completed_bytes", json!(out.len())),
                ],
            ));
        }

        match memory::parse_amem_chunk(&payload, chunk_addr, chunk) {
            Ok(bytes) => {
                out.extend_from_slice(&bytes);
                offset += chunk;
            }
            Err(ce) => {
                let mut extra = vec![
                    ("status", json!(status)),
                    ("status_text", json!(values::uv_status_text(status))),
                    ("addr", json!(addr)),
                    ("n_bytes", json!(len)),
                    ("chunk_addr", json!(chunk_addr)),
                    ("offset", json!(offset)),
                    ("expected", json!(chunk)),
                    ("received", json!(ce.received_len)),
                    ("completed_bytes", json!(out.len())),
                ];
                if let Some(d) = ce.declared_len {
                    extra.push(("declared", json!(d)));
                }
                if let Some(a) = ce.resp_addr {
                    extra.push(("resp_addr", json!(a)));
                }
                if let Some(a) = ce.err_addr {
                    extra.push(("err_addr", json!(a)));
                }
                if let Some(n) = ce.n_err {
                    extra.push(("n_err", json!(n)));
                }
                let msg = format!(
                    "{}（失败位置偏移 {}，该块实收 {} / {} 字节；整次读取判失败）",
                    ce.message, offset, ce.received_len, chunk
                );
                return Err(merge_extra(base_error(ce.kind, "mem_read", msg, 1), &extra));
            }
        }
    }

    if out.len() != len as usize {
        return Err(base_error(
            "short_read",
            "mem_read",
            format!("汇总长度不符：请求 {len} 字节，累计实收 {} 字节", out.len()),
            1,
        ));
    }
    Ok(out)
}

fn cmd_mem<T: Transport>(io: &mut T, addr: u32, len: u32) -> Result<Value, Value> {
    require_paused(io, "status_before")?;
    let data = do_mem_read(io, addr, len)?;
    require_paused(io, "status_after")?;

    let mut obj = Map::new();
    obj.insert("status".to_string(), json!(values::UV_STATUS_SUCCESS));
    obj.insert("ok".to_string(), json!(true));
    obj.insert("addr".to_string(), json!(addr));
    obj.insert("n_bytes".to_string(), json!(len));
    obj.insert("data_hex".to_string(), json!(values::hex_lower(&data)));
    obj.insert("ascii".to_string(), json!(values::to_ascii(&data)));
    if data.iter().all(|&b| b == 0x00) {
        obj.insert("suspicious".to_string(), json!("all_zero"));
        obj.insert(
            "warning".to_string(),
            json!(format!(
                "读取结果全为 0x00（{len} 字节）：仅标记可疑，不据此判失败；请核对地址出处、外设时钟/供电及探针状态"
            )),
        );
    } else if data.iter().all(|&b| b == 0xFF) {
        obj.insert("suspicious".to_string(), json!("all_ff"));
        obj.insert(
            "warning".to_string(),
            json!(format!(
                "读取结果全为 0xFF（{len} 字节）：仅标记可疑，不据此判失败；请核对地址是否映射、Flash/外设状态及探针连接"
            )),
        );
    }
    Ok(Value::Object(obj))
}

fn cmd_read<T: Transport>(io: &mut T, name: &str) -> Result<Value, Value> {
    require_paused(io, "status_before")?;

    let addr_expr = format!("&{name}");
    let addr_r = calc_expression(io, &addr_expr, "read").map_err(calc_err_value)?;
    let addr_u64 = values::value_as_u64(&addr_r.value).ok_or_else(|| {
        base_error(
            "protocol",
            "read",
            format!("{addr_expr} 未返回整数地址：{}", addr_r.value),
            1,
        )
    })?;
    if addr_u64 > u32::MAX as u64 {
        return Err(base_error(
            "address_mismatch",
            "read",
            format!("变量 {name} 地址 0x{addr_u64:X} 超出 32 位地址空间"),
            1,
        ));
    }
    let addr_u32 = addr_u64 as u32;

    // 值必须读取成功；旧版在 &name 成功而 name 失败时仍返回 ok=true 且无 value，这里禁止。
    let val_r = calc_expression(io, name, "read").map_err(calc_err_value)?;

    let mut size_bytes: Option<u64> = None;
    let mut mem_fields: Option<(String, String)> = None;
    let mut truncate_warning: Option<String> = None;
    let sizeof_expr = format!("sizeof({name})");
    match calc_expression(io, &sizeof_expr, "read") {
        Ok(sz_r) => {
            let sz = values::value_as_u64(&sz_r.value).ok_or_else(|| {
                base_error(
                    "protocol",
                    "read",
                    format!("{sizeof_expr} 返回值非整数：{}", sz_r.value),
                    1,
                )
            })?;
            if sz == 0 {
                return Err(base_error(
                    "protocol",
                    "read",
                    format!("{sizeof_expr} 返回 0，字节大小非法"),
                    1,
                ));
            }
            size_bytes = Some(sz);
            let cap = sz.min(16 * 1024);
            if addr_u64 + cap > memory::ADDRESS_SPACE_SIZE {
                return Err(base_error(
                    "address_mismatch",
                    "read",
                    format!("变量 {name} 内存区间 0x{addr_u64:X}+{cap} 超出 32 位地址空间"),
                    1,
                ));
            }
            let bytes = do_mem_read(io, addr_u32, cap as u32)?;
            mem_fields = Some((values::hex_lower(&bytes), values::to_ascii(&bytes)));
            if sz > cap {
                truncate_warning = Some(format!(
                    "变量 {name} 大小 {sz} 字节超过单次回读上限 {cap} 字节：memory_hex 仅为前 {cap} 字节（已截断）"
                ));
            }
        }
        Err(CalcError::Status { code, .. }) if is_symbol_unavailable_status(code) => {
            // 仅明确的名称/语法不支持时省略可选 size_bytes / memory_hex 字段。
        }
        Err(e) => {
            // sizeof 的 VSET 解析失败、设备报错、协议错误、传输错误均整次失败，绝不吞掉。
            return Err(calc_err_value(e));
        }
    }

    if !val_r.scalar && mem_fields.is_none() {
        return Err(merge_extra(
            base_error(
                "protocol",
                "read",
                format!(
                    "变量 {name} 为 {} 复合类型，且未能读取到内存字节，拒绝空值假成功",
                    val_r.type_name
                ),
                1,
            ),
            &[
                ("name", json!(name)),
                ("value_type", json!(val_r.type_name)),
            ],
        ));
    }

    require_paused(io, "status_after")?;

    let mut obj = Map::new();
    obj.insert("ok".to_string(), json!(true));
    obj.insert("status".to_string(), json!(values::UV_STATUS_SUCCESS));
    obj.insert("name".to_string(), json!(name));
    obj.insert("address".to_string(), json!(format!("0x{addr_u64:x}")));
    obj.insert("value".to_string(), val_r.value);
    obj.insert("value_type".to_string(), json!(val_r.type_name));
    obj.insert("value_raw".to_string(), json!(val_r.value_raw));
    if let Some(sz) = size_bytes {
        obj.insert("size_bytes".to_string(), json!(sz));
    }
    if let Some((hx, asc)) = mem_fields {
        obj.insert("memory_hex".to_string(), json!(hx));
        obj.insert("ascii".to_string(), json!(asc));
    }
    if let Some(w) = truncate_warning {
        obj.insert("memory_truncated".to_string(), json!(true));
        obj.insert("memory_read_bytes".to_string(), json!(16 * 1024));
        obj.insert("warning".to_string(), json!(w));
    }
    Ok(Value::Object(obj))
}

// Only candidate indices live with the TCP connection. Never store register values.
#[derive(Default)]
struct RegisterHints([usize; 3]);

fn cmd_regs<T: Transport>(io: &mut T) -> Result<Value, Value> {
    regs_with_hints(io, &mut RegisterHints::default())
}

fn regs_with_hints<T: Transport>(io: &mut T, hints: &mut RegisterHints) -> Result<Value, Value> {
    const REG_CANDIDATES: [(&str, [&str; 3]); 3] = [
        ("pc", ["__currentPC()", "PC", "R15"]),
        ("lr", ["__currentLR()", "LR", "R14"]),
        ("sp", ["__currentSP()", "SP", "R13"]),
    ];

    require_paused(io, "status_before")?;
    let mut regs = Map::new();
    let mut learned = RegisterHints::default();
    for (slot, (name, exprs)) in REG_CANDIDATES.into_iter().enumerate() {
        let mut found: Option<Value> = None;
        // Move the successful expression to the front; preserve fallback order.
        let first = hints.0[slot];
        for index in std::iter::once(first).chain((0..exprs.len()).filter(|&i| i != first)) {
            let expr = exprs[index];
            match calc_expression(io, expr, "regs") {
                Ok(v) => {
                    if v.value.is_i64() || v.value.is_u64() {
                        learned.0[slot] = index;
                        found = Some(v.value);
                        break;
                    }
                    return Err(base_error(
                        "protocol",
                        "regs",
                        format!("寄存器 {name} 候选表达式 {expr} 返回非整数值：{}", v.value),
                        1,
                    ));
                }
                Err(CalcError::Status { code, .. }) if is_symbol_unavailable_status(code) => {
                    continue;
                }
                Err(e) => {
                    // 设备错误、未调试、超时、协议错误等一律立即失败，不借换候选掩盖。
                    return Err(calc_err_value(e));
                }
            }
        }
        let Some(val) = found else {
            return Err(merge_extra(
                base_error(
                    "registers",
                    "regs",
                    format!("无法读取寄存器 {name}：所有候选表达式均明确不可用（三项缺一不可）"),
                    1,
                ),
                &[
                    ("status", json!(values::UV_STATUS_INVALID_NAME)),
                    ("missing", json!([name])),
                ],
            ));
        };
        regs.insert(name.to_string(), val);
    }
    require_paused(io, "status_after")?;

    if !(regs.contains_key("pc") && regs.contains_key("lr") && regs.contains_key("sp")) {
        return Err(merge_extra(
            base_error(
                "registers",
                "regs",
                "PC/LR/SP 三项寄存器未全部读取成功，拒绝部分值冒充成功",
                1,
            ),
            &[
                ("status", json!(values::UV_STATUS_INVALID_NAME)),
                (
                    "status_text",
                    json!("无法读取寄存器（未处于调试状态或表达式不可用）"),
                ),
                ("registers", Value::Object(Map::new())),
            ],
        ));
    }

    let mut out = Map::new();
    out.insert("status".to_string(), json!(values::UV_STATUS_SUCCESS));
    out.insert("ok".to_string(), json!(true));
    *hints = learned;
    out.insert("registers".to_string(), Value::Object(regs.clone()));
    for (k, v) in regs {
        out.insert(k, v);
    }
    Ok(Value::Object(out))
}

fn cmd_console<T: Transport>(io: &mut T) -> Result<Value, Value> {
    let lines = io
        .collect(CONSOLE_COLLECT_MS)
        .map_err(|e| normalize_wire_error(e, "console"))?;
    Ok(Value::Array(
        lines
            .into_iter()
            .map(|text| json!({"type": "output", "text": text}))
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// BL 输出解析与窗口报错识别（手写解析，替代 regex，仅使用 std）
// ---------------------------------------------------------------------------

fn skip_ws(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && b[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

/// 对应旧 _CMD_ERROR_RE：\*\*\*\s*error\s+(\d+)\s*:\s*(.*)（不区分大小写）。
pub(crate) fn find_cmd_error(text: &str) -> Option<(u64, String)> {
    let b = text.as_bytes();
    let mut i = 0;
    while i + 3 <= b.len() {
        if &b[i..i + 3] != b"***" {
            i += 1;
            continue;
        }
        let mut j = skip_ws(b, i + 3);
        if j + 5 > b.len() || !b[j..j + 5].eq_ignore_ascii_case(b"error") {
            i += 3;
            continue;
        }
        j += 5;
        if j >= b.len() || !b[j].is_ascii_whitespace() {
            i += 3;
            continue;
        }
        j = skip_ws(b, j);
        let d0 = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j == d0 {
            i += 3;
            continue;
        }
        let code: u64 = match text[d0..j].parse() {
            Ok(c) => c,
            Err(_) => {
                i += 3;
                continue;
            }
        };
        j = skip_ws(b, j);
        if j >= b.len() || b[j] != b':' {
            i += 3;
            continue;
        }
        j += 1;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        let msg = text[j..].trim().to_string();
        return Some((code, msg));
    }
    None
}

pub(crate) fn is_bl_echo(line: &str) -> bool {
    let mut t = line.trim();
    if let Some(rest) = t.strip_prefix('>') {
        t = rest.trim();
    }
    t.eq_ignore_ascii_case("BL")
}

pub(crate) fn is_empty_notice(line: &str) -> bool {
    let lower = line.trim_start_matches(['>', ' ']).to_ascii_lowercase();
    lower.starts_with("no breakpoint")
        || lower.starts_with("0 breakpoint")
        || lower.starts_with("无断点")
        || lower.starts_with("没有断点")
}

pub(crate) fn is_numbered_bp_line(line: &str) -> bool {
    let b = line.trim_start().as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i > 0 && i < b.len() && b[i] == b':'
}

/// 对应旧 _BP_LINE_RE 与 parse_breakpoint_table 字段。
pub(crate) fn parse_bp_line(line: &str) -> Option<Value> {
    let b = line.as_bytes();
    let n = b.len();
    let mut pos = skip_ws(b, 0);

    let num_start = pos;
    while pos < n && b[pos].is_ascii_digit() {
        pos += 1;
    }
    if pos == num_start {
        return None;
    }
    let number: u64 = line[num_start..pos].parse().ok()?;
    if pos >= n || b[pos] != b':' {
        return None;
    }
    pos = skip_ws(b, pos + 1);
    if pos >= n || b[pos] != b'(' {
        return None;
    }
    pos = skip_ws(b, pos + 1);

    let kind_start = pos;
    while pos < n && b[pos].is_ascii_alphabetic() {
        pos += 1;
    }
    if pos == kind_start {
        return None;
    }
    let kind_raw = &line[kind_start..pos];
    pos = skip_ws(b, pos);

    let mut access: Option<String> = None;
    if pos + 2 <= n && b[pos].is_ascii_alphabetic() && b[pos + 1].is_ascii_alphabetic() {
        let after_acc = skip_ws(b, pos + 2);
        if after_acc + 2 <= n && &b[after_acc..after_acc + 2] == b"0x" {
            access = Some(line[pos..pos + 2].to_ascii_uppercase());
            pos = after_acc;
        }
    }

    if pos + 2 > n || b[pos] != b'0' || b[pos + 1] != b'x' {
        return None;
    }
    let addr_start = pos;
    pos += 2;
    let hex_start = pos;
    while pos < n && b[pos].is_ascii_hexdigit() {
        pos += 1;
    }
    if pos == hex_start {
        return None;
    }
    let address = line[addr_start..pos].to_string();

    let extra_start = pos;
    let close_paren = b[pos..].iter().position(|&c| c == b')')? + pos;
    let extra = &line[extra_start..close_paren];
    pos = close_paren + 1;

    let length: Option<u64> = extra.find("len=").and_then(|idx| {
        let s = &extra[idx + 4..];
        let sb = s.as_bytes();
        let mut k = 0;
        while k < sb.len() && sb[k].is_ascii_digit() {
            k += 1;
        }
        if k == 0 {
            None
        } else {
            s[..k].parse().ok()
        }
    });

    pos = skip_ws(b, pos);
    if pos >= n || b[pos] != b'\'' {
        return None;
    }
    pos += 1;
    let expr_start = pos;
    let close_quote = b[pos..].iter().position(|&c| c == b'\'')? + pos;
    let expr = line[expr_start..close_quote].to_string();
    pos = close_quote + 1;

    let mut count: Option<u64> = None;
    let mut p1 = skip_ws(b, pos);
    if p1 < n && b[p1] == b',' {
        p1 = skip_ws(b, p1 + 1);
        if p1 + 4 <= n && &b[p1..p1 + 4] == b"CNT=" {
            p1 += 4;
            let c0 = p1;
            while p1 < n && b[p1].is_ascii_digit() {
                p1 += 1;
            }
            if p1 > c0 {
                if let Ok(c) = line[c0..p1].parse::<u64>() {
                    count = Some(c);
                    pos = p1;
                }
            }
        }
    }

    let mut state: Option<&str> = None;
    let mut p2 = skip_ws(b, pos);
    if p2 < n && b[p2] == b',' {
        p2 = skip_ws(b, p2 + 1);
        let s0 = p2;
        while p2 < n && (b[p2].is_ascii_alphanumeric() || b[p2] == b'_') {
            p2 += 1;
        }
        if p2 > s0 {
            state = Some(&line[s0..p2]);
        }
    }

    let kind = if kind_raw.to_ascii_uppercase().starts_with('A') {
        "access"
    } else {
        "exec"
    };
    let enabled = state
        .map(|s| !s.eq_ignore_ascii_case("disabled"))
        .unwrap_or(true);

    Some(json!({
        "number": number,
        "kind": kind,
        "access": access.map(Value::String).unwrap_or(Value::Null),
        "address": address,
        "length": length.map(|v| json!(v)).unwrap_or(Value::Null),
        "expr": expr,
        "count": count.map(|v| json!(v)).unwrap_or(Value::Null),
        "enabled": enabled,
        "raw": line.trim(),
    }))
}

fn bp_dedup_key(v: &Value) -> (u64, String, String, String) {
    (
        v.get("number").and_then(Value::as_u64).unwrap_or(0),
        v.get("address")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        v.get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        v.get("expr")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    )
}

pub(crate) fn looks_like_text_payload(payload: &[u8]) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    let mut end = payload.len();
    while end > 0 && payload[end - 1] == 0 {
        end -= 1;
    }
    let body = &payload[..end];
    let s = std::str::from_utf8(body).ok()?;
    if s.trim().is_empty() {
        return None;
    }
    let total = s.chars().count();
    let ok_chars = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        .count();
    if ok_chars * 10 >= total * 9 {
        Some(s.to_string())
    } else {
        None
    }
}

fn cmd_bp_list<T: Transport>(io: &mut T) -> Result<Value, Value> {
    // BL 读取 Keil 断点表，不要求目标暂停，但必须在调试会话中，避免未调试时把空回显当空表。
    let st = query_status(io, "status_before")?;
    if !st.debugging {
        return Err(merge_extra(
            base_error(
                "not_debugging",
                "status_before",
                format!("未处于调试状态（status={}），无法获取断点表", st.r_status),
                1,
            ),
            &[("status", json!(st.r_status)), ("debugging", json!(false))],
        ));
    }

    // 先排空连接后、BL 之前的本地缓存，只统计本次 BL 之后产生的文本。
    io.collect(0)
        .map_err(|e| normalize_wire_error(e, "bp_list"))?;

    // 只发送固定 BL，绝不发送用户输入或其他断点命令。
    let bl_cmd = values::pack_exec_cmd("BL");
    let (bl_status, bl_payload) = io
        .request(values::UV_DBG_EXEC_CMD, &bl_cmd)
        .map_err(|e| normalize_wire_error(e, "bp_list"))?;

    if bl_status != values::UV_STATUS_SUCCESS {
        let late = io.collect(BP_POLL_MS).unwrap_or_default();
        let mut msg = format!(
            "BL 命令返回非成功状态 {bl_status} ({})",
            values::uv_status_text(bl_status)
        );
        for item in &late {
            if let Some((c, m)) = find_cmd_error(item) {
                msg.push_str(&format!("；命令窗口 error {c}: {m}"));
            }
        }
        return Err(merge_extra(
            base_error("uvsock_status", "bp_list", msg, 1),
            &[
                ("status", json!(bl_status)),
                ("status_text", json!(values::uv_status_text(bl_status))),
                ("console", json!(late)),
            ],
        ));
    }

    let mut pending_lines: Vec<String> = Vec::new();
    if let Some(txt) = looks_like_text_payload(&bl_payload) {
        for piece in txt.lines() {
            let t = piece.trim();
            if !t.is_empty() {
                pending_lines.push(t.to_string());
            }
        }
    }

    let mut all_console: Vec<String> = Vec::new();
    let mut bps: Vec<Value> = Vec::new();
    let mut seen_bp_keys: HashSet<(u64, String, String, String)> = HashSet::new();
    let mut unparsed: Vec<String> = Vec::new();
    let mut saw_echo = false;
    let mut saw_empty_notice = false;
    let mut confirmed = false;
    let mut quiet_ms: u64 = 0;

    for _ in 0..BP_MAX_POLLS {
        let batch = io
            .collect(BP_POLL_MS)
            .map_err(|e| normalize_wire_error(e, "bp_list"))?;
        all_console.extend(batch.iter().cloned());

        let mut round_lines = std::mem::take(&mut pending_lines);
        for item in &batch {
            for piece in item.split('\n') {
                let t = piece.trim();
                if !t.is_empty() {
                    round_lines.push(t.to_string());
                }
            }
        }

        if round_lines.is_empty() {
            quiet_ms = quiet_ms.saturating_add(BP_POLL_MS);
        } else {
            quiet_ms = 0;
        }

        let mut errors: Vec<Value> = Vec::new();
        for line in round_lines {
            if let Some((code, msg)) = find_cmd_error(&line) {
                errors.push(json!({
                    "code": code,
                    "message": msg,
                    "text": line,
                }));
            }
            if is_bl_echo(&line) {
                saw_echo = true;
            }
            if let Some(bp) = parse_bp_line(&line) {
                if seen_bp_keys.insert(bp_dedup_key(&bp)) {
                    bps.push(bp);
                }
            } else {
                if is_empty_notice(&line) {
                    saw_empty_notice = true;
                }
                if is_numbered_bp_line(&line) {
                    unparsed.push(line);
                }
            }
        }

        if !errors.is_empty() {
            let summary: Vec<String> = errors
                .iter()
                .map(|e| {
                    format!(
                        "error {}: {}",
                        e["code"].as_u64().unwrap_or(0),
                        e["message"].as_str().unwrap_or("")
                    )
                })
                .collect();
            return Err(merge_extra(
                base_error(
                    "command_error",
                    "bp_list",
                    format!("命令窗口报错：{}", summary.join("；")),
                    1,
                ),
                &[
                    ("status", json!(bl_status)),
                    ("errors", Value::Array(errors)),
                    ("console", json!(all_console)),
                ],
            ));
        }

        // 新旧 Keil 的空表证据都必须等够静默窗口，不能在收到完成帧时提前返回。
        if quiet_ms >= BP_QUIET_REQUIRED_MS
            && (!bps.is_empty()
                || saw_empty_notice
                || (saw_echo && bl_payload.is_empty() && io.bl_completed_empty()))
        {
            confirmed = true;
            break;
        }
    }

    if !unparsed.is_empty() {
        return Err(merge_extra(
            base_error(
                "bp_list_parse",
                "bp_list",
                format!(
                    "BL 输出包含 {} 行无法按格式解析的编号断点行，拒绝冒充空表或完整结果",
                    unparsed.len()
                ),
                1,
            ),
            &[
                ("status", json!(bl_status)),
                ("unparsed", json!(unparsed)),
                ("console", json!(all_console)),
            ],
        ));
    }

    let uniq = bps;
    if confirmed {
        return Ok(json!({
            "ok": true,
            "count": uniq.len(),
            "breakpoints": uniq,
            "console": all_console,
            "errors": [],
            "note": BP_LIST_NOTE,
        }));
    }

    let reason = if !uniq.is_empty() {
        format!(
            "BL 输出在最大收集时限内持续有内容，静默观察不足 {}ms（实际 {}ms），断点表完整性未确认",
            BP_QUIET_REQUIRED_MS, quiet_ms
        )
    } else if saw_empty_notice {
        format!(
            "收到无断点提示但其后静默观察不足 {}ms（实际 {}ms），无法排除延迟条目",
            BP_QUIET_REQUIRED_MS, quiet_ms
        )
    } else if saw_echo {
        "仅收到 BL 命令回显但未收到断点条目或显式无断点消息，回显本身不能证明空表".to_string()
    } else {
        "BL 已发送但限定时间内未收到断点行或显式无断点消息，延迟/空响应不能冒充无断点".to_string()
    };
    Err(merge_extra(
        base_error("bp_list_timeout", "bp_list", reason, 1),
        &[
            ("status", json!(bl_status)),
            ("saw_bl_echo", json!(saw_echo)),
            ("quiet_ms", json!(quiet_ms)),
            ("parsed_so_far", json!(uniq.len())),
            ("console", json!(all_console)),
            ("errors", json!([])),
        ],
    ))
}

// ---------------------------------------------------------------------------
// 单元测试（脚本化 Transport，不连接 Keil、不连硬件）
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    type CheckFn = fn(&[u8]) -> bool;

    struct Exp {
        cmd: u32,
        check: Option<CheckFn>,
        result: Result<(u32, Vec<u8>), Value>,
    }

    struct MockIo {
        expected: VecDeque<Exp>,
        collects: VecDeque<Result<Vec<String>, Value>>,
        calls: Vec<(u32, Vec<u8>)>,
        collect_waits: Vec<u64>,
    }

    impl MockIo {
        fn new() -> Self {
            Self {
                expected: VecDeque::new(),
                collects: VecDeque::new(),
                calls: Vec::new(),
                collect_waits: Vec::new(),
            }
        }

        fn req(mut self, cmd: u32, status: u32, payload: Vec<u8>) -> Self {
            self.expected.push_back(Exp {
                cmd,
                check: None,
                result: Ok((status, payload)),
            });
            self
        }

        fn req_check(mut self, cmd: u32, check: CheckFn, status: u32, payload: Vec<u8>) -> Self {
            self.expected.push_back(Exp {
                cmd,
                check: Some(check),
                result: Ok((status, payload)),
            });
            self
        }

        fn req_err(mut self, cmd: u32, err: Value) -> Self {
            self.expected.push_back(Exp {
                cmd,
                check: None,
                result: Err(err),
            });
            self
        }

        /// batches[0] 对应 bp list 的 BL 前预排空 collect(0)，后续对应 BL 后轮询。
        fn collects(mut self, batches: Vec<Vec<&str>>) -> Self {
            for b in batches {
                self.collects
                    .push_back(Ok(b.into_iter().map(str::to_string).collect()));
            }
            self
        }

        fn done(&self) {
            assert!(
                self.expected.is_empty(),
                "还有 {} 个预期请求未执行（剩余 cmd={:?}）",
                self.expected.len(),
                self.expected.front().map(|e| e.cmd)
            );
        }

        fn count_cmd(&self, cmd: u32) -> usize {
            self.calls.iter().filter(|(c, _)| *c == cmd).count()
        }
    }

    impl Transport for MockIo {
        fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
            self.calls.push((cmd, data.to_vec()));
            let exp = self
                .expected
                .pop_front()
                .unwrap_or_else(|| panic!("未预期的请求 cmd=0x{cmd:04X}, len={}", data.len()));
            assert_eq!(
                exp.cmd, cmd,
                "请求顺序不符：期望 0x{:04X}，实际 0x{cmd:04X}",
                exp.cmd
            );
            if let Some(check) = exp.check {
                assert!(check(data), "请求 data 不符合预期检查：cmd=0x{cmd:04X}");
            }
            exp.result
        }

        fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
            self.collect_waits.push(wait_ms);
            self.collects.pop_front().unwrap_or_else(|| Ok(Vec::new()))
        }
    }

    fn vset_num(val_type: u32, raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&val_type.to_le_bytes());
        let mut union = [0u8; 8];
        let n = raw.len().min(8);
        union[..n].copy_from_slice(&raw[..n]);
        out.extend_from_slice(&union);
        out.extend_from_slice(&0i32.to_le_bytes());
        out
    }

    fn vset_u32(v: u32) -> Vec<u8> {
        vset_num(5, &v.to_le_bytes())
    }

    fn amem(addr: u64, declared: u32, n_err: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(24 + data.len());
        v.extend_from_slice(&addr.to_le_bytes());
        v.extend_from_slice(&declared.to_le_bytes());
        v.extend_from_slice(&addr.to_le_bytes());
        v.extend_from_slice(&n_err.to_le_bytes());
        v.extend_from_slice(data);
        v
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    fn expect_param_err(cmd: &str, args: &[&str]) {
        let a: Vec<String> = args.iter().map(|x| s(x)).collect();
        let err =
            execute("127.0.0.1", 9, cmd, &a).expect_err("参数错误必须返回 Err 且不进入网络连接");
        assert_eq!(err["ok"], json!(false), "{err}");
        assert_eq!(err["kind"], json!("param"), "{err}");
        assert_eq!(err["stage"], json!("param"), "{err}");
        assert_eq!(err["exit_code"], json!(2), "{err}");
        assert!(err["error"]
            .as_str()
            .map(|x| !x.is_empty())
            .unwrap_or(false));
    }

    #[test]
    fn param_validation_before_network_exit2() {
        expect_param_err("mem", &["ZZZ", "16"]);
        expect_param_err("mem", &["0xZZZZ", "16"]);
        expect_param_err("mem", &["-1", "16"]);
        expect_param_err("mem", &["0x100000000", "1"]);
        expect_param_err("mem", &["0x20000000", "0x10"]);
        expect_param_err("mem", &["0x20000000", "0"]);
        expect_param_err("mem", &["0x20000000", "-4"]);
        expect_param_err("mem", &["0x20000000", "1048577"]);
        expect_param_err("mem", &["0xFFFFFFFF", "2"]);
        expect_param_err("mem", &["0xFFFFFFFE", "4"]);
        expect_param_err("mem", &["0x20000000"]);
        expect_param_err("mem", &["0x20000000", "16", "extra"]);

        for bad in [
            "", "1abc", "foo.bar", "arr[0]", "x=1", "foo()", "a b", "变量", "&x", "*p",
        ] {
            expect_param_err("read", &[bad]);
        }
        expect_param_err("read", &[]);
        expect_param_err("read", &["x", "y"]);

        expect_param_err("bp", &[]);
        expect_param_err("bp", &["set"]);
        expect_param_err("bp", &["clear"]);
        expect_param_err("bp", &["list", "extra"]);
        expect_param_err("bp", &["List"]);

        expect_param_err("status", &["x"]);
        expect_param_err("regs", &["x"]);
        expect_param_err("console", &["x"]);
        expect_param_err("eval", &["1+1"]);
        expect_param_err("write", &["0x20000000", "1"]);
    }

    #[test]
    fn public_execute_connect_error_is_normalized() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let empty_args: Vec<String> = Vec::new();
        let err = execute("127.0.0.1", port, "status", &empty_args)
            .expect_err("无人监听端口必须连接失败");
        assert_eq!(err["ok"], json!(false));
        assert!(err["kind"].is_string());
        assert!(err["stage"].is_string());
        assert!(err["error"].is_string());
        assert!(err["exit_code"] == json!(1) || err["exit_code"] == json!(2));
    }

    #[test]
    fn status_ok_paused_running_and_status6() {
        let mut io = MockIo::new()
            .req(values::UV_GEN_GET_VERSION, 0, b"V5.2.0".to_vec())
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_status(&mut io).unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["uvsock"]["version_hex"], json!("56352e322e30"));
        assert_eq!(v["debug"]["running"], json!(false));
        assert_eq!(v["debug"]["debugging"], json!(true));
        assert_eq!(v["debug"]["state"], json!(0));

        let mut io = MockIo::new()
            .req(values::UV_GEN_GET_VERSION, 0, b"V5.2.0".to_vec())
            .req(values::UV_DBG_STATUS, 0, vec![1]);
        let v = cmd_status(&mut io).unwrap();
        assert_eq!(v["debug"]["running"], json!(true));
        assert_eq!(v["debug"]["state"], json!(1));

        let mut io = MockIo::new()
            .req(values::UV_GEN_GET_VERSION, 0, b"V5.2.0".to_vec())
            .req(
                values::UV_DBG_STATUS,
                6,
                b"Target is not in debug mode".to_vec(),
            );
        let v = cmd_status(&mut io).unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["debug"]["ok"], json!(true));
        assert_eq!(v["debug"]["status"], json!(6));
        assert_eq!(v["debug"]["debugging"], json!(false));
        assert_eq!(v["debug"]["running"], json!(false));
    }

    #[test]
    fn status_rejects_r_status_1_empty_unknown_and_version_fail() {
        for (st_code, payload) in [
            (1u32, vec![]),
            (1u32, b"Target executing".to_vec()),
            (0u32, vec![]),
            (0u32, vec![2]),
            (0u32, vec![6]),
            (2u32, vec![]),
            (10u32, vec![]),
        ] {
            let mut io = MockIo::new()
                .req(values::UV_GEN_GET_VERSION, 0, b"V5.2.0".to_vec())
                .req(values::UV_DBG_STATUS, st_code, payload);
            let err = cmd_status(&mut io).expect_err("非法状态必须拒绝");
            io.done();
            assert_eq!(err["ok"], json!(false));
            assert_eq!(err["exit_code"], json!(1));
            assert!(err.get("running").is_none());
        }

        let mut io = MockIo::new().req(values::UV_GEN_GET_VERSION, 1, vec![]);
        let err = cmd_status(&mut io).expect_err("版本失败必须返回 Err");
        io.done();
        assert_eq!(err["status"], json!(1));
        assert_eq!(err["exit_code"], json!(1));

        for bad_ver in [vec![], vec![0u8, 0, 0, 0]] {
            let mut io = MockIo::new().req(values::UV_GEN_GET_VERSION, 0, bad_ver);
            let err = cmd_status(&mut io).expect_err("空版本数据不能 ok=true");
            io.done();
            assert_eq!(err["ok"], json!(false));
            assert_eq!(err["stage"], json!("version"));
            assert_eq!(err["exit_code"], json!(1));
        }
    }

    #[test]
    fn mem_all_zero_all_ff_warn_only_and_normal_clean() {
        for (data, tag) in [(vec![0u8; 4], "all_zero"), (vec![0xFFu8; 4], "all_ff")] {
            let mut io = MockIo::new()
                .req(values::UV_DBG_STATUS, 0, vec![0])
                .req(values::UV_DBG_MEM_READ, 0, amem(0x2000_0000, 4, 0, &data))
                .req(values::UV_DBG_STATUS, 0, vec![0]);
            let v = cmd_mem(&mut io, 0x2000_0000, 4).expect("全0/全FF只标可疑，不能失败");
            io.done();
            assert_eq!(v["ok"], json!(true));
            assert_eq!(v["suspicious"], json!(tag));
            assert!(v["warning"]
                .as_str()
                .map(|w| !w.is_empty())
                .unwrap_or(false));
        }

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0000, 4, 0, &[0, 0, 0, 1]),
            )
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_mem(&mut io, 0x2000_0000, 4).unwrap();
        assert!(v.get("warning").is_none());
        assert!(v.get("suspicious").is_none());
    }

    #[test]
    fn mem_success_and_chunking() {
        let bytes = [0x01u8, 0x02, 0x00, 0x41, 0xFF];
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req_check(
                values::UV_DBG_MEM_READ,
                |d| d == memory::pack_mem_read(0x2000_0000, 5).as_slice(),
                0,
                amem(0x2000_0000, 5, 0, &bytes),
            )
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_mem(&mut io, 0x2000_0000, 5).unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["data_hex"], json!("01020041ff"));
        assert_eq!(v["ascii"], json!("...A."));
        assert_eq!(v["n_bytes"], json!(5));

        let big0 = vec![0xAAu8; 16384];
        let big1 = vec![0xBBu8; 10];
        let amem1 = amem(0x2000_0000, 16384, 0, &big0);
        let amem2 = amem(0x2000_4000, 10, 0, &big1);
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req_check(
                values::UV_DBG_MEM_READ,
                |d| d == memory::pack_mem_read(0x2000_0000, 16384).as_slice(),
                0,
                amem1,
            )
            .req_check(
                values::UV_DBG_MEM_READ,
                |d| d == memory::pack_mem_read(0x2000_4000, 10).as_slice(),
                0,
                amem2,
            )
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_mem(&mut io, 0x2000_0000, 16394).unwrap();
        io.done();
        assert_eq!(v["data_hex"].as_str().unwrap().len(), 16394 * 2);
        assert!(v["data_hex"].as_str().unwrap().ends_with(&"bb".repeat(10)));
        assert_eq!(io.count_cmd(values::UV_DBG_MEM_READ), 2);
        assert_eq!(io.count_cmd(values::UV_DBG_STATUS), 2);
    }

    #[test]
    fn mem_short_read_first_and_mid_chunk_never_fake_ok() {
        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_MEM_READ,
            0,
            amem(0x2000_0000, 4, 0, &[1, 2]),
        );
        let err = cmd_mem(&mut io, 0x2000_0000, 4).expect_err("短读必须失败");
        io.done();
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["kind"], json!("short_read"));
        assert_eq!(err["expected"], json!(4));
        assert_eq!(err["received"], json!(2));
        assert_eq!(err["exit_code"], json!(1));
        assert!(err.get("data_hex").is_none());

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_MEM_READ,
            0,
            amem(0x2000_0000, 2, 0, &[1, 2]),
        );
        assert_eq!(
            cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err()["kind"],
            json!("short_read")
        );

        let chunk0 = vec![0x55u8; 16384];
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0000, 16384, 0, &chunk0),
            )
            .req(values::UV_DBG_MEM_READ, 0, amem(0x2000_4000, 4, 0, &[9]));
        let err = cmd_mem(&mut io, 0x2000_0000, 16388).expect_err("中途短读必须失败");
        io.done();
        assert_eq!(err["kind"], json!("short_read"));
        assert_eq!(err["offset"], json!(16384));
        assert_eq!(err["completed_bytes"], json!(16384));
        assert_eq!(err["received"], json!(1));
        assert!(err.get("data_hex").is_none());
    }

    #[test]
    fn mem_device_error_addr_mismatch_and_status_error() {
        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_MEM_READ,
            0,
            amem(0x2000_0000, 4, 9, &[1, 2, 3, 4]),
        );
        let err = cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err();
        assert_eq!(err["kind"], json!("device_error"));
        assert_eq!(err["n_err"], json!(9));

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_MEM_READ,
            0,
            amem(0x2000_0004, 4, 0, &[1, 2, 3, 4]),
        );
        assert_eq!(
            cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err()["kind"],
            json!("address_mismatch")
        );

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_MEM_READ,
            34,
            vec![],
        );
        let err = cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err();
        assert_eq!(err["kind"], json!("uvsock_status"));
        assert_eq!(err["status"], json!(34));

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_MEM_READ,
            0,
            vec![0u8; 8],
        );
        assert_eq!(
            cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err()["kind"],
            json!("short_read")
        );
    }

    #[test]
    fn read_ops_require_paused_before_and_after() {
        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![1]);
        let err = cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("target_running"));
        assert_eq!(io.count_cmd(values::UV_DBG_MEM_READ), 0);

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![1]);
        assert_eq!(
            cmd_read(&mut io, "x").unwrap_err()["kind"],
            json!("target_running")
        );
        io.done();

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![1]);
        assert_eq!(
            cmd_regs(&mut io).unwrap_err()["kind"],
            json!("target_running")
        );
        io.done();

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 6, vec![]);
        let err = cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err();
        assert_eq!(err["kind"], json!("not_debugging"));
        assert_eq!(err["status"], json!(6));

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![]);
        assert_eq!(
            cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err()["kind"],
            json!("status")
        );
        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 1, vec![]);
        assert_eq!(cmd_regs(&mut io).unwrap_err()["status"], json!(1));

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0000, 4, 0, &[1, 2, 3, 4]),
            )
            .req(values::UV_DBG_STATUS, 0, vec![1]);
        let err = cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err();
        io.done();
        assert_eq!(err["stage"], json!("status_after"));
        assert!(err.get("data_hex").is_none());

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0000, 4, 0, &[1, 2, 3, 4]),
            )
            .req(values::UV_DBG_STATUS, 6, vec![]);
        assert_eq!(
            cmd_mem(&mut io, 0x2000_0000, 4).unwrap_err()["kind"],
            json!("not_debugging")
        );
    }

    #[test]
    fn read_variable_success_and_value_failure_not_masked() {
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req_check(
                values::UV_DBG_CALC_EXPRESSION,
                |d| d == values::pack_vset("&uwTick").as_slice(),
                0,
                vset_u32(0x2000_0004),
            )
            .req_check(
                values::UV_DBG_CALC_EXPRESSION,
                |d| d == values::pack_vset("uwTick").as_slice(),
                0,
                vset_u32(1234),
            )
            .req_check(
                values::UV_DBG_CALC_EXPRESSION,
                |d| d == values::pack_vset("sizeof(uwTick)").as_slice(),
                0,
                vset_u32(4),
            )
            .req_check(
                values::UV_DBG_MEM_READ,
                |d| d == memory::pack_mem_read(0x2000_0004, 4).as_slice(),
                0,
                amem(0x2000_0004, 4, 0, &[0xD2, 0x04, 0x00, 0x00]),
            )
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_read(&mut io, "uwTick").unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["name"], json!("uwTick"));
        assert_eq!(v["address"], json!("0x20000004"));
        assert_eq!(v["value"], json!(1234));
        assert_eq!(v["value_type"], json!("unsigned int"));
        assert_eq!(v["size_bytes"], json!(4));
        assert_eq!(v["memory_hex"], json!("d2040000"));

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x2000_0000))
            .req(values::UV_DBG_CALC_EXPRESSION, 13, vec![]);
        let err = cmd_read(&mut io, "v0").unwrap_err();
        io.done();
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["status"], json!(13));
        assert_eq!(err["exit_code"], json!(1));
    }

    #[test]
    fn read_struct_needs_memory_bytes() {
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x2000_0100))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_num(14, &[0u8; 8]))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(4))
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0100, 4, 0, &[0x78, 0x56, 0x34, 0x12]),
            )
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_read(&mut io, "my_s").unwrap();
        io.done();
        assert_eq!(v["value"], Value::Null);
        assert_eq!(v["value_type"], json!("struct"));
        assert_eq!(v["memory_hex"], json!("78563412"));

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x2000_0100))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_num(14, &[0u8; 8]))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(4))
            .req(values::UV_DBG_MEM_READ, 34, vec![]);
        assert!(cmd_read(&mut io, "my_s").is_err());
    }

    fn base_scalar_read_io() -> MockIo {
        MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x2000_0004))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(1234))
    }

    #[test]
    fn read_scalar_propagates_any_mem_and_sizeof_errors() {
        let mut io = base_scalar_read_io()
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(4))
            .req(values::UV_DBG_MEM_READ, 0, amem(0x2000_0004, 4, 0, &[1, 2]));
        let err = cmd_read(&mut io, "uwTick").unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("short_read"));
        assert_eq!(err["exit_code"], json!(1));

        let mut io = base_scalar_read_io()
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(4))
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0008, 4, 0, &[1, 2, 3, 4]),
            );
        assert_eq!(
            cmd_read(&mut io, "uwTick").unwrap_err()["kind"],
            json!("address_mismatch")
        );

        let mut io = base_scalar_read_io().req(values::UV_DBG_CALC_EXPRESSION, 0, vec![0u8; 16]);
        let err = cmd_read(&mut io, "uwTick").unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("protocol"));

        let mut io = base_scalar_read_io().req(values::UV_DBG_CALC_EXPRESSION, 34, vec![]);
        let err = cmd_read(&mut io, "uwTick").unwrap_err();
        io.done();
        assert_eq!(err["status"], json!(34));
        assert_eq!(io.count_cmd(values::UV_DBG_MEM_READ), 0);

        let mut io = base_scalar_read_io().req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0));
        assert_eq!(
            cmd_read(&mut io, "uwTick").unwrap_err()["kind"],
            json!("protocol")
        );

        for code in [8u32, 9, 13] {
            let mut io = base_scalar_read_io()
                .req(values::UV_DBG_CALC_EXPRESSION, code, vec![])
                .req(values::UV_DBG_STATUS, 0, vec![0]);
            let v = cmd_read(&mut io, "uwTick").expect("符号/语法不支持时可省略可选 sizeof");
            io.done();
            assert_eq!(v["value"], json!(1234));
            assert!(v.get("size_bytes").is_none());
            assert!(v.get("memory_hex").is_none());
        }
    }

    #[test]
    fn read_oversize_memory_explicitly_marked_truncated_and_overflow_rejected() {
        let big = vec![0x5Au8; 16384];
        let mut io = base_scalar_read_io()
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(20000))
            .req(
                values::UV_DBG_MEM_READ,
                0,
                amem(0x2000_0004, 16384, 0, &big),
            )
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_read(&mut io, "uwTick").unwrap();
        io.done();
        assert_eq!(v["size_bytes"], json!(20000));
        assert_eq!(v["memory_truncated"], json!(true));
        assert_eq!(v["memory_read_bytes"], json!(16384));
        assert_eq!(v["memory_hex"].as_str().unwrap().len(), 16384 * 2);
        assert!(v["warning"].as_str().unwrap().contains("截断"));

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0xFFFF_FFFE))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(1))
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(4));
        let err = cmd_read(&mut io, "top_var").unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("address_mismatch"));
    }

    #[test]
    fn regs_candidates_and_total_failure() {
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 13, vec![])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x0800_0DB4))
            .req(values::UV_DBG_CALC_EXPRESSION, 8, vec![])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x0800_0DC4))
            .req(values::UV_DBG_CALC_EXPRESSION, 9, vec![])
            .req(values::UV_DBG_CALC_EXPRESSION, 9, vec![])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x2002_FF00))
            .req(values::UV_DBG_STATUS, 0, vec![0]);
        let v = cmd_regs(&mut io).unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["registers"]["pc"], json!(0x0800_0DB4u32));
        assert_eq!(v["registers"]["lr"], json!(0x0800_0DC4u32));
        assert_eq!(v["registers"]["sp"], json!(0x2002_FF00u32));
        assert_eq!(v["pc"], json!(0x0800_0DB4u32));

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_CALC_EXPRESSION, 0, vset_u32(0x0800_0DB4))
            .req(values::UV_DBG_CALC_EXPRESSION, 13, vec![])
            .req(values::UV_DBG_CALC_EXPRESSION, 13, vec![])
            .req(values::UV_DBG_CALC_EXPRESSION, 13, vec![]);
        let err = cmd_regs(&mut io).unwrap_err();
        io.done();
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["exit_code"], json!(1));
        assert_eq!(err["missing"], json!(["lr"]));
        assert_eq!(io.count_cmd(values::UV_DBG_CALC_EXPRESSION), 4);
    }

    #[test]
    fn regs_non_symbol_errors_and_bad_vset_do_not_retry() {
        for bad_status in [1u32, 6, 11, 34] {
            let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
                values::UV_DBG_CALC_EXPRESSION,
                bad_status,
                vec![],
            );
            let err = cmd_regs(&mut io).unwrap_err();
            io.done();
            assert_eq!(err["status"], json!(bad_status));
            assert_eq!(err["exit_code"], json!(1));
            assert_eq!(
                io.count_cmd(values::UV_DBG_CALC_EXPRESSION),
                1,
                "非正常设备错误不得换候选重试"
            );
        }

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_CALC_EXPRESSION,
            0,
            vec![0u8; 16],
        );
        let err = cmd_regs(&mut io).unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("protocol"));
        assert_eq!(io.count_cmd(values::UV_DBG_CALC_EXPRESSION), 1);

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_CALC_EXPRESSION,
            0,
            vset_num(2, b"A"),
        );
        assert_eq!(cmd_regs(&mut io).unwrap_err()["kind"], json!("protocol"));
        assert_eq!(io.count_cmd(values::UV_DBG_CALC_EXPRESSION), 1);
    }

    #[test]
    fn console_returns_old_dict_array_and_empty_array() {
        let mut io = MockIo::new().collects(vec![vec!["hello", "*** error 1: demo"]]);
        let v = cmd_console(&mut io).unwrap();
        assert_eq!(
            v,
            json!([
                {"type": "output", "text": "hello"},
                {"type": "output", "text": "*** error 1: demo"}
            ])
        );
        assert!(io.calls.is_empty(), "console 不应发送任何命令请求");

        let mut io = MockIo::new().collects(vec![vec![]]);
        let v = cmd_console(&mut io).unwrap();
        assert_eq!(v, json!([]));

        let mut io = MockIo::new().collects(vec![vec![]]);
        let spec = parse_command("console", &[]).unwrap();
        assert_eq!(execute_spec(&mut io, &spec).unwrap(), json!([]));
    }

    #[test]
    fn bp_list_parses_real_rows_and_dedups() {
        let row0 = "0: (E 0x08000DB4) '\\mdk_test\\../Core/Src/main.c\\77', CNT=1, enabled";
        let row3 = "3: (A WR 0x20000000 len=1) '0x20000000', CNT=2, enabled";
        let dis = "4: (E 0x08001000) 'foo', CNT=1, disabled";
        let bl_data_ok: CheckFn = |d| d == values::pack_exec_cmd("BL").as_slice();

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req_check(values::UV_DBG_EXEC_CMD, bl_data_ok, 0, vec![])
            .collects(vec![
                vec!["历史残留 9: (E 0x1) 'old'"],
                vec!["BL", row0, row3, dis],
                vec![row0],
            ]);
        let spec = parse_command("bp", &[s("list")]).unwrap();
        let v = execute_spec(&mut io, &spec).unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["count"], json!(3));
        let bps = v["breakpoints"].as_array().unwrap();
        assert_eq!(bps[0]["kind"], json!("exec"));
        assert_eq!(bps[0]["access"], Value::Null);
        assert_eq!(bps[0]["address"], json!("0x08000DB4"));
        assert_eq!(bps[0]["length"], Value::Null);
        assert_eq!(bps[0]["expr"], json!("\\mdk_test\\../Core/Src/main.c\\77"));
        assert_eq!(bps[0]["count"], json!(1));
        assert_eq!(bps[0]["enabled"], json!(true));

        assert_eq!(bps[1]["kind"], json!("access"));
        assert_eq!(bps[1]["access"], json!("WR"));
        assert_eq!(bps[1]["length"], json!(1));
        assert_eq!(bps[1]["count"], json!(2));
        assert_eq!(bps[2]["enabled"], json!(false));
        assert!(!v["console"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str().unwrap().contains("历史残留")));
        assert_eq!(io.count_cmd(values::UV_DBG_EXEC_CMD), 1);
        let q = (BP_QUIET_REQUIRED_MS / BP_POLL_MS) as usize;
        assert_eq!(io.collect_waits.len(), 3 + q);
    }

    #[test]
    fn bp_list_delayed_rows_after_echo_waited_and_600ms_quiet() {
        let row = "0: (E 0x08000DB4) 'main', CNT=1, enabled";
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 0, vec![])
            .collects(vec![vec![], vec!["BL"], vec![], vec![], vec![], vec![row]]);
        let v = cmd_bp_list(&mut io).unwrap();
        io.done();
        assert_eq!(v["count"], json!(1));
        assert!(v.get("warning").is_none());
        let q = (BP_QUIET_REQUIRED_MS / BP_POLL_MS) as usize;
        assert_eq!(io.collect_waits.len(), 1 + 5 + q);
        let tail_quiet_ms: u64 = io.collect_waits[io.collect_waits.len() - q..].iter().sum();
        assert!(tail_quiet_ms >= BP_QUIET_REQUIRED_MS);
        assert_eq!(io.count_cmd(values::UV_DBG_EXEC_CMD), 1);
    }

    #[test]
    fn bp_list_echo_only_or_silence_cannot_fake_empty() {
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 0, vec![])
            .collects(vec![vec![], vec!["BL"]]);
        let err = cmd_bp_list(&mut io).expect_err("仅有 BL 回显不能证明空表");
        io.done();
        assert_eq!(err["kind"], json!("bp_list_timeout"));
        assert_eq!(err["saw_bl_echo"], json!(true));
        assert_eq!(io.collect_waits.len(), 1 + BP_MAX_POLLS);

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 0, vec![0]).req(
            values::UV_DBG_EXEC_CMD,
            0,
            vec![],
        );
        let err = cmd_bp_list(&mut io).expect_err("持续空响应不能冒充无断点");
        io.done();
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["kind"], json!("bp_list_timeout"));
        assert_eq!(err["exit_code"], json!(1));
        assert!(err.get("breakpoints").is_none());
        assert_eq!(io.count_cmd(values::UV_DBG_EXEC_CMD), 1);
    }

    #[test]
    fn bp_list_explicit_no_breakpoint_message_confirms_empty() {
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 0, vec![])
            .collects(vec![vec![], vec!["BL", "No breakpoints"]]);
        let v = cmd_bp_list(&mut io).unwrap();
        io.done();
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["count"], json!(0));
        assert_eq!(v["breakpoints"], json!([]));
        let q = (BP_QUIET_REQUIRED_MS / BP_POLL_MS) as usize;
        assert_eq!(io.collect_waits.len(), 2 + q);
    }

    #[test]
    fn bp_list_continuous_output_below_600ms_quiet_returns_timeout() {
        let row = "0: (E 0x08000DB4) 'main', CNT=1, enabled";
        let mut collects = vec![vec![]];
        for _ in 0..BP_MAX_POLLS {
            collects.push(vec![row]);
        }
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 0, vec![])
            .collects(collects);
        let err = cmd_bp_list(&mut io).expect_err("持续输出静默不足600ms必须失败");
        io.done();
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["kind"], json!("bp_list_timeout"));
        assert_eq!(err["exit_code"], json!(1));
        assert!(err.get("breakpoints").is_none());
        assert!(err.get("warning").is_none());
        assert!(io.collects.is_empty(), "不得在未满 600ms 静默前提前退出");
        assert_eq!(io.collect_waits.len(), 1 + BP_MAX_POLLS);
    }

    #[test]
    fn bp_list_rejects_window_error_bad_status_unparsed_and_not_debug() {
        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 0, vec![])
            .collects(vec![
                vec![],
                vec!["BL", "*** error 72: invalid item number"],
            ]);
        let err = cmd_bp_list(&mut io).unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("command_error"));
        assert_eq!(err["exit_code"], json!(1));
        assert!(err.get("breakpoints").is_none());

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 6, vec![])
            .collects(vec![vec![], vec![]]);
        let err = cmd_bp_list(&mut io).unwrap_err();
        assert_eq!(err["status"], json!(6));
        assert_eq!(err["exit_code"], json!(1));

        let mut io = MockIo::new().req(values::UV_DBG_STATUS, 6, vec![]);
        let err = cmd_bp_list(&mut io).unwrap_err();
        io.done();
        assert_eq!(err["kind"], json!("not_debugging"));
        assert_eq!(io.count_cmd(values::UV_DBG_EXEC_CMD), 0);

        let mut io = MockIo::new()
            .req(values::UV_DBG_STATUS, 0, vec![0])
            .req(values::UV_DBG_EXEC_CMD, 0, vec![])
            .collects(vec![vec![], vec!["BL", "0: main"]]);
        let err = cmd_bp_list(&mut io).unwrap_err();
        assert_eq!(err["kind"], json!("bp_list_parse"));
    }

    #[test]
    fn wire_error_passthrough_and_error_shape() {
        let wire_err = json!({"ok": false, "kind": "timeout", "error": "read timeout"});
        let n = normalize_wire_error(wire_err, "mem_read");
        assert_eq!(n["ok"], json!(false));
        assert_eq!(n["kind"], json!("timeout"));
        assert_eq!(n["stage"], json!("mem_read"));
        assert_eq!(n["exit_code"], json!(1));

        let n2 = normalize_wire_error(json!("boom"), "connect");
        assert_eq!(n2["kind"], json!("transport"));
        assert_eq!(n2["stage"], json!("connect"));
        assert_eq!(n2["error"], json!("boom"));
        assert_eq!(n2["exit_code"], json!(1));

        let mut io = MockIo::new().req_err(
            values::UV_DBG_STATUS,
            json!({"ok": false, "kind": "io", "stage": "recv", "error": "eof", "exit_code": 1}),
        );
        let err = query_status(&mut io, "status_before").unwrap_err();
        assert_eq!(err["kind"], json!("io"));
        assert_eq!(err["stage"], json!("recv"));
        assert_eq!(err["exit_code"], json!(1));
    }
}
