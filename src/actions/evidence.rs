//! write 的离线来源与区间证据校验（不触网、不启动进程）。
//! RAM 写入要求 --ram 显式区间 + (--project 对应 Target RAM 区间 / --map 非堆栈 RW 区间) 全部覆盖；
//! MAP 中 HEAP/STACK 段及 Heap_Mem/Stack_Mem 符号一律排除；符号重复/冲突或越界一律拒绝。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use encoding_rs::{GBK, UTF_16BE, UTF_16LE};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const MAX_TARGET_LEN: usize = 240;
pub const MAX_SOURCE_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    B,
    H,
    W,
}

impl Width {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "b" => Ok(Self::B),
            "h" => Ok(Self::H),
            "w" => Ok(Self::W),
            other => Err(format!(
                "非法宽度 {other:?}：只支持 w(32位/4字节)、h(16位/2字节)、b(8位/1字节)"
            )),
        }
    }

    pub fn bytes(self) -> u32 {
        match self {
            Self::B => 1,
            Self::H => 2,
            Self::W => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::B => "b",
            Self::H => "h",
            Self::W => "w",
        }
    }

    pub fn max_value(self) -> u64 {
        match self {
            Self::B => 0xFF,
            Self::H => 0xFFFF,
            Self::W => 0xFFFF_FFFF,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    pub start: u64,
    pub end: u64, // exclusive
}

impl Range {
    pub fn new(start: u64, size: u64) -> Result<Self, String> {
        let end = start
            .checked_add(size)
            .ok_or_else(|| format!("区间溢出：0x{start:X} + 0x{size:X}"))?;
        if size == 0 {
            return Err("区间大小必须大于 0".to_string());
        }
        if end > 0x1_0000_0000 {
            return Err(format!("区间超出 32 位地址空间：0x{start:X}..0x{end:X}"));
        }
        Ok(Self { start, end })
    }

    pub fn contains(&self, start: u64, end: u64) -> bool {
        self.start <= start && end <= self.end
    }

    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }

    pub fn to_json(self) -> Value {
        json!({
            "start": format!("0x{:08X}", self.start),
            "end_exclusive": format!("0x{:08X}", self.end),
            "size": self.end - self.start,
        })
    }
}

/// 解析 base:size（base 支持 0x 十六进制或十进制，size 同理）。要求落在同一连续区间内。
pub fn parse_range_spec(s: &str) -> Result<Range, String> {
    let t = s.trim();
    let Some((a, b)) = t.split_once(':').or_else(|| t.split_once(',')) else {
        return Err(format!(
            "区间格式错误 {s:?}：应为 <基址>:<长度>，例如 0x20000000:0x1000"
        ));
    };
    if b.contains(':') {
        return Err(format!("区间只能包含一个冒号分隔符: {s:?}"));
    }
    let start = parse_u32_base0(a).map_err(|e| format!("区间基址错误：{e}"))? as u64;
    let size = parse_u32_base0(b).map_err(|e| format!("区间长度错误：{e}"))? as u64;
    Range::new(start, size)
}

/// base-0 数值：0x 十六进制、0o 八进制、0b 二进制，其余十进制；拒绝负数。
pub fn parse_u32_base0(s: &str) -> Result<u32, String> {
    let mut t = s.trim();
    if t.is_empty() {
        return Err("数值不能为空".to_string());
    }
    if t.starts_with('-') {
        return Err(format!("数值不能为负: {s:?}"));
    }
    if let Some(rest) = t.strip_prefix('+') {
        t = rest.trim_start();
    }
    let (radix, digits) = if let Some(r) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        (8, r)
    } else if let Some(r) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        (2, r)
    } else {
        (10, t)
    };
    if digits.is_empty() || digits.starts_with('+') || digits.starts_with('-') {
        return Err(format!("非法数值 {s:?}"));
    }
    let v = u64::from_str_radix(digits, radix)
        .map_err(|_| format!("数值超出 32 位或格式非法: {s:?}"))?;
    u32::try_from(v).map_err(|_| format!("数值超出 32 位上限: {s:?}"))
}

pub fn valid_target_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s.trim() == s
        && s.len() <= MAX_TARGET_LEN
        && !s.chars().any(|c| c.is_control() || c == '\0')
}

pub fn param_err(kind: &str, msg: impl Into<String>) -> Value {
    json!({
        "ok": false,
        "kind": kind,
        "stage": "evidence",
        "error": msg.into(),
        "exit_code": 2,
        "sent": false,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAccess {
    Ram,
    PeriphReadback,
    PeriphWriteOnly,
}

impl WriteAccess {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ram => "ram",
            Self::PeriphReadback => "periph_readback",
            Self::PeriphWriteOnly => "periph_write_only",
        }
    }
}

#[derive(Clone, Debug)]
pub struct WriteRequest {
    pub addr: u32,
    pub value: u32,
    pub width: Width,
    pub target: String,
    pub symbol_name: Option<String>,
    pub ram_ranges: Vec<Range>,
    pub periph_ranges: Vec<Range>,
    pub periph_mode: Option<String>,
    pub periph_source: Option<String>,
    pub project_path: Option<PathBuf>,
    pub map_path: Option<PathBuf>,
}

#[derive(Debug)]
pub struct WritePlan {
    pub addr: u32,
    pub width: Width,
    pub value: u32,
    pub bytes: Vec<u8>,
    pub target: String,
    pub access: WriteAccess,
    pub readback: bool,
    pub evidence: Value,
}

impl WritePlan {
    pub fn pack_amem(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.bytes.len());
        out.extend_from_slice(&(self.addr as u64).to_le_bytes());
        out.extend_from_slice(&(self.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // ErrAddr
        out.extend_from_slice(&0u32.to_le_bytes()); // nErr
        out.extend_from_slice(&self.bytes);
        out
    }
}

/// 板级系统区域、Flash/自举 ROM/选项字节及低地址启动别名默认拒绝（不提供 write 覆盖开关）。
pub fn is_protected_region(start: u64, end: u64) -> bool {
    const PROTECTED: &[(u64, u64)] = &[
        (0x0000_0000, 0x0001_0000),   // 低地址启动映射别名
        (0x0800_0000, 0x2000_0000),   // Flash、系统存储器/自举ROM、OTP/选项字节
        (0xE000_0000, 0x1_0000_0000), // Cortex-M 系统段：PPB/SCS/NVIC/SCB/AIRCR/DWT/MPU/调试组件
    ];
    PROTECTED.iter().any(|&(a, b)| start < b && a < end)
}

pub fn is_periph_region(start: u64, end: u64) -> bool {
    let ps = 0x4000_0000u64;
    let pe = 0x6000_0000u64;
    start < pe && ps < end
}

pub fn prepare_write_plan(req: &WriteRequest) -> Result<WritePlan, Value> {
    let addr = req.addr as u64;
    let n = req.width.bytes() as u64;
    let end = addr + n;

    if !valid_target_name(&req.target) {
        return Err(param_err(
            "invalid_target",
            "target 名称非法：不能为空/首尾空白/控制字符，最长128字节",
        ));
    }
    if !addr.is_multiple_of(n) {
        return Err(param_err(
            "unaligned_address",
            format!(
                "地址未按宽度对齐：0x{addr:08X} 不能按 {} 字节（{}）写入",
                n,
                req.width.label()
            ),
        ));
    }
    if (req.value as u64) > req.width.max_value() {
        return Err(param_err(
            "value_out_of_range",
            format!(
                "数值 {} 超出 {} 宽度范围 0..={}",
                req.value,
                req.width.label(),
                req.width.max_value()
            ),
        ));
    }
    if is_protected_region(addr, end) {
        return Err(param_err(
            "protected_region",
            format!(
                "地址 0x{addr:08X}..0x{end:X} 属于板级系统/Flash/启动别名保护区，write 默认拒绝（含 0xE0000000 系统段、0x08000000 Flash、选项字节与低地址别名）"
            ),
        ));
    }

    let bytes = req.value.to_le_bytes()[..n as usize].to_vec();
    let access;
    let mut evidence = Map::<String, Value>::new();

    if is_periph_region(addr, end) {
        // 外设区间：禁止与 RAM 规则混用，必须走独立明确的外设规则。
        if !req.ram_ranges.is_empty() {
            return Err(param_err(
                "param",
                "外设地址不允许用 --ram 区间声明；请改用 --periph-range 并提供 --periph-mode 与 --periph-source",
            ));
        }
        if req.periph_ranges.is_empty() || !req.periph_ranges.iter().any(|r| r.contains(addr, end))
        {
            return Err(param_err(
                "periph_range_required",
                "外设写入必须提供覆盖目标区间的 --periph-range <基址:长度> 显式外设窗口",
            ));
        }
        let mode = req
            .periph_mode
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let write_only = match mode.as_str() {
            "readback" => false,
            "write-only" | "write_only" => true,
            _ => {
                return Err(param_err(
                    "periph_mode_required",
                    "外设写入必须显式指定 --periph-mode readback（可读且读无副作用）或 write-only（只写/读改变状态，禁止自动回读）",
                ))
            }
        };
        let source = req.periph_source.as_deref().unwrap_or("").trim();
        if source.is_empty()
            || source.len() > MAX_SOURCE_LEN
            || source.chars().any(|c| c.is_control())
        {
            return Err(param_err(
                "periph_source_required",
                format!("外设写入必须提供 --periph-source <手册/SVD/符号出处说明>（1..={MAX_SOURCE_LEN} 字节非空文本）"),
            ));
        }
        access = if write_only {
            WriteAccess::PeriphWriteOnly
        } else {
            WriteAccess::PeriphReadback
        };
        evidence.insert("periph_source".into(), json!(source));
        evidence.insert(
            "periph_ranges".into(),
            Value::Array(req.periph_ranges.iter().map(|r| r.to_json()).collect()),
        );
        // 外设若额外给出 project/map，仍需保证文件本身有效可读（不把 IRAM 套在外设地址上）。
        if let Some(pp) = &req.project_path {
            let (proj, hash) = load_project(pp, &req.target, false)?;
            evidence.insert("project_sha256".into(), json!(hash));
            evidence.insert(
                "project".into(),
                json!(proj.path.to_string_lossy().to_string()),
            );
        }
        if let Some(mp) = &req.map_path {
            let (map, hash) = load_map(mp)?;
            if map.rw_ranges.is_empty() {
                return Err(param_err(
                    "map_parse",
                    format!("MAP 文件无可识别的非堆栈 RW 区间: {}", mp.display()),
                ));
            }
            evidence.insert("map_sha256".into(), json!(hash));
        }
    } else {
        // RAM 及外部存储候选：永远严格回读，禁止用 write-only 跳过回读。
        if req.periph_mode.is_some() || !req.periph_ranges.is_empty() || req.periph_source.is_some()
        {
            return Err(param_err(
                "param",
                "--periph-range/--periph-mode/--periph-source 仅允许用于外设地址段 (0x40000000..0x60000000)；RAM 写入始终严格回读",
            ));
        }
        if req.ram_ranges.is_empty() || !req.ram_ranges.iter().any(|r| r.contains(addr, end)) {
            return Err(param_err(
                "ram_range_not_covered",
                format!(
                    "写入区间 0x{addr:08X}..0x{end:X} 未完整落在任何一个 --ram <基址:长度> 显式区间内（不允许跨区间拼接）"
                ),
            ));
        }
        if req.map_path.is_none() {
            return Err(param_err(
                "map_required",
                "RAM 写入强制要求 --map <map文件>（仅凭 --ram 或 --project 会覆盖堆栈/整段 IRAM，不能单独作为写入来源证据）",
            ));
        }
        if let Some(pp) = &req.project_path {
            let (proj, hash) = load_project(pp, &req.target, true)?;
            if !proj.ram_ranges.iter().any(|r| r.contains(addr, end)) {
                return Err(param_err(
                    "project_ram_not_covered",
                    format!(
                        "工程 {} 中 Target {:?} 的 RAM 区间不覆盖写入范围 0x{addr:08X}..0x{end:X}",
                        pp.display(),
                        req.target
                    ),
                ));
            }
            evidence.insert("project_sha256".into(), json!(hash));
            evidence.insert(
                "project_ram_ranges".to_string(),
                json!(proj
                    .ram_ranges
                    .iter()
                    .map(|r| r.to_json())
                    .collect::<Vec<_>>()),
            );
        }

        let mp = req.map_path.as_ref().expect("checked above");
        let (map, hash) = load_map(mp)?;
        if map.rw_ranges.is_empty() {
            return Err(param_err(
                "map_parse",
                format!("MAP 中缺少可用的非堆栈 RW 段: {}", mp.display()),
            ));
        }
        if map.heap_stack_ranges.iter().any(|r| r.overlaps(addr, end)) {
            return Err(param_err(
                "heap_stack_denied",
                "写入区间与 MAP 中的堆/栈（HEAP/STACK、Heap_Mem/Stack_Mem）重叠，默认拒绝",
            ));
        }
        let sym = select_ram_symbol(&map, req.symbol_name.as_deref(), addr, end)?;
        evidence.insert("map_sha256".into(), json!(hash));
        evidence.insert("map_path".into(), json!(mp.to_string_lossy().to_string()));
        evidence.insert(
            "symbol".into(),
            json!({
                "name": sym.name,
                "address": format!("0x{:08X}", sym.addr),
                "end_exclusive": format!("0x{:08X}", sym.end),
                "size": sym.end - sym.addr,
                "object": sym.object,
            }),
        );

        access = WriteAccess::Ram;
        evidence.insert(
            "ram_ranges".into(),
            Value::Array(req.ram_ranges.iter().map(|r| r.to_json()).collect()),
        );
    }

    evidence.insert("kind".into(), json!(access.label()));
    evidence.insert(
        "readback".into(),
        json!(access != WriteAccess::PeriphWriteOnly),
    );
    let readback = access != WriteAccess::PeriphWriteOnly;

    Ok(WritePlan {
        addr: req.addr,
        width: req.width,
        value: req.value,
        bytes,
        target: req.target.clone(),
        access,
        readback,
        evidence: Value::Object(evidence),
    })
}

/// RAM 写入符号选择：必须完整落在一个唯一 Data 符号内；无匹配、同名不同对象/范围或跨符号一律拒绝。
fn select_ram_symbol<'a>(
    map: &'a MapData,
    symbol_name: Option<&str>,
    addr: u64,
    end: u64,
) -> Result<&'a MapSymbol, Value> {
    if let Some(name) = symbol_name {
        let name = name.trim();
        if name.is_empty() || name.chars().any(|c| c.is_control()) {
            return Err(param_err("param", "--symbol 名称不能为空或包含控制字符"));
        }
        if map
            .symbols
            .iter()
            .any(|s| s.name == name && s.is_heap_stack)
        {
            return Err(param_err(
                "heap_stack_denied",
                format!("符号 {name:?} 属于 MAP 中的堆/栈区间（Heap_Mem/Stack_Mem/HEAP/STACK），禁止写入"),
            ));
        }
        let candidates: Vec<&MapSymbol> = map
            .all_symbols
            .iter()
            .filter(|s| s.ov_type.eq_ignore_ascii_case("Data") && s.name == name)
            .collect();
        if candidates.is_empty() {
            return Err(param_err(
                "symbol_not_found",
                format!("MAP 中未找到可用的 Data 符号 {name:?}（只接受唯一、非堆栈的 Data 符号）"),
            ));
        }
        let distinct_obj_range: BTreeSet<(&str, u64, u64)> = candidates
            .iter()
            .map(|s| (s.object.as_str(), s.addr, s.end))
            .collect();
        if distinct_obj_range.len() > 1 {
            return Err(param_err(
                "ambiguous_symbol",
                format!("MAP 中符号 {name:?} 对应不同对象文件或不同地址/大小（同名不同对象/范围），拒绝猜测"),
            ));
        }
        let sym = candidates[0];
        if sym.is_heap_stack {
            return Err(param_err(
                "heap_stack_denied",
                format!("符号 {name:?} 属于堆/栈，禁止写入"),
            ));
        }
        if sym.size() == 0 || addr < sym.addr || end > sym.end {
            return Err(param_err(
                "symbol_bounds",
                format!(
                    "写入区间 0x{addr:X}..0x{end:X} 超出符号 {name:?} 边界 [0x{:X}, 0x{:X})（拒绝越过符号末尾或写入无效起点）",
                    sym.addr, sym.end
                ),
            ));
        }
    }

    // 包含整个 [addr, end) 的非堆栈 Data 符号（末尾 end 在解析时已用 checked 运算算好，绝无溢出）。
    let containing: Vec<&MapSymbol> = map
        .symbols
        .iter()
        .filter(|s| {
            s.ov_type.eq_ignore_ascii_case("Data") && !s.is_heap_stack && s.contains(addr, end)
        })
        .collect();
    if containing.is_empty() {
        // 区分“完全不在任何符号内”与“部分重叠符号但越过其末尾”以便诊断。
        let overlaps_partial = map
            .symbols
            .iter()
            .any(|s| !s.is_heap_stack && s.size() > 0 && s.addr < end && addr < s.end);
        return Err(param_err(
            if overlaps_partial {
                "symbol_bounds"
            } else {
                "symbol_not_found"
            },
            if overlaps_partial {
                format!("写入区间 0x{addr:X}..0x{end:X} 越过 MAP 符号末尾或未完整落在单个符号内，拒绝跨边界写入")
            } else {
                format!("写入区间 0x{addr:X}..0x{end:X} 未完整落在 MAP 的任何非堆栈 Data 符号内（无匹配符号即拒绝）")
            },
        ));
    }
    let unique_ranges: BTreeSet<(u64, u64)> = containing.iter().map(|s| (s.addr, s.end)).collect();
    if unique_ranges.len() > 1 {
        return Err(param_err(
            "ambiguous_symbol",
            "写入区间同时匹配多个不同范围的 Data 符号（重复/冲突符号定义），拒绝猜测",
        ));
    }
    // 同一地址范围若对应多个不同符号名，也视为冲突定义拒绝。
    let unique_names: BTreeSet<&str> = containing.iter().map(|s| s.name.as_str()).collect();
    if unique_names.len() > 1 {
        return Err(param_err(
            "ambiguous_symbol",
            "写入地址匹配到多个不同名称的 Data 符号（重叠符号定义），拒绝猜测",
        ));
    }
    Ok(containing[0])
}

#[derive(Debug)]
struct MapSymbol {
    name: String,
    addr: u64,
    end: u64, // 预计算的 exclusive 末尾（解析时 checked 计算）
    ov_type: String,
    object: String,
    is_heap_stack: bool,
}

impl MapSymbol {
    fn size(&self) -> u64 {
        self.end - self.addr
    }

    fn contains(&self, start: u64, end: u64) -> bool {
        self.addr <= start && end <= self.end && self.end > self.addr
    }
}

#[derive(Debug)]
struct MapData {
    rw_ranges: Vec<Range>,
    heap_stack_ranges: Vec<Range>,
    symbols: Vec<MapSymbol>,     // 非堆栈 Data 符号
    all_symbols: Vec<MapSymbol>, // 含堆栈标志的全部 Data 符号（用于诊断 --symbol 误指堆栈）
}

fn decode_text_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(&bytes[3..]).into_owned());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (s, _, _) = UTF_16LE.decode(&bytes[2..]);
        return Ok(s.into_owned());
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let (s, _, _) = UTF_16BE.decode(&bytes[2..]);
        return Ok(s.into_owned());
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Ok(s.to_string());
    }
    let (s, _, _) = GBK.decode(bytes);
    Ok(s.into_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn parse_hex_u64(tok: &str) -> Option<u64> {
    let t = tok.trim();
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn is_section_type(s: &str) -> bool {
    s.eq_ignore_ascii_case("Data")
        || s.eq_ignore_ascii_case("Zero")
        || s.eq_ignore_ascii_case("Code")
}

fn is_heap_stack_symbol(name: &str, object: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "HEAP" | "STACK" | "HEAP_MEM" | "STACK_MEM" | "__INITIAL_SP"
    ) || {
        let up = object.to_ascii_uppercase();
        up.contains("(HEAP)") || up.contains("(STACK)")
    }
}

fn parse_map_section_row(line: &str) -> Option<(u64, u64, String, String, String, String)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 6 {
        return None;
    }
    // 标准格式: ExecAddr LoadAddr Size Type Attr Idx [E] Section Object
    if toks[1] == "-" || parse_hex_u64(toks[1]).is_some() {
        if let (Some(base), Some(size)) = (parse_hex_u64(toks[0]), parse_hex_u64(toks[2])) {
            if is_section_type(toks[3]) {
                // 判断 Idx 后是否有 E 标记列：Idx 必须是纯数字，其后的可选列 E 表示执行区段
                let mut pos = 5;
                if toks
                    .get(pos)
                    .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
                {
                    pos += 1;
                }
                if toks.get(pos) == Some(&"E") {
                    pos += 1;
                }
                let section = toks.get(pos).copied().unwrap_or("").to_string();
                let object = toks.get(pos + 1..).map(|v| v.join(" ")).unwrap_or_default();
                return Some((
                    base,
                    size,
                    toks[3].to_string(),
                    toks[4].to_string(),
                    section,
                    object,
                ));
            }
        }
    }
    // 兼容旧 section placement 格式: Base Size Type Attr Idx Section Object
    if let (Some(base), Some(size)) = (parse_hex_u64(toks[0]), parse_hex_u64(toks[1])) {
        if is_section_type(toks[2]) {
            let section = toks.get(5).copied().unwrap_or("");
            let object = toks.get(6..).map(|v| v.join(" ")).unwrap_or_default();
            return Some((
                base,
                size,
                toks[2].to_string(),
                toks[3].to_string(),
                section.to_string(),
                object,
            ));
        }
    }
    None
}

fn subtract_exclusions(candidates: &[Range], exclusions: &[Range]) -> Vec<Range> {
    let mut out = candidates.to_vec();
    for ex in exclusions {
        let mut next = Vec::new();
        for r in out {
            if !r.overlaps(ex.start, ex.end) {
                next.push(r);
                continue;
            }
            if r.start < ex.start {
                if let Ok(p) = Range::new(r.start, ex.start - r.start) {
                    next.push(p);
                }
            }
            if ex.end < r.end {
                if let Ok(p) = Range::new(ex.end, r.end - ex.end) {
                    next.push(p);
                }
            }
        }
        out = next;
    }
    out
}

fn parse_map_text(text: &str) -> Result<MapData, String> {
    let mut rw_candidates = Vec::new();
    let mut heap_stack_ranges = Vec::new();
    let mut symbols = Vec::new();
    let mut all_symbols = Vec::new();
    let mut in_symbols = false;

    for line in text.lines() {
        if line.contains("Image Symbol Table") {
            in_symbols = true;
            continue;
        }
        if line.contains("Memory Map of the image") {
            in_symbols = false;
            continue;
        }
        if line.contains("Image component sizes") {
            in_symbols = false;
        }

        if in_symbols {
            let toks: Vec<&str> = line.split_whitespace().collect();
            let Some(k) = toks.iter().position(|t| parse_hex_u64(t).is_some()) else {
                continue;
            };
            if k == 0 || toks.len() < k + 3 {
                continue;
            }
            let ov_type = toks[k + 1];
            if !ov_type.eq_ignore_ascii_case("Data") && !ov_type.eq_ignore_ascii_case("Section") {
                continue;
            }
            let size = toks[k + 2]
                .parse::<u64>()
                .map_err(|_| format!("MAP 符号大小非法: {line}"))?;
            let addr = parse_hex_u64(toks[k]).expect("position checked");
            let name = toks[..k].join(" ");
            let object = toks[k + 3..].join(" ");
            if ov_type.eq_ignore_ascii_case("Data") {
                let end = addr
                    .checked_add(size)
                    .filter(|e| *e <= 0x1_0000_0000)
                    .ok_or_else(|| format!("MAP Data 符号末尾溢出或超 32 位空间: {line}"))?;
                let hs = is_heap_stack_symbol(&name, &object);
                if hs && size > 0 {
                    heap_stack_ranges.push(Range { start: addr, end });
                }
                let sym = MapSymbol {
                    name,
                    addr,
                    end,
                    ov_type: ov_type.to_string(),
                    object,
                    is_heap_stack: hs,
                };
                if !hs {
                    symbols.push(MapSymbol {
                        name: sym.name.clone(),
                        addr: sym.addr,
                        end: sym.end,
                        ov_type: sym.ov_type.clone(),
                        object: sym.object.clone(),
                        is_heap_stack: false,
                    });
                }
                all_symbols.push(sym);
            } else if ov_type.eq_ignore_ascii_case("Section") && size > 0 {
                let end = addr
                    .checked_add(size)
                    .filter(|e| *e <= 0x1_0000_0000)
                    .ok_or_else(|| format!("MAP Section 符号末尾溢出: {line}"))?;
                if is_heap_stack_symbol(&name, &object) {
                    heap_stack_ranges.push(Range { start: addr, end });
                }
            }
            continue;
        }

        if let Some((base, size, _ty, attr, section, object)) = parse_map_section_row(line) {
            if size == 0 || !attr.eq_ignore_ascii_case("RW") {
                continue;
            }
            let r = Range::new(base, size).map_err(|e| format!("MAP RW 段区间非法：{e}"))?;
            if is_heap_stack_symbol(&section, &object)
                || section.eq_ignore_ascii_case("HEAP")
                || section.eq_ignore_ascii_case("STACK")
            {
                heap_stack_ranges.push(r);
            } else {
                rw_candidates.push(r);
            }
        }
    }

    let rw_ranges = subtract_exclusions(&rw_candidates, &heap_stack_ranges);
    Ok(MapData {
        rw_ranges,
        heap_stack_ranges,
        symbols,
        all_symbols,
    })
}

fn load_map(path: &Path) -> Result<(MapData, String), Value> {
    let raw = fs::read(path).map_err(|e| {
        param_err(
            "map_read_failed",
            format!("读取 MAP 文件失败 {}：{e}", path.display()),
        )
    })?;
    let text = decode_text_bytes(&raw).map_err(|e| param_err("map_parse", e))?;
    let map = parse_map_text(&text).map_err(|e| {
        param_err(
            "map_parse",
            format!("解析 MAP 失败 {}：{e}", path.display()),
        )
    })?;
    if map.rw_ranges.is_empty() {
        return Err(param_err(
            "map_parse",
            format!(
                "MAP 中未解析到任何非 HEAP/STACK 的 RW 段区间: {}",
                path.display()
            ),
        ));
    }
    let hash = sha256_hex(&raw);
    Ok((map, hash))
}

struct ProjectInfo {
    path: PathBuf,
    ram_ranges: Vec<Range>,
}

fn child_text<'a, 'input>(node: roxmltree::Node<'a, 'input>, tag: &str) -> Option<&'a str> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == tag)
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_cpu_iram(cpu_text: &str, out: &mut Vec<Range>) {
    let bytes = cpu_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &cpu_text[i..];
        let is_iram2 = rest.starts_with("IRAM2(");
        let is_iram1 = rest.starts_with("IRAM(");
        if is_iram2 || is_iram1 {
            let open = if is_iram2 { i + 5 } else { i + 4 };
            if let Some(close_rel) = cpu_text[open..].find(')') {
                let inner = &cpu_text[open..open + close_rel];
                let parts: Vec<&str> = inner.split(',').collect();
                if parts.len() >= 2 {
                    if let (Ok(start), Ok(size)) =
                        (parse_u32_base0(parts[0]), parse_u32_base0(parts[1]))
                    {
                        if let Ok(r) = Range::new(start as u64, size as u64) {
                            out.push(r);
                        }
                    }
                }
                i = open + close_rel + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn load_project(
    path: &Path,
    target: &str,
    require_ram: bool,
) -> Result<(ProjectInfo, String), Value> {
    let raw = fs::read(path).map_err(|e| {
        param_err(
            "project_read_failed",
            format!("读取工程文件失败 {}：{e}", path.display()),
        )
    })?;
    let text = decode_text_bytes(&raw).map_err(|e| param_err("project_parse", e))?;
    let doc = roxmltree::Document::parse(&text).map_err(|e| {
        param_err(
            "project_parse",
            format!("解析 uvprojx XML 失败 {}：{e}", path.display()),
        )
    })?;

    let mut available = Vec::new();
    let mut matched_node = None;
    for node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Target")
    {
        let name = child_text(node, "TargetName").unwrap_or("");
        if name.is_empty() {
            continue;
        }
        available.push(name.to_string());
        if name == target {
            if matched_node.is_some() {
                return Err(param_err(
                    "project_target_duplicate",
                    format!(
                        "工程 {} 中存在重复 TargetName={target:?}，拒绝猜测配置",
                        path.display()
                    ),
                ));
            }
            matched_node = Some(node);
        }
    }
    let Some(tnode) = matched_node else {
        return Err(param_err(
            "project_target_not_found",
            format!(
                "工程 {} 中找不到与 --target 严格匹配的 Target {:?}（工程内 Target 列表: {}）",
                path.display(),
                target,
                available.join(", ")
            ),
        ));
    };

    let mut ram_ranges = Vec::new();
    for node in tnode.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        let is_iram_tag = matches!(tag, "IRAM" | "IRAM2");
        let parent_is_ocm = node
            .parent()
            .map(|p| p.tag_name().name() == "OnChipMemories")
            .unwrap_or(false);
        let type_is_ram = child_text(node, "Type") == Some("0");
        if is_iram_tag || (parent_is_ocm && type_is_ram) {
            // IROM 的 Type=1 不会进入这里；IRAM 若显式标 Type=1 则跳过
            if child_text(node, "Type") == Some("1") {
                continue;
            }
            let (Some(start_s), Some(size_s)) =
                (child_text(node, "StartAddress"), child_text(node, "Size"))
            else {
                continue;
            };
            if let (Ok(start), Ok(size)) = (parse_u32_base0(start_s), parse_u32_base0(size_s)) {
                if size > 0 {
                    if let Ok(r) = Range::new(start as u64, size as u64) {
                        ram_ranges.push(r);
                    }
                }
            }
        } else if tag == "Cpu" {
            if let Some(t) = node.text() {
                parse_cpu_iram(t, &mut ram_ranges);
            }
        }
    }
    ram_ranges.sort();
    ram_ranges.dedup();

    if require_ram && ram_ranges.is_empty() {
        return Err(param_err(
            "project_no_ram",
            format!(
                "工程 {} 的 Target {target:?} 未解析到任何非零 RAM 区间（IRAM/OnChipMemories）",
                path.display()
            ),
        ));
    }
    let hash = sha256_hex(&raw);
    Ok((
        ProjectInfo {
            path: path.to_path_buf(),
            ram_ranges,
        },
        hash,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "keildbg-m5-ev-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_map() -> &'static str {
        "\
Image Symbol Table
    Local Symbols
    Symbol Name                              Value     Ov Type        Size  Object(Section)
    Heap_Mem                                 0x20000458   Data         512  startup.o(HEAP)
    Stack_Mem                                0x20000658   Data         1024  startup.o(STACK)
    dup_var                                  0x20000020   Data         4    a.o
    dup_var                                  0x20000024   Data         4    b.o
    __initial_sp                             0x20000a58   Data         0    startup.o(STACK)
    Global Symbols
    buf4                                     0x20000000   Data         4    main.o
    small                                    0x20000010   Data         2    main.o
    small                                    0x20000010   Data         2    main.o
    Memory Map of the image
    Execution Region RW_IRAM1 (Exec base: 0x20000000, Load base: 0x08005fdc, Size: 0x00000a58, Max: 0x00020000, ABSOLUTE)
    Exec Addr    Load Addr    Size         Type   Attr      Idx    E Section Name        Object
    0x20000000   0x08005fdc   0x00000020   Data   RW            5    .data               main.o
    0x20000020        -       0x00000040   Zero   RW           10    .bss                main.o
    0x20000060        -       0x000003f8   Zero   RW          516    HEAP                startup.o
    0x20000458        -       0x00000200   Data   RW          517    HEAP                startup.o
    0x20000658        -       0x00000400   Zero   RW          515    STACK               startup.o
    0x08000000   0x08000000   0x00000188   Data   RO            1    RESET               startup.o
Image component sizes
"
    }

    #[test]
    fn map_excludes_heap_stack_and_ro_sections() {
        let m = parse_map_text(sample_map()).unwrap();
        // 0x20000000..0x20000060 是非堆栈 RW；0x20000060 起 HEAP/STACK 及未声明区间不应在 rw_ranges 中
        assert!(m
            .rw_ranges
            .iter()
            .any(|r| r.contains(0x2000_0000, 0x2000_0020)));
        assert!(m
            .rw_ranges
            .iter()
            .any(|r| r.contains(0x2000_0020, 0x2000_0060)));
        assert!(!m
            .rw_ranges
            .iter()
            .any(|r| r.overlaps(0x2000_0060, 0x2000_0a58)));
        assert!(!m
            .rw_ranges
            .iter()
            .any(|r| r.overlaps(0x0800_0000, 0x0800_0188)));
        assert!(!m
            .rw_ranges
            .iter()
            .any(|r| r.overlaps(0x2000_0458, 0x2000_045c)));
        // MAP 中同时包含 RW 行但地址不在符号表内（0x20000020 是 dup_var 区域，0x2000003C..0x40 也是 dup_var），
        // 额外验证一个只有 section 无符号的地址不在 symbols 匹配中。
    }

    #[test]
    fn map_symbol_containment_and_conflict_rules() {
        let m = parse_map_text(sample_map()).unwrap();
        // 正常落入 buf4 内 4 字节写入
        assert!(select_ram_symbol(&m, None, 0x2000_0000, 0x2000_0004).is_ok());
        // 无符号区间（0x20000050 位于 .bss 段但无符号）：无匹配符号必须拒绝！
        assert_eq!(
            select_ram_symbol(&m, None, 0x2000_0050, 0x2000_0054).unwrap_err()["kind"],
            "symbol_not_found"
        );
        // 跨 dup_var (0x20..0x24) 与 dup_var (0x24..0x28) -> 越界拒绝
        assert_eq!(
            select_ram_symbol(&m, None, 0x2000_0020, 0x2000_0028).unwrap_err()["kind"],
            "symbol_bounds"
        );
        // buf4 只有 4 字节：从 0x20000002 写 4 字节越过 0x20000004 符号末尾必须拒绝
        let err = select_ram_symbol(&m, None, 0x2000_0002, 0x2000_0006).unwrap_err();
        assert_eq!(err["kind"], "symbol_bounds");
        // small 重复但地址/大小完全一致 -> 去重后允许，但不允许越过其 2 字节末尾
        assert!(select_ram_symbol(&m, Some("small"), 0x2000_0010, 0x2000_0012).is_ok());
        assert!(select_ram_symbol(&m, Some("small"), 0x2000_0010, 0x2000_0014).is_err());
        // --symbol dup_var 名称冲突 -> 拒绝
        assert_eq!(
            select_ram_symbol(&m, Some("dup_var"), 0x2000_0020, 0x2000_0024).unwrap_err()["kind"],
            "ambiguous_symbol"
        );
        // --symbol Heap_Mem -> 明确按堆栈拒绝
        assert_eq!(
            select_ram_symbol(&m, Some("Heap_Mem"), 0x2000_0458, 0x2000_045c).unwrap_err()["kind"],
            "heap_stack_denied"
        );
    }

    #[test]
    fn map_symbol_same_name_different_object_rejected_and_near_u32_max_no_overflow() {
        // 同名同地址同大小但归属不同对象文件 -> 拒绝
        let map_txt = "\
Image Symbol Table
    Global Symbols
    v                                        0x20000000   Data         4    a.o
    v                                        0x20000000   Data         4    b.o
Memory Map of the image
    0x20000000   0x08000000   0x00000010   Data   RW            5    .data               a.o
Image component sizes
";
        let m = parse_map_text(map_txt).unwrap();
        assert_eq!(
            select_ram_symbol(&m, Some("v"), 0x2000_0000, 0x2000_0004).unwrap_err()["kind"],
            "ambiguous_symbol"
        );

        // 接近 u64/u32 边界符号地址，checked 末尾计算不能溢出或 panic
        let edge_txt = "\
Image Symbol Table
    Global Symbols
    edge                                     0xFFFFFFFE   Data         2    a.o
    badov                                    0xFFFFFFFF   Data         4    a.o
Memory Map of the image
Image component sizes
";
        assert!(
            parse_map_text(edge_txt).is_err(),
            "溢出符号必须判 MAP 解析失败"
        );
    }

    fn base_ram_req(map_path: PathBuf) -> WriteRequest {
        WriteRequest {
            addr: 0x2000_0000,
            value: 0x1234,
            width: Width::H,
            target: "T1".into(),
            symbol_name: None,
            ram_ranges: vec![parse_range_spec("0x20000000:0x10000").unwrap()],
            periph_ranges: Vec::new(),
            periph_mode: None,
            periph_source: None,
            project_path: None,
            map_path: Some(map_path),
        }
    }

    #[test]
    fn ram_policy_and_protected_regions() {
        let tmp = TempDir::new();
        let mp = tmp.0.join("a.map");
        fs::write(&mp, sample_map()).unwrap();

        let req = base_ram_req(mp.clone());
        let plan = prepare_write_plan(&req).unwrap();
        assert!(plan.readback);
        assert_eq!(plan.bytes, vec![0x34, 0x12]);
        assert_eq!(plan.pack_amem().len(), 26);
        assert_eq!(&plan.pack_amem()[8..12], &2u32.to_le_bytes());

        // 仅给 --project + --ram 而无 --map 必须拒绝（防整段 IRAM 包含堆栈）
        let tmp2 = tmp.0.join("p.uvprojx");
        fs::write(&tmp2, "<Project><Targets><Target><TargetName>T1</TargetName><IRAM><Type>0</Type><StartAddress>0x20000000</StartAddress><Size>0x10000</Size></IRAM></Target></Targets></Project>").unwrap();
        let mut r2 = req.clone();
        r2.map_path = None;
        r2.project_path = Some(tmp2);
        assert_eq!(prepare_write_plan(&r2).unwrap_err()["kind"], "map_required");

        // 超宽度值、未对齐、保护区、堆栈地址：全部拒绝且 exit_code=2 sent=false
        let mut r_val = req.clone();
        r_val.width = Width::B;
        r_val.value = 0x100;
        assert_eq!(prepare_write_plan(&r_val).unwrap_err()["exit_code"], 2);

        let mut r_align = req.clone();
        r_align.addr = 0x2000_0002;
        r_align.width = Width::W;
        r_align.value = 1;
        assert_eq!(
            prepare_write_plan(&r_align).unwrap_err()["kind"],
            "unaligned_address"
        );

        for (a, val, w) in [
            (0xE000_ED0Cu32, 0x05FA_0004u32, Width::W), // AIRCR
            (0x0800_0000u32, 1, Width::W),              // Flash
            (0x1FFF_F800u32, 1, Width::W),              // option bytes
            (0x0000_0000u32, 1, Width::W),              // low alias
        ] {
            let mut p = req.clone();
            p.addr = a;
            p.value = val;
            p.width = w;
            assert_eq!(
                prepare_write_plan(&p).unwrap_err()["kind"],
                "protected_region"
            );
        }

        // 堆栈区间在 MAP rw_ranges 之外 -> map_range_not_covered 或 symbol_bounds，总之绝不放行
        let mut r_heap = req.clone();
        r_heap.addr = 0x2000_0458;
        r_heap.value = 1;
        r_heap.width = Width::W;
        assert_eq!(prepare_write_plan(&r_heap).unwrap_err()["exit_code"], 2);
    }

    #[test]
    fn peripheral_policy_requires_separate_explicit_rules() {
        let mut req = WriteRequest {
            addr: 0x4002_0014, // GPIO ODR（对齐4）
            value: 1,
            width: Width::W,
            target: "T1".into(),
            symbol_name: None,
            ram_ranges: Vec::new(),
            periph_ranges: vec![parse_range_spec("0x40020000:0x400").unwrap()],
            periph_mode: Some("write-only".into()),
            periph_source: Some("RM0090 GPIOx_ODR".into()),
            project_path: None,
            map_path: None,
        };
        // 外设缺规则默认拒绝
        let mut bare = req.clone();
        bare.periph_mode = None;
        assert_eq!(
            prepare_write_plan(&bare).unwrap_err()["kind"],
            "periph_mode_required"
        );

        let p = prepare_write_plan(&req).unwrap();
        assert!(!p.readback, "write-only 禁止自动回读");

        req.periph_mode = Some("readback".into());
        assert!(prepare_write_plan(&req).unwrap().readback);

        // 系统段 AIRCR 即使在 periph-mode 下也拒绝
        req.addr = 0xE000_ED0C;
        req.periph_ranges = vec![parse_range_spec("0xE0000000:0x1000").unwrap()];
        assert_eq!(
            prepare_write_plan(&req).unwrap_err()["kind"],
            "protected_region"
        );
    }

    #[test]
    fn uvprojx_ram_extraction_target_strict_and_rom_excluded() {
        let tmp = TempDir::new();
        let up = tmp.0.join("中文 工程.uvprojx");
        fs::write(
            &up,
            r#"<?xml version="1.0" encoding="utf-8"?>
<Project><Targets>
  <Target><TargetName>T1</TargetName><TargetOption><TargetArmAds><ArmAdsMisc><Cpu>IROM(0x08000000,0x100000) IRAM(0x20000000,0x10000) IRAM2(0x10000000,0x1000) CPUTYPE("Cortex-M4")</Cpu><OnChipMemories>
    <IRAM><Type>0</Type><StartAddress>0x20000000</StartAddress><Size>0x10000</Size></IRAM>
    <IROM><Type>1</Type><StartAddress>0x08000000</StartAddress><Size>0x100000</Size></IROM>
    <OCR9><Type>0</Type><StartAddress>0x10000000</StartAddress><Size>0x1000</Size></OCR9>
  </OnChipMemories></ArmAdsMisc></TargetArmAds></TargetOption></Target>
  <Target><TargetName>T2</TargetName></Target>
</Targets></Project>"#,
        )
        .unwrap();

        let (info, _) = load_project(&up, "T1", true).unwrap();
        assert!(info
            .ram_ranges
            .iter()
            .any(|r| r.contains(0x2000_0000, 0x2000_0010)));
        assert!(info
            .ram_ranges
            .iter()
            .any(|r| r.contains(0x1000_0000, 0x1000_0010)));
        assert!(!info
            .ram_ranges
            .iter()
            .any(|r| r.overlaps(0x0800_0000, 0x0800_0010)));

        // 大小写/空白差异或不存在 Target 均不宽松匹配
        assert!(load_project(&up, "t1", true).is_err());
        assert!(load_project(&up, " T1 ", true).is_err());
    }

    #[test]
    fn range_and_number_parsing() {
        assert!(parse_range_spec("0x20000000:0x100").is_ok());
        assert!(parse_range_spec("0xFFFFFFFF:4").is_err());
        assert!(parse_range_spec("0x20000000:0").is_err());
        assert_eq!(parse_u32_base0("0x10").unwrap(), 16);
        assert_eq!(parse_u32_base0("10").unwrap(), 10);
        assert_eq!(parse_u32_base0("0b101").unwrap(), 5);
        assert!(parse_u32_base0("-1").is_err());
        assert!(parse_u32_base0("0x100000000").is_err());
    }
}
