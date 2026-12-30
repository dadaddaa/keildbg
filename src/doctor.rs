//! `doctor` 的静态 PE 检查与独立 UVSOCK 状态检查组合。
//!
//! 本模块只读取文件字节，绝不加载 UVSC64.dll、调用其导出函数或启动 UV4.exe。

use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub const EXPECTED_UVSC_FILE_VERSION: &str = "2.29.0.0";
pub const EXPECTED_UVSC_ARCH: &str = "x64";

pub const REQUIRED_UVSC_EXPORTS: &[&str] = &[
    "UVSC_Init",
    "UVSC_UnInit",
    "UVSC_Version",
    "UVSC_OpenConnection",
    "UVSC_CloseConnection",
    "UVSC_DBG_STATUS",
    "UVSC_DBG_MEM_READ",
    "UVSC_DBG_MEM_WRITE",
    "UVSC_DBG_RESET",
    "UVSC_DBG_START_EXECUTION",
    "UVSC_DBG_STOP_EXECUTION",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DoctorOptions {
    /// Keil 根目录或 UV4 目录；未指定时自动探测。
    pub keil_dir: Option<PathBuf>,
    /// 显式 UV4.exe 路径；不存在时也按此路径报告缺失，不回退到其他安装。
    pub uv4_path: Option<PathBuf>,
    /// 显式 UVSC64.dll 路径；不存在时也按此路径报告缺失。
    pub uvsc64_path: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeSummary {
    pub machine: u16,
    pub arch: String,
    pub is_64: bool,
    pub has_export_directory: bool,
    pub exports: Vec<String>,
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub version_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ArtifactReport {
    pub path: PathBuf,
    pub exists: bool,
    pub pe_valid: bool,
    pub ok: bool,
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub machine: Option<u16>,
    pub arch: Option<String>,
    pub export_count: usize,
    pub exports: Vec<String>,
    pub required_exports: Vec<String>,
    pub missing_exports: Vec<String>,
    pub exports_ok: Option<bool>,
    pub expected_file_version: Option<String>,
    pub version_match: Option<bool>,
    pub expected_arch: Option<String>,
    pub arch_match: Option<bool>,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

impl ArtifactReport {
    fn empty(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            exists: false,
            pe_valid: false,
            ok: false,
            file_version: None,
            product_version: None,
            machine: None,
            arch: None,
            export_count: 0,
            exports: Vec::new(),
            required_exports: Vec::new(),
            missing_exports: Vec::new(),
            exports_ok: None,
            expected_file_version: None,
            version_match: None,
            expected_arch: None,
            arch_match: None,
            problems: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("path".into(), json!(self.path.to_string_lossy()));
        m.insert("exists".into(), json!(self.exists));
        m.insert("pe_valid".into(), json!(self.pe_valid));
        m.insert("ok".into(), json!(self.ok));
        if let Some(v) = &self.file_version {
            m.insert("file_version".into(), json!(v));
        }
        if let Some(v) = &self.product_version {
            m.insert("product_version".into(), json!(v));
        }
        if let Some(v) = self.machine {
            m.insert("machine".into(), json!(v));
            m.insert("machine_hex".into(), json!(format!("0x{v:04X}")));
        }
        if let Some(v) = &self.arch {
            m.insert("arch".into(), json!(v));
        }
        m.insert("export_count".into(), json!(self.export_count));
        m.insert("exports".into(), json!(self.exports));
        if !self.required_exports.is_empty() || self.exports_ok.is_some() {
            m.insert("required_exports".into(), json!(self.required_exports));
            m.insert("missing_exports".into(), json!(self.missing_exports));
        }
        if let Some(v) = self.exports_ok {
            m.insert("exports_ok".into(), json!(v));
        }
        if let Some(v) = &self.expected_file_version {
            m.insert("expected_file_version".into(), json!(v));
        }
        if let Some(v) = self.version_match {
            m.insert("version_match".into(), json!(v));
        }
        if let Some(v) = &self.expected_arch {
            m.insert("expected_arch".into(), json!(v));
        }
        if let Some(v) = self.arch_match {
            m.insert("arch_match".into(), json!(v));
        }
        m.insert("problems".into(), json!(self.problems));
        if !self.notes.is_empty() {
            m.insert("notes".into(), json!(self.notes));
        }
        Value::Object(m)
    }
}

#[derive(Clone, Debug)]
pub struct StaticReport {
    pub ok: bool,
    pub uv4: ArtifactReport,
    pub uvsc64: ArtifactReport,
    pub searched_dirs: Vec<PathBuf>,
}

impl StaticReport {
    pub fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "static_only": true,
            "dll_loaded": false,
            "dll_called": false,
            "uv4_executed": false,
            "expected_uvsc_file_version": EXPECTED_UVSC_FILE_VERSION,
            "expected_uvsc_arch": EXPECTED_UVSC_ARCH,
            "uv4": self.uv4.to_json(),
            "uvsc64": self.uvsc64.to_json(),
            "searched_dirs": self.searched_dirs.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>(),
        })
    }
}

pub fn inspect_pe_bytes(bytes: &[u8]) -> Result<PeSummary, String> {
    if bytes.len() < 64 {
        return Err("文件小于 DOS 头长度，不是有效 PE".into());
    }
    if le_u16(bytes, 0)? != 0x5A4D {
        return Err("缺少 MZ 魔数，不是 PE 文件".into());
    }
    let pe_off = le_u32(bytes, 0x3C)? as usize;
    let sig_end = pe_off
        .checked_add(4)
        .ok_or_else(|| "PE 头偏移溢出".to_string())?;
    if bytes.get(pe_off..sig_end) != Some(b"PE\0\0".as_slice()) {
        return Err("缺少 PE\\0\\0 签名或 PE 头偏移越界".into());
    }

    let coff = pe_off + 4;
    let machine = le_u16(bytes, coff)?;
    let nsec = le_u16(bytes, coff + 2)? as usize;
    let size_opt = le_u16(bytes, coff + 16)? as usize;
    if nsec == 0 || nsec > 96 {
        return Err(format!("节表数量异常: {nsec}"));
    }

    let opt = coff + 20;
    let opt_end = opt
        .checked_add(size_opt)
        .ok_or_else(|| "可选头长度溢出".to_string())?;
    if opt_end > bytes.len() {
        return Err("可选头超出文件范围".into());
    }
    let opt_magic = le_u16(bytes, opt)?;
    let (dir_base, num_dirs_off) = match opt_magic {
        0x10B => (96usize, 92usize),
        0x20B => (112usize, 108usize),
        other => return Err(format!("未知可选头魔数 0x{other:04X}")),
    };
    if size_opt < num_dirs_off + 4 {
        return Err("可选头缺少 NumberOfRvaAndSizes".into());
    }
    let size_of_headers = le_u32(bytes, opt + 60)?;
    let num_dirs = le_u32(bytes, opt + num_dirs_off)? as usize;

    let dir = |index: usize| -> Result<(u32, u32), String> {
        let rel = dir_base + index * 8;
        if index >= num_dirs || rel + 8 > size_opt {
            return Ok((0, 0));
        }
        let pos = opt + rel;
        Ok((le_u32(bytes, pos)?, le_u32(bytes, pos + 4)?))
    };

    let sec_table_end = opt_end
        .checked_add(nsec * 40)
        .ok_or_else(|| "节表偏移溢出".to_string())?;
    if sec_table_end > bytes.len() {
        return Err("节表超出文件范围".into());
    }
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let s = opt_end + i * 40;
        let virtual_size = le_u32(bytes, s + 8)?;
        let va = le_u32(bytes, s + 12)?;
        let raw_size = le_u32(bytes, s + 16)?;
        let raw_ptr = le_u32(bytes, s + 20)?;
        sections.push(Section {
            va,
            span: virtual_size.max(raw_size),
            raw_size,
            raw_ptr,
        });
    }
    let layout = Layout {
        sections,
        size_of_headers,
    };

    let arch = machine_arch(machine);
    let is_64 = match machine {
        0x8664 | 0xAA64 => true,
        0x014C => false,
        _ => opt_magic == 0x20B,
    };
    if (machine == 0x8664 && opt_magic != 0x20B) || (machine == 0x014C && opt_magic != 0x10B) {
        return Err(format!(
            "机器类型 0x{machine:04X} 与可选头位数（0x{opt_magic:04X}）不一致"
        ));
    }

    let (export_rva, export_size) = dir(0)?;
    let has_export_directory = export_rva != 0 && export_size != 0;
    let exports = if has_export_directory {
        parse_exports(bytes, &layout, export_rva)?
    } else {
        Vec::new()
    };

    let (res_rva, res_size) = dir(2)?;
    let (file_version, product_version, version_error) = if res_rva != 0 && res_size != 0 {
        match read_version_info(bytes, &layout, res_rva, res_size) {
            Ok(info) => (info.file_version, info.product_version, None),
            Err(e) => (None, None, Some(e)),
        }
    } else {
        (None, None, Some("PE 无版本资源目录（RT_VERSION）".into()))
    };

    Ok(PeSummary {
        machine,
        arch,
        is_64,
        has_export_directory,
        exports,
        file_version,
        product_version,
        version_error,
    })
}

pub fn inspect_uv4_file(path: &Path) -> ArtifactReport {
    let mut report = ArtifactReport::empty(path);
    report.notes.push(
        "UV4 仅检查存在性、PE 架构和文件版本；本程序不会启动它。版本 2.29.0.0 预期针对 UVSC64.dll。"
            .into(),
    );
    let Some(summary) = load_summary(path, &mut report) else {
        return report;
    };
    fill_common(&mut report, &summary);
    if summary.file_version.is_none() {
        report
            .problems
            .push(missing_version_message(&summary, "UV4.exe"));
    }
    if !matches!(summary.arch.as_str(), "x86" | "x64") {
        report
            .problems
            .push(format!("UV4 架构不是预期的 x86/x64：{}", summary.arch));
    }
    report.ok = report.problems.is_empty();
    report
}

pub fn inspect_uvsc64_file(path: &Path) -> ArtifactReport {
    let mut report = ArtifactReport::empty(path);
    report.required_exports = REQUIRED_UVSC_EXPORTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    report.expected_file_version = Some(EXPECTED_UVSC_FILE_VERSION.into());
    report.expected_arch = Some(EXPECTED_UVSC_ARCH.into());
    report
        .notes
        .push("仅静态解析 PE 与版本资源；未加载 DLL、未验证 ABI，也不代表函数可安全调用。".into());
    let Some(summary) = load_summary(path, &mut report) else {
        report.missing_exports = report.required_exports.clone();
        report.exports_ok = Some(false);
        return report;
    };
    fill_common(&mut report, &summary);

    report.version_match =
        Some(summary.file_version.as_deref() == Some(EXPECTED_UVSC_FILE_VERSION));
    report.arch_match = Some(summary.arch == EXPECTED_UVSC_ARCH);
    let available: BTreeSet<&str> = summary.exports.iter().map(String::as_str).collect();
    report.missing_exports = report
        .required_exports
        .iter()
        .filter(|name| !available.contains(name.as_str()))
        .cloned()
        .collect();
    report.exports_ok = Some(summary.has_export_directory && report.missing_exports.is_empty());

    if summary.file_version.is_none() {
        report
            .problems
            .push(missing_version_message(&summary, "UVSC64.dll"));
    } else if report.version_match != Some(true) {
        report.problems.push(format!(
            "文件版本不匹配：期望 {EXPECTED_UVSC_FILE_VERSION}，实际 {}",
            summary.file_version.as_deref().unwrap_or("未知")
        ));
    }
    if report.arch_match != Some(true) {
        report.problems.push(format!(
            "架构不匹配：期望 {EXPECTED_UVSC_ARCH}，实际 {}",
            summary.arch
        ));
    }
    if !summary.has_export_directory {
        report.problems.push("缺少导出目录".into());
    }
    if !report.missing_exports.is_empty() {
        report.problems.push(format!(
            "缺少必需导出（{} 个）：{}",
            report.missing_exports.len(),
            report.missing_exports.join(", ")
        ));
    }
    report.ok = report.problems.is_empty();
    report
}

fn load_summary(path: &Path, report: &mut ArtifactReport) -> Option<PeSummary> {
    match fs::metadata(path) {
        Ok(meta) => {
            report.exists = meta.is_file();
            if !meta.is_file() {
                report.problems.push("路径存在但不是普通文件".into());
                return None;
            }
        }
        Err(e) => {
            report.exists = e.kind() != ErrorKind::NotFound;
            if e.kind() == ErrorKind::NotFound {
                report.problems.push("文件不存在".into());
            } else {
                report.problems.push(format!("无法读取文件元数据：{e}"));
            }
            return None;
        }
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            report.problems.push(format!("读取文件失败：{e}"));
            return None;
        }
    };
    match inspect_pe_bytes(&bytes) {
        Ok(summary) => Some(summary),
        Err(e) => {
            report.problems.push(format!("PE 静态解析失败：{e}"));
            None
        }
    }
}

fn fill_common(report: &mut ArtifactReport, summary: &PeSummary) {
    report.pe_valid = true;
    report.file_version = summary.file_version.clone();
    report.product_version = summary.product_version.clone();
    report.machine = Some(summary.machine);
    report.arch = Some(summary.arch.clone());
    report.export_count = summary.exports.len();
    report.exports = summary.exports.clone();
}

fn missing_version_message(summary: &PeSummary, label: &str) -> String {
    match &summary.version_error {
        Some(e) => format!("未读取到 {label} 文件版本：{e}"),
        None => format!("未读取到 {label} 文件版本"),
    }
}

pub fn inspect_installation(options: &DoctorOptions) -> StaticReport {
    let resolved = resolve_paths(options);
    let uv4 = inspect_uv4_file(&resolved.uv4);
    let uvsc64 = inspect_uvsc64_file(&resolved.uvsc64);
    StaticReport {
        ok: uv4.ok && uvsc64.ok,
        uv4,
        uvsc64,
        searched_dirs: resolved.searched_dirs,
    }
}

#[derive(Debug)]
struct ResolvedPaths {
    uv4: PathBuf,
    uvsc64: PathBuf,
    searched_dirs: Vec<PathBuf>,
}

fn resolve_paths(options: &DoctorOptions) -> ResolvedPaths {
    let mut candidate_dirs = Vec::new();
    if let Some(base) = &options.keil_dir {
        push_base_dirs(base, &mut candidate_dirs);
    } else {
        for key in ["KEILDBG_KEIL_DIR", "UV4_DIR", "KEIL_ROOT", "KEIL_DIR"] {
            if let Some(value) = env::var_os(key).filter(|v| !v.is_empty()) {
                push_base_dirs(Path::new(&value), &mut candidate_dirs);
            }
        }
        for dir in registry_uv4_dirs() {
            push_unique(&mut candidate_dirs, dir);
        }
        for dir in [
            r"C:\Keil_v5\UV4",
            r"C:\Keil\UV4",
            r"D:\Keil_v5\UV4",
            r"D:\Keil\UV4",
            r"E:\Keil_v5\UV4",
        ] {
            push_unique(&mut candidate_dirs, PathBuf::from(dir));
        }
        if candidate_dirs.is_empty() {
            push_unique(&mut candidate_dirs, PathBuf::from(r"C:\Keil_v5\UV4"));
        }
    }

    let mut best_dir = candidate_dirs[0].clone();
    let mut best_score = -1i32;
    for dir in &candidate_dirs {
        let mut score = 0;
        if dir.join("UV4.exe").is_file() {
            score += 2;
        }
        if dir.join("UVSC64.dll").is_file() {
            score += 2;
        }
        if dir.is_dir() {
            score += 1;
        }
        if score > best_score {
            best_score = score;
            best_dir = dir.clone();
        }
    }

    ResolvedPaths {
        uv4: options
            .uv4_path
            .clone()
            .unwrap_or_else(|| best_dir.join("UV4.exe")),
        uvsc64: options
            .uvsc64_path
            .clone()
            .unwrap_or_else(|| best_dir.join("UVSC64.dll")),
        searched_dirs: candidate_dirs,
    }
}

fn push_base_dirs(base: &Path, out: &mut Vec<PathBuf>) {
    let is_uv4_name = base
        .file_name()
        .map(|s| s.to_string_lossy().eq_ignore_ascii_case("UV4"))
        .unwrap_or(false);
    if is_uv4_name {
        push_unique(out, base.to_path_buf());
    } else {
        push_unique(out, base.join("UV4"));
        push_unique(out, base.to_path_buf());
    }
}

fn push_unique(list: &mut Vec<PathBuf>, value: PathBuf) {
    if !list.contains(&value) {
        list.push(value);
    }
}

#[cfg(windows)]
fn registry_uv4_dirs() -> Vec<PathBuf> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let mut dirs = Vec::new();
    let roots = [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER];
    let subkeys = [
        r"SOFTWARE\WOW6432Node\Keil\Products\MDK",
        r"SOFTWARE\Keil\Products\MDK",
    ];
    for root in roots {
        for subkey in subkeys {
            if let Ok(key) = RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ) {
                if let Ok(path) = key.get_value::<String, _>("Path") {
                    let p = PathBuf::from(path.trim());
                    if p.as_os_str().is_empty() {
                        continue;
                    }
                    push_base_dirs(&p, &mut dirs);
                    if p.file_name()
                        .map(|s| s.to_string_lossy().eq_ignore_ascii_case("ARM"))
                        .unwrap_or(false)
                    {
                        if let Some(parent) = p.parent() {
                            push_unique(&mut dirs, parent.join("UV4"));
                        }
                    }
                }
            }
        }
    }
    dirs
}

#[cfg(not(windows))]
fn registry_uv4_dirs() -> Vec<PathBuf> {
    Vec::new()
}

/// 执行完整 doctor：先做纯文件静态检查，再独立调用一次 `status`。
/// 即使静态检查失败，仍保留并返回独立的连接结果。
pub fn run_with<F>(host: &str, port: u16, options: &DoctorOptions, execute: F) -> Value
where
    F: Fn(&str, u16, &str, &[String]) -> Result<Value, Value>,
{
    let static_report = inspect_installation(options);
    let connection_result = execute(host, port, "status", &[]);
    build_report(host, port, &static_report, connection_result)
}

pub fn run(host: &str, port: u16, options: &DoctorOptions) -> Value {
    run_with(host, port, options, crate::session::execute)
}

pub fn build_report(
    host: &str,
    port: u16,
    static_report: &StaticReport,
    connection_result: Result<Value, Value>,
) -> Value {
    let (conn_ok, connection, conn_exit_code) = normalize_connection(connection_result);
    let ok = static_report.ok && conn_ok;
    let exit_code = if ok {
        0
    } else if !conn_ok {
        conn_exit_code
    } else {
        1
    };

    let mut root = static_report.to_json();
    let map = root.as_object_mut().expect("doctor root object");
    map.insert("ok".into(), json!(ok));
    map.insert("static_ok".into(), json!(static_report.ok));
    map.insert("exit_code".into(), json!(exit_code));
    map.insert(
        "endpoint".into(),
        json!({"host": host, "port": port, "backend": "uvsock"}),
    );
    map.insert("connection".into(), connection);
    if !ok {
        let mut details = Vec::new();
        for p in &static_report.uv4.problems {
            details.push(format!("UV4: {p}"));
        }
        for p in &static_report.uvsc64.problems {
            details.push(format!("UVSC64: {p}"));
        }
        if !conn_ok {
            let msg = map_string(&map["connection"], "error").unwrap_or_else(|| "连接失败".into());
            details.push(format!("UVSOCK status: {msg}"));
        }
        map.insert("kind".into(), json!("doctor_failed"));
        map.insert("stage".into(), json!("doctor"));
        map.insert("error".into(), json!(details.join("；")));
    }
    root
}

fn normalize_connection(result: Result<Value, Value>) -> (bool, Value, i32) {
    let (raw, failed) = match result {
        Ok(v) => {
            let explicit_fail = v.get("ok").and_then(Value::as_bool) == Some(false)
                || v.get("uvsock")
                    .and_then(|u| u.get("ok"))
                    .and_then(Value::as_bool)
                    == Some(false)
                || v.get("debug")
                    .and_then(|d| d.get("ok"))
                    .and_then(Value::as_bool)
                    == Some(false);
            (v, explicit_fail)
        }
        Err(v) => (v, true),
    };
    if !failed {
        let mut obj = match raw {
            Value::Object(m) => m,
            other => {
                let mut m = Map::new();
                m.insert("result".into(), other);
                m
            }
        };
        if !obj.contains_key("ok") {
            obj.insert("ok".into(), json!(true));
        }
        return (true, Value::Object(obj), 0);
    }

    let source = match &raw {
        Value::Object(m) => m.clone(),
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
    let kind_hint = ["kind", "error_kind", "error_code"]
        .iter()
        .filter_map(|k| source.get(*k).and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let stage_hint = source
        .get("stage")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let looks_connect = [
        "connect",
        "connection",
        "network",
        "socket",
        "refused",
        "transport",
        "dns",
        "endpoint",
    ]
    .iter()
    .any(|word| kind_hint.contains(word) || stage_hint.contains(word));

    let exit_code = match source.get("exit_code").and_then(Value::as_i64) {
        Some(2) => 2,
        Some(1) => 1,
        _ if looks_connect => 2,
        _ => 1,
    };
    let obj_value = Value::Object(source.clone());
    let error = map_string(&obj_value, "error")
        .or_else(|| map_string(&obj_value, "message"))
        .or_else(|| map_string(&obj_value, "status_text"))
        .unwrap_or_else(|| "UVSOCK status 检查失败".into());
    let kind = ["kind", "error_kind"]
        .iter()
        .filter_map(|k| source.get(*k).and_then(Value::as_str))
        .find(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if exit_code == 2 {
                "connection_error".into()
            } else {
                "status_error".into()
            }
        });
    let stage = source
        .get("stage")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if exit_code == 2 {
                "connect".into()
            } else {
                "status".into()
            }
        });

    let mut out = source;
    out.insert("ok".into(), json!(false));
    out.insert("kind".into(), json!(kind));
    out.insert("stage".into(), json!(stage));
    out.insert("error".into(), json!(error));
    out.insert("exit_code".into(), json!(exit_code));
    (false, Value::Object(out), exit_code)
}

pub fn format_text(report: &Value) -> String {
    let mut lines = Vec::new();
    lines.push("keildbg-rs doctor（UVSC64.dll 仅静态检查：未加载、未调用，未验证 ABI）".into());
    lines.push("本工具不会启动或控制 UV4.exe；以下连接检查使用 Rust 原生 UVSOCK。".into());
    if let Some(ep) = report.get("endpoint") {
        lines.push(format!(
            "检查端点: {}:{}",
            ep.get("host").and_then(Value::as_str).unwrap_or("?"),
            ep.get("port").and_then(Value::as_u64).unwrap_or(0)
        ));
    }
    let static_ok = report
        .get("static_ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    lines.push(format!(
        "静态检查: {}",
        if static_ok { "通过" } else { "失败" }
    ));
    if let Some(uv4) = report.get("uv4") {
        lines.push(format_artifact_line("UV4.exe", uv4, false));
    }
    if let Some(dll) = report.get("uvsc64") {
        lines.push(format_artifact_line("UVSC64.dll", dll, true));
    }
    if static_report_missing(report) {
        if let Some(dirs) = report.get("searched_dirs").and_then(Value::as_array) {
            let dirs = dirs
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("; ");
            if !dirs.is_empty() {
                lines.push(format!("已搜索目录: {dirs}"));
            }
        }
    }

    lines.push("独立 UVSOCK status 连接检查:".into());
    if let Some(conn) = report.get("connection") {
        if conn.get("ok").and_then(Value::as_bool) == Some(true) {
            lines.push(format!("  成功：{}", summarize_connection(conn)));
        } else {
            lines.push(format!(
                "  失败：{}（kind={}，stage={}，exit_code={}）",
                map_string(conn, "error").unwrap_or_else(|| "未知连接错误".into()),
                map_string(conn, "kind").unwrap_or_else(|| "?".into()),
                map_string(conn, "stage").unwrap_or_else(|| "?".into()),
                conn.get("exit_code").and_then(Value::as_i64).unwrap_or(1)
            ));
        }
    }
    let ok = report.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let code = report.get("exit_code").and_then(Value::as_i64).unwrap_or(1);
    lines.push(format!(
        "结论: {}（退出码 {code}）",
        if ok { "通过" } else { "失败" }
    ));
    lines.join("\n")
}

fn static_report_missing(report: &Value) -> bool {
    ["uv4", "uvsc64"]
        .iter()
        .filter_map(|k| report.get(*k))
        .any(|v| v.get("exists").and_then(Value::as_bool) != Some(true))
}

fn format_artifact_line(label: &str, v: &Value, is_dll: bool) -> String {
    let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let exists = v.get("exists").and_then(Value::as_bool).unwrap_or(false);
    let path = v.get("path").and_then(Value::as_str).unwrap_or("?");
    let arch = v.get("arch").and_then(Value::as_str).unwrap_or("未知");
    let ver = v
        .get("file_version")
        .and_then(Value::as_str)
        .unwrap_or("未知");
    let mut line = format!(
        "{label}: {} | 存在={} | 架构={arch} | 文件版本={ver} | 路径={path}",
        if ok { "正常" } else { "异常" },
        if exists { "是" } else { "否" },
    );
    if is_dll {
        let missing = v
            .get("missing_exports")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        let count = v.get("export_count").and_then(Value::as_u64).unwrap_or(0);
        line.push_str(&format!(" | 导出数={count} | 缺失必需导出={missing}"));
    }
    if let Some(problems) = v.get("problems").and_then(Value::as_array) {
        let texts = problems
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if !texts.is_empty() {
            line.push_str(&format!("\n  问题: {}", texts.join("；")));
        }
    }
    line
}

fn summarize_connection(conn: &Value) -> String {
    let nested = conn
        .get("status")
        .filter(|s| s.is_object() && s.get("uvsock").is_some());
    let status_scope = nested.unwrap_or(conn);
    let uvsock = status_scope.get("uvsock");
    let debug = status_scope.get("debug");
    if uvsock.is_some() || debug.is_some() {
        let uv_text = match uvsock {
            Some(u) if u.get("ok").and_then(Value::as_bool) == Some(true) => "OK".to_string(),
            Some(u) => map_string(u, "status_text").unwrap_or_else(|| "已连接".into()),
            None => "已连接".into(),
        };
        let dbg_text = debug
            .and_then(|d| {
                map_string(d, "status_text")
                    .or_else(|| map_string(d, "state_text"))
                    .or_else(|| map_string(d, "state"))
            })
            .or_else(|| map_string(status_scope, "status_text"))
            .unwrap_or_else(|| "状态见 JSON".into());
        let running = debug
            .and_then(|d| d.get("running"))
            .or_else(|| status_scope.get("running"))
            .map(value_scalar)
            .unwrap_or_else(|| "?".into());
        format!("uvsock={uv_text} debug={dbg_text} running={running}")
    } else {
        conn.to_string()
    }
}

fn map_string(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| match x {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

fn value_scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

#[derive(Clone, Copy, Debug)]
struct Section {
    va: u32,
    span: u32,
    raw_size: u32,
    raw_ptr: u32,
}

struct Layout {
    sections: Vec<Section>,
    size_of_headers: u32,
}

fn machine_arch(machine: u16) -> String {
    match machine {
        0x014C => "x86".into(),
        0x8664 => "x64".into(),
        0xAA64 => "arm64".into(),
        0x01C0 | 0x01C4 => "arm".into(),
        other => format!("unknown(0x{other:04X})"),
    }
}

fn le_u16(data: &[u8], off: usize) -> Result<u16, String> {
    let end = off.checked_add(2).ok_or_else(|| "偏移溢出".to_string())?;
    let s = data
        .get(off..end)
        .ok_or_else(|| "数据长度不足".to_string())?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let end = off.checked_add(4).ok_or_else(|| "偏移溢出".to_string())?;
    let s = data
        .get(off..end)
        .ok_or_else(|| "数据长度不足".to_string())?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rva_slice<'a>(
    data: &'a [u8],
    layout: &Layout,
    rva: u32,
    len: usize,
) -> Result<&'a [u8], String> {
    let start = rva as u64;
    let end = start
        .checked_add(len as u64)
        .ok_or_else(|| "RVA 长度溢出".to_string())?;
    for section in &layout.sections {
        let sva = section.va as u64;
        let send = sva + section.span as u64;
        if start >= sva && start < send {
            let delta = start - sva;
            if end - sva > section.raw_size as u64 {
                return Err(format!("RVA 0x{rva:X} 超出节原始数据范围"));
            }
            let file_off_u64 = (section.raw_ptr as u64)
                .checked_add(delta)
                .ok_or_else(|| "文件偏移溢出".to_string())?;
            let file_off =
                usize::try_from(file_off_u64).map_err(|_| "文件偏移超出平台范围".to_string())?;
            let file_end = file_off
                .checked_add(len)
                .ok_or_else(|| "文件切片长度溢出".to_string())?;
            return data
                .get(file_off..file_end)
                .ok_or_else(|| "RVA 映射超出文件末尾".into());
        }
    }
    if end <= layout.size_of_headers as u64 {
        let start_usize = rva as usize;
        let end_usize = start_usize
            .checked_add(len)
            .ok_or_else(|| "头部切片长度溢出".to_string())?;
        return data
            .get(start_usize..end_usize)
            .ok_or_else(|| "头部 RVA 超出文件末尾".into());
    }
    Err(format!("RVA 0x{rva:X} 未映射到文件数据"))
}

fn rva_cstring(data: &[u8], layout: &Layout, rva: u32) -> Result<String, String> {
    let mut bytes = Vec::new();
    for i in 0..4096u32 {
        let cur = rva
            .checked_add(i)
            .ok_or_else(|| "字符串 RVA 溢出".to_string())?;
        let b = rva_slice(data, layout, cur, 1)?[0];
        if b == 0 {
            return String::from_utf8(bytes).map_err(|_| "导出名为非 UTF-8/ASCII 字节".into());
        }
        bytes.push(b);
    }
    Err("导出名称超过 4096 字节且未终止".into())
}

fn parse_exports(data: &[u8], layout: &Layout, export_rva: u32) -> Result<Vec<String>, String> {
    let dir_bytes = rva_slice(data, layout, export_rva, 40)?;
    let num_names = le_u32(dir_bytes, 24)? as usize;
    let names_rva = le_u32(dir_bytes, 32)?;
    if num_names == 0 {
        return Ok(Vec::new());
    }
    if num_names > 1_000_000 {
        return Err(format!("导出名称数量异常: {num_names}"));
    }
    let table_bytes = num_names
        .checked_mul(4)
        .ok_or_else(|| "导出名称表长度溢出".to_string())?;
    let table = rva_slice(data, layout, names_rva, table_bytes)?;
    let mut names = Vec::with_capacity(num_names);
    for i in 0..num_names {
        let name_rva = le_u32(table, i * 4)?;
        names.push(rva_cstring(data, layout, name_rva)?);
    }
    names.sort();
    names.dedup();
    Ok(names)
}

struct VersionStrings {
    file_version: Option<String>,
    product_version: Option<String>,
}

fn read_version_info(
    data: &[u8],
    layout: &Layout,
    res_rva: u32,
    res_size: u32,
) -> Result<VersionStrings, String> {
    let mut blobs = Vec::new();
    let mut visited = BTreeSet::new();
    walk_resources(
        data,
        layout,
        res_rva,
        res_size,
        0,
        0,
        false,
        &mut visited,
        &mut blobs,
    )?;
    if blobs.is_empty() {
        return Err("RT_VERSION 资源目录中没有版本数据项".into());
    }
    let mut last_err = "版本资源不可解析".to_string();
    for blob in blobs {
        match parse_version_blob(&blob) {
            Ok(info) if info.file_version.is_some() || info.product_version.is_some() => {
                return Ok(info)
            }
            Ok(_) => last_err = "版本资源缺少 FileVersion/ProductVersion".into(),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
fn walk_resources(
    data: &[u8],
    layout: &Layout,
    res_rva: u32,
    res_size: u32,
    rel: u32,
    depth: usize,
    in_version: bool,
    visited: &mut BTreeSet<u32>,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), String> {
    if depth > 4 {
        return Err("资源目录嵌套超过 4 层".into());
    }
    if !visited.insert(rel) {
        return Err(format!("资源目录存在循环引用（偏移 0x{rel:X}）"));
    }
    let dir_rva = res_rva
        .checked_add(rel)
        .ok_or_else(|| "资源目录 RVA 溢出".to_string())?;
    let hdr = resource_rel_slice(data, layout, res_rva, res_size, rel, 16, dir_rva)?;
    let named = le_u16(hdr, 12)? as usize;
    let ids = le_u16(hdr, 14)? as usize;
    let count = named + ids;
    let table_len = 16usize
        .checked_add(count * 8)
        .ok_or_else(|| "资源目录项长度溢出".to_string())?;
    let entries = resource_rel_slice(data, layout, res_rva, res_size, rel, table_len, dir_rva)?;

    for i in 0..count {
        let pos = 16 + i * 8;
        let name = le_u32(entries, pos)?;
        let target = le_u32(entries, pos + 4)?;
        let current_version = if depth == 0 {
            name & 0x8000_0000 == 0 && (name & 0xFFFF) == 16
        } else {
            in_version
        };
        if target & 0x8000_0000 != 0 {
            walk_resources(
                data,
                layout,
                res_rva,
                res_size,
                target & 0x7FFF_FFFF,
                depth + 1,
                current_version,
                visited,
                out,
            )?;
        } else if current_version {
            let entry_rva = res_rva
                .checked_add(target)
                .ok_or_else(|| "资源数据项 RVA 溢出".to_string())?;
            let de = resource_rel_slice(data, layout, res_rva, res_size, target, 16, entry_rva)?;
            let code_rva = le_u32(de, 0)?;
            let size = le_u32(de, 4)? as usize;
            if size == 0 || size > 16 * 1024 * 1024 {
                return Err(format!("版本资源大小异常: {size}"));
            }
            out.push(rva_slice(data, layout, code_rva, size)?.to_vec());
        }
    }
    Ok(())
}

fn resource_rel_slice<'a>(
    data: &'a [u8],
    layout: &Layout,
    res_rva: u32,
    res_size: u32,
    rel: u32,
    len: usize,
    label_rva: u32,
) -> Result<&'a [u8], String> {
    let end_rel = (rel as u64)
        .checked_add(len as u64)
        .ok_or_else(|| "资源相对偏移溢出".to_string())?;
    if end_rel > res_size as u64 {
        return Err(format!("资源项超出 .rsrc 目录大小（RVA 0x{label_rva:X}）"));
    }
    let rva = res_rva
        .checked_add(rel)
        .ok_or_else(|| "资源 RVA 溢出".to_string())?;
    rva_slice(data, layout, rva, len)
}

struct VNode {
    length: usize,
    value_length: usize,
    value_type: u16,
    key: String,
    value_start: usize,
    children_start: usize,
    end: usize,
}

fn align4(n: usize) -> Result<usize, String> {
    n.checked_add(3)
        .map(|v| v & !3)
        .ok_or_else(|| "结构对齐溢出".to_string())
}

fn read_vnode(blob: &[u8], off: usize) -> Result<VNode, String> {
    let length = le_u16(blob, off)? as usize;
    let value_length = le_u16(blob, off + 2)? as usize;
    let value_type = le_u16(blob, off + 4)?;
    if length < 6 {
        return Err(format!("版本节点长度非法: {length}"));
    }
    let end = off
        .checked_add(length)
        .ok_or_else(|| "版本节点长度溢出".to_string())?;
    if end > blob.len() {
        return Err("版本节点超出资源末尾".into());
    }

    let mut cursor = off + 6;
    let mut units = Vec::new();
    let key_end = loop {
        if cursor + 2 > end {
            return Err("版本节点 key 未以 UTF-16 NUL 终止".into());
        }
        let unit = u16::from_le_bytes([blob[cursor], blob[cursor + 1]]);
        cursor += 2;
        if unit == 0 {
            break cursor;
        }
        units.push(unit);
    };
    let key = String::from_utf16_lossy(&units);
    let value_start = off + align4(key_end - off)?;
    if value_start > end {
        return Err("版本节点 value 起点越界".into());
    }
    let value_bytes = if value_type == 1 {
        value_length
            .checked_mul(2)
            .ok_or_else(|| "文本 value 长度溢出".to_string())?
    } else {
        value_length
    };
    let value_end = value_start
        .checked_add(value_bytes)
        .ok_or_else(|| "value 末尾溢出".to_string())?;
    if value_end > end {
        return Err(format!("版本节点 {key} 的 value 超出节点长度"));
    }
    let children_start = off + align4(value_end - off)?;
    Ok(VNode {
        length,
        value_length,
        value_type,
        key,
        value_start,
        children_start,
        end,
    })
}

fn parse_version_blob(blob: &[u8]) -> Result<VersionStrings, String> {
    let root = read_vnode(blob, 0)?;
    if root.key != "VS_VERSION_INFO" {
        return Err(format!("版本资源根 key 异常：{}", root.key));
    }
    let mut file_version = None;
    let mut product_version = None;

    if root.value_type == 0 && root.value_length >= 52 {
        let fixed_end = root
            .value_start
            .checked_add(52)
            .ok_or_else(|| "VS_FIXEDFILEINFO 长度溢出".to_string())?;
        let fixed = blob
            .get(root.value_start..fixed_end)
            .ok_or_else(|| "VS_FIXEDFILEINFO 数据不足".to_string())?;
        if le_u32(fixed, 0)? != 0xFEEF_04BD {
            return Err("VS_FIXEDFILEINFO 签名错误".into());
        }
        file_version = Some(format_fixed_version(le_u32(fixed, 8)?, le_u32(fixed, 12)?));
        product_version = Some(format_fixed_version(le_u32(fixed, 16)?, le_u32(fixed, 20)?));
    }

    let mut strings = Vec::new();
    collect_string_values(blob, &root, 0, &mut strings)?;
    for (key, value) in strings {
        if value.is_empty() {
            continue;
        }
        if key == "FileVersion" && file_version.is_none() {
            file_version = Some(value);
        } else if key == "ProductVersion" && product_version.is_none() {
            product_version = Some(value);
        }
    }

    Ok(VersionStrings {
        file_version,
        product_version,
    })
}

fn format_fixed_version(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
}

fn collect_string_values(
    blob: &[u8],
    parent: &VNode,
    depth: usize,
    out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    if depth > 4 {
        return Err("版本信息子节点嵌套超过 4 层".into());
    }
    let mut cursor = parent.children_start;
    while cursor < parent.end {
        if parent.end - cursor < 6 {
            if blob[cursor..parent.end].iter().all(|b| *b == 0) {
                break;
            }
            return Err("版本子节点尾部存在非零残缺字节".into());
        }
        let child = read_vnode(blob, cursor)?;
        if child.end > parent.end {
            return Err(format!("子节点 {} 超出父节点边界", child.key));
        }
        if child.value_type == 1 && child.value_length > 0 {
            let byte_len = child
                .value_length
                .checked_mul(2)
                .ok_or_else(|| "字符串字节长度溢出".to_string())?;
            let end = child.value_start + byte_len;
            let mut units = Vec::with_capacity(child.value_length);
            for pair in blob[child.value_start..end].as_chunks::<2>().0 {
                let u = u16::from_le_bytes([pair[0], pair[1]]);
                if u == 0 {
                    break;
                }
                units.push(u);
            }
            let text = String::from_utf16_lossy(&units).trim().to_string();
            out.push((child.key.clone(), text));
        }
        collect_string_values(blob, &child, depth + 1, out)?;
        let step = align4(child.length)?;
        if step == 0 {
            return Err("子节点步长为零".into());
        }
        cursor = cursor
            .checked_add(step)
            .ok_or_else(|| "子节点游标溢出".to_string())?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn build_test_pe(
    machine: u16,
    file_version: &str,
    export_names: Option<&[&str]>,
    with_version_resource: bool,
) -> Vec<u8> {
    const HEADERS: usize = 0x200;
    const RAW_SIZE: usize = 0x4000;
    let is_64 = machine == 0x8664;
    let opt_size = if is_64 { 240usize } else { 224usize };
    let pe_off = 0x80usize;
    let coff = pe_off + 4;
    let opt = coff + 20;
    let opt_end = opt + opt_size;
    let mut data = vec![0u8; HEADERS + RAW_SIZE];

    put_u16(&mut data, 0, 0x5A4D);
    put_u32(&mut data, 0x3C, pe_off as u32);
    data[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    put_u16(&mut data, coff, machine);
    put_u16(&mut data, coff + 2, 1);
    put_u16(&mut data, coff + 16, opt_size as u16);
    put_u16(&mut data, coff + 18, 0x0002);
    put_u16(&mut data, opt, if is_64 { 0x20B } else { 0x10B });
    put_u32(&mut data, opt + 60, HEADERS as u32);
    put_u32(&mut data, opt + if is_64 { 108 } else { 92 }, 16);

    data[opt_end..opt_end + 6].copy_from_slice(b".rdata");
    put_u32(&mut data, opt_end + 8, RAW_SIZE as u32);
    put_u32(&mut data, opt_end + 12, 0x1000);
    put_u32(&mut data, opt_end + 16, RAW_SIZE as u32);
    put_u32(&mut data, opt_end + 20, HEADERS as u32);

    let rva_file = |rva: usize| HEADERS + (rva - 0x1000);
    let dir_base = opt + if is_64 { 112 } else { 96 };

    if let Some(names) = export_names {
        if !names.is_empty() {
            put_u32(&mut data, dir_base, 0x1000);
            put_u32(&mut data, dir_base + 4, 0x800);
            let exp = rva_file(0x1000);
            put_u32(&mut data, exp + 12, 0x1B00);
            put_u32(&mut data, exp + 16, 1);
            put_u32(&mut data, exp + 20, names.len() as u32);
            put_u32(&mut data, exp + 24, names.len() as u32);
            put_u32(&mut data, exp + 28, 0x1800);
            put_u32(&mut data, exp + 32, 0x1900);
            put_u32(&mut data, exp + 36, 0x1A00);

            let mut string_rva = 0x1C00usize;
            for (i, name) in names.iter().enumerate() {
                put_u32(&mut data, rva_file(0x1800) + i * 4, 0x5000 + i as u32);
                put_u32(&mut data, rva_file(0x1900) + i * 4, string_rva as u32);
                put_u16(&mut data, rva_file(0x1A00) + i * 2, i as u16);
                let bytes = name.as_bytes();
                let start = rva_file(string_rva);
                data[start..start + bytes.len()].copy_from_slice(bytes);
                data[start + bytes.len()] = 0;
                string_rva += bytes.len() + 1;
            }
            let dll_name = b"UVSC64.dll\0";
            let start = rva_file(0x1B00);
            data[start..start + dll_name.len()].copy_from_slice(dll_name);
        }
    }

    if with_version_resource {
        put_u32(&mut data, dir_base + 16, 0x3000);
        put_u32(&mut data, dir_base + 20, 0x1000);

        write_resource_dir_entry(&mut data, rva_file(0x3000), 16, 0x8000_0020);
        write_resource_dir_entry(&mut data, rva_file(0x3020), 1, 0x8000_0040);
        write_resource_dir_entry(&mut data, rva_file(0x3040), 0x0409, 0x60);

        let mut nums = [0u16; 4];
        for (i, part) in file_version.split('.').take(4).enumerate() {
            nums[i] = part.parse::<u16>().unwrap_or(0);
        }
        let mut fixed = vec![0u8; 52];
        put_u32(&mut fixed, 0, 0xFEEF_04BD);
        put_u32(&mut fixed, 4, 0x0001_0000);
        put_u32(&mut fixed, 8, ((nums[0] as u32) << 16) | nums[1] as u32);
        put_u32(&mut fixed, 12, ((nums[2] as u32) << 16) | nums[3] as u32);
        put_u32(&mut fixed, 16, ((nums[0] as u32) << 16) | nums[1] as u32);
        put_u32(&mut fixed, 20, ((nums[2] as u32) << 16) | nums[3] as u32);

        let file_string = version_text_value(file_version);
        let prod_string = version_text_value(file_version);
        let fv_node = make_version_node(
            "FileVersion",
            &file_string,
            1,
            (file_version.encode_utf16().count() + 1) as u16,
            &[],
        );
        let pv_node = make_version_node(
            "ProductVersion",
            &prod_string,
            1,
            (file_version.encode_utf16().count() + 1) as u16,
            &[],
        );
        let mut string_values = fv_node;
        string_values.extend(pv_node);
        let table = make_version_node("040904b0", &[], 1, 0, &string_values);
        let sfi = make_version_node("StringFileInfo", &[], 1, 0, &table);
        let root = make_version_node("VS_VERSION_INFO", &fixed, 0, 52, &sfi);

        let de = rva_file(0x3060);
        put_u32(&mut data, de, 0x3100);
        put_u32(&mut data, de + 4, root.len() as u32);
        let blob_start = rva_file(0x3100);
        data[blob_start..blob_start + root.len()].copy_from_slice(&root);
    }

    data
}

#[cfg(test)]
fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
fn write_resource_dir_entry(buf: &mut [u8], off: usize, name: u32, target: u32) {
    put_u16(buf, off + 12, if target & 0x8000_0000 != 0 { 1 } else { 0 });
    put_u16(buf, off + 14, if target & 0x8000_0000 != 0 { 0 } else { 1 });
    put_u32(buf, off + 16, name);
    put_u32(buf, off + 20, target);
}

#[cfg(test)]
fn version_text_value(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[cfg(test)]
fn make_version_node(
    key: &str,
    value: &[u8],
    value_type: u16,
    value_length: u16,
    children: &[u8],
) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 0, 0];
    for unit in key.encode_utf16().chain(std::iter::once(0)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(children);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let len = out.len() as u16;
    out[0..2].copy_from_slice(&len.to_le_bytes());
    out[2..4].copy_from_slice(&value_length.to_le_bytes());
    out[4..6].copy_from_slice(&value_type.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "keildbg-rs-doctor-test-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn valid_uvsc_bytes() -> Vec<u8> {
        build_test_pe(0x8664, "2.29.0.0", Some(REQUIRED_UVSC_EXPORTS), true)
    }

    fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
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

    #[test]
    fn valid_uvsc_fixture_passes_all_static_checks() {
        let summary = inspect_pe_bytes(&valid_uvsc_bytes()).unwrap();
        assert_eq!(summary.machine, 0x8664);
        assert_eq!(summary.arch, "x64");
        assert!(summary.is_64);
        assert_eq!(summary.file_version.as_deref(), Some("2.29.0.0"));
        assert_eq!(summary.product_version.as_deref(), Some("2.29.0.0"));
        assert_eq!(summary.exports.len(), REQUIRED_UVSC_EXPORTS.len());
        assert!(summary.version_error.is_none());

        let tmp = TempDir::new();
        let path = write_fixture(&tmp.path, "UVSC64.dll", &valid_uvsc_bytes());
        let report = inspect_uvsc64_file(&path);
        assert!(report.ok, "{:?}", report.problems);
        assert!(report.exists && report.pe_valid);
        assert_eq!(report.arch_match, Some(true));
        assert_eq!(report.version_match, Some(true));
        assert_eq!(report.exports_ok, Some(true));
        assert!(report.missing_exports.is_empty());
    }

    #[test]
    fn uv4_x86_fixture_is_valid_and_does_not_require_exports() {
        let bytes = build_test_pe(0x014C, "5.24.2.0", None, true);
        let summary = inspect_pe_bytes(&bytes).unwrap();
        assert_eq!(summary.arch, "x86");
        assert!(!summary.is_64);
        assert_eq!(summary.file_version.as_deref(), Some("5.24.2.0"));
        assert!(!summary.has_export_directory);

        let tmp = TempDir::new();
        let path = write_fixture(&tmp.path, "UV4.exe", &bytes);
        let report = inspect_uv4_file(&path);
        assert!(report.ok, "{:?}", report.problems);
        assert_eq!(report.arch.as_deref(), Some("x86"));
    }

    #[test]
    fn wrong_version_wrong_arch_and_missing_exports_are_distinct() {
        let tmp = TempDir::new();

        let wrong_version = write_fixture(
            &tmp.path,
            "wrong_version.dll",
            &build_test_pe(0x8664, "2.29.0.1", Some(REQUIRED_UVSC_EXPORTS), true),
        );
        let r1 = inspect_uvsc64_file(&wrong_version);
        assert!(!r1.ok);
        assert_eq!(r1.version_match, Some(false));
        assert_eq!(r1.arch_match, Some(true));
        assert_eq!(r1.exports_ok, Some(true));
        assert!(r1.problems.iter().any(|p| p.contains("2.29.0.0")));

        let wrong_arch = write_fixture(
            &tmp.path,
            "wrong_arch.dll",
            &build_test_pe(0x014C, "2.29.0.0", Some(REQUIRED_UVSC_EXPORTS), true),
        );
        let r2 = inspect_uvsc64_file(&wrong_arch);
        assert!(!r2.ok);
        assert_eq!(r2.arch.as_deref(), Some("x86"));
        assert_eq!(r2.arch_match, Some(false));
        assert_eq!(r2.version_match, Some(true));

        let partial_exports = ["UVSC_Init", "UVSC_OpenConnection", "UVSC_CloseConnection"];
        let missing_exports = write_fixture(
            &tmp.path,
            "partial_exports.dll",
            &build_test_pe(0x8664, "2.29.0.0", Some(&partial_exports), true),
        );
        let r3 = inspect_uvsc64_file(&missing_exports);
        assert!(!r3.ok);
        assert_eq!(r3.exports_ok, Some(false));
        assert!(r3
            .missing_exports
            .contains(&"UVSC_DBG_MEM_READ".to_string()));
        assert_eq!(r3.version_match, Some(true));

        let no_version = write_fixture(
            &tmp.path,
            "no_version.dll",
            &build_test_pe(0x8664, "2.29.0.0", Some(REQUIRED_UVSC_EXPORTS), false),
        );
        let r4 = inspect_uvsc64_file(&no_version);
        assert!(!r4.ok);
        assert_eq!(r4.file_version, None);
        assert_eq!(r4.version_match, Some(false));
    }

    #[test]
    fn missing_files_and_corrupt_files_fail_without_fallback() {
        let tmp = TempDir::new();
        let uv_dir = tmp.path.join("UV4");
        fs::create_dir_all(&uv_dir).unwrap();
        write_fixture(
            &uv_dir,
            "UV4.exe",
            &build_test_pe(0x014C, "5.24.2.0", None, true),
        );
        write_fixture(&uv_dir, "UVSC64.dll", &valid_uvsc_bytes());

        let explicit_missing_uv4 = tmp.path.join("指定但不存在.exe");
        let report = inspect_installation(&DoctorOptions {
            keil_dir: Some(tmp.path.clone()),
            uv4_path: Some(explicit_missing_uv4.clone()),
            uvsc64_path: None,
        });
        assert!(!report.ok);
        assert_eq!(report.uv4.path, explicit_missing_uv4);
        assert!(!report.uv4.exists);
        assert!(report.uvsc64.ok);

        let corrupt_path = write_fixture(&uv_dir, "broken.dll", b"MZ\x01\x02not a PE");
        let corrupt = inspect_uvsc64_file(&corrupt_path);
        assert!(corrupt.exists);
        assert!(!corrupt.pe_valid);
        assert!(!corrupt.ok);
        assert_eq!(corrupt.exports_ok, Some(false));

        let dir_as_file = inspect_uv4_file(&uv_dir);
        assert!(!dir_as_file.ok);
        assert!(dir_as_file.problems.iter().any(|p| p.contains("普通文件")));
    }

    #[test]
    fn keil_dir_discovery_works_after_relocation_with_chinese_and_spaces() {
        let tmp = TempDir::new();
        let relocated_root = tmp.path.join("D 工具模拟\\中文 目录\\keildbg-rs");
        let uv_dir = relocated_root.join("UV4");
        fs::create_dir_all(&uv_dir).unwrap();
        write_fixture(
            &uv_dir,
            "UV4.exe",
            &build_test_pe(0x014C, "5.24.2.0", None, true),
        );
        write_fixture(&uv_dir, "UVSC64.dll", &valid_uvsc_bytes());

        let report = inspect_installation(&DoctorOptions {
            keil_dir: Some(relocated_root),
            uv4_path: None,
            uvsc64_path: None,
        });
        assert!(report.ok, "{:?}", report.uv4.problems);
        assert!(
            report.uv4.path.ends_with("UV4\\UV4.exe") || report.uv4.path.ends_with("UV4/UV4.exe")
        );
        assert!(report.uvsc64.path.to_string_lossy().contains("中文 目录"));
    }

    #[test]
    fn malformed_bytes_and_corrupted_fields_never_panic() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        for i in 0..300usize {
            let len = (i * 37) % 2048;
            let mut data = vec![0u8; len];
            for b in &mut data {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (seed >> 32) as u8;
            }
            if len >= 2 && i % 2 == 0 {
                data[0] = b'M';
                data[1] = b'Z';
            }
            if len >= 64 {
                put_u32(&mut data, 0x3C, (i * 97) as u32);
            }
            let _ = inspect_pe_bytes(&data);
        }

        let valid = valid_uvsc_bytes();
        for cut in [
            0,
            1,
            63,
            64,
            127,
            255,
            511,
            1024,
            valid.len() / 3,
            valid.len() - 1,
        ] {
            let _ = inspect_pe_bytes(&valid[..cut.min(valid.len())]);
        }
        for bad_pe_offset in [0u32, 1, 0x7fff_ffff, 0xffff_fff0, u32::MAX] {
            let mut data = valid.clone();
            put_u32(&mut data, 0x3C, bad_pe_offset);
            let _ = inspect_pe_bytes(&data);
        }
        for length in [0u16, 1, 5, u16::MAX] {
            let mut blob = vec![0u8; 128];
            put_u16(&mut blob, 0, length);
            assert!(parse_version_blob(&blob).is_err());
        }
    }

    #[test]
    fn resource_cycle_is_rejected_instead_of_recursing_forever() {
        let tmp = TempDir::new();
        let mut bytes = valid_uvsc_bytes();
        // Name 子目录的 target 改回根目录相对偏移 0，形成目录环。
        let name_dir_entry = 0x200 + (0x3020 - 0x1000) + 20;
        put_u32(&mut bytes, name_dir_entry, 0x8000_0000);
        let path = write_fixture(&tmp.path, "cycle.dll", &bytes);
        let report = inspect_uvsc64_file(&path);
        assert!(report.pe_valid);
        assert!(!report.ok);
        assert!(report.file_version.is_none());
        assert!(report.problems.iter().any(|p| p.contains("循环")));
    }

    #[test]
    fn doctor_static_failure_still_checks_connection_and_reports_exit_2_for_connect_error() {
        let tmp = TempDir::new();
        let calls = RefCell::new(Vec::new());
        let options = DoctorOptions {
            uv4_path: Some(tmp.path.join("missing-UV4.exe")),
            uvsc64_path: Some(tmp.path.join("missing-UVSC64.dll")),
            keil_dir: None,
        };
        let report = run_with("127.0.0.2", 14823, &options, |host, port, cmd, args| {
            calls
                .borrow_mut()
                .push((host.to_string(), port, cmd.to_string(), args.to_vec()));
            Err(json!({
                "kind": "connection_failed",
                "stage": "connect",
                "error": "目标端口拒绝连接"
            }))
        });
        let calls = calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "127.0.0.2");
        assert_eq!(calls[0].1, 14823);
        assert_eq!(calls[0].2, "status");
        assert!(calls[0].3.is_empty());

        assert_error_contract(&report);
        assert_eq!(report["exit_code"], 2);
        assert_eq!(report["static_ok"], false);
        assert_eq!(report["connection"]["exit_code"], 2);
        assert_eq!(report["connection"]["ok"], false);
        assert_eq!(report["dll_loaded"], false);
        assert_eq!(report["uv4"]["exists"], false);
        assert_eq!(report["uvsc64"]["exists"], false);

        let text = format_text(&report);
        assert!(text.contains("仅静态检查"));
        assert!(text.contains("独立 UVSOCK status 连接检查"));
        assert!(text.contains("退出码 2"));
    }

    #[test]
    fn doctor_static_failure_with_successful_status_exits_1_and_keeps_connection_independent() {
        let tmp = TempDir::new();
        let options = DoctorOptions {
            uv4_path: Some(tmp.path.join("missing-UV4.exe")),
            uvsc64_path: Some(tmp.path.join("missing-UVSC64.dll")),
            keil_dir: None,
        };
        let report = run_with("127.0.0.1", 4823, &options, |_, _, cmd, args| {
            assert_eq!(cmd, "status");
            assert!(args.is_empty());
            Ok(json!({
                "ok": true,
                "status": {
                    "uvsock": {"ok": true, "version_hex": "001d"},
                    "debug": {"ok": true, "debugging": false, "status_text": "未处于调试状态"}
                }
            }))
        });
        assert!(!report["ok"].as_bool().unwrap());
        assert_eq!(report["exit_code"], 1);
        assert_eq!(report["connection"]["ok"], true);
        assert_error_contract(&report);
    }

    #[test]
    fn doctor_success_requires_both_static_and_connection_success() {
        let tmp = TempDir::new();
        let uv4 = write_fixture(
            &tmp.path,
            "UV4.exe",
            &build_test_pe(0x014C, "5.24.2.0", None, true),
        );
        let dll = write_fixture(&tmp.path, "UVSC64.dll", &valid_uvsc_bytes());
        let options = DoctorOptions {
            uv4_path: Some(uv4),
            uvsc64_path: Some(dll),
            keil_dir: None,
        };
        let ok_report = run_with("localhost", 4823, &options, |_, _, _, _| {
            Ok(json!({"ok": true, "status": {"debug": {"debugging": true, "running": false}}}))
        });
        assert_eq!(ok_report["ok"], true);
        assert_eq!(ok_report["exit_code"], 0);
        assert_eq!(ok_report["static_ok"], true);
        assert_eq!(ok_report["connection"]["ok"], true);

        let conn_fail = run_with("localhost", 4823, &options, |_, _, _, _| {
            Err(json!({"ok": false, "error": "未处于调试状态", "status": 21}))
        });
        assert_eq!(conn_fail["ok"], false);
        assert_eq!(conn_fail["exit_code"], 1);
        assert_eq!(conn_fail["static_ok"], true);
        assert_eq!(conn_fail["connection"]["status"], 21);
        assert_error_contract(&conn_fail);
        assert!(format_text(&ok_report).contains("结论: 通过"));
    }
}
