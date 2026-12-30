//! `.uvprojx` / `.uvoptx` 严格只读解析、Target 选择与下载/输出配置提取。

use super::{err_with, lexical_abs, sha256_file, sha256_hex};
use encoding_rs::{GBK, UTF_16BE, UTF_16LE, UTF_8};
use roxmltree::{Document, Node};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// 严格优先解码：UTF-8（含 BOM）→ UTF-16LE/BE BOM → GBK；第三个返回值表示是否发生替换字符。
pub(crate) fn decode_bytes(raw: &[u8]) -> (String, String, bool) {
    if raw.starts_with(&[0xFF, 0xFE]) {
        let (s, _, had) = UTF_16LE.decode(raw);
        return (s.into_owned(), "utf-16le".into(), had);
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (s, _, had) = UTF_16BE.decode(raw);
        return (s.into_owned(), "utf-16be".into(), had);
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let (s, _, had) = UTF_8.decode(raw);
        return (s.into_owned(), "utf-8-bom".into(), had);
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return (s.to_owned(), "utf-8".into(), false);
    }
    let (s, _, had) = GBK.decode(raw);
    if !had {
        return (s.into_owned(), "gbk".into(), false);
    }
    (
        String::from_utf8_lossy(raw).into_owned(),
        "lossy".into(),
        true,
    )
}

fn strip_xml_decl(text: &str) -> &str {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with("<?xml") {
        if let Some(pos) = t.find("?>") {
            return &t[pos + 2..];
        }
    }
    t
}

fn child<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
}

/// 标签不存在返回 None；标签存在但内容为空返回 Some("")（区分「缺失」与「空值」）。
fn child_text(node: Node<'_, '_>, tag: &str) -> Option<String> {
    child(node, tag).map(|n| n.text().unwrap_or("").trim().to_string())
}

fn path_text<'a, 'input>(mut node: Node<'a, 'input>, tags: &[&str]) -> Option<String> {
    for (i, tag) in tags.iter().enumerate() {
        node = child(node, tag)?;
        if i + 1 == tags.len() {
            return Some(node.text().unwrap_or("").trim().to_string());
        }
    }
    None
}

fn target_nodes<'a, 'input>(doc: &'a Document<'input>) -> Vec<Node<'a, 'input>> {
    doc.root()
        .descendants()
        .filter(|n| {
            n.is_element() && n.tag_name().name() == "Target" && child(*n, "TargetName").is_some()
        })
        .collect()
}

pub(crate) fn validate_target_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.trim().is_empty() {
        return Err("Target 名称不能为空".into());
    }
    if name.trim() != name {
        return Err(format!("Target 名称首尾不能含空白: {name:?}"));
    }
    if name.starts_with('-') || name.starts_with('/') {
        return Err(format!(
            "Target 名称 {name:?} 以 - 或 / 开头，可能被 UV4 解释为命令行开关，已拒绝"
        ));
    }
    if name.chars().any(|c| c.is_control() || c == '"') {
        return Err(format!("Target 名称含控制字符或双引号: {name:?}"));
    }
    if name.chars().count() > 128 {
        return Err("Target 名称过长（超过 128 字符）".into());
    }
    Ok(())
}

pub(crate) fn validate_output_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.trim() != name {
        return Err(format!("OutputName 为空或首尾含空白: {name:?}"));
    }
    if name.starts_with('-') || name.starts_with('/') {
        return Err(format!(
            "OutputName {name:?} 以 - 或 / 开头，可能解释为开关"
        ));
    }
    if name == "." || name == ".." {
        return Err(format!("OutputName 不能为 {name:?}"));
    }
    if name.chars().any(|c| {
        c.is_control() || matches!(c, '"' | '\\' | '/' | ':' | '<' | '>' | '|' | '*' | '?')
    }) {
        return Err(format!("OutputName 含路径分隔符或非法字符: {name:?}"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct UserProg {
    pub phase: &'static str,
    pub slot: u8,
    pub run_flag: Option<String>,
    pub name: String,
}

impl UserProg {
    pub fn enabled(&self) -> bool {
        self.run_flag.as_deref() == Some("1")
    }

    pub fn unknown(&self) -> bool {
        self.run_flag.is_none() && !self.name.is_empty()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "phase": self.phase,
            "slot": self.slot,
            "run_flag": self.run_flag,
            "name": self.name,
            "enabled": self.enabled(),
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OptTarget {
    pub name: String,
    pub is_current: bool,
    pub u_sim: Option<String>,
    pub has_debug_opt: bool,
    pub t_ld_app: Option<String>,
    pub t_ifile: Option<String>,
    pub p_mon: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct UvoptxInfo {
    pub loaded: bool,
    pub error: Option<String>,
    pub sha256: Option<String>,
    pub targets: Vec<OptTarget>,
}

#[derive(Debug, Clone)]
pub(crate) struct TargetInfo {
    pub name: String,
    pub device: Option<String>,
    pub vendor: Option<String>,
    pub output_dir: Option<String>,
    pub output_name: Option<String>,
    pub create_executable: Option<String>,
    pub create_hex_file: Option<String>,
    pub create_lib: Option<String>,
    pub ufbd: Option<String>,
    pub use_target_dll: Option<String>,
    pub use_external_tool: Option<String>,
    pub flash_util_spec: String,
    pub flash_driver_dll: String,
    pub flash2: String,
    pub user_programs: Vec<UserProg>,
    pub target_xml_sha256: String,
}

impl TargetInfo {
    pub fn summary_json(&self) -> Value {
        json!({
            "name": self.name,
            "device": self.device,
            "vendor": self.vendor,
            "output_dir": self.output_dir,
            "output_name": self.output_name,
            "create_executable": self.create_executable,
            "create_hex_file": self.create_hex_file,
            "create_lib": self.create_lib,
            "update_flash_before_debugging": self.ufbd,
            "use_target_dll": self.use_target_dll,
            "use_external_tool": self.use_external_tool,
            "flash_util_spec": self.flash_util_spec,
            "flash_driver_dll": self.flash_driver_dll,
            "flash2": self.flash2,
            "target_config_sha256": self.target_xml_sha256,
        })
    }

    pub fn enabled_user_programs(&self) -> Vec<&UserProg> {
        self.user_programs.iter().filter(|p| p.enabled()).collect()
    }

    pub fn enabled_user_programs_json(&self) -> Value {
        let list: Vec<Value> = self
            .enabled_user_programs()
            .into_iter()
            .map(UserProg::to_json)
            .collect();
        Value::Array(list)
    }

    pub fn unknown_user_programs(&self) -> Vec<&UserProg> {
        self.user_programs.iter().filter(|p| p.unknown()).collect()
    }

    /// 依据工程配置推导候选下载/构建产物绝对路径（不猜别的目录或别的工程名）。
    pub fn candidate_artifacts(
        &self,
        project_dir: &Path,
        for_flash: bool,
    ) -> Result<Vec<(&'static str, PathBuf)>, String> {
        let dir_text = self
            .output_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Target 缺少 OutputDirectory 或为空，无法确定产物目录".to_string())?;
        if dir_text.chars().any(|c| c.is_control() || c == '"') {
            return Err(format!("OutputDirectory 含非法字符: {dir_text:?}"));
        }
        let name = self
            .output_name
            .as_deref()
            .map(str::trim)
            .ok_or_else(|| "Target 缺少 OutputName，无法确定产物名称".to_string())?;
        validate_output_name(name)?;

        let base = lexical_abs(&project_dir.join(dir_text));
        let mut out = Vec::new();
        if for_flash {
            // UV4 -f 下载的是链接生成的 AXF，不用同目录 HEX 替代。
            if self.create_executable.as_deref() == Some("1") {
                out.push(("axf", base.join(format!("{name}.axf"))));
            }
        } else {
            if self.create_executable.as_deref() != Some("0") {
                out.push(("axf", base.join(format!("{name}.axf"))));
            }
            if self.create_hex_file.as_deref() == Some("1") {
                out.push(("hex", base.join(format!("{name}.hex"))));
            }
            if self.create_lib.as_deref() == Some("1") {
                out.push(("lib", base.join(format!("{name}.lib"))));
            }
        }
        if out.is_empty() {
            return Err(if for_flash {
                "CreateExecutable 不为 1，UV4 -f 没有明确可下载的 AXF 映像（拒绝用 HEX 等替代）"
                    .to_string()
            } else {
                "未启用可执行文件/HEX/库输出（CreateExecutable/CreateHexFile/CreateLib），无法核对构建产物"
                    .to_string()
            });
        }
        Ok(out)
    }
}

/// 当前选定探针驱动 `pMon` 对应的精确合法写法集合（归一全路径、文件名、去 .dll 主名）。
/// 不取 Flash2/FlashDriverDll 并集，不取历史注册表项，不含任何子串形式。
pub(crate) fn probe_driver_tokens(p_mon: &str) -> Vec<String> {
    let norm = p_mon.replace('/', "\\").trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Vec::new();
    }
    let base = norm.rsplit('\\').next().unwrap_or(&norm).to_string();
    let stem = base.strip_suffix(".dll").unwrap_or(&base).to_string();
    let mut out = Vec::new();
    for t in [norm, base, stem] {
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// 仅做精确匹配（大小写不敏感、分隔符归一）；不做子串匹配。
pub(crate) fn probe_matches(needle: &str, allowed_tokens: &[String]) -> bool {
    let n = needle.trim().replace('/', "\\").to_ascii_lowercase();
    if n.is_empty() || allowed_tokens.is_empty() {
        return false;
    }
    allowed_tokens.iter().any(|t| t == &n)
}

#[derive(Debug, Clone)]
pub(crate) struct ProjectModel {
    pub path: PathBuf,
    pub dir: PathBuf,
    pub project_sha256: String,
    pub encoding: String,
    pub targets: Vec<TargetInfo>,
    pub uvoptx: UvoptxInfo,
}

impl ProjectModel {
    pub fn load(project_arg: &str) -> Result<Self, String> {
        if project_arg.trim().is_empty() || project_arg.trim() != project_arg {
            return Err("工程路径为空或首尾含空白".into());
        }
        let p = Path::new(project_arg);
        let ext = p
            .extension()
            .map(|s| s.to_string_lossy().to_ascii_lowercase());
        if ext.as_deref() != Some("uvprojx") {
            return Err(format!("工程文件扩展名须为 .uvprojx：{}", p.display()));
        }
        if !p.is_file() {
            return Err(format!("工程文件不存在或不是普通文件：{}", p.display()));
        }
        let canonical_raw = fs::canonicalize(p)
            .map_err(|e| format!("解析工程绝对路径失败（{}）：{e}", p.display()))?;
        let canonical = lexical_abs(&canonical_raw);
        let dir = canonical
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| "工程路径没有父目录".to_string())?;
        let (project_sha256, _) =
            sha256_file(&canonical).map_err(|e| format!("读取工程文件哈希失败：{e}"))?;

        let raw = fs::read(&canonical)
            .map_err(|e| format!("读取工程文件失败（{}）：{e}", canonical.display()))?;
        let (text, encoding, had_errors) = decode_bytes(&raw);
        if had_errors {
            return Err(
                "工程 XML 编码无法严格解码（存在非法 UTF-8/GBK 字节），拒绝猜测解析".into(),
            );
        }
        let clean = strip_xml_decl(&text);
        let doc = Document::parse(clean).map_err(|e| format!("解析 .uvprojx XML 失败：{e}"))?;

        let mut targets = Vec::new();
        for node in target_nodes(&doc) {
            let Some(name) = child_text(node, "TargetName") else {
                continue;
            };
            let tco = child(node, "TargetOption");
            let tcommon = tco.and_then(|n| child(n, "TargetCommonOption"));
            let utils = tco.and_then(|n| child(n, "Utilities"));
            let flash1 = utils.and_then(|n| child(n, "Flash1"));
            let mut user_programs = Vec::new();
            for phase in ["BeforeCompile", "BeforeMake", "AfterMake"] {
                let sec = tcommon.and_then(|n| child(n, phase));
                for (slot, run_tag, name_tag) in [
                    (1u8, "RunUserProg1", "UserProg1Name"),
                    (2u8, "RunUserProg2", "UserProg2Name"),
                ] {
                    let run_flag = sec.and_then(|n| child_text(n, run_tag));
                    let prog_name = sec
                        .and_then(|n| child_text(n, name_tag))
                        .unwrap_or_default();
                    if run_flag.is_some() || !prog_name.is_empty() {
                        user_programs.push(UserProg {
                            phase,
                            slot,
                            run_flag,
                            name: prog_name,
                        });
                    }
                }
            }
            let range = node.range();
            let target_xml_sha256 = sha256_hex(&clean.as_bytes()[range]);
            targets.push(TargetInfo {
                name,
                device: tcommon.and_then(|n| child_text(n, "Device")),
                vendor: tcommon.and_then(|n| child_text(n, "Vendor")),
                output_dir: tcommon.and_then(|n| child_text(n, "OutputDirectory")),
                output_name: tcommon.and_then(|n| child_text(n, "OutputName")),
                create_executable: tcommon.and_then(|n| child_text(n, "CreateExecutable")),
                create_hex_file: tcommon.and_then(|n| child_text(n, "CreateHexFile")),
                create_lib: tcommon.and_then(|n| child_text(n, "CreateLib")),
                ufbd: flash1.and_then(|n| child_text(n, "UpdateFlashBeforeDebugging")),
                use_target_dll: flash1.and_then(|n| child_text(n, "UseTargetDll")),
                use_external_tool: flash1.and_then(|n| child_text(n, "UseExternalTool")),
                flash_util_spec: tcommon
                    .and_then(|n| child_text(n, "FlashUtilSpec"))
                    .unwrap_or_default(),
                flash_driver_dll: tcommon
                    .and_then(|n| child_text(n, "FlashDriverDll"))
                    .unwrap_or_default(),
                flash2: utils
                    .and_then(|n| child_text(n, "Flash2"))
                    .unwrap_or_default(),
                user_programs,
                target_xml_sha256,
            });
        }
        if targets.is_empty() {
            return Err("工程 XML 中未找到任何带 TargetName 的 <Target>".into());
        }

        let uvoptx = load_uvoptx(&canonical);
        Ok(Self {
            path: canonical,
            dir,
            project_sha256,
            encoding,
            targets,
            uvoptx,
        })
    }

    pub fn target_names(&self) -> Vec<String> {
        self.targets.iter().map(|t| t.name.clone()).collect()
    }

    pub fn find_target(&self, name: &str, stage: &str) -> Result<&TargetInfo, Value> {
        let matched: Vec<&TargetInfo> = self.targets.iter().filter(|t| t.name == name).collect();
        match matched.len() {
            1 => Ok(matched[0]),
            0 => Err(err_with(
                "target_not_found",
                stage,
                format!(
                    "工程 {} 中不存在名为 {name:?} 的 Target（不自动回退到其它 Target）",
                    self.path.display()
                ),
                2,
                false,
                json!({
                    "project": self.path.to_string_lossy(),
                    "target": name,
                    "available_targets": self.target_names(),
                }),
            )),
            _ => Err(err_with(
                "ambiguous_target",
                stage,
                format!(
                    "工程中存在 {} 个同名 Target「{name}」，无法唯一定位，已拒绝",
                    matched.len()
                ),
                2,
                false,
                json!({
                    "project": self.path.to_string_lossy(),
                    "target": name,
                    "available_targets": self.target_names(),
                }),
            )),
        }
    }

    /// build 未传 -t 时：优先用 .uvoptx 唯一当前 Target，其次单 Target 工程；多目标不明则要求显式 -t。
    pub fn resolve_default_target(&self, stage: &str) -> Result<&TargetInfo, Value> {
        let current_names: Vec<&str> = self
            .uvoptx
            .targets
            .iter()
            .filter(|t| t.is_current)
            .map(|t| t.name.as_str())
            .collect();
        if current_names.len() == 1 {
            if let Ok(t) = self.find_target(current_names[0], stage) {
                return Ok(t);
            }
        }
        if self.targets.len() == 1 {
            return Ok(&self.targets[0]);
        }
        Err(err_with(
            "target_required",
            stage,
            "工程含多个 Target 且无法从 .uvoptx 唯一确定当前 Target，请显式指定 -t/--target",
            2,
            false,
            json!({
                "project": self.path.to_string_lossy(),
                "available_targets": self.target_names(),
            }),
        ))
    }

    pub fn opt_for_target(&self, name: &str) -> Option<&OptTarget> {
        let matched: Vec<&OptTarget> = self
            .uvoptx
            .targets
            .iter()
            .filter(|t| t.name == name)
            .collect();
        if matched.len() == 1 {
            Some(matched[0])
        } else {
            None
        }
    }
}

fn load_uvoptx(project_path: &Path) -> UvoptxInfo {
    let path = project_path.with_extension("uvoptx");
    let mut info = UvoptxInfo::default();
    if !path.is_file() {
        return info;
    }
    let raw = match fs::read(&path) {
        Ok(r) => r,
        Err(e) => {
            info.error = Some(format!("读取 .uvoptx 失败：{e}"));
            return info;
        }
    };
    info.sha256 = Some(sha256_hex(&raw));
    let (text, _, had_errors) = decode_bytes(&raw);
    if had_errors {
        info.error = Some(".uvoptx 编码无法严格解码".into());
        return info;
    }
    let doc = match Document::parse(strip_xml_decl(&text)) {
        Ok(d) => d,
        Err(e) => {
            info.error = Some(format!(".uvoptx XML 解析失败：{e}"));
            return info;
        }
    };
    for t in target_nodes(&doc) {
        let Some(name) = child_text(t, "TargetName") else {
            continue;
        };
        let tco = child(t, "TargetOption");
        let debug_opt = tco.and_then(|n| child(n, "DebugOpt"));
        info.targets.push(OptTarget {
            name,
            is_current: tco
                .and_then(|n| path_text(n, &["OPTFL", "IsCurrentTarget"]))
                .as_deref()
                == Some("1"),
            u_sim: debug_opt.and_then(|n| child_text(n, "uSim")),
            has_debug_opt: debug_opt.is_some(),
            t_ld_app: debug_opt.and_then(|n| child_text(n, "tLdApp")),
            t_ifile: debug_opt.and_then(|n| child_text(n, "tIfile")),
            p_mon: debug_opt.and_then(|n| child_text(n, "pMon")),
        });
    }
    info.loaded = true;
    info
}
