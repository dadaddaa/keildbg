//! launch/build 与 flash、check_enter。
//!
//! 边界约定：
//! - 由 `lib.rs` 在取得互斥锁并核对 `--confirm` 后调用 `execute`；`args` 不含子命令名
//!   及 `--host`/`--port`/`--json`/`--confirm`，保留 `-t`/`--target` 等子命令选项。
//! - 失败统一 `Err` 带 `ok=false`、`kind`、`stage`、`error`、`exit_code`（1 执行/拒绝，2 参数或连接），
//!   并附 `sent`（进程/副作用是否已发出）、`retried=false`；UV4 原始退出码存于 `uv4_exit_code`。
//! - 本模块不连接真实 4823、不调用 UVSOCK 控制命令、不自动烧录或关闭其他 Keil 工程。

mod build;
mod flash;
mod launch;
mod model;
mod proc;
mod winprobe;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/m4_common/mod.rs"]
mod m4_common;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub(crate) use model::ProjectModel;

const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 300;
const DEFAULT_FLASH_TIMEOUT_SECS: u64 = 120;
const DEFAULT_LAUNCH_TIMEOUT_SECS: u64 = 20;

/// 工程子命令入口。`host` 仅 `launch` 用于确认 UVSOCK 在本机回环；build/flash 走本地 UV4 进程。
pub fn execute(host: &str, port: u16, cmd: &str, args: &[String]) -> Result<Value, Value> {
    match cmd {
        "launch" => {
            if !is_local_host(host) {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!("launch 的本机 UV4 实例核验只支持回环 host（收到 {host:?}）"),
                    2,
                    false,
                ));
            }
            if port == 0 {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    "launch 的 UVSOCK 端口不能为 0",
                    2,
                    false,
                ));
            }
            launch::run(port, args)
        }
        "build" => {
            check_local_uv4_endpoint(host, port, "build")?;
            build::run(args)
        }
        "flash" => {
            check_local_uv4_endpoint(host, port, "flash")?;
            flash::run(args)
        }
        _ => Err(err(
            "unknown_command",
            "parse_args",
            format!("project 模块只处理 launch/build/flash，收到 {cmd:?}"),
            2,
            false,
        )),
    }
}

pub(crate) fn is_local_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// build/flash 是本地 UV4.exe 命令行进程，不使用 UVSOCK；若指定了非本机 host 或非默认端口，
/// 不能悄悄忽略参数在本机执行，必须明确拒绝（exit_code=2，sent=false）。
fn check_local_uv4_endpoint(host: &str, port: u16, cmd: &str) -> Result<(), Value> {
    if is_local_host(host) && port == 4823 {
        return Ok(());
    }
    Err(err(
        "unsupported_endpoint",
        "precheck",
        format!(
            "{cmd} 是本地 UV4 进程操作，不支持非本机 --host 或非默认 UVSOCK 端口（收到 {host}:{port}，默认应为 127.0.0.1:4823）；已拒绝，未在本机执行"
        ),
        2,
        false,
    ))
}

fn add_risk(risks: &mut Vec<Value>, code: &'static str, detail: String) {
    risks.push(json!({ "code": code, "detail": detail }));
}

/// A 的 enter 在进入调试前调用：静态核对工程、指定 Target 与自动下载设置。
///
/// 核对 `UpdateFlashBeforeDebugging`、真实 Target 的 `tLdApp`/`tIfile`、外部 Flash 工具与 `RunUserProg`。
/// 任一启用风险或缺失/不明项都 fail closed；仅当 `allow_download == true` 时放行并逐项给出风险警告。
/// 不连接网络、不启动进程。
pub fn check_enter(project: &str, target: &str, allow_download: bool) -> Result<Value, Value> {
    if target.is_empty() {
        return Err(err(
            "invalid_target",
            "check_enter",
            "enter 必须显式指定非空 Target 名称",
            2,
            false,
        ));
    }
    model::validate_target_name(target)
        .map_err(|e| err("invalid_target", "check_enter", e, 2, false))?;

    let model = ProjectModel::load(project)
        .map_err(|e| err("project_invalid", "check_enter", e, 2, false))?;
    let info = model.find_target(target, "check_enter")?;

    let ufbd = info.ufbd.as_deref();
    let ufbd_state = match ufbd {
        Some("0") => "disabled",
        Some("1") => "enabled",
        Some(_) => "unknown",
        None => "missing",
    };
    let opt = model.opt_for_target(target);
    let simulator = opt.and_then(|o| o.u_sim.as_deref()) == Some("1");
    let external_tool = info.use_external_tool.as_deref() != Some("0")
        || info.use_target_dll.as_deref() != Some("1")
        || !info.flash_util_spec.is_empty();
    let enabled_user_progs = info.enabled_user_programs_json();

    let mut risks: Vec<Value> = Vec::new();
    match ufbd_state {
        "enabled" => add_risk(
            &mut risks,
            "update_flash_before_debugging",
            "Utilities/Flash1/UpdateFlashBeforeDebugging=1，进入调试会自动更新目标（烧录 Flash）".into(),
        ),
        "missing" => add_risk(
            &mut risks,
            "ufbd_missing",
            "缺少 Utilities/Flash1/UpdateFlashBeforeDebugging 节点，无法排除进入调试时自动下载（fail closed）".into(),
        ),
        "unknown" => add_risk(
            &mut risks,
            "ufbd_unknown",
            format!(
                "UpdateFlashBeforeDebugging={:?} 无法识别，下载设置不明（fail closed）",
                ufbd.unwrap_or_default()
            ),
        ),
        _ => {}
    }

    let mut t_ld_app: Option<String> = None;
    let mut t_ifile: Option<String> = None;
    let debug_opt_missing = match opt {
        None => {
            let why = if model.uvoptx.error.is_some() {
                format!("读取 .uvoptx 失败（{:?}）", model.uvoptx.error)
            } else if model.uvoptx.loaded {
                "在 .uvoptx 中找不到该 Target（或同名 Target 不唯一）".to_string()
            } else {
                "工程对应的 .uvoptx 不存在，无法核对 Target 的 DebugOpt 加载/脚本选项".to_string()
            };
            add_risk(
                &mut risks,
                "debug_opt_missing",
                format!("{why}（fail closed）"),
            );
            true
        }
        Some(o) if !o.has_debug_opt => {
            add_risk(
                &mut risks,
                "debug_opt_missing",
                ".uvoptx 的该 Target 缺少 DebugOpt 节点，无法核对 tLdApp/tIfile（fail closed）"
                    .into(),
            );
            true
        }
        Some(o) => {
            t_ld_app = o.t_ld_app.clone();
            t_ifile = o.t_ifile.clone();
            false
        }
    };
    if !debug_opt_missing {
        match t_ld_app.as_deref() {
            Some("0") => {}
            Some("1") => add_risk(
                &mut risks,
                "target_load_application",
                ".uvoptx 当前 Target 的 DebugOpt/tLdApp=1（Load Application at Startup），进入硬件调试会加载应用映像".into(),
            ),
            other => add_risk(
                &mut risks,
                "tldapp_unknown",
                format!("当前 Target 的 tLdApp 缺失或值不明（{other:?}），无法排除加载映像（fail closed）"),
            ),
        }
        match t_ifile.as_deref() {
            Some("") => {}
            Some(p) if !p.is_empty() => add_risk(
                &mut risks,
                "target_init_script",
                format!(".uvoptx 当前 Target 的 tIfile={p:?}（调试初始化脚本），可能在启动时执行 LOAD/下载/复位命令"),
            ),
            _ => add_risk(
                &mut risks,
                "tifile_unknown",
                "当前 Target 的 tIfile 标签缺失，无法确认是否配置调试初始化脚本（fail closed）".into(),
            ),
        }
    }

    if info.use_external_tool.as_deref() != Some("0") {
        add_risk(
            &mut risks,
            "external_flash_tool",
            format!(
                "Utilities/Flash1/UseExternalTool={:?}（非 0 或缺失，配置外部烧录工具或状态不明）",
                info.use_external_tool
            ),
        );
    }
    if info.use_target_dll.as_deref() != Some("1") {
        add_risk(
            &mut risks,
            "non_target_dll_flash",
            format!(
                "Utilities/Flash1/UseTargetDll={:?}（非 1 或缺失，下载通道非标准目标探针 DLL）",
                info.use_target_dll
            ),
        );
    }
    if !info.flash_util_spec.trim().is_empty() {
        add_risk(
            &mut risks,
            "flash_util_spec",
            format!(
                "TargetCommonOption/FlashUtilSpec={:?}（自定义烧录配置）",
                info.flash_util_spec
            ),
        );
    }
    for p in info
        .user_programs
        .iter()
        .filter(|p| p.enabled() || p.unknown())
    {
        add_risk(
            &mut risks,
            "user_program",
            format!(
                "{} RunUserProg{} 状态={:?}、命令={:?}（用户程序脚本启用或状态不明，可能在外部构建/更新时执行）",
                p.phase, p.slot, p.run_flag, p.name
            ),
        );
    }

    let load_or_download_risk = !risks.is_empty();
    let risk_codes: Vec<Value> = risks.iter().map(|r| r["code"].clone()).collect();
    let reasons: Vec<Value> = risks.iter().map(|r| r["detail"].clone()).collect();
    let risk_text = reasons
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("；");

    if load_or_download_risk && !allow_download {
        return Err(err_with(
            "download_risk",
            "check_enter",
            format!(
                "工程 {} 的 Target「{target}」存在加载/下载/外部脚本风险或设置不明，拒绝进入调试：{risk_text}。未发送任何调试命令。",
                model.path.display()
            ),
            1,
            false,
            json!({
                "project": model.path.to_string_lossy(),
                "target": target,
                "allow_download": false,
                "download_risk": true,
                "load_or_download_risk": true,
                "risk_accepted": false,
                "ufbd_state": ufbd_state,
                "update_flash_before_debugging": info.ufbd,
                "t_ld_app": t_ld_app,
                "t_ifile": t_ifile,
                "simulator": simulator,
                "external_flash_configured": external_tool,
                "user_programs": enabled_user_progs,
                "risk_codes": risk_codes,
                "risks": risks,
                "reasons": reasons,
                "available_targets": model.target_names(),
                "hint": "确认目标板与下载风险后，须由调用方显式传 allow_download=true（CLI：--allow-download，并由 C 层 --confirm enter 把关）",
            }),
        ));
    }

    let mut warnings = Vec::new();
    if load_or_download_risk {
        for r in &risks {
            warnings.push(format!(
                "已按 allow_download=true（--allow-download）显式放行风险 [{}]：{}",
                r["code"].as_str().unwrap_or("risk"),
                r["detail"].as_str().unwrap_or("")
            ));
        }
        if simulator {
            warnings.push(
                "当前 .uvoptx 为模拟器目标（uSim=1），上述加载写入指向模拟器而非实体 Flash"
                    .to_string(),
            );
        }
    }

    Ok(json!({
        "ok": true,
        "action": "check_enter",
        "stage": "check_enter",
        "exit_code": 0,
        "sent": false,
        "retried": false,
        "project": model.path.to_string_lossy(),
        "target": target,
        "allow_download": allow_download,
        "download_risk": load_or_download_risk,
        "load_or_download_risk": load_or_download_risk,
        "risk_accepted": load_or_download_risk && allow_download,
        "ufbd_state": ufbd_state,
        "update_flash_before_debugging": info.ufbd,
        "t_ld_app": t_ld_app,
        "t_ifile": t_ifile,
        "simulator": simulator,
        "external_flash_configured": external_tool,
        "device": info.device,
        "user_programs": enabled_user_progs,
        "project_sha256": model.project_sha256,
        "target_config_sha256": info.target_xml_sha256,
        "project_encoding": model.encoding,
        "warnings": warnings,
    }))
}

/// A 的 enter 在进入调试前调用（仅 Windows）：核对指定 UVSOCK 端口确由打开同一工程窗口的 UV4 进程监听。
///
/// 只做本机进程/窗口标题（只读超时消息）与 OS TCP 监听表归属核对，不连接 TCP、不发 UVSOCK 命令。
pub(crate) fn verify_open(project: &str, port: u16) -> Result<(), Value> {
    if project.trim().is_empty() || port == 0 {
        return Err(err(
            "invalid_argument",
            "verify_open",
            "verify_open 需要非空工程路径和 1-65535 端口",
            2,
            false,
        ));
    }
    winprobe::verify_open(project, port)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Opts {
    pub project: Option<String>,
    pub target: Option<String>,
    pub uv4: Option<String>,
    pub timeout_secs: Option<u64>,
    pub allow_multi: bool,
    pub allow_user_programs: bool,
    pub device: Option<String>,
    pub board: Option<String>,
    pub probe: Option<String>,
    pub artifact: Option<String>,
    pub sha256: Option<String>,
    pub project_sha256: Option<String>,
}

/// 解析传给 `execute` 的子命令参数。兼容 `-t x`、`--target x`、`--target=x` 等写法。
pub(crate) fn parse_opts(cmd: &str, args: &[String]) -> Result<Opts, Value> {
    let mut out = Opts::default();
    let mut seen = Vec::<String>::new();
    let mut positional_only = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if positional_only || !arg.starts_with('-') || arg == "-" {
            if out.project.is_some() {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!("{cmd} 只接受一个工程位置参数，多余参数 {arg:?}"),
                    2,
                    false,
                ));
            }
            out.project = Some(arg.clone());
            i += 1;
            continue;
        }

        let (key, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };

        let bool_key = match key.as_str() {
            "--allow-multi" => Some("allow_multi"),
            "--allow-user-programs" => Some("allow_user_programs"),
            "--allow-download" => Some("allow_download_forbidden"),
            _ => None,
        };
        if let Some(bk) = bool_key {
            if inline_val.is_some() || seen.iter().any(|k| k == &key) {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!("开关 {key} 重复或不应带值"),
                    2,
                    false,
                ));
            }
            seen.push(key);
            // allow_download 在 project 模块里只可能由 C/A 的 enter 链路处理；这里仅接受不报错并拒绝用于跳过 flash 校验。
            if bk == "allow_download_forbidden" {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!(
                        "{cmd} 不支持 --allow-download（该选项仅供 enter 的 check_enter 使用）"
                    ),
                    2,
                    false,
                ));
            }
            if bk == "allow_multi" {
                out.allow_multi = true;
            } else {
                out.allow_user_programs = true;
            }
            i += 1;
            continue;
        }

        // --confirm 若被直接调用者带入 args，必须与 cmd 一致（C 正常会在调用前剥离）。
        let canonical_key = match key.as_str() {
            "-t" | "--target" => "--target",
            "--uv4" | "--uv4-path" => "--uv4",
            "--timeout" | "--timeout-s" => "--timeout",
            "--device" | "--expect-device" => "--device",
            "--board" => "--board",
            "--probe" => "--probe",
            "--artifact" => "--artifact",
            "--sha256" => "--sha256",
            "--project-sha256" => "--project-sha256",
            "--confirm" => "--confirm",
            _ => {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!("{cmd} 未知选项 {key:?}"),
                    2,
                    false,
                ))
            }
        };
        if seen.iter().any(|k| k == canonical_key) {
            return Err(err(
                "invalid_argument",
                "parse_args",
                format!("选项 {key} 重复"),
                2,
                false,
            ));
        }
        seen.push(canonical_key.to_string());

        let value = if let Some(v) = inline_val {
            if v.is_empty() {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!("选项 {key} 的值不能为空"),
                    2,
                    false,
                ));
            }
            v
        } else {
            let next = args.get(i + 1).ok_or_else(|| {
                err(
                    "invalid_argument",
                    "parse_args",
                    format!("选项 {key} 缺少参数值"),
                    2,
                    false,
                )
            })?;
            if next.starts_with('-') && key != "--probe" {
                return Err(err(
                    "invalid_argument",
                    "parse_args",
                    format!(
                        "选项 {key} 缺少参数值（下一项 {next:?} 是选项；如需以 - 开头的值请用 --选项=值）"
                    ),
                    2,
                    false,
                ));
            }
            i += 1;
            next.clone()
        };

        match canonical_key {
            "--target" => out.target = Some(value),
            "--uv4" => out.uv4 = Some(value),
            "--timeout" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(err(
                        "invalid_argument",
                        "parse_args",
                        format!("--timeout 须为 1-3600 的整数秒，收到 {value:?}"),
                        2,
                        false,
                    ));
                }
                let secs = value.parse::<u64>().map_err(|_| {
                    err(
                        "invalid_argument",
                        "parse_args",
                        format!("--timeout 数值无效: {value}"),
                        2,
                        false,
                    )
                })?;
                if !(1..=3600).contains(&secs) {
                    return Err(err(
                        "invalid_argument",
                        "parse_args",
                        format!("--timeout 须在 1-3600 秒内，收到 {secs}"),
                        2,
                        false,
                    ));
                }
                out.timeout_secs = Some(secs);
            }
            "--device" => out.device = Some(value),
            "--board" => out.board = Some(value),
            "--probe" => out.probe = Some(value),
            "--artifact" => out.artifact = Some(value),
            "--sha256" => out.sha256 = Some(value),
            "--project-sha256" => out.project_sha256 = Some(value),
            "--confirm" => {
                if value != cmd {
                    return Err(err(
                        "invalid_argument",
                        "parse_args",
                        format!("--confirm 值 {value:?} 与命令 {cmd:?} 不匹配"),
                        2,
                        false,
                    ));
                }
            }
            _ => unreachable!(),
        }
        i += 1;
    }

    Ok(out)
}

pub(crate) fn require_project_arg(opts: &Opts, cmd: &str) -> Result<(), Value> {
    let Some(p) = opts.project.as_deref() else {
        return Err(err(
            "invalid_argument",
            "parse_args",
            format!("{cmd} 缺少 .uvprojx 工程路径参数"),
            2,
            false,
        ));
    };
    if p.trim().is_empty() || p.trim() != p {
        return Err(err(
            "invalid_argument",
            "parse_args",
            format!("{cmd} 工程路径为空或首尾含空白: {p:?}"),
            2,
            false,
        ));
    }
    Ok(())
}

pub(crate) fn err(
    kind: &str,
    stage: &str,
    message: impl Into<String>,
    exit_code: i32,
    sent: bool,
) -> Value {
    err_with(kind, stage, message, exit_code, sent, Value::Null)
}

pub(crate) fn err_with(
    kind: &str,
    stage: &str,
    message: impl Into<String>,
    exit_code: i32,
    sent: bool,
    extra: Value,
) -> Value {
    let mut map = Map::new();
    if let Value::Object(m) = extra {
        for (k, v) in m {
            map.insert(k, v);
        }
    }
    // 固定契约字段最后写入，保证附加字段无法覆盖。
    map.insert("ok".into(), json!(false));
    map.insert("kind".into(), json!(kind));
    map.insert("stage".into(), json!(stage));
    map.insert("error".into(), json!(message.into()));
    map.insert(
        "exit_code".into(),
        json!(if exit_code == 2 { 2 } else { 1 }),
    );
    map.insert("sent".into(), json!(sent));
    map.insert("retried".into(), json!(false));
    Value::Object(map)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    format_hex(&Sha256::digest(data))
}

fn format_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = fs::File::open(path)
        .map_err(|e| format!("打开文件计算 SHA-256 失败（{}）：{e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取文件计算 SHA-256 失败（{}）：{e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format_hex(&hasher.finalize()), total))
}

pub(crate) fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 去掉 Windows `\\?\` 前缀并做词法绝对化/规范化（不依赖目标路径此刻存在）。
pub(crate) fn lexical_abs(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let cleaned: String = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    let p = PathBuf::from(cleaned);
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&p))
            .unwrap_or_else(|_| p)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

pub(crate) fn path_compare_key(path: &Path) -> String {
    let abs = lexical_abs(path);
    let s = abs.to_string_lossy().replace('/', "\\");
    s.trim_end_matches('\\').to_ascii_lowercase()
}

pub(crate) fn path_to_os(path: &Path) -> std::ffi::OsString {
    lexical_abs(path).into_os_string()
}

pub(crate) fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    if path_compare_key(a) == path_compare_key(b) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => path_compare_key(&ca) == path_compare_key(&cb),
        _ => false,
    }
}
