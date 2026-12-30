//! UV4 子进程执行（限时、杀进程树、不拼 shell）、跨进程工程锁、隔离日志读取与统计。

use super::model::decode_bytes;
use super::{err, lexical_abs, now_millis, sha256_hex};
use serde_json::Value;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static LOG_COUNTER: AtomicU64 = AtomicU64::new(1);

const CLEAN_ENV_VARS: &[&str] = &[
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONEXECUTABLE",
    "PYTHONUSERBASE",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
];

pub(crate) struct ProjectLock {
    file: File,
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        use fs2::FileExt;
        let _ = FileExt::unlock(&self.file);
    }
}

pub(crate) fn acquire_project_lock(project_path: &Path, stage: &str) -> Result<ProjectLock, Value> {
    use fs2::FileExt;
    let dir = std::env::temp_dir().join("keildbg-rs-locks");
    fs::create_dir_all(&dir).map_err(|e| {
        err(
            "lock_error",
            stage,
            format!("创建临时锁目录失败（{}）：{e}", dir.display()),
            1,
            false,
        )
    })?;
    let key = sha256_hex(super::path_compare_key(project_path).as_bytes());
    let lock_path = dir.join(format!("{}.lock", &key[..32]));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| {
            err(
                "lock_error",
                stage,
                format!("打开工程锁文件失败（{}）：{e}", lock_path.display()),
                1,
                false,
            )
        })?;
    file.try_lock_exclusive().map_err(|e| {
        let raw = e.raw_os_error();
        let kind = if e.kind() == io::ErrorKind::WouldBlock || matches!(raw, Some(33) | Some(158)) {
            "project_busy"
        } else {
            "lock_error"
        };
        err(
            kind,
            stage,
            format!(
                "工程 {} 锁获取失败（{e}, os_error={raw:?}）；若是并发构建/烧录占用则已拒绝同时执行",
                project_path.display()
            ),
            1,
            false,
        )
    })?;
    Ok(ProjectLock { file })
}

fn validate_uv4_exe(path: &Path) -> Result<PathBuf, String> {
    if !path.is_file() {
        return Err(format!(
            "UV4 可执行文件不存在或不是普通文件：{}",
            path.display()
        ));
    }
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase());
    if ext.as_deref() != Some("exe") {
        return Err(format!(
            "UV4 路径必须是 .exe 可执行文件（拒绝脚本/批处理）：{}",
            path.display()
        ));
    }
    let mut f = File::open(path).map_err(|e| format!("无法读取 UV4 文件：{e}"))?;
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic)
        .map_err(|e| format!("UV4 文件过短无法校验 PE 头：{e}"))?;
    if &magic != b"MZ" {
        return Err(format!(
            "UV4 文件缺少 PE MZ 头，拒绝执行：{}",
            path.display()
        ));
    }
    let canon = fs::canonicalize(path).map_err(|e| format!("解析 UV4 路径失败：{e}"))?;
    Ok(lexical_abs(&canon))
}

/// 定位 UV4.exe。显式 `--uv4`（或 KEILDBG_UV4）一旦给定绝不回退到其它安装，防止测假 UV4 误启真 Keil。
pub(crate) fn find_uv4(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(e) = explicit {
        return validate_uv4_exe(Path::new(e));
    }
    if let Some(v) = std::env::var_os("KEILDBG_UV4").filter(|s| !s.is_empty()) {
        return validate_uv4_exe(Path::new(&v))
            .map_err(|e| format!("环境变量 KEILDBG_UV4 指定的 UV4 无效（不回退）：{e}"));
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    for key in ["KEILDBG_KEIL_DIR", "UV4_DIR", "KEIL_ROOT", "KEIL_DIR"] {
        if let Some(v) = std::env::var_os(key).filter(|s| !s.is_empty()) {
            let base = PathBuf::from(v);
            if base
                .file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case("UV4"))
                == Some(true)
            {
                dirs.push(base);
            } else {
                dirs.push(base.join("UV4"));
                dirs.push(base);
            }
        }
    }
    #[cfg(windows)]
    dirs.extend(registry_uv4_dirs());
    for d in [
        r"C:\Keil_v5\UV4",
        r"C:\Keil\UV4",
        r"D:\Keil_v5\UV4",
        r"D:\Keil\UV4",
        r"E:\Keil_v5\UV4",
    ] {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    for d in dirs {
        let cand = d.join("UV4.exe");
        if let Ok(ok) = validate_uv4_exe(&cand) {
            return Ok(ok);
        }
    }
    Err("未定位到 UV4.exe；请用 --uv4 或 --uv4-path 显式指定 UV4 可执行文件路径".into())
}

#[cfg(windows)]
fn registry_uv4_dirs() -> Vec<PathBuf> {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;
    let mut dirs: Vec<PathBuf> = Vec::new();
    let roots = [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER];
    let subkeys = [
        r"SOFTWARE\Keil\Products\MDK",
        r"SOFTWARE\WOW6432Node\Keil\Products\MDK",
    ];
    let views = [KEY_WOW64_32KEY, KEY_WOW64_64KEY, 0];
    for root in roots {
        for sub in subkeys {
            for view in views {
                let flags = KEY_READ | view;
                if let Ok(k) = RegKey::predef(root).open_subkey_with_flags(sub, flags) {
                    if let Ok(path) = k.get_value::<String, _>("Path") {
                        let base = PathBuf::from(path.trim_end_matches(['\\', '/']));
                        for cand in [
                            base.join("UV4"),
                            base.clone(),
                            base.parent()
                                .map(Path::to_path_buf)
                                .unwrap_or_default()
                                .join("UV4"),
                        ] {
                            if !cand.as_os_str().is_empty() && !dirs.contains(&cand) {
                                dirs.push(cand);
                            }
                        }
                    }
                }
            }
        }
    }
    dirs
}

pub(crate) fn isolated_log_path(prefix: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join("keildbg-rs-logs");
    fs::create_dir_all(&dir)
        .map_err(|e| format!("创建临时日志目录失败（{}）：{e}", dir.display()))?;
    for _ in 0..32 {
        let seq = LOG_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = dir.join(format!(
            "{prefix}-{}-{}-{seq}.log",
            std::process::id(),
            now_millis()
        ));
        match OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(_) => return Ok(p),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("创建独立日志文件失败（{}）：{e}", p.display())),
        }
    }
    Err("连续生成唯一临时日志文件名失败".into())
}

pub(crate) struct RunOutput {
    pub spawned: bool,
    pub timeout: bool,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed_ms: u64,
    pub spawn_error: Option<String>,
    pub io_error: Option<String>,
    pub job_assigned: bool,
    pub pid: Option<u32>,
}

pub(crate) fn run_uv4_capture(uv4: &Path, args: &[OsString], timeout: Duration) -> RunOutput {
    let mut cmd = Command::new(uv4);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in CLEAN_ENV_VARS {
        cmd.env_remove(k);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW：不弹控制台窗口；UV4 GUI 另由 -j0 抑制。
    }

    let start = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return RunOutput {
                spawned: false,
                timeout: false,
                exit_code: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                spawn_error: Some(format!("启动 UV4 进程失败（{}）：{e}", uv4.display())),
                io_error: None,
                job_assigned: false,
                pid: None,
            };
        }
    };
    let pid = child.id();
    #[cfg(windows)]
    let mut job = JobGuard::create_and_assign(&child);
    #[cfg(windows)]
    let job_assigned = job.assigned;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut v = Vec::new();
        if let Some(r) = out_pipe.take() {
            let mut limited = r.take(16 * 1024 * 1024);
            let _ = limited.read_to_end(&mut v);
        }
        v
    });
    let err_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut v = Vec::new();
        if let Some(r) = err_pipe.take() {
            let mut limited = r.take(16 * 1024 * 1024);
            let _ = limited.read_to_end(&mut v);
        }
        v
    });

    let deadline = start + timeout;
    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;
    let mut io_error: Option<String> = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(windows)]
                    job.terminate_remaining();
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                io_error = Some(format!("查询 UV4 进程状态失败：{e}"));
                #[cfg(windows)]
                job.terminate_remaining();
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    // 终止本作业对象内残留的孙进程（仅限已分配成功的本作业对象，不碰其它进程）。
    #[cfg(windows)]
    job.terminate_remaining();
    drop(job);

    // 若作业对象未分配成功或子进程在分配前已拉起外部孙进程，孙进程继承的管道写端可能一直不关。
    // 两个读取线程合计最多等 1 秒；超时直接放弃 JoinHandle（仅分离线程，不杀任何进程）并标记 io_error 判失败。
    let join_deadline = Instant::now() + Duration::from_secs(1);
    let mut join_timed_out = false;
    let join_bounded =
        |h: std::thread::JoinHandle<Vec<u8>>, deadline: Instant, timed_out: &mut bool| -> Vec<u8> {
            loop {
                if h.is_finished() {
                    return h.join().unwrap_or_default();
                }
                if Instant::now() >= deadline {
                    *timed_out = true;
                    drop(h);
                    return Vec::new();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        };
    let stdout = join_bounded(out_thread, join_deadline, &mut join_timed_out);
    let stderr = join_bounded(err_thread, join_deadline, &mut join_timed_out);
    if join_timed_out {
        let msg = "等待子进程输出管道关闭超过 1 秒（可能存在外部孙进程继承句柄）；已放弃等待并判定本次结果失败".to_string();
        io_error = Some(match io_error {
            Some(prev) => format!("{prev}；{msg}"),
            None => msg,
        });
    }

    RunOutput {
        spawned: true,
        timeout: timed_out,
        exit_code: if timed_out { None } else { exit_code },
        stdout,
        stderr,
        elapsed_ms: start.elapsed().as_millis() as u64,
        spawn_error: None,
        io_error,
        job_assigned,
        pid: Some(pid),
    }
}

#[cfg(windows)]
struct JobGuard {
    handle: *mut std::ffi::c_void,
    assigned: bool,
}

#[cfg(windows)]
impl JobGuard {
    fn create_and_assign(child: &std::process::Child) -> Self {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            let h = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null_mut());
            if h.is_null() {
                return Self {
                    handle: std::ptr::null_mut(),
                    assigned: false,
                };
            }
            let mut info: ExtendedLimitInformation = std::mem::zeroed();
            info.basic.limit_flags = 0x0000_2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            let ok_info = SetInformationJobObject(
                h,
                9, // JobObjectExtendedLimitInformation
                &mut info as *mut ExtendedLimitInformation as *mut std::ffi::c_void,
                std::mem::size_of::<ExtendedLimitInformation>() as u32,
            );
            let ok_assign = AssignProcessToJobObject(h, child.as_raw_handle());
            Self {
                handle: h,
                assigned: ok_info != 0 && ok_assign != 0,
            }
        }
    }

    fn terminate_remaining(&mut self) {
        if self.assigned && !self.handle.is_null() {
            unsafe {
                TerminateJobObject(self.handle, 0);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(windows)]
#[repr(C)]
struct BasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[cfg(windows)]
#[repr(C)]
struct IoCounters {
    values: [u64; 6],
}

#[cfg(windows)]
#[repr(C)]
struct ExtendedLimitInformation {
    basic: BasicLimitInformation,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attrs: *mut std::ffi::c_void, name: *const u16) -> *mut std::ffi::c_void;
    fn SetInformationJobObject(
        job: *mut std::ffi::c_void,
        class: i32,
        info: *mut std::ffi::c_void,
        len: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut std::ffi::c_void, process: *mut std::ffi::c_void) -> i32;
    fn TerminateJobObject(job: *mut std::ffi::c_void, exit_code: u32) -> i32;
    fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
}

pub(crate) struct LogReport {
    pub log_text: String,
    pub log_path: PathBuf,
    pub log_exists: bool,
    pub log_bytes: usize,
    pub log_encoding: String,
    pub log_lossy: bool,
    pub output: String,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub warning_count: u64,
    pub error_count: u64,
    pub summary_errors: Option<u64>,
    pub summary_warnings: Option<u64>,
}

/// 解析 UV4 目标汇总中的 `N Error(s)` / `N Warning(s)`，返回关键字位置与计数。
/// 要求字面量 `(s)`，避免把 ARMCC 的 `main.c: 1 warning, 0 errors` 单文件统计当成目标汇总。
fn summary_token_count(low: &str, keyword: &str) -> Option<(usize, u64)> {
    let mut start = 0;
    while let Some(rel) = low[start..].find(keyword) {
        let pos = start + rel;
        let after = &low[pos + keyword.len()..];
        let before = low[..pos].trim_end();
        if before.chars().next_back().map(|c| c.is_ascii_digit()) == Some(true)
            && after.starts_with("(s)")
        {
            let digits: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(n) = digits.parse::<u64>() {
                return Some((pos, n));
            }
        }
        start = pos + keyword.len();
    }
    None
}

fn parse_target_summary(low: &str) -> Option<(u64, u64)> {
    let (epos, e) = summary_token_count(low, "error")?;
    let (wpos, w) = summary_token_count(low, "warning")?;
    if wpos <= epos {
        return None;
    }
    Some((e, w))
}

fn parse_leading_count_word<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let digit_len = s
        .as_bytes()
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digit_len == 0 {
        return None;
    }
    let rest = s[digit_len..].trim_start();
    rest.strip_prefix(word)
}

/// 形如 `源 代码\main.c: 1 warning, 0 errors` 的单文件统计；显式诊断行不属于此类。
fn is_file_count_summary(low: &str) -> bool {
    let has_colon_diagnostic_tag = low.match_indices(':').any(|(idx, _)| {
        let rest = low[idx + 1..].trim_start();
        rest.starts_with("error") || rest.starts_with("warning")
    });
    if low.contains("错误") || has_colon_diagnostic_tag {
        return false;
    }
    let tail = low.rsplit_once(':').map(|(_, t)| t).unwrap_or(low).trim();
    let Some(after_w) = parse_leading_count_word(tail, "warning") else {
        return false;
    };
    let after_ws = after_w.strip_prefix('s').unwrap_or(after_w).trim_start();
    let Some(after_comma) = after_ws.strip_prefix(',') else {
        return false;
    };
    let Some(after_e) = parse_leading_count_word(after_comma.trim_start(), "error") else {
        return false;
    };
    let after_es = after_e.strip_prefix('s').unwrap_or(after_e).trim();
    after_es.is_empty() || after_es == "."
}

fn is_finished_summary_line(low: &str) -> bool {
    low.starts_with("finished:") && low.contains("information") && low.contains("messages")
}

/// 判断一行是否为错误行：匹配独立 error 单词（排除汇总 Error(s)）或中文“错误”。
fn line_is_error(low: &str) -> bool {
    if low.contains("错误") {
        return true;
    }
    has_word_token(low, "error")
}

fn has_word_token(low: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = low[start..].find(word) {
        let pos = start + rel;
        let end = pos + word.len();
        let prev_ok = pos == 0 || !low.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let next = &low[end..];
        let next_is_summary = next.starts_with("(s)")
            || next.starts_with('s') && {
                let rest = &next[1..];
                rest.starts_with(' ') || rest.starts_with(',') || rest.is_empty()
            };
        let next_ok = next.starts_with(':')
            || next.starts_with(' ')
            || next.starts_with('(')
            || next.starts_with('\t')
            || next.starts_with('#')
            || next.is_empty();
        if prev_ok && next_ok && !next_is_summary {
            return true;
        }
        start = end;
    }
    false
}

pub(crate) fn make_log_report(log_path: &Path, stdout: &[u8], stderr: &[u8]) -> LogReport {
    let (log_text, log_encoding, log_lossy, log_exists, log_bytes) = match fs::read(log_path) {
        Ok(bytes) => {
            let (t, enc, lossy) = decode_bytes(&bytes);
            (t, enc, lossy, true, bytes.len())
        }
        Err(_) => (String::new(), "missing".to_string(), false, false, 0),
    };
    let (out_s, _, _) = decode_bytes(stdout);
    let (err_s, _, _) = decode_bytes(stderr);

    let mut parts: Vec<String> = Vec::new();
    if !log_text.trim().is_empty() {
        parts.push(log_text.trim_end().to_string());
    }
    if !out_s.trim().is_empty() {
        parts.push(format!("[stdout]\n{}", out_s.trim_end()));
    }
    if !err_s.trim().is_empty() {
        parts.push(format!("[stderr]\n{}", err_s.trim_end()));
    }
    let output = parts.join("\n");

    let mut warnings: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut summary: Option<(u64, u64)> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let low = line.to_ascii_lowercase();
        // 目标汇总优先且取最后一条；单文件统计与 Finished 汇总不进入正文错误/警告列表。
        if let Some(s) = parse_target_summary(&low) {
            summary = Some(s);
            continue;
        }
        if is_file_count_summary(&low) || is_finished_summary_line(&low) {
            continue;
        }
        if line_is_error(&low) && errors.len() < 200 {
            errors.push(line.to_string());
        } else if (has_word_token(&low, "warning") || low.contains("警告")) && warnings.len() < 200
        {
            warnings.push(line.to_string());
        }
    }

    let (summary_errors, summary_warnings) = match summary {
        Some((e, w)) => (Some(e), Some(w)),
        None => (None, None),
    };
    let error_count = summary_errors.unwrap_or(errors.len() as u64);
    let warning_count = summary_warnings.unwrap_or(warnings.len() as u64);

    LogReport {
        log_text,
        log_path: log_path.to_path_buf(),
        log_exists,
        log_bytes,
        log_encoding,
        log_lossy,
        output,
        warnings,
        errors,
        warning_count,
        error_count,
        summary_errors,
        summary_warnings,
    }
}

pub(crate) fn uv4_exit_meaning(code: Option<i32>, timeout: bool) -> (&'static str, String) {
    if timeout {
        return (
            "timeout",
            "超时：UV4 未在限定时间内退出，已终止本次进程".into(),
        );
    }
    match code {
        Some(0) => ("success", "退出码 0：无错误无警告（成功）".into()),
        Some(1) => ("warning", "退出码 1：仅有警告（ERRORLEVEL 1）".into()),
        Some(2) => (
            "build-error",
            "退出码 2：编译/链接有错误（ERRORLEVEL 2）".into(),
        ),
        Some(3) => (
            "fatal",
            "退出码 3：致命错误（许可证、工程或工具链，ERRORLEVEL 3）".into(),
        ),
        Some(11) => (
            "project-open-failed",
            "退出码 11：无法打开工程文件或写入被占用（ERRORLEVEL 11）".into(),
        ),
        Some(12) => (
            "device-db-missing",
            "退出码 12：器件库中找不到器件或 Target（缺少 Pack，ERRORLEVEL 12）".into(),
        ),
        Some(13) => (
            "write-error",
            "退出码 13：写入文件/工程错误（目录只读、磁盘满或占用，ERRORLEVEL 13）".into(),
        ),
        Some(15) => (
            "uv4-busy-or-import",
            "退出码 15：实例占用/访问错误或导入文件读取错误（ERRORLEVEL 15）".into(),
        ),
        Some(20) => ("unknown-error", "退出码 20：UV4 报告未知错误".into()),
        Some(other) => ("unmapped-exit-code", format!("未映射的 UV4 退出码 {other}")),
        None => ("unknown-exit", "未取得 UV4 进程退出码".into()),
    }
}
