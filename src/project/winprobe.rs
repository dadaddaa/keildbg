//! 本机 UV4 进程/窗口与 TCP 监听端口归属查询。
//! Windows 使用原生 FFI（Toolhelp32、EnumWindows、SendMessageTimeoutW、GetExtendedTcpTable），
//! 不调用 netstat/tasklist/PowerShell，也不拼接或执行 shell 命令。

use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub(crate) struct WindowTitle {
    pub hwnd: isize,
    pub title: String,
    pub is_dialog: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Uv4Instance {
    pub pid: u32,
    pub created_ticks: u64,
    pub project_path: Option<String>,
    pub title: String,
    pub hwnd: isize,
    pub has_window: bool,
    pub modal_dialogs: Vec<String>,
    pub windows: Vec<WindowTitle>,
}

impl Uv4Instance {
    /// 返回该实例中标题与目标工程匹配的窗口句柄（优先非对话框窗口）。
    pub fn matching_hwnd(&self, project: &str) -> Option<isize> {
        self.windows
            .iter()
            .find(|w| !w.is_dialog && window_matches_project(&w.title, project))
            .or_else(|| {
                self.windows
                    .iter()
                    .find(|w| window_matches_project(&w.title, project))
            })
            .map(|w| w.hwnd)
    }

    pub fn brief_json(&self) -> Value {
        json!({
            "pid": self.pid,
            "project": self.project_path,
            "title": self.title,
            "hwnd": self.hwnd,
            "has_window": self.has_window,
            "modal_dialogs": self.modal_dialogs,
        })
    }
}

pub(crate) fn project_from_title(title: &str) -> Option<String> {
    if title.trim().is_empty() {
        return None;
    }
    let lower = title.to_ascii_lowercase();
    let (pos, ext_len) = [".uvprojx", ".uvproj", ".uvmpw"]
        .iter()
        .find_map(|ext| lower.find(ext).map(|p| (p, ext.len())))?;
    let end = pos + ext_len;
    let prefix = &title[..end];
    let bytes = prefix.as_bytes();
    let mut start = 0usize;
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            start = i;
        }
    }
    let mut cand = prefix[start..].trim();
    if start == 0 {
        if let Some(last_q) = cand.rfind('"') {
            let after = &cand[last_q + 1..];
            if !after.contains('\\') && !after.contains(':') {
                cand = after;
            }
        }
        if let Some(dash) = cand.rfind(" - ") {
            cand = &cand[dash + 3..];
        }
    }
    let cand = cand.trim().trim_matches('"').trim();
    if cand.is_empty() || cand.contains('"') || cand.contains('<') || cand.contains('>') {
        return None;
    }
    Some(cand.to_string())
}

pub(crate) fn window_matches_project(title: &str, project: &str) -> bool {
    let Some(parsed) = project_from_title(title) else {
        return false;
    };
    let tp = std::path::Path::new(&parsed);
    let target = std::path::Path::new(project);
    let has_dir = parsed.contains('\\') || parsed.contains('/') || parsed.contains(':');
    if has_dir {
        return super::same_path(tp, target);
    }
    match (tp.file_name(), target.file_name()) {
        (Some(a), Some(b)) => a
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy()),
        _ => false,
    }
}

/// 纯函数判定：所有监听该端口的 PID 都必须属于打开了目标工程窗口的 UV4 实例。
pub(crate) fn evaluate_verify_open(
    instances: &[Uv4Instance],
    listener_pids: &[u32],
    project: &str,
    port: u16,
) -> Result<u32, (&'static str, String)> {
    let mut lpids = listener_pids.to_vec();
    lpids.sort_unstable();
    lpids.dedup();
    if lpids.is_empty() {
        return Err((
            "port_not_listening",
            format!(
                "UVSOCK 端口 {port} 当前没有监听进程（Keil 未开启 UVSOCK、未就绪或未监听该端口）"
            ),
        ));
    }
    for lpid in &lpids {
        let Some(inst) = instances.iter().find(|i| i.pid == *lpid) else {
            return Err((
                "port_owner_mismatch",
                format!("端口 {port} 被非 UV4 进程（PID={lpid}）监听，拒绝连到来源不明的 UVSOCK"),
            ));
        };
        if inst.matching_hwnd(project).is_none() {
            return Err((
                "port_owner_mismatch",
                format!(
                    "端口 {port} 的监听 UV4 进程 PID={lpid} 打开的工程是 {:?}（标题 {:?}），与请求的工程 {project} 不符",
                    inst.project_path, inst.title
                ),
            ));
        }
    }
    Ok(lpids[0])
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::ptr;

    type Handle = *mut c_void;
    type Hwnd = *mut c_void;
    type Bool = i32;
    type Dword = u32;
    type Lparam = isize;

    const TH32CS_SNAPPROCESS: Dword = 0x0000_0002;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;
    const AF_INET: Dword = 2;
    const AF_INET6: Dword = 23;
    const TCP_TABLE_OWNER_PID_LISTENER: Dword = 3;
    const ERROR_INSUFFICIENT_BUFFER: Dword = 122;
    const WM_GETTEXT: u32 = 0x000D;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: Dword,
        cnt_usage: Dword,
        th32_process_id: Dword,
        th32_default_heap_id: usize,
        th32_module_id: Dword,
        cnt_threads: Dword,
        th32_parent_process_id: Dword,
        pc_pri_class_base: i32,
        dw_flags: Dword,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: Dword, th32_process_id: Dword) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> Bool;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> Bool;
        fn OpenProcess(access: Dword, inherit: Bool, pid: Dword) -> Handle;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> Bool;
        fn CloseHandle(h: Handle) -> Bool;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(callback: extern "system" fn(Hwnd, Lparam) -> Bool, lparam: Lparam) -> Bool;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut Dword) -> u32;
        fn IsWindowVisible(hwnd: Hwnd) -> Bool;
        fn GetClassNameW(hwnd: Hwnd, buf: *mut u16, max: i32) -> i32;
        fn SendMessageTimeoutW(
            hwnd: Hwnd,
            msg: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout_ms: u32,
            result: *mut usize,
        ) -> isize;
        fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
        fn ShowWindow(hwnd: Hwnd, cmd_show: i32) -> Bool;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            sort: Bool,
            family: Dword,
            class: Dword,
            reserved: u32,
        ) -> u32;
    }

    unsafe fn process_created_ticks(pid: u32) -> u64 {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return 0;
        }
        let mut c = FileTime { low: 0, high: 0 };
        let mut e = FileTime { low: 0, high: 0 };
        let mut k = FileTime { low: 0, high: 0 };
        let mut u = FileTime { low: 0, high: 0 };
        let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
        CloseHandle(h);
        if ok != 0 {
            ((c.high as u64) << 32) | c.low as u64
        } else {
            0
        }
    }

    fn window_text_timeout(hwnd: Hwnd) -> String {
        unsafe {
            let mut buf = vec![0u16; 1024];
            let mut copied: usize = 0;
            let sent = SendMessageTimeoutW(
                hwnd,
                WM_GETTEXT,
                (buf.len() - 1) as usize,
                buf.as_mut_ptr() as isize,
                SMTO_ABORTIFHUNG,
                300,
                &mut copied,
            );
            if sent == 0 {
                return String::new();
            }
            let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len() - 1);
            String::from_utf16_lossy(&buf[..n])
        }
    }

    fn class_name(hwnd: Hwnd) -> String {
        unsafe {
            let mut buf = vec![0u16; 128];
            let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 {
                String::new()
            } else {
                String::from_utf16_lossy(&buf[..n as usize])
            }
        }
    }

    struct EnumCtx {
        target_pids: HashSet<u32>,
        by_pid: HashMap<u32, Vec<WindowTitle>>,
    }

    extern "system" fn enum_windows_cb(hwnd: Hwnd, lparam: Lparam) -> Bool {
        unsafe {
            let ctx = &mut *(lparam as *mut EnumCtx);
            let mut pid: Dword = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if !ctx.target_pids.contains(&pid) {
                return 1;
            }
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let cls = class_name(hwnd);
            let title = window_text_timeout(hwnd);
            if title.is_empty() {
                return 1;
            }
            ctx.by_pid.entry(pid).or_default().push(WindowTitle {
                hwnd: hwnd as isize,
                title,
                is_dialog: cls == "#32770",
            });
            1
        }
    }

    pub(crate) fn enum_uv4_instances() -> Result<Vec<Uv4Instance>, String> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return Err("CreateToolhelp32Snapshot 失败".into());
            }
            let mut raw: Vec<(u32, u64)> = Vec::new();
            let mut pe = ProcessEntry32W {
                dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
                cnt_usage: 0,
                th32_process_id: 0,
                th32_default_heap_id: 0,
                th32_module_id: 0,
                cnt_threads: 0,
                th32_parent_process_id: 0,
                pc_pri_class_base: 0,
                dw_flags: 0,
                sz_exe_file: [0u16; 260],
            };
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let len = pe
                        .sz_exe_file
                        .iter()
                        .position(|c| *c == 0)
                        .unwrap_or(pe.sz_exe_file.len());
                    let name = String::from_utf16_lossy(&pe.sz_exe_file[..len]);
                    if name.eq_ignore_ascii_case("uv4.exe") {
                        raw.push((
                            pe.th32_process_id,
                            process_created_ticks(pe.th32_process_id),
                        ));
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);

            let mut ctx = EnumCtx {
                target_pids: raw.iter().map(|(p, _)| *p).collect(),
                by_pid: HashMap::new(),
            };
            EnumWindows(enum_windows_cb, &mut ctx as *mut EnumCtx as isize);

            let mut out = Vec::new();
            for (pid, created) in raw {
                let wins = ctx.by_pid.remove(&pid).unwrap_or_default();
                let modal_dialogs: Vec<String> = wins
                    .iter()
                    .filter(|w| w.is_dialog)
                    .map(|w| w.title.clone())
                    .collect();
                let main = wins
                    .iter()
                    .find(|w| !w.is_dialog && project_from_title(&w.title).is_some())
                    .or_else(|| wins.iter().find(|w| !w.is_dialog))
                    .or_else(|| wins.first());
                let (title, hwnd) = main.map(|w| (w.title.clone(), w.hwnd)).unwrap_or_default();
                let project_path = project_from_title(&title);
                out.push(Uv4Instance {
                    pid,
                    created_ticks: created,
                    project_path,
                    title,
                    hwnd,
                    has_window: !wins.is_empty(),
                    modal_dialogs,
                    windows: wins,
                });
            }
            out.sort_by_key(|i| (i.created_ticks, i.pid));
            Ok(out)
        }
    }

    fn read_table_rows(family: u32) -> Result<(usize, Vec<u8>), String> {
        unsafe {
            let mut size: u32 = 0;
            let first = GetExtendedTcpTable(
                ptr::null_mut(),
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if first != 0 && first != ERROR_INSUFFICIENT_BUFFER {
                return Err(format!(
                    "GetExtendedTcpTable 探测大小失败（family={family}，返回 {first}）"
                ));
            }
            if size == 0 {
                return Ok((0, Vec::new()));
            }
            for _ in 0..3 {
                let mut buf = vec![0u8; size as usize];
                let mut actual = size;
                let ret = GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut actual,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                );
                if ret == 0 {
                    if buf.len() < 4 {
                        return Ok((0, Vec::new()));
                    }
                    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    return Ok((count, buf));
                }
                if ret != ERROR_INSUFFICIENT_BUFFER || actual == 0 {
                    return Err(format!(
                        "GetExtendedTcpTable 读取失败（family={family}，返回 {ret}）"
                    ));
                }
                size = actual;
            }
            Err("GetExtendedTcpTable 多次重取大小仍变化".into())
        }
    }

    pub(crate) fn tcp_listener_pids(port: u16) -> Result<Vec<u32>, String> {
        let mut pids: Vec<u32> = Vec::new();

        let (count4, buf4) = read_table_rows(AF_INET)?;
        if !buf4.is_empty() {
            let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
            if buf4.len() < 4 + count4 * row_size {
                return Err("IPv4 TCP 表长度与行数不符".into());
            }
            for i in 0..count4 {
                let off = 4 + i * row_size;
                let row = unsafe {
                    ptr::read_unaligned(buf4.as_ptr().add(off) as *const MibTcpRowOwnerPid)
                };
                let local_port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                if local_port == port {
                    pids.push(row.dw_owning_pid);
                }
            }
        }

        if let Ok((count6, buf6)) = read_table_rows(AF_INET6) {
            if !buf6.is_empty() {
                let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
                if buf6.len() < 4 + count6 * row_size {
                    return Err("IPv6 TCP 表长度与行数不符".into());
                }
                for i in 0..count6 {
                    let off = 4 + i * row_size;
                    let row = unsafe {
                        ptr::read_unaligned(buf6.as_ptr().add(off) as *const MibTcp6RowOwnerPid)
                    };
                    let local_port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                    if local_port == port {
                        pids.push(row.dw_owning_pid);
                    }
                }
            }
        }

        pids.sort_unstable();
        pids.dedup();
        Ok(pids)
    }

    pub(crate) fn verify_open(project: &str, port: u16) -> Result<(), Value> {
        let instances = enum_uv4_instances().map_err(|e| {
            super::super::err(
                "verify_open_failed",
                "verify_open",
                format!("枚举 UV4 进程失败：{e}"),
                2,
                false,
            )
        })?;
        let listener_pids = tcp_listener_pids(port).map_err(|e| {
            super::super::err(
                "verify_open_failed",
                "verify_open",
                format!("查询端口 {port} 归属失败：{e}"),
                2,
                false,
            )
        })?;
        match evaluate_verify_open(&instances, &listener_pids, project, port) {
            Ok(_) => Ok(()),
            Err((kind, msg)) => Err(super::super::err_with(
                kind,
                "verify_open",
                msg,
                2,
                false,
                json!({
                    "project": project,
                    "port": port,
                    "listener_pids": listener_pids,
                    "open_uv4_instances": instances.iter().map(Uv4Instance::brief_json).collect::<Vec<_>>(),
                }),
            )),
        }
    }

    pub(crate) fn focus_window(hwnd: isize) -> bool {
        if hwnd == 0 {
            return false;
        }
        unsafe {
            ShowWindow(hwnd as Hwnd, 9);
            SetForegroundWindow(hwnd as Hwnd) != 0
        }
    }
}

#[cfg(windows)]
pub(crate) use imp::{enum_uv4_instances, tcp_listener_pids, verify_open};

#[cfg(windows)]
pub(crate) fn focus_window(hwnd: isize) -> bool {
    imp::focus_window(hwnd)
}

#[cfg(not(windows))]
pub(crate) fn enum_uv4_instances() -> Result<Vec<Uv4Instance>, String> {
    Err("UV4 实例与端口归属核验仅支持 Windows".into())
}

#[cfg(not(windows))]
pub(crate) fn tcp_listener_pids(_port: u16) -> Result<Vec<u32>, String> {
    Err("TCP 端口归属核验仅支持 Windows".into())
}

#[cfg(not(windows))]
pub(crate) fn verify_open(_project: &str, _port: u16) -> Result<(), Value> {
    Err(super::err(
        "unsupported_platform",
        "verify_open",
        "verify_open 仅支持 Windows（进程/窗口标题 + TCP 端口归属核验）",
        1,
        false,
    ))
}

#[cfg(not(windows))]
pub(crate) fn focus_window(_hwnd: isize) -> bool {
    false
}
