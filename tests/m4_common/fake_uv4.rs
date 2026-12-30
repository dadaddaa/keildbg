// 仅供离线测试：用 rustc 编译成独立假 UV4.exe（绝不使用真实 Keil）。
// 从「自身 exe 路径 + .scenario」读取行式 key=value 配置，行为完全按测试场景驱动。

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek().copied() {
                Some('n') => {
                    it.next();
                    out.push('\n');
                }
                Some('r') => {
                    it.next();
                    out.push('\r');
                }
                Some('t') => {
                    it.next();
                    out.push('\t');
                }
                Some('\\') => {
                    it.next();
                    out.push('\\');
                }
                _ => out.push(c),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn read_scenario() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let exe = std::env::current_exe().unwrap();
    let mut p = exe.into_os_string();
    p.push(".scenario");
    if let Ok(text) = fs::read_to_string(PathBuf::from(p)) {
        for line in text.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_string(), unescape(v));
            }
        }
    }
    map
}

#[cfg(windows)]
fn encode_gbk(s: &str) -> Vec<u8> {
    type Dword = u32;
    #[link(name = "kernel32")]
    extern "system" {
        fn WideCharToMultiByte(
            codepage: u32,
            flags: Dword,
            wide: *const u16,
            wlen: i32,
            out: *mut u8,
            outlen: i32,
            defchar: *const u8,
            used_def: *mut i32,
        ) -> i32;
    }
    let wide: Vec<u16> = s.encode_utf16().collect();
    unsafe {
        let need = WideCharToMultiByte(
            936,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if need <= 0 {
            return s.as_bytes().to_vec();
        }
        let mut buf = vec![0u8; need as usize];
        let got = WideCharToMultiByte(
            936,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            buf.as_mut_ptr(),
            buf.len() as i32,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        buf.truncate(if got > 0 { got as usize } else { 0 });
        buf
    }
}

fn log_bytes(text: &str, encoding: &str) -> Vec<u8> {
    match encoding {
        "gbk" => encode_gbk(text),
        "utf16le" => {
            let mut v = vec![0xFF, 0xFE];
            for u in text.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v
        }
        _ => text.as_bytes().to_vec(),
    }
}

#[cfg(windows)]
fn create_static_window(title: &str) -> isize {
    #[link(name = "user32")]
    extern "system" {
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *mut core::ffi::c_void,
        ) -> isize;
    }
    let cls: Vec<u16> = "Static".encode_utf16().chain(std::iter::once(0)).collect();
    let t: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        CreateWindowExW(
            0,
            cls.as_ptr(),
            t.as_ptr(),
            0x10CF_0000, // WS_OVERLAPPEDWINDOW | WS_VISIBLE
            10,
            10,
            640,
            480,
            0,
            0,
            0,
            std::ptr::null_mut(),
        )
    }
}

#[cfg(windows)]
fn pump_messages_once() {
    #[repr(C)]
    struct Msg {
        hwnd: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn PeekMessageW(msg: *mut Msg, hwnd: isize, min: u32, max: u32, remove: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
    }
    unsafe {
        let mut m = Msg {
            hwnd: 0,
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
        };
        while PeekMessageW(&mut m, 0, 0, 0, 1) != 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
}

fn arg_after<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn main() {
    // 第一优先级：标记为管道占位孙进程时立即进入纯睡眠分支，绝不读场景、绝不记录、绝不 spawn 子进程！
    if std::env::args()
        .skip(1)
        .any(|a| a == "--child-sleeper-marker")
    {
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let sc = read_scenario();
    let args: Vec<String> = std::env::args().skip(1).collect();

    if let Some(path) = sc.get("call_log") {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{}\t{}", std::process::id(), args.join("\t"));
        }
    }

    if let Some(ms) = sc.get("pre_sleep_ms").and_then(|v| v.parse::<u64>().ok()) {
        thread::sleep(Duration::from_millis(ms));
    }
    if sc
        .get("spawn_child_sleeper")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        if let Ok(exe) = std::env::current_exe() {
            // 默认继承 stdout/stderr（持有父进程的输出管道写端），验证作业对象清理能终止孙进程、避免管道卡死。
            let _ = std::process::Command::new(exe)
                .arg("--child-sleeper-marker")
                .stdin(std::process::Stdio::null())
                .spawn();
        }
    }
    if sc
        .get("breakaway_pipe_sleeper")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        #[cfg(windows)]
        if let Ok(exe) = std::env::current_exe() {
            use std::os::windows::process::CommandExt;
            // 脱离 Job 并继承管道：若 Job 限制导致孙进程留在外部，验证 reader join 有总限时、绝不无限等。
            let _ = std::process::Command::new(exe)
                .arg("--child-sleeper-marker")
                .stdin(std::process::Stdio::null())
                .creation_flags(0x0100_0000 | 0x0000_0200)
                .spawn();
        }
    }
    for (k, v) in &sc {
        if k.strip_prefix("write_file_").is_some() {
            if let Some((p, content)) = v.split_once('\t') {
                let path = PathBuf::from(p);
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(path, content.as_bytes());
            }
        }
    }

    let is_batch = args.iter().any(|a| a == "-b" || a == "-f" || a == "-r");
    if is_batch {
        if let Some(lt) = sc.get("log_text") {
            if let Some(log_arg) = arg_after(&args, "-o") {
                let bytes = log_bytes(
                    lt,
                    sc.get("log_encoding").map(|s| s.as_str()).unwrap_or("utf8"),
                );
                let _ = fs::write(log_arg, bytes);
            }
        }
        if sc.get("delete_log").map(|v| v == "1").unwrap_or(false) {
            if let Some(log_arg) = arg_after(&args, "-o") {
                let _ = fs::remove_file(log_arg);
            }
        }
        if let Some(s) = sc.get("stdout_text") {
            print!("{}", s);
            let _ = io::stdout().flush();
        }
        if let Some(s) = sc.get("stderr_text") {
            eprint!("{}", s);
            let _ = io::stderr().flush();
        }
        if let Some(ms) = sc.get("sleep_ms").and_then(|v| v.parse::<u64>().ok()) {
            thread::sleep(Duration::from_millis(ms));
        }
        let code = sc
            .get("exit_code")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(0);
        std::process::exit(code);
    }

    // 交互式 launch 模式：模拟打开窗口并监听 -s 指定端口。
    if let Some(code) = sc.get("exit_now_code").and_then(|v| v.parse::<i32>().ok()) {
        std::process::exit(code);
    }
    let mut skip_next = false;
    let mut project_arg = String::new();
    for (i, a) in args.iter().enumerate() {
        let _ = i;
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "-t" || a == "-s" || a == "-o" {
            skip_next = true;
            continue;
        }
        if !a.starts_with('-') {
            project_arg = a.clone();
            break;
        }
    }
    let default_title = format!("{project_arg} - µVision");
    let title = sc
        .get("window_title")
        .map(|s| s.clone())
        .unwrap_or(default_title);
    let hwnd = if sc.get("no_window").map(|v| v == "1").unwrap_or(false) {
        0
    } else {
        create_static_window(&title)
    };
    let _ = hwnd;

    let mut listener: Option<TcpListener> = None;
    if !sc.get("no_listen").map(|v| v == "1").unwrap_or(false) {
        if let Some(port_s) = arg_after(&args, "-s") {
            if let Ok(port) = port_s.parse::<u16>() {
                // 离线验收绝不占用真实 UVSOCK 默认端口 4823。
                if port == 4823 {
                    std::process::exit(78);
                }
                match TcpListener::bind(("127.0.0.1", port)) {
                    Ok(l) => listener = Some(l),
                    Err(_) => std::process::exit(77),
                }
            }
        }
    }

    let start = Instant::now();
    let exit_after = sc.get("exit_after_ms").and_then(|v| v.parse::<u64>().ok());
    loop {
        #[cfg(windows)]
        pump_messages_once();
        if let Some(ms) = exit_after {
            if start.elapsed() >= Duration::from_millis(ms) {
                drop(listener);
                let code = sc
                    .get("exit_code")
                    .and_then(|v| v.parse::<i32>().ok())
                    .unwrap_or(0);
                std::process::exit(code);
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}
