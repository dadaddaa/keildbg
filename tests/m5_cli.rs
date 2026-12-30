//! M5 离线黑盒集成测试：直接运行编译出的 keildbg-rs.exe，对接自建随机回环 UVSOCK mock。
//! 安全约束：绝不连接真实 4823，绝不启动真实 UV4，绝不访问硬件；端口全部来自 127.0.0.1:0 随机分配。

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_keildbg-rs")
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "keildbg-m5-bb-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let p = std::env::temp_dir().join(unique);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn frame_header(total: usize, ecmd: u32, buf_len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(total);
    v.extend_from_slice(&(total as u32).to_le_bytes());
    v.extend_from_slice(&ecmd.to_le_bytes());
    v.extend_from_slice(&(buf_len as u32).to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v.extend_from_slice(&0f64.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(v.len(), 32);
    v
}

fn sync_response(cmd: u32, status: u32, payload: &[u8]) -> Vec<u8> {
    let total = 40 + payload.len();
    let mut v = frame_header(total, cmd, payload.len());
    v.extend_from_slice(&cmd.to_le_bytes());
    v.extend_from_slice(&status.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

fn async_console(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&((b.len() + 1) as i32).to_le_bytes());
    body.extend_from_slice(b);
    body.push(0);
    let mut v = frame_header(32 + body.len(), 0x5020, body.len());
    v.extend_from_slice(&body);
    v
}

fn async_msg(cmd_code: u32, status: u32, text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&cmd_code.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(text.as_bytes());
    let mut v = frame_header(32 + body.len(), 0x4000, body.len());
    v.extend_from_slice(&body);
    v
}

fn amem_header(addr: u64, n: u32, nerr: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&addr.to_le_bytes());
    v.extend_from_slice(&n.to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v.extend_from_slice(&nerr.to_le_bytes());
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

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().expect("8 bytes"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteMode {
    Normal,
    IgnoreValue,
    DropAndClose,
    DropAndHold,
}

struct MockShared {
    target: String,
    debug_byte: u8,
    not_debugging: bool,
    mem: HashMap<u32, u8>,
    write_mode: WriteMode,
    write_status_override: Option<u32>,
    calc_status: u32,
    calc_value: u32,
    calc_console: Vec<String>,
    calc_async: Option<(u32, String)>,
    calc_drop_close: bool,
    exec_status: u32,
    exec_console: Vec<String>,
    exec_async: Option<(u32, String)>,
    exec_drop_close: bool,
    exec_delay_ms: u64,
    bl_lines: Vec<String>,
}

impl Default for MockShared {
    fn default() -> Self {
        Self {
            target: "T1".to_string(),
            debug_byte: 0,
            not_debugging: false,
            mem: HashMap::new(),
            write_mode: WriteMode::Normal,
            write_status_override: None,
            calc_status: 0,
            calc_value: 0x1234_5678,
            calc_console: Vec::new(),
            calc_async: None,
            calc_drop_close: false,
            exec_status: 0,
            exec_console: Vec::new(),
            exec_async: None,
            exec_drop_close: false,
            exec_delay_ms: 0,
            bl_lines: vec!["0: (E 0x08000DB4) 'main.c\\10', CNT=0, enabled".to_string()],
        }
    }
}

#[derive(Default)]
struct MockStats {
    connections: usize,
    cmd_counts: HashMap<u32, usize>,
    writes: Vec<(u32, Vec<u8>)>,
    reads: Vec<(u32, u32)>,
    execs: Vec<String>,
    calcs: Vec<String>,
    target_queries: usize,
}

struct MockServer {
    port: u16,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<MockShared>>,
    stats: Arc<Mutex<MockStats>>,
    first_exec_seen: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(configure: impl FnOnce(&mut MockShared)) -> Self {
        let mut cfg = MockShared::default();
        configure(&mut cfg);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind random loopback port");
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, 4823, "测试禁止使用 4823");
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(cfg));
        let stats = Arc::new(Mutex::new(MockStats::default()));
        let first_exec_seen = Arc::new((Mutex::new(false), Condvar::new()));

        let stop_t = Arc::clone(&stop);
        let state_t = Arc::clone(&state);
        let stats_t = Arc::clone(&stats);
        let seen_t = Arc::clone(&first_exec_seen);

        let accept_handle = thread::spawn(move || {
            let mut conn_threads = Vec::new();
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stats_t.lock().unwrap().connections += 1;
                        let st_clone = Arc::clone(&state_t);
                        let stats_clone = Arc::clone(&stats_t);
                        let seen_clone = Arc::clone(&seen_t);
                        let stop_c = Arc::clone(&stop_t);
                        conn_threads.push(thread::spawn(move || {
                            handle_conn(stream, st_clone, stats_clone, seen_clone, stop_c);
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in conn_threads {
                let _ = h.join();
            }
        });

        Self {
            port,
            stop,
            state,
            stats,
            first_exec_seen,
            handle: Some(accept_handle),
        }
    }

    fn wait_first_exec(&self, timeout: Duration) {
        let (m, cv) = &*self.first_exec_seen;
        let guard = m.lock().unwrap();
        let (g, res) = cv
            .wait_timeout_while(guard, timeout, |seen| !*seen)
            .unwrap();
        assert!(!res.timed_out() || *g, "mock 未在预期时间内收到 0x2020");
    }

    fn stats_snapshot<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&MockStats) -> R,
    {
        f(&self.stats.lock().unwrap())
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_exact_stream(stream: &mut TcpStream, buf: &mut [u8], stop: &AtomicBool) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        match stream.read(&mut buf[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockShared>>,
    stats: Arc<Mutex<MockStats>>,
    first_exec_seen: Arc<(Mutex<bool>, Condvar)>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));

    loop {
        let mut hdr = [0u8; 32];
        if !read_exact_stream(&mut stream, &mut hdr, &stop) {
            return;
        }
        let total = le_u32(&hdr[0..4]) as usize;
        let cmd = le_u32(&hdr[4..8]);
        if !(32..=65536).contains(&total) {
            return;
        }
        let mut data = vec![0u8; total - 32];
        if !data.is_empty() && !read_exact_stream(&mut stream, &mut data, &stop) {
            return;
        }

        {
            let mut s = stats.lock().unwrap();
            *s.cmd_counts.entry(cmd).or_insert(0) += 1;
        }

        match cmd {
            0x0001 => {
                if stream
                    .write_all(&sync_response(0x0001, 0, b"V5.24.2-mock"))
                    .is_err()
                {
                    return;
                }
            }
            0x1017 => {
                let t = state.lock().unwrap().target.clone();
                stats.lock().unwrap().target_queries += 1;
                if stream
                    .write_all(&sync_response(0x1017, 0, t.as_bytes()))
                    .is_err()
                {
                    return;
                }
            }
            0x2004 => {
                let st = state.lock().unwrap();
                let (code, body) = if st.not_debugging {
                    (6u32, Vec::new())
                } else {
                    (0u32, vec![st.debug_byte])
                };
                drop(st);
                if stream
                    .write_all(&sync_response(0x2004, code, &body))
                    .is_err()
                {
                    return;
                }
            }
            0x200B => {
                if data.len() < 12 {
                    return;
                }
                let addr = le_u64(&data[0..8]) as u32;
                let n = le_u32(&data[8..12]);
                let mut body = amem_header(addr as u64, n, 0);
                {
                    let st = state.lock().unwrap();
                    for i in 0..n {
                        body.push(*st.mem.get(&(addr.wrapping_add(i))).unwrap_or(&0));
                    }
                }
                stats.lock().unwrap().reads.push((addr, n));
                if stream.write_all(&sync_response(0x200B, 0, &body)).is_err() {
                    return;
                }
            }
            0x200C => {
                if data.len() < 24 {
                    return;
                }
                let addr = le_u64(&data[0..8]) as u32;
                let n = le_u32(&data[8..12]) as usize;
                let take = n.min(data.len() - 24);
                let bytes = data[24..24 + take].to_vec();
                let mode;
                let override_st;
                {
                    let mut st = state.lock().unwrap();
                    mode = st.write_mode;
                    override_st = st.write_status_override;
                    if matches!(mode, WriteMode::Normal | WriteMode::DropAndClose) {
                        for (i, b) in bytes.iter().enumerate() {
                            st.mem.insert(addr.wrapping_add(i as u32), *b);
                        }
                    }
                }
                stats.lock().unwrap().writes.push((addr, bytes));
                match mode {
                    WriteMode::DropAndClose => {
                        return;
                    }
                    WriteMode::DropAndHold => {
                        let deadline = Instant::now() + Duration::from_secs(12);
                        while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
                            let mut tmp = [0u8; 64];
                            match stream.read(&mut tmp) {
                                Ok(0) => return,
                                Ok(_) => return,
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => return,
                            }
                        }
                        return;
                    }
                    _ => {
                        if let Some(st_code) = override_st {
                            if stream
                                .write_all(&sync_response(0x200C, st_code, &[]))
                                .is_err()
                            {
                                return;
                            }
                        } else {
                            let body = amem_header(addr as u64, n as u32, 0);
                            if stream.write_all(&sync_response(0x200C, 0, &body)).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            0x200A => {
                if data.len() < 16 {
                    return;
                }
                let nlen = le_u32(&data[12..16]) as usize;
                let expr =
                    String::from_utf8_lossy(&data[16..16 + nlen.min(data.len() - 16)]).into_owned();
                stats.lock().unwrap().calcs.push(expr);
                let (status, val, cons, asy, drop_close) = {
                    let st = state.lock().unwrap();
                    (
                        st.calc_status,
                        st.calc_value,
                        st.calc_console.clone(),
                        st.calc_async.clone(),
                        st.calc_drop_close,
                    )
                };
                if drop_close {
                    return;
                }
                let mut burst = Vec::new();
                for line in &cons {
                    burst.extend_from_slice(&async_console(line));
                }
                if let Some((scode, ref text)) = asy {
                    burst.extend_from_slice(&async_msg(0x200A, scode, text));
                }
                let vbody = vset_u32(val, "v");
                burst.extend_from_slice(&sync_response(0x200A, status, &vbody));
                if stream.write_all(&burst).is_err() {
                    return;
                }
            }
            0x2020 => {
                let cmdline = if data.len() == 292 {
                    let nlen = le_u32(&data[32..36]) as usize;
                    if (1..=256).contains(&nlen) {
                        String::from_utf8_lossy(&data[36..36 + nlen - 1]).into_owned()
                    } else {
                        String::new()
                    }
                } else {
                    String::from_utf8_lossy(&data)
                        .trim_end_matches('\0')
                        .to_string()
                };
                stats.lock().unwrap().execs.push(cmdline.clone());
                {
                    let (m, cv) = &*first_exec_seen;
                    let mut g = m.lock().unwrap();
                    *g = true;
                    cv.notify_all();
                }

                let (delay, status, cons, asy, drop_close, bl_lines) = {
                    let st = state.lock().unwrap();
                    (
                        st.exec_delay_ms,
                        st.exec_status,
                        st.exec_console.clone(),
                        st.exec_async.clone(),
                        st.exec_drop_close,
                        st.bl_lines.clone(),
                    )
                };
                if delay > 0 {
                    thread::sleep(Duration::from_millis(delay));
                }
                if drop_close {
                    return;
                }
                let mut burst = Vec::new();
                let lines = if cmdline == "BL" { bl_lines } else { cons };
                for line in &lines {
                    burst.extend_from_slice(&async_console(line));
                }
                if let Some((scode, ref text)) = asy {
                    burst.extend_from_slice(&async_msg(0x2020, scode, text));
                }
                burst.extend_from_slice(&sync_response(0x2020, status, &[]));
                if stream.write_all(&burst).is_err() {
                    return;
                }
            }
            _ => {
                if stream.write_all(&sync_response(cmd, 1, &[])).is_err() {
                    return;
                }
            }
        }
    }
}

fn run_with_port(port: u16, lock_dir: &Path, tail: &[&str]) -> Output {
    run_with_port_env(port, lock_dir, tail, &[])
}

fn run_with_port_env(port: u16, lock_dir: &Path, tail: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin_path());
    // Keep legacy one-shot fixtures independent of worker lifetime. M7 has its own isolated suite.
    #[cfg(windows)]
    cmd.arg("--direct");
    cmd.arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string());
    cmd.args(tail);
    cmd.env("KEILDBG_RS_LOCK_DIR", lock_dir);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null());
    cmd.output().expect("spawn keildbg-rs.exe")
}

fn run_raw(args: &[&str], lock_dir: &Path) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .env("KEILDBG_RS_LOCK_DIR", lock_dir)
        .stdin(Stdio::null());
    cmd.output().expect("spawn keildbg-rs.exe")
}

fn exit_code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn parse_single_json(out: &Output) -> Value {
    let text = std::str::from_utf8(&out.stdout).expect("stdout utf8");
    serde_json::from_str::<Value>(text).unwrap_or_else(|e| {
        panic!(
            "stdout 不是单一合法 JSON: {e}\nstdout={text}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn write_evidence_files(dir: &Path) -> (PathBuf, PathBuf) {
    let map_path = dir.join("test.map");
    let map_txt = "\
Image Symbol Table
    Local Symbols
    Symbol Name                              Value     Ov Type        Size  Object(Section)
    Heap_Mem                                 0x20001000   Data         512  startup.o(HEAP)
    Stack_Mem                                0x20001200   Data         512  startup.o(STACK)
    Global Symbols
    buf4                                     0x20000000   Data         4    main.o
    small2                                   0x20000030   Data         2    main.o
    arr                                      0x20000040   Data         16   main.o
    dup_sym                                  0x20000060   Data         4    a.o
    dup_sym                                  0x20000064   Data         4    b.o
Memory Map of the image
    Execution Region RW_IRAM1 (Exec base: 0x20000000, Load base: 0x08000000, Size: 0x00002000, Max: 0x00020000, ABSOLUTE)
    Exec Addr    Load Addr    Size         Type   Attr      Idx    E Section Name        Object
    0x20000000   0x08000000   0x00000060   Data   RW            5    .data               main.o
    0x20001000        -       0x00000200   Zero   RW          100    HEAP                startup.o
    0x20001200        -       0x00000200   Zero   RW          101    STACK               startup.o
    0x08000000   0x08000000   0x00000060   Code   RO            1    .text               main.o
Image component sizes
";
    fs::write(&map_path, map_txt).unwrap();

    let proj_path = dir.join("proj.uvprojx");
    let proj_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Project><Targets>
  <Target><TargetName>T1</TargetName><TargetOption><TargetArmAds><ArmAdsMisc>
    <OnChipMemories><IRAM><Type>0</Type><StartAddress>0x20000000</StartAddress><Size>0x10000</Size></IRAM></OnChipMemories>
  </ArmAdsMisc></TargetArmAds></TargetOption></Target>
</Targets></Project>"#;
    fs::write(&proj_path, proj_xml).unwrap();
    (map_path, proj_path)
}

#[test]
fn help_and_version_real_exe_cover_all_commands_and_json_clean() {
    let tmp = TempDir::new("help");
    let text = run_raw(&["--help"], &tmp.0);
    assert_eq!(exit_code(&text), 0);
    let t = String::from_utf8(text.stdout).unwrap();
    for n in [
        "enter",
        "exit",
        "run",
        "stop",
        "reset",
        "step",
        "bp set",
        "bp clear",
        "launch",
        "build",
        "flash",
        "write",
        "eval",
        "cmd",
        "bp-set",
        "bp-clear",
        "提前拒绝",
    ] {
        assert!(t.contains(n), "文本帮助缺少 {n}");
    }
    for bad in [
        "A 控制命令",
        "C 的",
        "B 模块",
        "A/C",
        "分派 control",
        "分派 project",
        "表达式|编号|*",
        "M0-",
        "M1",
        "M2",
        "M3",
        "M4",
        "M5",
        "新命令",
        "新增命令",
        "未迁移",
    ] {
        assert!(!t.contains(bad), "文本帮助含内部分工字样 {bad}");
    }
    assert!(t.starts_with(&format!("keildbg-rs {}", env!("CARGO_PKG_VERSION"))));

    let jout = run_raw(&["--json", "--help"], &tmp.0);
    assert_eq!(exit_code(&jout), 0);
    let j = parse_single_json(&jout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(j["version"], env!("CARGO_PKG_VERSION"));
    let jhelp_text = j.to_string();
    for bad in [
        "M0-",
        "M1",
        "M2",
        "M3",
        "M4",
        "M5",
        "新命令",
        "新增命令",
        "未迁移",
    ] {
        assert!(!jhelp_text.contains(bad), "JSON 帮助含阶段字样 {bad}");
    }
    let cmds = j["commands"].as_array().unwrap();
    let names: Vec<&str> = cmds.iter().filter_map(|c| c["name"].as_str()).collect();
    for n in [
        "doctor", "status", "read", "mem", "regs", "console", "bp list", "enter", "exit", "run",
        "stop", "reset", "step", "bp set", "bp clear", "launch", "build", "flash", "write", "eval",
        "cmd",
    ] {
        assert!(names.contains(&n), "JSON 帮助缺少 {n}");
    }
    let launch = cmds.iter().find(|c| c["name"] == "launch").unwrap();
    assert!(
        launch["args"][0].as_str().unwrap().starts_with('<'),
        "launch 工程须必填: {launch}"
    );
    let flash = cmds.iter().find(|c| c["name"] == "flash").unwrap();
    let fstr = flash.to_string();
    for req in ["--device", "--probe", "--board", "--sha256", "-t/--target"] {
        assert!(
            flash["required_options"]
                .as_array()
                .unwrap()
                .contains(&json!(req)),
            "flash required_options 缺少 {req}: {fstr}"
        );
    }
    assert!(flash["optional_checked_options"]
        .as_array()
        .unwrap()
        .contains(&json!("--project-sha256")));
    assert!(fstr.contains("禁止填芯片型号"));

    let vj = run_raw(&["--version", "--json"], &tmp.0);
    assert_eq!(parse_single_json(&vj)["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn unconfirmed_wrong_confirm_missing_target_never_touch_tcp_or_lock() {
    let tmp = TempDir::new("gate");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, 4823);
    listener.set_nonblocking(true).unwrap();
    let lock_dir = tmp.0.join("locks");

    let cases: Vec<Vec<&str>> = vec![
        vec!["write", "0x20000000", "1", "--target", "T1"],
        vec!["eval", "v0=1", "--target", "T1"],
        vec!["cmd", "RESET", "--target", "T1"],
        vec!["enter", "--target", "T1", "--project", "x.uvprojx"],
        vec!["exit", "--target", "T1"],
        vec!["run", "--target", "T1"],
        vec!["stop", "--target", "T1"],
        vec!["reset", "--target", "T1"],
        vec!["step", "over", "--target", "T1"],
        vec!["bp", "set", "main", "--target", "T1"],
        vec!["bp", "clear", "3", "--target", "T1"],
        vec!["launch", "x.uvprojx"],
        vec!["build", "x.uvprojx"],
    ];
    let mut cli_cases = cases;
    cli_cases.extend([
        vec!["flash", "x.uvprojx", "--confirm", "build"],
        vec![
            "write",
            "0x20000000",
            "1",
            "--target",
            "T1",
            "--confirm",
            "eval",
        ],
        vec!["eval", "1+1", "--target", "T1", "--confirm", "write"],
        vec!["cmd", "BL", "--target", "T1", "--confirm", "write"],
        vec!["run", "--target", "T1", "--confirm", "yes"],
        vec![
            "bp",
            "set",
            "main",
            "--target",
            "T1",
            "--confirm",
            "bp-clear",
        ],
        vec![
            "bp",
            "clear",
            "3",
            "--target",
            "T1",
            "--confirm",
            "BP-CLEAR",
        ],
        vec!["write", "0x20000000", "1", "--confirm", "write"],
        vec!["eval", "1", "--confirm", "eval"],
        vec!["cmd", "BL", "--confirm", "cmd"],
        vec!["run", "--confirm", "run"],
        vec!["bp", "set", "main", "--confirm", "bp-set"],
        vec!["bp", "clear", "3", "--confirm", "bp-clear"],
        vec![
            "bp",
            "clear",
            "*",
            "--target",
            "T1",
            "--confirm",
            "bp-clear",
        ],
        vec!["close", "--confirm", "close"],
        vec!["erase", "--confirm", "erase"],
        vec!["not_a_real_cmd", "--confirm", "not_a_real_cmd"],
    ]);

    for c in cli_cases {
        let mut full = c.clone();
        full.extend(["--host", "127.0.0.1", "--port"]);
        let ps = port.to_string();
        full.push(ps.as_str());
        full.push("--json");
        let out = run_raw(&full, &lock_dir);
        assert_eq!(
            exit_code(&out),
            2,
            "{full:?} stderr={} stdout={}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(out.stderr.is_empty(), "--json 模式 stderr 应为空: {full:?}");
        let v = parse_single_json(&out);
        assert_eq!(v["ok"], false);
        assert_eq!(v["exit_code"], 2);
        assert!(v["kind"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(v["stage"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(v["error"].as_str().is_some_and(|s| !s.is_empty()));
    }

    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "拒绝路径居然发起了 TCP 连接！"
    );
    assert!(!lock_dir.join("keildbg-rs-global-exclusive.lock").exists());

    // 模块级参数校验（空、纯空白、换行、超长）：进入互斥锁后在连接前由模块拒绝（sent=false, exit_code=2），
    // 同样绝不产生任何 TCP 连接。
    let long_expr = "a".repeat(256);
    let module_param_cases: Vec<Vec<&str>> = vec![
        vec!["eval", "", "--target", "T1", "--confirm", "eval"],
        vec!["eval", "   ", "--target", "T1", "--confirm", "eval"],
        vec!["cmd", "BL\nBK *", "--target", "T1", "--confirm", "cmd"],
        vec!["cmd", "", "--target", "T1", "--confirm", "cmd"],
        vec![
            "eval",
            long_expr.as_str(),
            "--target",
            "T1",
            "--confirm",
            "eval",
        ],
    ];
    for c in module_param_cases {
        let mut full = c.clone();
        full.extend(["--json"]);
        let out = run_with_port(port, &lock_dir, &full);
        assert_eq!(exit_code(&out), 2, "{full:?}");
        let v = parse_single_json(&out);
        assert_eq!(v["exit_code"], 2);
        assert_eq!(v["sent"], false, "模块参数拒绝时副作用帧尚未发出: {v}");
    }
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "模块参数拒绝路径居然发起了 TCP 连接！"
    );
}

#[test]
fn m2_readonly_commands_still_work_without_confirm_on_mock() {
    let tmp = TempDir::new("m2");
    let srv = MockServer::start(|st| {
        st.mem.insert(0x2000_0000, 0x11);
        st.mem.insert(0x2000_0001, 0x22);
        st.mem.insert(0x2000_0002, 0x33);
        st.mem.insert(0x2000_0003, 0x44);
    });

    let st = run_with_port(srv.port, &tmp.0, &["status", "--json"]);
    assert_eq!(exit_code(&st), 0, "{}", String::from_utf8_lossy(&st.stderr));
    let _ = parse_single_json(&st);

    let m = run_with_port(srv.port, &tmp.0, &["mem", "0x20000000", "4", "--json"]);
    assert_eq!(exit_code(&m), 0);
    assert_eq!(parse_single_json(&m)["data_hex"], "11223344");

    let b = run_with_port(srv.port, &tmp.0, &["bp", "list", "--json"]);
    assert_eq!(exit_code(&b), 0, "{}", String::from_utf8_lossy(&b.stderr));
    let bj = parse_single_json(&b);
    assert!(bj.get("breakpoints").is_some() || bj.is_array());

    let r = run_with_port(srv.port, &tmp.0, &["read", "x=1", "--json"]);
    assert_eq!(exit_code(&r), 2);
}

#[test]
fn write_success_widths_target_strict_and_source_rules() {
    let tmp = TempDir::new("writeok");
    let (map_p, proj_p) = write_evidence_files(&tmp.0);
    let map_s = map_p.to_string_lossy().into_owned();
    let proj_s = proj_p.to_string_lossy().into_owned();
    let srv = MockServer::start(|_| {});

    let w_out = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "write",
            "0x20000000",
            "0x11223344",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--project",
            &proj_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&w_out),
        0,
        "stderr={} stdout={}",
        String::from_utf8_lossy(&w_out.stderr),
        String::from_utf8_lossy(&w_out.stdout)
    );
    let wj = parse_single_json(&w_out);
    assert_eq!(wj["ok"], true);
    assert_eq!(wj["verified"], true);
    assert_eq!(wj["readback_verified"], true);
    assert_eq!(wj["data_hex"], "44332211");
    assert_eq!(wj["evidence"]["symbol"]["name"], "buf4");

    let h_out = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "write",
            "0x20000002",
            "0xABCD",
            "h",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--symbol",
            "buf4",
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&h_out),
        0,
        "{}",
        String::from_utf8_lossy(&h_out.stdout)
    );
    assert_eq!(parse_single_json(&h_out)["data_hex"], "cdab");

    let b_out = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "write",
            "0x20000001",
            "0x7F",
            "b",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&b_out),
        0,
        "{}",
        String::from_utf8_lossy(&b_out.stdout)
    );

    {
        let s = srv.state.lock().unwrap();
        assert_eq!(s.mem.get(&0x2000_0000), Some(&0x44));
        assert_eq!(s.mem.get(&0x2000_0001), Some(&0x7F));
        assert_eq!(s.mem.get(&0x2000_0002), Some(&0xCD));
        assert_eq!(s.mem.get(&0x2000_0003), Some(&0xAB));
    }
    srv.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 3, "恰好 3 次写请求，不重发");
        assert!(
            st.target_queries >= 3,
            "每次在线写都经过 0x1017 Target 核对"
        );
    });

    let srv_bad = MockServer::start(|st| {
        st.target = "OtherTarget".to_string();
    });
    let wrong = run_with_port(
        srv_bad.port,
        &tmp.0,
        &[
            "write",
            "0x20000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_ne!(exit_code(&wrong), 0, "错 Target 绝不能成功");
    assert_eq!(parse_single_json(&wrong)["ok"], false);
    srv_bad.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 0, "错 Target 时一次写都不能发出");
        assert_eq!(st.reads.len(), 0);
    });
}

#[test]
fn write_policy_rejections_and_peripheral_separate_rules() {
    let tmp = TempDir::new("writepol");
    let (map_p, proj_p) = write_evidence_files(&tmp.0);
    let map_s = map_p.to_string_lossy().into_owned();
    let proj_s = proj_p.to_string_lossy().into_owned();
    let srv = MockServer::start(|st| {
        st.mem.insert(0x2000_0000, 0xAA);
        st.mem.insert(0x4002_0014, 0x00);
    });

    let reject_cases: Vec<Vec<&str>> = vec![
        vec![
            "write",
            "0xE000ED0C",
            "0x05FA0004",
            "w",
            "--target",
            "T1",
            "--ram",
            "0xE0000000:0x1000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x08000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x08000000:0x1000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x00000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x0:0x1000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000002",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000000",
            "256",
            "b",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--project",
            &proj_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000020",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000030",
            "0x12345678",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20000060",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--symbol",
            "dup_sym",
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x20001000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x40020014",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x40020000:0x400",
            "--confirm",
            "write",
        ],
        vec![
            "write",
            "0x40020014",
            "1",
            "w",
            "--target",
            "T1",
            "--periph-range",
            "0x40020000:0x400",
            "--periph-mode",
            "write-only",
            "--confirm",
            "write",
        ],
    ];
    for c in reject_cases {
        let mut full = c.clone();
        full.push("--json");
        let out = run_with_port(srv.port, &tmp.0, &full);
        assert_eq!(
            exit_code(&out),
            2,
            "{c:?} => {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(parse_single_json(&out)["ok"], false);
    }
    srv.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 0, "离线策略拒绝阶段不得发出写请求");
        assert_eq!(st.connections, 0, "离线策略拒绝应在联网前完成");
    });

    srv.state.lock().unwrap().debug_byte = 1;
    let running = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "write",
            "0x20000000",
            "1",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&running),
        1,
        "{}",
        String::from_utf8_lossy(&running.stdout)
    );
    assert_eq!(parse_single_json(&running)["kind"], "target_running");
    srv.stats_snapshot(|st| assert_eq!(st.writes.len(), 0));
    srv.state.lock().unwrap().debug_byte = 0;

    let pw = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "write",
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
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(exit_code(&pw), 0, "{}", String::from_utf8_lossy(&pw.stdout));
    let pwj = parse_single_json(&pw);
    assert_eq!(pwj["ok"], true);
    assert_eq!(pwj["readback"], false);
    assert_eq!(pwj["readback_verified"], false);
    srv.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 1);
        assert!(
            st.reads.iter().all(|(a, _)| *a != 0x4002_0014),
            "write-only 严禁回读目标地址"
        );
    });
    assert_eq!(srv.state.lock().unwrap().mem.get(&0x4002_0014), Some(&5));
}

#[test]
fn write_disconnect_and_timeout_and_mismatch_never_replay() {
    let tmp = TempDir::new("wfail");
    let (map_p, _) = write_evidence_files(&tmp.0);
    let map_s = map_p.to_string_lossy().into_owned();

    let srv = MockServer::start(|st| {
        st.write_mode = WriteMode::DropAndClose;
    });
    let out = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "write",
            "0x20000000",
            "0x11223344",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&out),
        1,
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let j = parse_single_json(&out);
    assert_eq!(j["ok"], false);
    assert_eq!(j["sent"], true);
    assert_eq!(j["exit_code"], 1);
    thread::sleep(Duration::from_millis(200));
    srv.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 1, "断线后严禁重放写请求");
        assert_eq!(st.connections, 1, "断线后严禁重连");
        assert_eq!(st.reads.len(), 0);
    });

    let srv2 = MockServer::start(|st| {
        st.write_mode = WriteMode::DropAndHold;
    });
    let t0 = Instant::now();
    let out2 = run_with_port(
        srv2.port,
        &tmp.0,
        &[
            "write",
            "0x20000000",
            "0x11223344",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&out2),
        1,
        "{}",
        String::from_utf8_lossy(&out2.stdout)
    );
    assert!(
        t0.elapsed() >= Duration::from_millis(1500),
        "确实等待到超时阶段才判失败"
    );
    let j2 = parse_single_json(&out2);
    assert_eq!(j2["ok"], false);
    assert_eq!(j2["sent"], true);
    assert_eq!(j2["outcome"], "unknown");
    thread::sleep(Duration::from_millis(150));
    srv2.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 1, "超时后严禁重放写请求");
        assert_eq!(st.connections, 1, "超时后严禁另开连接补写");
        assert_eq!(st.reads.len(), 0, "超时结果未知时不自动补流程");
    });

    let srv3 = MockServer::start(|st| {
        st.write_mode = WriteMode::IgnoreValue;
        st.mem.insert(0x2000_0000, 0xEE);
    });
    let out3 = run_with_port(
        srv3.port,
        &tmp.0,
        &[
            "write",
            "0x20000000",
            "0x11223344",
            "w",
            "--target",
            "T1",
            "--ram",
            "0x20000000:0x10000",
            "--map",
            &map_s,
            "--confirm",
            "write",
            "--json",
        ],
    );
    assert_eq!(exit_code(&out3), 1);
    let j3 = parse_single_json(&out3);
    assert_eq!(j3["kind"], "readback_mismatch");
    assert_eq!(j3["expected_hex"], "44332211");
    assert_eq!(j3["actual_hex"], "ee000000");
    assert_eq!(j3["status"], 0);
    assert_eq!(j3["write_status"], 0);
    srv3.stats_snapshot(|st| {
        assert_eq!(st.writes.len(), 1, "回读不符严禁自动重写");
        assert_eq!(st.reads.len(), 1);
    });
}

#[test]
fn eval_success_target_and_async_or_status_errors_and_no_retry() {
    let tmp = TempDir::new("eval");
    let srv = MockServer::start(|st| {
        st.calc_value = 0xCAFE_BABE;
    });

    let ok = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "eval",
            "v0 + 1",
            "--target",
            "T1",
            "--confirm",
            "eval",
            "--json",
        ],
    );
    assert_eq!(exit_code(&ok), 0, "{}", String::from_utf8_lossy(&ok.stdout));
    let j = parse_single_json(&ok);
    assert_eq!(j["ok"], true);
    assert_eq!(j["value"], json!(0xCAFE_BABEu32));
    assert_eq!(j["value_type"], "unsigned int");
    srv.stats_snapshot(|st| assert_eq!(st.calcs.len(), 1));

    let wrong_t = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "eval",
            "1",
            "--target",
            "NotT1",
            "--confirm",
            "eval",
            "--json",
        ],
    );
    assert_ne!(exit_code(&wrong_t), 0);
    srv.stats_snapshot(|st| assert_eq!(st.calcs.len(), 1, "错 Target 不能发出 0x200A"));

    srv.state.lock().unwrap().calc_status = 13;
    let st_err = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "eval",
            "bad(",
            "--target",
            "T1",
            "--confirm",
            "eval",
            "--json",
        ],
    );
    assert_eq!(exit_code(&st_err), 1);
    let j = parse_single_json(&st_err);
    assert_eq!(j["ok"], false);
    assert_eq!(j["status"], 13);

    {
        let mut s = srv.state.lock().unwrap();
        s.calc_status = 0;
        s.calc_async = Some((1, "*** error 34: undefined identifier 'foo'".to_string()));
    }
    let before = srv.stats_snapshot(|st| st.calcs.len());
    let aerr = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "eval",
            "foo",
            "--target",
            "T1",
            "--confirm",
            "eval",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&aerr),
        1,
        "{}",
        String::from_utf8_lossy(&aerr.stdout)
    );
    let aj = parse_single_json(&aerr);
    assert_eq!(aj["ok"], false);
    assert_eq!(aj["kind"], "command_error");
    assert_eq!(aj["status"], 0);
    assert_eq!(
        srv.stats_snapshot(|st| st.calcs.len()),
        before + 1,
        "出错不重发 0x200A"
    );

    {
        let mut s = srv.state.lock().unwrap();
        s.calc_console.clear();
        s.calc_async = Some((1, "Error: evaluation aborted by debugger".to_string()));
    }
    let aerr2 = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "eval",
            "bar",
            "--target",
            "T1",
            "--confirm",
            "eval",
            "--json",
        ],
    );
    assert_eq!(
        exit_code(&aerr2),
        1,
        "异步错误回包不可假成功: {}",
        String::from_utf8_lossy(&aerr2.stdout)
    );
    assert_eq!(parse_single_json(&aerr2)["ok"], false);

    {
        let mut s = srv.state.lock().unwrap();
        s.calc_async = None;
        s.calc_drop_close = true;
    }
    let before_conn = srv.stats_snapshot(|st| st.connections);
    let before_calcs = srv.stats_snapshot(|st| st.calcs.len());
    let d = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "eval",
            "x=5",
            "--target",
            "T1",
            "--confirm",
            "eval",
            "--json",
        ],
    );
    assert_eq!(exit_code(&d), 1);
    let dj = parse_single_json(&d);
    assert_eq!(dj["sent"], true);
    assert_eq!(dj["outcome"], "unknown");
    assert_eq!(srv.stats_snapshot(|st| st.calcs.len()), before_calcs + 1);
    assert_eq!(
        srv.stats_snapshot(|st| st.connections),
        before_conn + 1,
        "不得重连重发 eval"
    );
}

#[test]
fn cmd_success_and_console_async_errors_and_disconnect_no_replay() {
    let tmp = TempDir::new("cmd");
    let srv = MockServer::start(|st| {
        st.exec_console = vec!["uwTick = 123".to_string()];
    });

    let ok = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "cmd",
            "WS uwTick",
            "--target",
            "T1",
            "--confirm",
            "cmd",
            "--json",
        ],
    );
    assert_eq!(exit_code(&ok), 0, "{}", String::from_utf8_lossy(&ok.stdout));
    let j = parse_single_json(&ok);
    assert_eq!(j["ok"], true);
    assert_eq!(j["console"][0], "uwTick = 123");
    assert_eq!(
        srv.stats_snapshot(|st| st.execs.clone()),
        vec!["WS uwTick".to_string()]
    );

    {
        let mut s = srv.state.lock().unwrap();
        s.exec_console = vec!["*** error 72: invalid item number".to_string()];
    }
    let e1 = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "cmd",
            "BK 99",
            "--target",
            "T1",
            "--confirm",
            "cmd",
            "--json",
        ],
    );
    assert_eq!(exit_code(&e1), 1);
    let j1 = parse_single_json(&e1);
    assert_eq!(j1["ok"], false);
    assert_eq!(j1["kind"], "command_error");
    assert_eq!(j1["status"], 0);
    assert_eq!(j1["sent"], true);
    assert_eq!(j1["errors"][0]["code"], 72);
    assert_eq!(
        srv.stats_snapshot(|st| st.execs.len()),
        2,
        "BK 失败不得自动重发"
    );

    {
        let mut s = srv.state.lock().unwrap();
        s.exec_console.clear();
        s.exec_async = Some((1, "*** error 57: illegal address (0x20000001)".to_string()));
    }
    let e2 = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "cmd",
            "BS 0x20000001",
            "--target",
            "T1",
            "--confirm",
            "cmd",
            "--json",
        ],
    );
    assert_eq!(exit_code(&e2), 1, "0x4000 异步报错不可假成功");
    assert_eq!(parse_single_json(&e2)["ok"], false);

    let before_exec = srv.stats_snapshot(|st| st.execs.len());
    {
        let mut s = srv.state.lock().unwrap();
        s.exec_async = None;
        s.exec_console.clear();
    }
    let wrong = run_with_port(
        srv.port,
        &tmp.0,
        &[
            "cmd",
            "RESET",
            "--target",
            "WrongTarget",
            "--confirm",
            "cmd",
            "--json",
        ],
    );
    assert_ne!(exit_code(&wrong), 0);
    assert_eq!(srv.stats_snapshot(|st| st.execs.len()), before_exec);

    let srv_drop = MockServer::start(|st| {
        st.exec_drop_close = true;
    });
    let d = run_with_port(
        srv_drop.port,
        &tmp.0,
        &[
            "cmd",
            "RESET",
            "--target",
            "T1",
            "--confirm",
            "cmd",
            "--json",
        ],
    );
    assert_eq!(exit_code(&d), 1);
    let dj = parse_single_json(&d);
    assert_eq!(dj["sent"], true);
    assert_eq!(dj["outcome"], "unknown");
    thread::sleep(Duration::from_millis(150));
    srv_drop.stats_snapshot(|st| {
        assert_eq!(st.execs.len(), 1, "0x2020 断线后绝不重放");
        assert_eq!(st.connections, 1, "0x2020 断线后绝不重连重发");
    });
}

#[test]
fn cross_process_mutex_blocks_second_exe_across_host_alias() {
    let tmp = TempDir::new("mutex");
    let shared_lock_dir = tmp.0.join("shared_locks");
    let srv = MockServer::start(|st| {
        st.exec_delay_ms = 1500;
        st.exec_console = vec!["done".to_string()];
    });

    let mut c1 = Command::new(bin_path());
    let p_str = srv.port.to_string();
    c1.args([
        "--host",
        "127.0.0.1",
        "--port",
        p_str.as_str(),
        "cmd",
        "WS a",
        "--target",
        "T1",
        "--confirm",
        "cmd",
        "--json",
    ])
    .env("KEILDBG_RS_LOCK_DIR", &shared_lock_dir)
    .env("KEILDBG_RS_LOCK_WAIT_MS", "5000")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let child1 = c1.spawn().expect("spawn EXE 1");

    srv.wait_first_exec(Duration::from_secs(5));

    let out2 = run_with_port_env(
        srv.port,
        &shared_lock_dir,
        &[
            "cmd",
            "WS b",
            "--target",
            "T1",
            "--confirm",
            "cmd",
            "--json",
        ],
        &[("KEILDBG_RS_LOCK_WAIT_MS", "150")],
    );
    assert_eq!(
        exit_code(&out2),
        2,
        "锁竞争失败退出码须为2: {}",
        String::from_utf8_lossy(&out2.stdout)
    );
    let j2 = parse_single_json(&out2);
    assert_eq!(j2["ok"], false);
    assert_eq!(
        j2["kind"], "mutex_timeout",
        "第二个进程须因全局互斥锁拒绝并发: {j2}"
    );

    let o1 = child1.wait_with_output().expect("wait EXE 1");
    assert_eq!(
        exit_code(&o1),
        0,
        "EXE 1 自身应正常完成: {}",
        String::from_utf8_lossy(&o1.stderr)
    );
    assert_eq!(parse_single_json(&o1)["ok"], true);

    srv.stats_snapshot(|st| {
        assert_eq!(
            st.execs,
            vec!["WS a".to_string()],
            "第二个进程的命令绝不能到达 mock"
        );
        assert_eq!(st.connections, 1, "第二个进程不得建立 TCP 连接");
    });
}
