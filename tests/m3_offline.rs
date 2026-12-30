//! M3 公共 CLI 离线集成测试：只连本地随机回环端口，不访问 4823/UV4/硬件。

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

fn cli(port: u16, tail: &[&str]) -> Output {
    let mut args = vec![
        "--host".to_string(),
        "127.0.0.1".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--json".to_string(),
    ];
    args.extend(tail.iter().map(|s| (*s).to_string()));
    Command::new(env!("CARGO_BIN_EXE_keildbg-rs"))
        .args(&args)
        .output()
        .expect("run keildbg-rs test binary")
}

fn single_json(out: &Output, expected_code: i32) -> Value {
    assert_eq!(
        out.status.code(),
        Some(expected_code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "--json 失败/成功 stderr 应为空: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::str::from_utf8(&out.stdout).expect("utf8 stdout");
    serde_json::from_str::<Value>(text)
        .unwrap_or_else(|e| panic!("stdout 非单份 JSON ({e}): {text}"))
}

struct MiniSim {
    debugging: bool,
    running: bool,
    pc: u32,
    bps: Vec<(u64, u64, String, bool)>,
    bk_async_fail_after: bool,
}

impl MiniSim {
    fn new() -> Self {
        Self {
            debugging: true,
            running: false,
            pc: 0x0800_1000,
            bps: Vec::new(),
            bk_async_fail_after: false,
        }
    }

    fn bl_lines(&self) -> Vec<String> {
        if self.bps.is_empty() {
            return vec!["BL".into(), "No breakpoints".into()];
        }
        let mut out = vec!["BL".to_string()];
        for (n, addr, expr, access) in &self.bps {
            if *access {
                out.push(format!(
                    "{n}: (A WR 0x{addr:08X} len=1) '{expr}', CNT=1, enabled"
                ));
            } else {
                out.push(format!("{n}: (E 0x{addr:08X}) '{expr}', CNT=1, enabled"));
            }
        }
        out
    }

    fn vset_pc(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&u64::from(self.pc).to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out
    }
}

fn header(total: usize, ecmd: u32, buflen: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&ecmd.to_le_bytes());
    out.extend_from_slice(&(buflen as u32).to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0f64.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

fn response(cmd: u32, status: u32, body: &[u8]) -> Vec<u8> {
    let mut out = header(40 + body.len(), 0x3000, body.len());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn out5020(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&((b.len() + 1) as i32).to_le_bytes());
    body.extend_from_slice(b);
    body.push(0);
    let mut out = header(32 + body.len(), 0x5020, body.len());
    out.extend_from_slice(&body);
    out
}

fn async4000(origin: u32, status: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&origin.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    let mut out = header(32 + body.len(), 0x4000, body.len());
    out.extend_from_slice(&body);
    out
}

fn read_frame(s: &mut TcpStream) -> Option<(u32, Vec<u8>)> {
    let mut h = [0u8; 32];
    s.read_exact(&mut h).ok()?;
    let total = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
    if !(32..=65_536).contains(&total) {
        return None;
    }
    let mut body = vec![0u8; total - 32];
    s.read_exact(&mut body).ok()?;
    Some((u32::from_le_bytes([h[4], h[5], h[6], h[7]]), body))
}

fn decode_exec(d: &[u8]) -> String {
    assert_eq!(d.len(), 292, "EXECCMD 必须为 292 字节");
    let n = i32::from_le_bytes([d[32], d[33], d[34], d[35]]).max(1) as usize;
    String::from_utf8_lossy(&d[36..36 + n - 1]).into_owned()
}

fn start_mini(sim: MiniSim) -> (u16, thread::JoinHandle<Vec<(u32, String)>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, 4823);
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let _ = sock.set_nodelay(true);
        let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
        let mut sim = sim;
        let mut calls: Vec<(u32, String)> = Vec::new();
        while let Some((cmd, data)) = read_frame(&mut sock) {
            let mut async_lines: Vec<String> = Vec::new();
            let mut extra_after: Vec<u8> = Vec::new();
            let (status, body) = match cmd {
                0x1017 => (0, b"Demo".to_vec()),
                0x2004 => {
                    if sim.debugging {
                        (0, vec![if sim.running { 1 } else { 0 }])
                    } else {
                        (6, Vec::new())
                    }
                }
                0x200A => (0, sim.vset_pc()),
                0x2002 => {
                    sim.running = true;
                    calls.push((cmd, s("run")));
                    (0, Vec::new())
                }
                0x2003 => {
                    sim.running = false;
                    calls.push((cmd, s("stop")));
                    (0, Vec::new())
                }
                0x2005 => {
                    sim.running = false;
                    sim.pc = 0x0800_0100;
                    calls.push((cmd, s("reset")));
                    (0, Vec::new())
                }
                0x2006..=0x2009 => {
                    sim.pc = sim.pc.wrapping_add(2);
                    calls.push((cmd, format!("step:{cmd}")));
                    (0, Vec::new())
                }
                0x2020 => {
                    let text = decode_exec(&data);
                    calls.push((cmd, text.clone()));
                    if text == "BL" {
                        async_lines = sim.bl_lines();
                    } else if let Some(arg) = text.strip_prefix("BK ") {
                        assert_ne!(arg, "*", "严禁下发 BK *");
                        assert!(
                            arg.bytes().all(|b| b.is_ascii_digit()),
                            "BK 只能按编号: {arg}"
                        );
                        if let Ok(n) = arg.parse::<u64>() {
                            sim.bps.retain(|b| b.0 != n);
                        }
                        async_lines.push(text);
                        if sim.bk_async_fail_after {
                            extra_after = async4000(0x2020, 13);
                        }
                    } else if let Some(expr) = text.strip_prefix("BS ") {
                        let n = sim.bps.iter().map(|b| b.0).max().unwrap_or(0) + 1;
                        sim.bps.push((n, 0x0800_2000, expr.to_string(), false));
                        async_lines.push(text);
                    } else {
                        async_lines.push(text);
                    };
                    (0, Vec::new())
                }
                _ => (28, Vec::new()),
            };
            let mut burst = Vec::new();
            for line in async_lines {
                burst.extend_from_slice(&out5020(&line));
            }
            burst.extend_from_slice(&response(cmd, status, &body));
            burst.extend_from_slice(&extra_after);
            if sock.write_all(&burst).is_err() {
                break;
            }
        }
        let _ = sock.shutdown(Shutdown::Both);
        calls
    });
    (port, handle)
}

fn s(v: &str) -> String {
    v.to_string()
}

#[test]
fn cli_confirm_target_and_bp_star_gates_never_connect() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, 4823);

    let cases: Vec<Vec<&str>> = vec![
        vec!["run"],
        vec!["run", "--target", "Demo"],
        vec!["run", "--target", "Demo", "--confirm", "stop"],
        vec!["run", "--target", "Demo", "--confirm", "yes"],
        vec![
            "bp",
            "clear",
            "*",
            "--target",
            "Demo",
            "--confirm",
            "bp-clear",
        ],
        vec![
            "bp",
            "set",
            "main;BK*",
            "--target",
            "Demo",
            "--confirm",
            "bp-set",
        ],
    ];
    for tail in cases {
        let out = cli(port, &tail);
        let v = single_json(&out, 2);
        assert_eq!(v["ok"], json!(false));
        assert_eq!(v["exit_code"], json!(2));
    }
    // enter 非本地端点也必须连接前拒绝（不调用工程检查/UV4）。
    let mut args = vec![
        "--host".to_string(),
        "192.0.2.123".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--json".to_string(),
        "enter".to_string(),
        "--project".to_string(),
        "D:\\fake-only.uvprojx".to_string(),
        "--target".to_string(),
        "Demo".to_string(),
        "--confirm".to_string(),
        "enter".to_string(),
    ];
    let out = Command::new(env!("CARGO_BIN_EXE_keildbg-rs"))
        .args(args.drain(..))
        .output()
        .unwrap();
    let v = single_json(&out, 2);
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["kind"], json!("enter_non_local"));

    thread::sleep(Duration::from_millis(100));
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("提前拒绝的命令意外建立了 TCP 连接"),
        Err(e) => panic!("accept error: {e}"),
    }
}

#[test]
fn cli_control_and_bp_match_loopback_end_to_end() {
    // run 一次，状态如实 running。
    let (p, h) = start_mini(MiniSim::new());
    let v = single_json(&cli(p, &["run", "--target", "Demo", "--confirm", "run"]), 0);
    assert_eq!(v["state"], json!("running"));
    let calls = h.join().unwrap();
    assert_eq!(calls.iter().filter(|(c, _)| *c == 0x2002).count(), 1);

    // 普通 reset 不发 run；reset --run 发一次。
    let (p, h) = start_mini(MiniSim::new());
    let vp = single_json(
        &cli(p, &["reset", "--target", "Demo", "--confirm", "reset"]),
        0,
    );
    assert_eq!(vp["run_sent"], json!(false));
    assert_eq!(
        h.join()
            .unwrap()
            .iter()
            .filter(|(c, _)| *c == 0x2002)
            .count(),
        0
    );
    let (p, h) = start_mini(MiniSim::new());
    let vr = single_json(
        &cli(
            p,
            &["reset", "--run", "--target", "Demo", "--confirm", "reset"],
        ),
        0,
    );
    assert_eq!(vr["run_sent"], json!(true));
    let calls = h.join().unwrap();
    assert_eq!(calls.iter().filter(|(c, _)| *c == 0x2005).count(), 1);
    assert_eq!(calls.iter().filter(|(c, _)| *c == 0x2002).count(), 1);

    // step 四模式之一走公共 CLI。
    let (p, h) = start_mini(MiniSim::new());
    let vs = single_json(
        &cli(
            p,
            &["step", "over", "--target", "Demo", "--confirm", "step"],
        ),
        0,
    );
    assert_eq!(vs["step_completed"], json!(true));
    assert!(h.join().unwrap().iter().any(|(c, _)| *c == 0x2006));

    // bp clear 只发 BL / BK 编号 / BL。
    let mut sim = MiniSim::new();
    sim.bps = vec![
        (3, 0x0800_1000, "main".into(), false),
        (11, 0x0800_2000, "main2".into(), false),
        (7, 0x2000_0000, "0x20000000".into(), true),
    ];
    let (p, h) = start_mini(sim);
    let vb = single_json(
        &cli(
            p,
            &[
                "bp",
                "clear",
                "3",
                "--target",
                "Demo",
                "--confirm",
                "bp-clear",
            ],
        ),
        0,
    );
    assert_eq!(vb["command"], json!("BK 3"));
    assert_eq!(vb["cleared_by"], json!("number"));
    let calls = h.join().unwrap();
    let exec: Vec<&str> = calls
        .iter()
        .filter(|(c, _)| *c == 0x2020)
        .map(|(_, t)| t.as_str())
        .collect();
    assert_eq!(exec, vec!["BL", "BK 3", "BL"]);

    // 观察点按地址入参也转成编号 BK 7。
    let mut sim2 = MiniSim::new();
    sim2.bps = vec![
        (3, 0x0800_1000, "main".into(), false),
        (7, 0x2000_0000, "0x20000000".into(), true),
    ];
    let (p2, h2) = start_mini(sim2);
    single_json(
        &cli(
            p2,
            &[
                "bp",
                "clear",
                "0x20000000",
                "--target",
                "Demo",
                "--confirm",
                "bp-clear",
            ],
        ),
        0,
    );
    let exec2: Vec<String> = h2
        .join()
        .unwrap()
        .into_iter()
        .filter(|(c, _)| *c == 0x2020)
        .map(|(_, t)| t)
        .collect();
    assert_eq!(exec2, vec!["BL", "BK 7", "BL"]);

    // BK 返回 status=0，但响应后收到 0x4000 空正文 status=13：CLI 必须失败、保留 status=0、只发一次 BK。
    let mut sim3 = MiniSim::new();
    sim3.bps = vec![(3, 0x0800_1000, "main".into(), false)];
    sim3.bk_async_fail_after = true;
    let (p3, h3) = start_mini(sim3);
    let e3 = single_json(
        &cli(
            p3,
            &[
                "bp",
                "clear",
                "3",
                "--target",
                "Demo",
                "--confirm",
                "bp-clear",
            ],
        ),
        1,
    );
    assert_eq!(e3["ok"], json!(false));
    assert_eq!(e3["kind"], json!("command_error"), "{e3}");
    assert_eq!(e3["status"], json!(0));
    assert_eq!(e3["sent"], json!(true));
    assert!(e3["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["code"] == json!(13)));
    let calls3 = h3.join().unwrap();
    assert_eq!(
        calls3.iter().filter(|(_, t)| t.starts_with("BK ")).count(),
        1
    );
}
