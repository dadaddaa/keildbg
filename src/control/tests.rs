use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn s(v: &str) -> String {
    v.to_string()
}

fn svec(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| s(x)).collect()
}

fn vset_u32(val: u32, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&5u32.to_le_bytes());
    out.extend_from_slice(&u64::from(val).to_le_bytes());
    out.extend_from_slice(&(name.len() as i32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

fn raw_state(dbg: bool, running: bool) -> (u32, Vec<u8>) {
    if !dbg {
        (6, Vec::new())
    } else if running {
        (0, vec![1])
    } else {
        (0, vec![0])
    }
}

#[derive(Clone)]
enum StatusEvent {
    State(bool, bool, Option<u32>),
    Raw(u32, Vec<u8>),
    Err(Value),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResetSimMode {
    Stop,
    StayRunning,
}

#[derive(Clone)]
struct SimBp {
    number: u64,
    kind: String,
    addr: u64,
    expr: String,
    enabled: bool,
}

impl SimBp {
    fn exec(number: u64, addr: u64, expr: &str) -> Self {
        Self {
            number,
            kind: s("exec"),
            addr,
            expr: s(expr),
            enabled: true,
        }
    }

    fn access(number: u64, addr: u64) -> Self {
        Self {
            number,
            kind: s("access"),
            addr,
            expr: format!("0x{addr:X}"),
            enabled: true,
        }
    }

    fn row(&self) -> String {
        let state = if self.enabled { "enabled" } else { "disabled" };
        if self.kind == "access" {
            format!(
                "{}: (A WR 0x{:08X} len=1) '{}', CNT=1, {}",
                self.number, self.addr, self.expr, state
            )
        } else {
            format!(
                "{}: (E 0x{:08X}) '{}', CNT=1, {}",
                self.number, self.addr, self.expr, state
            )
        }
    }
}

struct SimIo {
    now: u64,
    target_status: u32,
    target_body: Option<Vec<u8>>,
    target_name: String,
    debugging: bool,
    running: bool,
    pc: u32,
    bps: Vec<SimBp>,
    next_number: u64,
    status_queue: VecDeque<StatusEvent>,
    collect_queue: VecDeque<Result<Vec<String>, Value>>,
    auto_collect: VecDeque<Vec<String>>,
    enter_delay_polls: u32,
    enter_pending: Option<u32>,
    lose_after_status_polls: Option<u32>,
    lose_remaining: Option<u32>,
    auto_stop_after: Option<(u32, u32)>,
    stop_delay_polls: u32,
    switch_target_on_stop: bool,
    stop_pending: u32,
    reset_mode: ResetSimMode,
    step_sets_running: bool,
    step_pc_delta: u32,
    step_response_status: u32,
    run_response_status: u32,
    stop_response_status: u32,
    reset_response_status: u32,
    enter_response_status: u32,
    exit_response_status: u32,
    bl_status: u32,
    bs_status: u32,
    bk_status: u32,
    bs_window_errors: Vec<String>,
    bk_window_errors: Vec<String>,
    bs_no_add: bool,
    bk_remove_all_bug: bool,
    bs_payload: Vec<u8>,
    pc_unavailable: bool,
    pc_queue: VecDeque<u32>,
    run_ignores: bool,
    bl_only_echo: bool,
    fail_status_after_queries: Option<usize>,
    status_queries: usize,
    fail_active: Vec<(u32, bool, Value)>,
    requests: Vec<(bool, u32, Vec<u8>)>,
}

impl SimIo {
    fn new(debugging: bool, running: bool) -> Self {
        Self {
            now: 0,
            target_status: 0,
            target_body: None,
            target_name: s("Demo"),
            debugging,
            running,
            pc: 0x0800_1000,
            bps: Vec::new(),
            next_number: 1,
            status_queue: VecDeque::new(),
            collect_queue: VecDeque::new(),
            auto_collect: VecDeque::new(),
            enter_delay_polls: 0,
            enter_pending: None,
            lose_after_status_polls: None,
            lose_remaining: None,
            auto_stop_after: None,
            stop_delay_polls: 0,
            switch_target_on_stop: false,
            stop_pending: 0,
            reset_mode: ResetSimMode::Stop,
            step_sets_running: true,
            step_pc_delta: 2,
            step_response_status: 0,
            run_response_status: 0,
            stop_response_status: 0,
            reset_response_status: 0,
            enter_response_status: 0,
            exit_response_status: 0,
            bl_status: 0,
            bs_status: 0,
            bk_status: 0,
            bs_window_errors: Vec::new(),
            bk_window_errors: Vec::new(),
            bs_no_add: false,
            bk_remove_all_bug: false,
            bs_payload: Vec::new(),
            pc_unavailable: false,
            pc_queue: VecDeque::new(),
            run_ignores: false,
            bl_only_echo: false,
            fail_status_after_queries: None,
            status_queries: 0,
            fail_active: Vec::new(),
            requests: Vec::new(),
        }
    }

    fn count_cmd(&self, cmd: u32) -> usize {
        self.requests.iter().filter(|(_, c, _)| *c == cmd).count()
    }

    fn count_active(&self, cmd: u32) -> usize {
        self.requests
            .iter()
            .filter(|(active, c, _)| *active && *c == cmd)
            .count()
    }

    fn exec_texts(&self) -> Vec<String> {
        self.requests
            .iter()
            .filter(|(_, c, _)| *c == values::UV_DBG_EXEC_CMD)
            .map(|(_, _, d)| {
                let n = i32::from_le_bytes([d[32], d[33], d[34], d[35]]).max(1) as usize;
                String::from_utf8_lossy(&d[36..36 + n - 1]).into_owned()
            })
            .collect()
    }
    fn take_lines(&mut self) -> Vec<String> {
        self.auto_collect.drain(..).flatten().collect()
    }

    fn target_bytes(&self) -> Vec<u8> {
        self.target_body
            .clone()
            .unwrap_or_else(|| self.target_name.as_bytes().to_vec())
    }

    fn status_response(&mut self) -> Result<(u32, Vec<u8>), Value> {
        self.status_queries += 1;
        if self.fail_status_after_queries == Some(self.status_queries) {
            return Err(json!({
                "ok": false, "kind": "disconnected", "stage": "recv",
                "error": "injected status disconnect", "exit_code": 1, "sent": true
            }));
        }
        if let Some(ev) = self.status_queue.pop_front() {
            return match ev {
                StatusEvent::State(dbg, run, pc) => {
                    self.debugging = dbg;
                    self.running = run;
                    if let Some(p) = pc {
                        self.pc = p;
                    }
                    Ok(raw_state(dbg, run))
                }
                StatusEvent::Raw(st, body) => Ok((st, body)),
                StatusEvent::Err(e) => Err(e),
            };
        }

        if let Some(rem) = self.enter_pending {
            if rem <= 1 {
                self.enter_pending = None;
                self.debugging = true;
                self.running = false;
            } else {
                self.enter_pending = Some(rem - 1);
            }
        }
        if self.debugging {
            if let Some(rem) = self.lose_remaining {
                if rem <= 1 {
                    self.debugging = false;
                    self.running = false;
                    self.lose_remaining = None;
                } else {
                    self.lose_remaining = Some(rem - 1);
                }
            }
        }
        if self.stop_pending > 0 {
            let was = self.stop_pending;
            self.stop_pending -= 1;
            if was == 1 {
                self.running = false;
            }
        }
        if self.running {
            if let Some((rem, stop_pc)) = self.auto_stop_after {
                if rem == 0 {
                    self.running = false;
                    self.pc = stop_pc;
                    self.auto_stop_after = None;
                } else {
                    self.auto_stop_after = Some((rem - 1, stop_pc));
                }
            }
        }
        Ok(raw_state(self.debugging, self.running))
    }

    fn calc_response(&mut self, data: &[u8]) -> (u32, Vec<u8>) {
        if data.len() < 16 {
            return (13, Vec::new());
        }
        let n = i32::from_le_bytes([data[12], data[13], data[14], data[15]]).max(0) as usize;
        let expr = if data.len() >= 16 + n {
            String::from_utf8_lossy(&data[16..16 + n]).into_owned()
        } else {
            String::new()
        };
        if matches!(expr.as_str(), "__currentPC()" | "PC" | "R15") && !self.pc_unavailable {
            if let Some(p) = self.pc_queue.pop_front() {
                self.pc = p;
            }
            (0, vset_u32(self.pc, &expr))
        } else {
            (13, Vec::new())
        }
    }

    fn decode_exec_text(data: &[u8]) -> String {
        if data.len() != 292 {
            return String::from_utf8_lossy(data).into_owned();
        }
        let n = i32::from_le_bytes([data[32], data[33], data[34], data[35]]).max(1) as usize;
        String::from_utf8_lossy(&data[36..36 + n - 1]).into_owned()
    }

    fn dispatch(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        match cmd {
            UV_PRJ_GET_CUR_TARGET => Ok((self.target_status, self.target_bytes())),
            values::UV_DBG_STATUS => self.status_response(),
            values::UV_DBG_CALC_EXPRESSION => Ok(self.calc_response(data)),
            UV_DBG_ENTER => {
                if self.enter_response_status != 0 {
                    return Ok((self.enter_response_status, Vec::new()));
                }
                if self.enter_delay_polls > 0 {
                    self.debugging = false;
                    self.enter_pending = Some(self.enter_delay_polls);
                } else {
                    self.debugging = true;
                    self.running = false;
                }
                self.lose_remaining = self.lose_after_status_polls;
                Ok((0, Vec::new()))
            }
            // μVision 5.24 rejects exit while the target is running.
            UV_DBG_EXIT if self.running => Ok((11, Vec::new())),
            UV_DBG_EXIT => {
                if self.exit_response_status == 0 {
                    self.debugging = false;
                    self.running = false;
                }
                Ok((self.exit_response_status, Vec::new()))
            }
            UV_DBG_RUN => {
                if !self.run_ignores && matches!(self.run_response_status, 0 | 11) {
                    self.running = true;
                    self.stop_pending = 0;
                }
                Ok((self.run_response_status, Vec::new()))
            }
            UV_DBG_STOP => {
                if self.switch_target_on_stop {
                    self.target_name = s("OTHER");
                }
                self.auto_stop_after = None;
                if self.stop_response_status == 0 {
                    if self.stop_delay_polls == 0 {
                        self.running = false;
                    } else {
                        self.stop_pending = self.stop_delay_polls;
                    }
                }
                Ok((self.stop_response_status, Vec::new()))
            }
            UV_DBG_RESET => {
                if self.reset_response_status != 0 {
                    return Ok((self.reset_response_status, Vec::new()));
                }
                self.debugging = true;
                self.pc = 0x0800_0100;
                match self.reset_mode {
                    ResetSimMode::Stop => self.running = false,
                    ResetSimMode::StayRunning => self.running = true,
                }
                Ok((0, Vec::new()))
            }
            UV_DBG_STEP_HLL | UV_DBG_STEP_INTO | UV_DBG_STEP_INSTRUCTION | UV_DBG_STEP_OUT => {
                if matches!(self.step_response_status, 0 | 11 | 12) {
                    self.debugging = true;
                    let next_pc = self.pc.wrapping_add(self.step_pc_delta);
                    if self.step_sets_running {
                        self.running = true;
                        self.auto_stop_after = Some((1, next_pc));
                    } else {
                        self.running = false;
                        self.pc = next_pc;
                    }
                }
                Ok((self.step_response_status, Vec::new()))
            }
            values::UV_DBG_EXEC_CMD => {
                let text = Self::decode_exec_text(data);
                self.auto_collect.clear();
                if text == "BL" {
                    self.auto_collect.push_back(vec![s("BL")]);
                    if self.bl_only_echo {
                        // 仅回显，模拟无法确认空表的场景。
                    } else if self.bps.is_empty() {
                        self.auto_collect.push_back(vec![s("No breakpoints")]);
                    } else {
                        self.auto_collect
                            .push_back(self.bps.iter().map(SimBp::row).collect());
                    }
                    return Ok((self.bl_status, Vec::new()));
                }
                if let Some(expr) = text.strip_prefix("BS ") {
                    let mut batch = vec![text.clone()];
                    batch.extend(self.bs_window_errors.iter().cloned());
                    self.auto_collect.push_back(batch);
                    let fatal_window = self.bs_window_errors.iter().any(|line| {
                        session::find_cmd_error(line)
                            .map(|(c, _)| c != 145)
                            .unwrap_or(true)
                    });
                    if !self.bs_no_add && !fatal_window {
                        while self.bps.iter().any(|b| b.number == self.next_number) {
                            self.next_number += 1;
                        }
                        let addr = parse_hex_u32(expr)
                            .map(u64::from)
                            .unwrap_or(0x0800_2000 + self.next_number * 4);
                        self.bps.push(SimBp::exec(self.next_number, addr, expr));
                        self.next_number += 1;
                    }
                    return Ok((self.bs_status, self.bs_payload.clone()));
                }
                if let Some(arg) = text.strip_prefix("BK ") {
                    let mut batch = vec![text.clone()];
                    batch.extend(self.bk_window_errors.iter().cloned());
                    self.auto_collect.push_back(batch);
                    if self.bk_window_errors.is_empty() {
                        if self.bk_remove_all_bug {
                            self.bps.clear();
                        } else if let Ok(n) = arg.parse::<u64>() {
                            self.bps.retain(|b| b.number != n);
                        }
                    }
                    return Ok((self.bk_status, Vec::new()));
                }
                Ok((13, Vec::new()))
            }
            _ => Ok((28, Vec::new())),
        }
    }
}

impl Transport for SimIo {
    fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.requests.push((false, cmd, data.to_vec()));
        self.dispatch(cmd, data)
    }

    fn request_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.requests.push((true, cmd, data.to_vec()));
        if let Some(pos) = self.fail_active.iter().position(|(c, _, _)| *c == cmd) {
            let (_, apply, err) = self.fail_active.remove(pos);
            if apply {
                let _ = self.dispatch(cmd, data);
            }
            return Err(err);
        }
        self.dispatch(cmd, data)
    }

    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
        self.now = self.now.saturating_add(wait_ms);
        if let Some(item) = self.collect_queue.pop_front() {
            return item;
        }
        Ok(self.auto_collect.pop_front().unwrap_or_default())
    }

    fn now_ms(&self) -> u64 {
        self.now
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.now = self.now.saturating_add(ms);
    }
}

struct SharedSim(Rc<RefCell<SimIo>>);

impl Transport for SharedSim {
    fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.0.borrow_mut().request(cmd, data)
    }

    fn request_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.0.borrow_mut().request_active(cmd, data)
    }

    fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
        self.0.borrow_mut().collect(wait_ms)
    }

    fn now_ms(&self) -> u64 {
        self.0.borrow().now_ms()
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.0.borrow_mut().sleep_ms(ms);
    }
}

struct MockGate {
    calls: Vec<String>,
    projects: Vec<String>,
    targets: Vec<String>,
    allows: Vec<bool>,
    check_result: Result<Value, Value>,
    verify_result: Result<(), Value>,
}

impl Default for MockGate {
    fn default() -> Self {
        Self {
            calls: Vec::new(),
            projects: Vec::new(),
            targets: Vec::new(),
            allows: Vec::new(),
            check_result: Ok(json!({"ok": true, "static_risk_checked": true})),
            verify_result: Ok(()),
        }
    }
}

impl ProjectGate for MockGate {
    fn check_enter(
        &mut self,
        project: &str,
        target: &str,
        allow_download: bool,
    ) -> Result<Value, Value> {
        self.calls.push(s("check_enter"));
        self.projects.push(s(project));
        self.targets.push(s(target));
        self.allows.push(allow_download);
        self.check_result.clone()
    }

    fn verify_open(&mut self, project: &str, port: u16) -> Result<(), Value> {
        self.calls.push(format!("verify_open:{port}"));
        self.projects.push(s(project));
        self.verify_result.clone()
    }
}

fn args(v: &[&str]) -> Vec<String> {
    svec(v)
}

fn run_sim(
    sim: Rc<RefCell<SimIo>>,
    gate: &mut MockGate,
    host: &str,
    cmd: &str,
    argv: &[String],
) -> (Result<Value, Value>, usize) {
    run_sim_port(sim, gate, host, 45_678, cmd, argv)
}

fn run_sim_port(
    sim: Rc<RefCell<SimIo>>,
    gate: &mut MockGate,
    host: &str,
    port: u16,
    cmd: &str,
    argv: &[String],
) -> (Result<Value, Value>, usize) {
    let connects = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connects);
    let boxed_sim = sim;
    let res = execute_with(host, port, cmd, argv, gate, move |_, _| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(SharedSim(Rc::clone(&boxed_sim))) as Box<dyn Transport>)
    });
    (res, connects.load(Ordering::SeqCst))
}

fn assert_err_shape(e: &Value) {
    assert_eq!(e["ok"], json!(false), "{e}");
    assert!(e["kind"].is_string(), "{e}");
    assert!(e["stage"].is_string(), "{e}");
    assert!(
        e["error"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
        "{e}"
    );
    assert!(matches!(e["exit_code"].as_i64(), Some(1 | 2)), "{e}");
    assert!(
        e.get("sent").and_then(Value::as_bool).is_some(),
        "必须带 sent: {e}"
    );
}

fn target_args(extra: &[&str]) -> Vec<String> {
    let mut v = svec(extra);
    v.push(s("--target"));
    v.push(s("Demo"));
    v
}

// ---------------------------------------------------------------------------
// 参数、目标、enter 与状态机单元测试
// ---------------------------------------------------------------------------
#[test]
fn param_gates_reject_before_connect_or_project_gate() {
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("run", args(&[])),
        ("run", args(&["--target", ""])),
        ("run", args(&["--target", " Demo"])),
        ("run", args(&["--target", "Demo", "--target", "Demo"])),
        ("run", args(&["--target", "Demo", "--extra", "1"])),
        ("step", target_args(&["badmode"])),
        ("step", target_args(&["over", "--mode", "into"])),
        ("enter", args(&["--target", "Demo"])),
        ("enter", args(&["--project", "p.uvprojx"])),
        ("reset", target_args(&["--all"])),
        ("bp", target_args(&["list"])),
        ("bp", target_args(&["clear", "*"])),
        ("bp", target_args(&["set", "*"])),
        ("bp", target_args(&["set", "main BK *"])),
        ("bp", target_args(&["set", "main;BK*"])),
        ("bp", target_args(&["set", "foo'bar"])),
        ("bp", target_args(&["set", "0x123456789"])),
        ("bp", target_args(&["clear", "main:0"])),
        ("bp", target_args(&["set", "123"])),
        ("bp", args(&["set", "main"])),
    ];
    for (cmd, argv) in cases {
        let sim = Rc::new(RefCell::new(SimIo::new(true, false)));
        let mut gate = MockGate::default();
        let (res, connects) = run_sim(sim.clone(), &mut gate, "127.0.0.1", cmd, &argv);
        let e = res.expect_err("invalid params must be rejected");
        assert_err_shape(&e);
        assert_eq!(e["exit_code"], json!(2), "cmd={cmd} err={e}");
        assert_eq!(e["sent"], json!(false));
        assert_eq!(connects, 0, "参数拒绝不得连接");
        assert!(gate.calls.is_empty(), "参数拒绝不得调用工程检查");
        assert!(
            sim.borrow().requests.is_empty(),
            "参数拒绝不得有任何协议请求"
        );
    }
    for ok in [
        "main_loop",
        "_func1",
        "0x08000DB4",
        "0X08000db5",
        "main.c:77",
        "C:\\src\\main.c:77",
        "../Core/Src/a-b.c:12",
        "src\\中文.c:5",
    ] {
        assert!(validate_bp_expr(ok, true).is_ok(), "{ok} should pass");
    }
    assert!(validate_bp_expr("3", false).is_ok());
    assert!(validate_bp_expr("3", true).is_err());
    for bad in [
        "C:\\a:b.c:10",
        "a b.c:1",
        "a.c:0",
        "a.c",
        "*",
        "a&&b",
        "main()",
    ] {
        assert!(validate_bp_expr(bad, false).is_err(), "{bad} must fail");
    }
}
#[test]
fn target_strict_compare_length_header_and_gbk() {
    assert_eq!(decode_prj_target(b"Demo\0").unwrap(), "Demo");
    let mut framed = (4u32).to_le_bytes().to_vec();
    framed.extend_from_slice(b"Demo\0");
    assert_eq!(decode_prj_target(&framed).unwrap(), "Demo");
    let (gbk, _, _) = encoding_rs::GBK.encode("目标甲");
    assert_eq!(decode_prj_target(&gbk).unwrap(), "目标甲");
    let sim = Rc::new(RefCell::new(SimIo::new(true, false)));
    sim.borrow_mut().target_name = s("OtherTarget");
    let (res, _) = run_sim(
        sim.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "run",
        &target_args(&[]),
    );
    let e = res.unwrap_err();
    assert_eq!(e["kind"], json!("target_mismatch"));
    assert_eq!(e["current_target"], json!("OtherTarget"));
    assert_eq!(e["sent"], json!(false));
    assert_eq!(sim.borrow().count_active(UV_PRJ_GET_CUR_TARGET), 1);
    assert_eq!(sim.borrow().count_cmd(values::UV_DBG_STATUS), 0);
    assert_eq!(sim.borrow().count_active(UV_DBG_RUN), 0);
    let sim2 = Rc::new(RefCell::new(SimIo::new(true, false)));
    sim2.borrow_mut().target_name = s("can");
    let (res2, _) = run_sim(
        sim2,
        &mut MockGate::default(),
        "127.0.0.1",
        "run",
        &target_args(&[]),
    );
    assert_eq!(res2.unwrap_err()["kind"], json!("target_mismatch"));
    let sim3 = Rc::new(RefCell::new(SimIo::new(true, false)));
    sim3.borrow_mut().target_status = 2;
    let (res3, _) = run_sim(
        sim3,
        &mut MockGate::default(),
        "127.0.0.1",
        "run",
        &target_args(&[]),
    );
    let e3 = res3.unwrap_err();
    assert_eq!(e3["kind"], json!("uvsock_status"));
    assert_eq!(e3["status"], json!(2));
}
#[test]
fn enter_local_precheck_order_and_project_path_not_target() {
    let proj = s("D:\\中文 目录\\demo project.uvprojx");
    let argv = args(&[
        "--project",
        &proj,
        "--target",
        "Target A",
        "--allow-download",
    ]);
    let sim = Rc::new(RefCell::new(SimIo::new(false, false)));
    let mut gate = MockGate::default();
    let (res, connects) = run_sim(sim.clone(), &mut gate, "192.0.2.10", "enter", &argv);
    let e = res.unwrap_err();
    assert_eq!(e["kind"], json!("enter_non_local"));
    assert_eq!(e["exit_code"], json!(2));
    assert_eq!(connects, 0);
    assert!(gate.calls.is_empty());
    let mut gate2 = MockGate {
        check_result: Err(
            json!({"ok": false, "kind": "download_risk", "stage": "xml", "error": "可能自动下载", "exit_code": 2}),
        ),
        ..MockGate::default()
    };
    let (r2, c2) = run_sim(sim.clone(), &mut gate2, "127.0.0.1", "enter", &argv);
    let e2 = r2.unwrap_err();
    assert_eq!(e2["stage"], json!("check_enter"));
    assert_eq!(e2["exit_code"], json!(2));
    assert_eq!(e2["sent"], json!(false));
    assert_eq!(gate2.calls, vec!["check_enter"]);
    assert_eq!(c2, 0);
    let mut gate3 = MockGate {
        verify_result: Err(
            json!({"ok": false, "kind": "project_mismatch", "error": "UV4窗口工程不符", "exit_code": 1}),
        ),
        ..MockGate::default()
    };
    let (r3, c3) = run_sim_port(sim.clone(), &mut gate3, "127.0.0.1", 43_219, "enter", &argv);
    assert_eq!(r3.unwrap_err()["stage"], json!("verify_open"));
    assert_eq!(gate3.calls, vec!["check_enter", "verify_open:43219"]);
    assert_eq!(c3, 0);
    let sim4 = Rc::new(RefCell::new(SimIo::new(false, false)));
    sim4.borrow_mut().target_name = s("Target A");
    sim4.borrow_mut().enter_delay_polls = 2;
    let mut gate4 = MockGate::default();
    let (r4, c4) = run_sim_port(
        sim4.clone(),
        &mut gate4,
        "localhost",
        43_220,
        "enter",
        &argv,
    );
    let v = r4.expect("injected enter should succeed");
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["ready"], json!(true));
    assert_eq!(v["ready_stable"], json!("ok"));
    assert_eq!(v["sent"], json!(true));
    assert_eq!(v["project_check"]["static_risk_checked"], json!(true));
    assert_eq!(gate4.projects, vec![proj.clone(), proj.clone()]);
    assert_eq!(gate4.targets, vec!["Target A"]);
    assert_eq!(gate4.allows, vec![true]);
    assert_eq!(c4, 1);
    assert_eq!(sim4.borrow().count_active(UV_DBG_ENTER), 1);
    assert_eq!(sim4.borrow().count_cmd(UV_DBG_EXIT), 0);
    let sim5 = Rc::new(RefCell::new(SimIo::new(true, false)));
    sim5.borrow_mut().target_name = s("Target A");
    let (r5, _) = run_sim(
        sim5.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "enter",
        &argv,
    );
    assert_eq!(r5.unwrap_err()["kind"], json!("precondition"));
    assert_eq!(sim5.borrow().count_active(UV_DBG_ENTER), 0);
}
#[test]
fn enter_lost_timeout_and_disconnect_never_retry_or_exit() {
    let argv = args(&["--project", "D:\\x\\p.uvprojx", "--target", "Demo"]);
    let lost = Rc::new(RefCell::new(SimIo::new(false, false)));
    lost.borrow_mut().lose_after_status_polls = Some(2);
    let (res, _) = run_sim(
        lost.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "enter",
        &argv,
    );
    let e = res.unwrap_err();
    assert_eq!(e["kind"], json!("enter_lost"));
    assert_eq!(e["ready"], json!(false));
    assert_eq!(e["ready_stable"], json!("lost"));
    assert_eq!(e["sent"], json!(true));
    assert_eq!(e["status"], json!(6));
    assert_eq!(lost.borrow().count_active(UV_DBG_ENTER), 1);
    assert_eq!(lost.borrow().count_cmd(UV_DBG_EXIT), 0);
    let drop = Rc::new(RefCell::new(SimIo::new(false, false)));
    drop.borrow_mut().fail_status_after_queries = Some(2);
    let (rd, _) = run_sim(
        drop.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "enter",
        &argv,
    );
    let ed = rd.unwrap_err();
    assert_eq!(ed["kind"], json!("disconnected"));
    assert_eq!(ed["sent"], json!(true));
    assert_eq!(ed["outcome"], json!("unknown"));
    assert_eq!(ed["ready_stable"], json!("unknown"));
    assert_eq!(drop.borrow().count_active(UV_DBG_ENTER), 1);
    assert_eq!(drop.borrow().count_cmd(UV_DBG_EXIT), 0);
    let timeout = Rc::new(RefCell::new(SimIo::new(false, false)));
    timeout.borrow_mut().enter_delay_polls = 500;
    let (rt, _) = run_sim(
        timeout.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "enter",
        &argv,
    );
    let et = rt.unwrap_err();
    assert_eq!(et["kind"], json!("enter_timeout"));
    assert_eq!(et["last_state"], json!("idle"));
    assert_eq!(et["status"], json!(6));
    assert_eq!(timeout.borrow().count_active(UV_DBG_ENTER), 1);
}
#[test]
fn running_exit_stops_once_and_verifies_target_before_exit() {
    let mut io = SimIo::new(true, true);
    io.stop_delay_polls = 3;
    let v = execute_connected(&mut io, "Demo", &CommandSpec::Exit, None).unwrap();
    assert_eq!(v["state_before"], "running");
    assert_eq!(v["state_after"], "idle");
    assert_eq!(v["stop"]["halt_verified"], true);
    assert_eq!(v["exit_sent"], true);
    let actions: Vec<_> = io.requests.iter().filter(|r| r.0).map(|r| r.1).collect();
    assert_eq!(
        actions,
        [
            UV_PRJ_GET_CUR_TARGET,
            UV_DBG_STOP,
            UV_PRJ_GET_CUR_TARGET,
            UV_DBG_EXIT
        ]
    );
    let mut paused = SimIo::new(true, false);
    let v = execute_connected(&mut paused, "Demo", &CommandSpec::Exit, None).unwrap();
    assert_eq!(v["state_before"], "paused");
    assert_eq!(paused.count_cmd(UV_DBG_STOP), 0);
    assert_eq!(paused.count_cmd(UV_DBG_EXIT), 1);
}

#[test]
fn running_exit_aborts_if_stop_or_recheck_fails() {
    for kind in [
        "stop_timeout",
        "uvsock_status",
        "target_mismatch",
        "precondition",
    ] {
        let mut io = SimIo::new(true, true);
        match kind {
            "stop_timeout" => io.stop_delay_polls = 100_000,
            "uvsock_status" => io.stop_response_status = 5,
            "target_mismatch" => io.switch_target_on_stop = true,
            _ => {
                // First running, four paused samples, then a concurrent resume.
                for running in [true, false, false, false, false, true] {
                    io.status_queue
                        .push_back(StatusEvent::State(true, running, None));
                }
            }
        }
        let e = execute_connected(&mut io, "Demo", &CommandSpec::Exit, None).unwrap_err();
        assert_eq!(e["kind"], kind, "{e}");
        assert_eq!(e["stop_sent"], true);
        assert_eq!(e["exit_sent"], false);
        assert_eq!(e["sent"], true);
        assert_eq!(io.count_cmd(UV_DBG_STOP), 1);
        assert_eq!(io.count_cmd(UV_DBG_EXIT), 0);
        assert_eq!(io.count_cmd(UV_DBG_RUN), 0);
    }
}

#[test]
fn running_exit_never_retries_on_lost_response() {
    for cmd in [UV_DBG_STOP, UV_DBG_EXIT] {
        let mut io = SimIo::new(true, true);
        io.fail_active.push((
            cmd,
            true,
            json!({
                "kind":"timeout","stage":"recv","sent":true,"error":"lost response"
            }),
        ));
        let e = execute_connected(&mut io, "Demo", &CommandSpec::Exit, None).unwrap_err();
        assert_eq!(e["outcome"], "unknown");
        assert_eq!(e["stop_sent"], true);
        assert_eq!(e["exit_sent"], cmd == UV_DBG_EXIT);
        assert_eq!(io.count_cmd(UV_DBG_STOP), 1);
        assert_eq!(io.count_cmd(UV_DBG_EXIT), usize::from(cmd == UV_DBG_EXIT));
    }
}

#[test]
fn exit_run_stop_preconditions_single_send_and_timeouts() {
    let idle = Rc::new(RefCell::new(SimIo::new(false, false)));
    let (re, _) = run_sim(
        idle.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "exit",
        &target_args(&[]),
    );
    assert_eq!(re.unwrap_err()["kind"], json!("not_debugging"));
    assert_eq!(idle.borrow().count_active(UV_DBG_EXIT), 0);
    let ex = Rc::new(RefCell::new(SimIo::new(true, true)));
    let (rx, _) = run_sim(
        ex.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "exit",
        &target_args(&[]),
    );
    assert_eq!(rx.unwrap()["state"], json!("idle"));
    assert_eq!(ex.borrow().count_active(UV_DBG_EXIT), 1);
    let ext = Rc::new(RefCell::new(SimIo::new(true, false)));
    for _ in 0..120 {
        ext.borrow_mut()
            .status_queue
            .push_back(StatusEvent::State(true, false, None));
    }
    let (rt, _) = run_sim(
        ext.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "exit",
        &target_args(&[]),
    );
    let et = rt.unwrap_err();
    assert_eq!(et["kind"], json!("exit_timeout"));
    assert_eq!(et["last_state"], json!("paused"));
    assert_eq!(et["sent"], json!(true));
    assert_eq!(ext.borrow().count_active(UV_DBG_EXIT), 1);
    let run_idle = Rc::new(RefCell::new(SimIo::new(false, false)));
    assert_eq!(
        run_sim(
            run_idle,
            &mut MockGate::default(),
            "127.0.0.1",
            "run",
            &target_args(&[])
        )
        .0
        .unwrap_err()["kind"],
        json!("not_debugging")
    );
    let run_already = Rc::new(RefCell::new(SimIo::new(true, true)));
    assert_eq!(
        run_sim(
            run_already.clone(),
            &mut MockGate::default(),
            "127.0.0.1",
            "run",
            &target_args(&[])
        )
        .0
        .unwrap_err()["sent"],
        json!(false)
    );
    assert_eq!(run_already.borrow().count_active(UV_DBG_RUN), 0);
    let run_ok = Rc::new(RefCell::new(SimIo::new(true, false)));
    assert_eq!(
        run_sim(
            run_ok.clone(),
            &mut MockGate::default(),
            "127.0.0.1",
            "run",
            &target_args(&[])
        )
        .0
        .unwrap()["state"],
        json!("running")
    );
    assert_eq!(run_ok.borrow().count_active(UV_DBG_RUN), 1);
    let run_rej = Rc::new(RefCell::new(SimIo::new(true, false)));
    run_rej.borrow_mut().run_response_status = 13;
    let er = run_sim(
        run_rej.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "run",
        &target_args(&[]),
    )
    .0
    .unwrap_err();
    assert_eq!(er["status"], json!(13));
    assert_eq!(er["sent"], json!(true));
    assert_eq!(er["outcome"], json!("failed"));
    assert_eq!(run_rej.borrow().count_active(UV_DBG_RUN), 1);
    let run_ignore = Rc::new(RefCell::new(SimIo::new(true, false)));
    run_ignore.borrow_mut().run_ignores = true;
    let ei = run_sim(
        run_ignore.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "run",
        &target_args(&[]),
    )
    .0
    .unwrap_err();
    assert_eq!(ei["kind"], json!("run_timeout"));
    assert_eq!(ei["last_state"], json!("paused"));
    assert_eq!(ei["command_status"], json!(0));
    assert_eq!(run_ignore.borrow().count_active(UV_DBG_RUN), 1);
    let run_bp = Rc::new(RefCell::new(SimIo::new(true, false)));
    run_bp.borrow_mut().auto_stop_after = Some((0, 0x0800_7788));
    let vb = run_sim(
        run_bp.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "run",
        &target_args(&[]),
    )
    .0
    .unwrap();
    assert_eq!(vb["state"], json!("paused"));
    assert_eq!(vb["pc"], json!(0x0800_7788u32));
    assert_eq!(vb["stop_observed"], json!(true));
    assert_eq!(run_bp.borrow().count_active(UV_DBG_RUN), 1);
    let st_delay = Rc::new(RefCell::new(SimIo::new(true, true)));
    st_delay.borrow_mut().stop_delay_polls = 4;
    let vs = run_sim(
        st_delay.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "stop",
        &target_args(&[]),
    )
    .0
    .unwrap();
    assert_eq!(vs["stopped"], json!(true));
    assert_eq!(vs["state"], json!("paused"));
    assert_eq!(st_delay.borrow().count_active(UV_DBG_STOP), 1);
    let st_already = Rc::new(RefCell::new(SimIo::new(true, false)));
    let va = run_sim(
        st_already.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "stop",
        &target_args(&[]),
    )
    .0
    .unwrap();
    assert_eq!(va["already_stopped"], json!(true));
    assert_eq!(va["sent"], json!(false));
    assert_eq!(st_already.borrow().count_active(UV_DBG_STOP), 0);
    let st_ign = Rc::new(RefCell::new(SimIo::new(true, true)));
    st_ign.borrow_mut().stop_delay_polls = 100_000;
    let es = run_sim(
        st_ign.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "stop",
        &target_args(&[]),
    )
    .0
    .unwrap_err();
    assert_eq!(es["kind"], json!("stop_timeout"));
    assert_eq!(es["stopped"], json!(false));
    assert_eq!(es["sent"], json!(true));
    assert_eq!(es["last_state"], json!("running"));
    assert_eq!(st_ign.borrow().count_active(UV_DBG_STOP), 1);
}
// ---------------------------------------------------------------------------
// reset / reset --run 与 step 单元测试
// ---------------------------------------------------------------------------
#[test]
fn reset_plain_and_run_state_and_partial_failures() {
    let plain = Rc::new(RefCell::new(SimIo::new(true, false)));
    let vp = run_sim(
        plain.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&[]),
    )
    .0
    .unwrap();
    assert_eq!(vp["ok"], json!(true));
    assert_eq!(vp["run_sent"], json!(false));
    assert_eq!(vp["state_after_reset"], json!("paused"));
    assert_eq!(plain.borrow().count_active(UV_DBG_RESET), 1);
    assert_eq!(plain.borrow().count_cmd(UV_DBG_RUN), 0);
    let run_rej = Rc::new(RefCell::new(SimIo::new(true, true)));
    run_rej.borrow_mut().reset_response_status = 11;
    let er = run_sim(
        run_rej.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&[]),
    )
    .0
    .unwrap_err();
    assert_eq!(er["status"], json!(11));
    assert_eq!(er["sent"], json!(true));
    assert_eq!(er["reset_ok"], json!(false));
    assert_eq!(er["run_sent"], json!(false));
    assert_eq!(run_rej.borrow().count_active(UV_DBG_RESET), 1);
    assert_eq!(run_rej.borrow().count_cmd(UV_DBG_RUN), 0);
    let rr = Rc::new(RefCell::new(SimIo::new(true, false)));
    let vr = run_sim(
        rr.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap();
    assert_eq!(vr["ok"], json!(true));
    assert_eq!(vr["reset_ok"], json!(true));
    assert_eq!(vr["run_ok"], json!(true));
    assert_eq!(vr["run_sent"], json!(true));
    assert_eq!(vr["state"], json!("running"));
    assert_eq!(rr.borrow().count_active(UV_DBG_RESET), 1);
    assert_eq!(rr.borrow().count_active(UV_DBG_RUN), 1);
    let auto = Rc::new(RefCell::new(SimIo::new(true, false)));
    auto.borrow_mut().reset_mode = ResetSimMode::StayRunning;
    let va = run_sim(
        auto.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap();
    assert_eq!(va["state"], json!("running"));
    assert_eq!(va["already_running"], json!(true));
    assert_eq!(va["run_sent"], json!(false));
    assert_eq!(auto.borrow().count_active(UV_DBG_RESET), 1);
    assert_eq!(auto.borrow().count_cmd(UV_DBG_RUN), 0);
    let rf = Rc::new(RefCell::new(SimIo::new(true, false)));
    rf.borrow_mut().reset_response_status = 5;
    let erf = run_sim(
        rf.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap_err();
    assert_eq!(erf["status"], json!(5));
    assert_eq!(erf["reset_ok"], json!(false));
    assert_eq!(erf["run_sent"], json!(false));
    assert_eq!(rf.borrow().count_cmd(UV_DBG_RUN), 0);
    let run_fail = Rc::new(RefCell::new(SimIo::new(true, false)));
    run_fail.borrow_mut().run_response_status = 1;
    let ev = run_sim(
        run_fail.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap_err();
    assert_eq!(ev["status"], json!(1), "原始失败 run 的 r_status 必须保留");
    assert_eq!(ev["reset_status"], json!(0));
    assert_eq!(ev["reset_ok"], json!(true));
    assert_eq!(ev["run_ok"], json!(false));
    assert_eq!(ev["run_sent"], json!(true));
    assert_eq!(ev["reset"]["status"], json!(0));
    assert_eq!(ev["run"]["status"], json!(1));
    assert_eq!(run_fail.borrow().count_active(UV_DBG_RESET), 1);
    assert_eq!(run_fail.borrow().count_active(UV_DBG_RUN), 1);
    let run_to = Rc::new(RefCell::new(SimIo::new(true, false)));
    run_to.borrow_mut().fail_active.push((
        UV_DBG_RUN,
        true,
        json!({"ok": false, "kind": "timeout", "stage": "recv", "error": "run response timeout", "exit_code": 1, "sent": true}),
    ));
    let et = run_sim(
        run_to.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap_err();
    assert_eq!(et["kind"], json!("timeout"));
    assert_eq!(et["sent"], json!(true));
    assert_eq!(et["reset_ok"], json!(true));
    assert_eq!(et["run_sent"], json!(true));
    assert_eq!(et["run_ok"], json!(false));
    assert_eq!(run_to.borrow().count_active(UV_DBG_RUN), 1);
}
#[test]
fn reset_run_never_resends_after_running_seen_in_50ms_or_confirm() {
    // 场景1：复位后第一次 status 是 running，50ms 后第二次已是 paused（立即命中断点）。
    let sim1 = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut s = sim1.borrow_mut();
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_1000)));
        s.status_queue
            .push_back(StatusEvent::State(true, true, Some(0x0800_2000)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_3456)));
    }
    let v1 = run_sim(
        sim1.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap();
    assert_eq!(v1["ok"], json!(true), "{v1}");
    assert_eq!(v1["state"], json!("paused"));
    assert_eq!(v1["pc"], json!(0x0800_3456u32));
    assert_eq!(v1["halt_verified"], json!(true));
    assert_eq!(v1["run_sent"], json!(false));
    assert_eq!(v1["saw_running_after_reset"], json!(true));
    assert_eq!(sim1.borrow().count_active(UV_DBG_RESET), 1);
    assert_eq!(
        sim1.borrow().count_active(UV_DBG_RUN),
        0,
        "已观察到复位后运行，不得补发 run"
    );
    // 场景2：running 只在 confirm_halted 内部确认过程中被观察到（halt.saw_running=true）。
    let sim2 = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut s = sim2.borrow_mut();
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_1000)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_0100)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_0100)));
        s.status_queue
            .push_back(StatusEvent::State(true, true, Some(0x0800_2200)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_6789)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_6789)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_6789)));
        s.status_queue
            .push_back(StatusEvent::State(true, false, Some(0x0800_6789)));
    }
    let v2 = run_sim(
        sim2.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "reset",
        &target_args(&["--run"]),
    )
    .0
    .unwrap();
    assert_eq!(v2["ok"], json!(true), "{v2}");
    assert_eq!(v2["state"], json!("paused"));
    assert_eq!(v2["pc"], json!(0x0800_6789u32));
    assert_eq!(v2["run_sent"], json!(false));
    assert_eq!(v2["saw_running_after_reset"], json!(true));
    assert_eq!(
        sim2.borrow().count_active(UV_DBG_RUN),
        0,
        "confirm_halted 内看到 running 也禁止补发 run"
    );
}
#[test]
fn step_four_modes_and_strict_completion_evidence() {
    for (label, wire_cmd, delta) in [
        ("into", UV_DBG_STEP_INTO, 2u32),
        ("over", UV_DBG_STEP_HLL, 4u32),
        ("out", UV_DBG_STEP_OUT, 0u32),
        ("instruction", UV_DBG_STEP_INSTRUCTION, 2u32),
    ] {
        let sim = Rc::new(RefCell::new(SimIo::new(true, false)));
        sim.borrow_mut().step_pc_delta = delta;
        if label == "over" {
            sim.borrow_mut().step_response_status = 12;
        }
        let v = run_sim(
            sim.clone(),
            &mut MockGate::default(),
            "127.0.0.1",
            "step",
            &target_args(&[label]),
        )
        .0
        .unwrap();
        assert_eq!(v["ok"], json!(true), "{label}: {v}");
        assert_eq!(v["mode"], json!(label));
        assert_eq!(v["step_completed"], json!(true));
        assert_eq!(v["state"], json!("paused"));
        assert_eq!(v["evidence"], json!("observed_running_then_halted"));
        assert_eq!(sim.borrow().count_active(wire_cmd), 1);
        assert_eq!(sim.borrow().count_active(UV_DBG_STOP), 0);
        if label == "over" {
            assert_eq!(v["status"], json!(12), "原始 step status=12 保留");
        }
    }
    // 验收硬要求：起始已 paused、step 返回 status=12、未见 running 且 PC 未变，不得报完成。
    let s12 = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = s12.borrow_mut();
        m.step_sets_running = false;
        m.step_pc_delta = 0;
        m.step_response_status = 12;
    }
    let e12 = run_sim(
        s12.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "step",
        &target_args(&["over"]),
    )
    .0
    .unwrap_err();
    assert_eq!(e12["kind"], json!("step_timeout"));
    assert_eq!(e12["step_completed"], json!(false));
    assert_eq!(e12["sent"], json!(true));
    assert_eq!(e12["command_status"], json!(12));
    assert_eq!(
        e12["pc"],
        json!(0x0800_1000u32),
        "如实报告当前已核实的停点PC"
    );
    assert_eq!(e12["pc_changed"], json!(false));
    assert_eq!(
        s12.borrow().count_active(UV_DBG_STEP_HLL),
        1,
        "禁止重发 step"
    );
    // PC 不可得且无 running 证据：同样未确认，PC 不造假。
    let sun = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = sun.borrow_mut();
        m.pc_unavailable = true;
        m.step_sets_running = false;
        m.step_response_status = 12;
    }
    let eun = run_sim(
        sun.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "step",
        &target_args(&["instruction"]),
    )
    .0
    .unwrap_err();
    assert_eq!(eun["step_completed"], json!(false));
    assert_eq!(eun["pc"], Value::Null);
    assert_eq!(eun["sent"], json!(true));
    assert_eq!(sun.borrow().count_active(UV_DBG_STEP_INSTRUCTION), 1);
    // 未见 running 但稳定暂停后 PC 已变化：算完成证据。
    let spc = Rc::new(RefCell::new(SimIo::new(true, false)));
    spc.borrow_mut().step_sets_running = false;
    spc.borrow_mut().step_pc_delta = 4;
    let vpc = run_sim(
        spc.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "step",
        &target_args(&["into"]),
    )
    .0
    .unwrap();
    assert_eq!(vpc["step_completed"], json!(true));
    assert_eq!(vpc["evidence"], json!("pc_changed_after_step"));
    assert_eq!(vpc["pc_changed"], json!(true));
    assert_eq!(vpc["saw_running"], json!(false));
    // step 发出后断线：未知、不重发、不退出调试。
    let sdrop = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = sdrop.borrow_mut();
        m.fail_status_after_queries = Some(2); // #1 前置暂停，#2 step 后状态查询断线
    }
    let ed = run_sim(
        sdrop.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "step",
        &target_args(&["out"]),
    )
    .0
    .unwrap_err();
    assert_eq!(ed["kind"], json!("disconnected"));
    assert_eq!(ed["sent"], json!(true));
    assert_eq!(ed["step_completed"], json!(false));
    assert_eq!(sdrop.borrow().count_active(UV_DBG_STEP_OUT), 1);
    assert_eq!(sdrop.borrow().count_cmd(UV_DBG_EXIT), 0);
}
// ---------------------------------------------------------------------------
// BP 单元测试
// ---------------------------------------------------------------------------
#[test]
fn bp_set_duplicate_preserve_window_errors_and_status_22() {
    let base = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = base.borrow_mut();
        m.bps = vec![
            SimBp::exec(3, 0x0800_0DB4, "main"),
            SimBp::access(7, 0x2000_0000),
        ];
        m.next_number = 10;
    }
    // 新断点设置成功，原断点保留，BL/BS 各一次。
    let v = run_sim(
        base.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "new_fn"]),
    )
    .0
    .unwrap();
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["created"], json!(true));
    assert_eq!(v["bp_number"], json!(10));
    assert_eq!(v["count"], json!(3));
    assert_eq!(base.borrow().exec_texts(), vec!["BL", "BS new_fn", "BL"]);
    assert_eq!(
        base.borrow().count_active(values::UV_DBG_EXEC_CMD),
        1,
        "仅 BS 走活动写路径，BL 走只读路径"
    );
    // 同名已存在（含 disabled 状态）不重复 BS。
    let dup = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = dup.borrow_mut();
        let mut b = SimBp::exec(4, 0x0800_0DB4, "main");
        b.enabled = false;
        m.bps = vec![b];
    }
    let vd = run_sim(
        dup.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "main"]),
    )
    .0
    .unwrap();
    assert_eq!(vd["already_exists"], json!(true));
    assert_eq!(vd["created"], json!(false));
    assert_eq!(vd["enabled"], json!(false));
    assert_eq!(vd["sent"], json!(false));
    assert_eq!(dup.borrow().exec_texts(), vec!["BL"]);
    // 多个同名已有断点 -> 拒绝歧义，不 BS。
    let amb = Rc::new(RefCell::new(SimIo::new(true, false)));
    amb.borrow_mut().bps = vec![
        SimBp::exec(1, 0x0800_1000, "dup"),
        SimBp::exec(2, 0x0800_2000, "dup"),
    ];
    let ea = run_sim(
        amb.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "dup"]),
    )
    .0
    .unwrap_err();
    assert_eq!(ea["kind"], json!("bp_ambiguous"));
    assert_eq!(ea["sent"], json!(false));
    assert_eq!(amb.borrow().exec_texts(), vec!["BL"]);
    // BS status=22 BP_CREATED 且真实建行 -> 成功并保留 status=22。
    let s22 = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = s22.borrow_mut();
        m.bs_status = 22;
        m.bs_payload = vec![1, 0, 0, 0, 0xB4, 0x0D, 0, 8, 0xFF, 0xFE]; // 二进制响应不能当乱码文本
    }
    let v22 = run_sim(
        s22.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "0x08000DB4"]),
    )
    .0
    .unwrap();
    assert_eq!(v22["ok"], json!(true));
    assert_eq!(v22["status"], json!(22));
    assert_eq!(v22["created"], json!(true));
    // status=0 但命令窗口 error 57 -> 失败，不重发 BS。
    let sw = Rc::new(RefCell::new(SimIo::new(true, false)));
    sw.borrow_mut().bs_window_errors = vec![s("*** error 57: illegal address (0x08000DB5)")];
    let ew = run_sim(
        sw.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "0x08000DB5"]),
    )
    .0
    .unwrap_err();
    assert_err_shape(&ew);
    assert_eq!(ew["kind"], json!("command_error"));
    assert_eq!(ew["status"], json!(0), "保留 UVSOCK 原始 status=0");
    assert_eq!(ew["command_status"], json!(0));
    assert_eq!(ew["errors"][0]["code"], json!(57));
    assert_eq!(ew["sent"], json!(true));
    assert_eq!(sw.borrow().exec_texts(), vec!["BL", "BS 0x08000DB5"]);
    // 并发 error 145：BL 确认已存在后返回 already_exists，sent 如实为 true，不重发。
    let s145 = Rc::new(RefCell::new(SimIo::new(true, false)));
    s145.borrow_mut().bs_window_errors =
        vec![s("*** error 145: Redefinition: item already exists")];
    let v145 = run_sim(
        s145.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "race_fn"]),
    )
    .0
    .unwrap();
    assert_eq!(v145["already_exists"], json!(true));
    assert_eq!(v145["sent"], json!(true));
    assert_eq!(s145.borrow().exec_texts(), vec!["BL", "BS race_fn", "BL"]);
    // BS 回成功但表里没新增 -> 回查失败。
    let sno = Rc::new(RefCell::new(SimIo::new(true, false)));
    sno.borrow_mut().bs_no_add = true;
    let eno = run_sim(
        sno.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["set", "ghost"]),
    )
    .0
    .unwrap_err();
    assert_eq!(eno["kind"], json!("bp_verify"));
    assert_eq!(eno["sent"], json!(true));
    assert_eq!(sno.borrow().exec_texts(), vec!["BL", "BS ghost", "BL"]);
}
#[test]
fn bp_clear_exact_number_only_and_protect_others() {
    let sim = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = sim.borrow_mut();
        m.bps = vec![
            SimBp::exec(3, 0x0800_1000, "main"),
            SimBp::exec(33, 0x0800_2000, "main_extra"),
            SimBp::access(7, 0x2000_0000),
        ];
    }
    let v = run_sim(
        sim.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "3"]),
    )
    .0
    .unwrap();
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["command"], json!("BK 3"));
    assert_eq!(v["bp_number"], json!(3));
    assert_eq!(v["cleared_by"], json!("number"));
    assert_eq!(v["removed"], json!(1));
    assert_eq!(v["count"], json!(2));
    assert_eq!(sim.borrow().exec_texts(), vec!["BL", "BK 3", "BL"]);
    assert_eq!(sim.borrow().bps.len(), 2);
    assert!(sim.borrow().bps.iter().any(|b| b.number == 33));
    // 数据观察点按地址入参也解析成精确编号 BK 7，绝不发 BK 0x20000000。
    let w = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = w.borrow_mut();
        m.bps = vec![
            SimBp::exec(3, 0x0800_1000, "main"),
            SimBp::access(7, 0x2000_0000),
        ];
    }
    let vw = run_sim(
        w.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "0x20000000"]),
    )
    .0
    .unwrap();
    assert_eq!(vw["command"], json!("BK 7"));
    assert_eq!(vw["bp_number"], json!(7));
    assert_eq!(w.borrow().exec_texts(), vec!["BL", "BK 7", "BL"]);
    // 不做子串匹配：clear main 不应误中 main_loop。
    let sub = Rc::new(RefCell::new(SimIo::new(true, false)));
    sub.borrow_mut().bps = vec![SimBp::exec(5, 0x0800_1000, "main_loop")];
    let es = run_sim(
        sub.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "main"]),
    )
    .0
    .unwrap_err();
    assert_eq!(es["kind"], json!("bp_not_found"));
    assert_eq!(es["sent"], json!(false));
    assert_eq!(sub.borrow().exec_texts(), vec!["BL"]);
    // 同名多个 -> 拒绝，请用编号。
    let amb = Rc::new(RefCell::new(SimIo::new(true, false)));
    amb.borrow_mut().bps = vec![
        SimBp::exec(1, 0x0800_1000, "same"),
        SimBp::exec(2, 0x0800_2000, "same"),
    ];
    let ea = run_sim(
        amb.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "same"]),
    )
    .0
    .unwrap_err();
    assert_eq!(ea["kind"], json!("bp_ambiguous"));
    assert_eq!(ea["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(amb.borrow().exec_texts(), vec!["BL"]);
    // 不存在的编号 99 -> 不发送 BK。
    let nf = Rc::new(RefCell::new(SimIo::new(true, false)));
    nf.borrow_mut().bps = vec![SimBp::exec(1, 0x0800_1000, "main")];
    let enf = run_sim(
        nf.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "99"]),
    )
    .0
    .unwrap_err();
    assert_eq!(enf["kind"], json!("bp_not_found"));
    assert_eq!(enf["sent"], json!(false));
    assert_eq!(nf.borrow().exec_texts(), vec!["BL"]);
}
#[test]
fn bp_clear_window_error_and_buggy_remove_all_and_bl_fail_closed() {
    let w72 = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = w72.borrow_mut();
        m.bps = vec![
            SimBp::exec(3, 0x0800_1000, "main"),
            SimBp::exec(4, 0x0800_2000, "other"),
        ];
        m.bk_window_errors = vec![s("*** error 72: invalid item number")];
    }
    let e72 = run_sim(
        w72.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "3"]),
    )
    .0
    .unwrap_err();
    assert_eq!(e72["kind"], json!("command_error"));
    assert_eq!(e72["status"], json!(0));
    assert_eq!(e72["errors"][0]["code"], json!(72));
    assert_eq!(e72["sent"], json!(true));
    assert_eq!(w72.borrow().exec_texts(), vec!["BL", "BK 3"]);
    // 模拟错误全清：后 BL 明确无断点，回查发现其他断点丢失，报 bp_verify，绝不重发或假成功。
    let bug = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = bug.borrow_mut();
        m.bps = vec![
            SimBp::exec(3, 0x0800_1000, "main"),
            SimBp::exec(4, 0x0800_2000, "other"),
        ];
        m.bk_remove_all_bug = true;
    }
    let eb = run_sim(
        bug.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "3"]),
    )
    .0
    .unwrap_err();
    assert_eq!(eb["kind"], json!("bp_verify"));
    assert_eq!(eb["others_preserved"], json!(false));
    assert_eq!(eb["sent"], json!(true));
    assert_eq!(bug.borrow().exec_texts(), vec!["BL", "BK 3", "BL"]);
    // BK status=23 BP_DELETED -> 成功且保留原始 status。
    let s23 = Rc::new(RefCell::new(SimIo::new(true, false)));
    {
        let mut m = s23.borrow_mut();
        m.bps = vec![SimBp::exec(3, 0x0800_1000, "main")];
        m.bk_status = 23;
    }
    let v23 = run_sim(
        s23,
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "3"]),
    )
    .0
    .unwrap();
    assert_eq!(v23["status"], json!(23));
    // BL 只有回显不能当空表去 BS/BK。
    let echo = Rc::new(RefCell::new(SimIo::new(true, false)));
    echo.borrow_mut().bl_only_echo = true;
    let ee = run_sim(
        echo.clone(),
        &mut MockGate::default(),
        "127.0.0.1",
        "bp",
        &target_args(&["clear", "3"]),
    )
    .0
    .unwrap_err();
    assert_eq!(ee["kind"], json!("bp_list_timeout"));
    assert_eq!(ee["sent"], json!(false));
    assert_eq!(echo.borrow().exec_texts(), vec!["BL"]);
}
// ---------------------------------------------------------------------------
// 真实随机回环 TCP mock <-> SimIo 桥接，测试真实 Wire 帧与异步帧
// ---------------------------------------------------------------------------
fn frame_header(total: usize, ecmd: u32, buflen: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&ecmd.to_le_bytes());
    out.extend_from_slice(&(buflen as u32).to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0f64.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(out.len(), 32);
    out
}
fn resp_frame(cmd: u32, status: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = frame_header(40 + payload.len(), 0x3000, payload.len());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(payload);
    out
}
fn out5020(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&((b.len() + 1) as i32).to_le_bytes());
    body.extend_from_slice(b);
    body.push(0);
    let mut out = frame_header(32 + body.len(), 0x5020, body.len());
    out.extend_from_slice(&body);
    out
}
fn async4000(origin: u32, status: u32, text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&origin.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(text.as_bytes());
    let mut out = frame_header(32 + body.len(), 0x4000, body.len());
    out.extend_from_slice(&body);
    out
}
fn read_tcp_frame(s: &mut TcpStream) -> Option<(u32, Vec<u8>)> {
    let mut h = [0u8; 32];
    s.read_exact(&mut h).ok()?;
    let total = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
    if !(32..=65_536).contains(&total) {
        return None;
    }
    let mut d = vec![0u8; total - 32];
    s.read_exact(&mut d).ok()?;
    Some((u32::from_le_bytes([h[4], h[5], h[6], h[7]]), d))
}
struct FramePlan {
    cmd: u32,
    exec_prefix: Option<String>,
    after: bool,
    frame: Vec<u8>,
}
fn start_tcp_sim(sim: SimIo, mut plans: Vec<FramePlan>) -> (u16, std::thread::JoinHandle<SimIo>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind random loopback port");
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, 4823, "测试严禁使用真实 4823 端口");
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept loopback client");
        let _ = sock.set_nodelay(true);
        let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
        let mut sim = sim;
        while let Some((cmd, data)) = read_tcp_frame(&mut sock) {
            let exec_text = if cmd == values::UV_DBG_EXEC_CMD {
                SimIo::decode_exec_text(&data)
            } else {
                String::new()
            };
            let reply = sim.request_active(cmd, &data);
            let lines = sim.take_lines();
            let Ok((status, body)) = reply else {
                let _ = sock.shutdown(Shutdown::Both);
                break;
            };
            let mut before = Vec::new();
            let mut after = Vec::new();
            let mut remaining = Vec::new();
            for FramePlan {
                cmd: pc,
                exec_prefix,
                after: is_after,
                frame,
            } in plans.drain(..)
            {
                let matched = pc == cmd
                    && exec_prefix
                        .as_ref()
                        .map(|pfx| exec_text.starts_with(pfx))
                        .unwrap_or(true);
                if matched {
                    if is_after {
                        after.push(frame);
                    } else {
                        before.push(frame);
                    }
                } else {
                    remaining.push(FramePlan {
                        cmd: pc,
                        exec_prefix,
                        after: is_after,
                        frame,
                    });
                }
            }
            plans = remaining;
            let mut burst = Vec::new();
            for f in before {
                burst.extend_from_slice(&f);
            }
            for line in lines {
                if !line.trim().is_empty() {
                    burst.extend_from_slice(&out5020(&line));
                }
            }
            burst.extend_from_slice(&resp_frame(cmd, status, &body));
            for f in after {
                burst.extend_from_slice(&f);
            }
            if sock.write_all(&burst).is_err() {
                break;
            }
        }
        let _ = sock.shutdown(Shutdown::Both);
        sim
    });
    (port, handle)
}
#[test]
fn status_event_err_and_status_decode_variants() {
    let mut sim = SimIo::new(true, false);
    sim.status_queue.push_back(StatusEvent::Raw(12, Vec::new()));
    assert_eq!(query_obs(&mut sim, "t").unwrap().state, "paused");
    sim.status_queue.push_back(StatusEvent::Raw(11, Vec::new()));
    assert_eq!(query_obs(&mut sim, "t").unwrap().state, "running");
    sim.status_queue.push_back(StatusEvent::Raw(1, Vec::new()));
    assert_eq!(query_obs(&mut sim, "t").unwrap_err()["status"], json!(1));
    sim.status_queue.push_back(StatusEvent::Raw(0, Vec::new()));
    assert!(query_obs(&mut sim, "t").is_err());
    sim.status_queue.push_back(StatusEvent::Raw(0, vec![2]));
    assert!(query_obs(&mut sim, "t").is_err());
    sim.status_queue.push_back(StatusEvent::Err(
        json!({"kind": "custom_transport", "error": "boom"}),
    ));
    assert_eq!(
        query_obs(&mut sim, "t").unwrap_err()["kind"],
        json!("custom_transport")
    );
}
#[test]
fn tcp_checked_connect_and_public_state_real_wire() {
    let mut sim = SimIo::new(false, false);
    for ev in [
        StatusEvent::Raw(0, vec![0]),
        StatusEvent::Raw(0, vec![1]),
        StatusEvent::Raw(6, b"Target is not in debug mode".to_vec()),
        StatusEvent::Raw(1, Vec::new()),
        StatusEvent::Raw(0, Vec::new()),
        StatusEvent::Raw(0, vec![2]),
    ] {
        sim.status_queue.push_back(ev);
    }
    let (port, handle) = start_tcp_sim(sim, Vec::new());
    let mut wire = checked_connect("127.0.0.1", port, "Demo").expect("target Demo matches");
    assert_eq!(state(&mut wire).unwrap(), "paused");
    assert_eq!(state(&mut wire).unwrap(), "running");
    assert_eq!(state(&mut wire).unwrap(), "idle");
    let e1 = state(&mut wire).unwrap_err();
    assert_eq!(e1["status"], json!(1));
    assert_eq!(e1["sent"], json!(false));
    assert!(state(&mut wire).is_err(), "status=0 空 data 不能当 idle");
    assert!(
        state(&mut wire).is_err(),
        "未知 data[0]=2 不能当 paused/idle"
    );
    drop(wire);
    handle.join().unwrap();
    let mut bad = SimIo::new(false, false);
    bad.target_name = s("Debug");
    let (p2, h2) = start_tcp_sim(bad, Vec::new());
    let err = checked_connect("127.0.0.1", p2, "Demo").expect_err("target mismatch must fail");
    assert_eq!(err["kind"], json!("target_mismatch"));
    assert_eq!(err["sent"], json!(false));
    h2.join().unwrap();
}
#[test]
fn tcp_public_execute_non_enter_and_injected_tcp_enter() {
    let run_sim_srv = SimIo::new(true, false);
    let (p, h) = start_tcp_sim(run_sim_srv, Vec::new());
    let v = execute("127.0.0.1", p, "run", &target_args(&[])).unwrap();
    assert_eq!(v["state"], json!("running"));
    let s = h.join().unwrap();
    assert_eq!(s.count_cmd(UV_DBG_RUN), 1);
    assert_eq!(
        s.requests.first().map(|(_, c, _)| *c),
        Some(UV_PRJ_GET_CUR_TARGET)
    );
    let mut st_srv = SimIo::new(true, true);
    st_srv.stop_delay_polls = 3;
    let (p, h) = start_tcp_sim(st_srv, Vec::new());
    assert_eq!(
        execute("127.0.0.1", p, "stop", &target_args(&[])).unwrap()["stopped"],
        json!(true)
    );
    assert_eq!(h.join().unwrap().count_cmd(UV_DBG_STOP), 1);
    let rr_srv = SimIo::new(true, false);
    let (p, h) = start_tcp_sim(rr_srv, Vec::new());
    let vr = execute("127.0.0.1", p, "reset", &target_args(&["--run"])).unwrap();
    assert_eq!(vr["run_sent"], json!(true));
    let s = h.join().unwrap();
    assert_eq!(s.count_cmd(UV_DBG_RESET), 1);
    assert_eq!(s.count_cmd(UV_DBG_RUN), 1);
    let mut stp_srv = SimIo::new(true, false);
    stp_srv.step_pc_delta = 4;
    let (p, h) = start_tcp_sim(stp_srv, Vec::new());
    let vs = execute("127.0.0.1", p, "step", &target_args(&["instruction"])).unwrap();
    assert_eq!(vs["step_completed"], json!(true));
    assert_eq!(vs["pc_changed"], json!(true));
    assert_eq!(h.join().unwrap().count_cmd(UV_DBG_STEP_INSTRUCTION), 1);
    // enter 走真实 TCP + Wire，工程静态/窗口检查用 MockGate 注入。
    let mut esim = SimIo::new(false, false);
    esim.enter_delay_polls = 2;
    let (ep, eh) = start_tcp_sim(esim, Vec::new());
    let mut gate = MockGate::default();
    let er = execute_with(
        "127.0.0.1",
        ep,
        "enter",
        &args(&["--project", "D:\\x\\p.uvprojx", "--target", "Demo"]),
        &mut gate,
        |host, port| {
            Wire::connect(host, port)
                .map(|wire| {
                    Box::new(LiveIo {
                        wire,
                        started: Instant::now(),
                    }) as Box<dyn Transport>
                })
                .map_err(|e| with_fields(e, json!({"exit_code": 2})))
        },
    );
    assert_eq!(er.unwrap()["ready"], json!(true));
    assert_eq!(gate.calls.len(), 2);
    assert_eq!(eh.join().unwrap().count_cmd(UV_DBG_ENTER), 1);
}
#[test]
fn tcp_bp_set_clear_and_empty_2020_async_failures_end_to_end() {
    // 新建设置 + 旧断点保留，真实 0x3000 响应头 + 0x5020 异步行。
    let mut sim = SimIo::new(true, false);
    sim.bps = vec![SimBp::exec(3, 0x0800_1000, "main")];
    sim.next_number = 9;
    let (p, h) = start_tcp_sim(sim, Vec::new());
    let v = execute("127.0.0.1", p, "bp", &target_args(&["set", "new_fn"])).unwrap();
    assert_eq!(v["created"], json!(true), "{v}");
    assert_eq!(v["count"], json!(2));
    let joined = h.join().unwrap();
    assert_eq!(joined.exec_texts(), vec!["BL", "BS new_fn", "BL"]);
    assert_eq!(joined.bps.len(), 2);
    // 数据观察点按编号 BK 7 清除。
    let mut ws = SimIo::new(true, false);
    ws.bps = vec![
        SimBp::exec(3, 0x0800_1000, "main"),
        SimBp::access(7, 0x2000_0000),
    ];
    let (p, h) = start_tcp_sim(ws, Vec::new());
    let vw = execute("127.0.0.1", p, "bp", &target_args(&["clear", "0x20000000"])).unwrap();
    assert_eq!(vw["command"], json!("BK 7"));
    assert_eq!(h.join().unwrap().exec_texts(), vec!["BL", "BK 7", "BL"]);
    // 响应前到达的空正文 0x4000 status=13：BK 线上 status=0 也必须失败且不重发。
    let mut b1 = SimIo::new(true, false);
    b1.bps = vec![SimBp::exec(3, 0x0800_1000, "main")];
    let plan1 = FramePlan {
        cmd: values::UV_DBG_EXEC_CMD,
        exec_prefix: Some(s("BK 3")),
        after: false,
        frame: async4000(0x2020, 13, ""),
    };
    let (p1, h1) = start_tcp_sim(b1, vec![plan1]);
    let e1 = execute("127.0.0.1", p1, "bp", &target_args(&["clear", "3"]))
        .expect_err("empty 0x4000 status=13 must fail BK");
    assert_eq!(e1["kind"], json!("command_error"), "{e1}");
    assert_eq!(e1["status"], json!(0));
    assert_eq!(e1["sent"], json!(true));
    assert!(e1["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["code"] == json!(13)));
    let s1 = h1.join().unwrap();
    assert_eq!(
        s1.exec_texts()
            .iter()
            .filter(|t| t.starts_with("BK "))
            .count(),
        1,
        "BK 不得重发"
    );
    // 响应之后才到达的空正文 0x4000 status=13：随后 collect 也必须捕获。
    let mut b2 = SimIo::new(true, false);
    b2.bps = vec![SimBp::exec(3, 0x0800_1000, "main")];
    let plan2 = FramePlan {
        cmd: values::UV_DBG_EXEC_CMD,
        exec_prefix: Some(s("BK 3")),
        after: true,
        frame: async4000(0x2020, 13, ""),
    };
    let (p2, h2) = start_tcp_sim(b2, vec![plan2]);
    let e2 = execute("127.0.0.1", p2, "bp", &target_args(&["clear", "3"]))
        .expect_err("late 0x4000 must fail BK");
    assert_eq!(e2["kind"], json!("command_error"), "{e2}");
    assert_eq!(e2["status"], json!(0));
    assert!(e2["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["code"] == json!(13)));
    assert_eq!(h2.join().unwrap().exec_texts(), vec!["BL", "BK 3"]);
    // BS 成功返回码 22 与无文本错误分开：BS 遇 0x4000 status=13 即使新增行也不报成功。
    let b3 = SimIo::new(true, false);
    let plan3 = FramePlan {
        cmd: values::UV_DBG_EXEC_CMD,
        exec_prefix: Some(s("BS bad")),
        after: false,
        frame: async4000(0x2020, 13, ""),
    };
    let (p3, h3) = start_tcp_sim(b3, vec![plan3]);
    let e3 = execute("127.0.0.1", p3, "bp", &target_args(&["set", "bad"]))
        .expect_err("BS with explicit async error must fail");
    assert_eq!(e3["kind"], json!("command_error"));
    assert_eq!(e3["status"], json!(0));
    let s3 = h3.join().unwrap();
    assert_eq!(s3.exec_texts(), vec!["BL", "BS bad"]);
}
