//! M4 launch / build 离线集成测试：仅用隔离假 UV4 与随机回环端口，绝不启动真实 UV4、绝不连真实 4823。

#[allow(dead_code)]
#[path = "m4_common/mod.rs"]
mod m;

use m::{free_loopback_port, pid_alive, ProjectSpec, TargetSpec, TestRig};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn sv(v: &[&str]) -> Vec<String> {
    m::strings(v)
}

/// 经公开 run_cli 调用 project 模块命令（project 为 crate 私有模块，外部测试只走 CLI 门面）。
fn execute(host: &str, port: u16, cmd: &str, args: &[String]) -> Result<Value, Value> {
    let r = m::run_module_cli(
        |argv| {
            let o = keildbg_rs::run_cli(argv.iter().cloned());
            (o.stdout, o.stderr, o.exit_code)
        },
        host,
        port,
        cmd,
        args,
    );
    let json_code = r.value["exit_code"].as_i64().unwrap_or(-999) as i32;
    assert_eq!(
        r.exit_code, json_code,
        "run_cli 退出码应与 JSON exit_code 一致: {}",
        r.stdout
    );
    if r.value["ok"].as_bool() == Some(true) {
        assert_eq!(r.exit_code, 0);
        Ok(r.value)
    } else {
        Err(r.value)
    }
}

fn launch_fake(rig: &TestRig, port: u16, proj: &str, extra: &[&str]) -> Result<Value, Value> {
    let uv4 = rig.uv4_str();
    let mut args = vec![
        proj,
        "--uv4",
        uv4.as_str(),
        "--allow-multi",
        "--timeout",
        "15",
    ];
    args.extend_from_slice(extra);
    execute("127.0.0.1", port, "launch", &sv(&args))
}

#[test]
#[cfg(windows)]
fn launch_cli_returns_pipe_eof_while_uv4_is_still_listening() {
    // run_cli in-process cannot expose pipe inheritance. Capture both real
    // CLI streams and bound the old failure mode via the fake UV4 lifetime.
    let rig = TestRig::new("launch-pipe-eof");
    rig.scenario(&[("exit_after_ms", "6000")]);
    let project = m::write_project(
        &rig.project_dir("中文 工程"),
        "DEMO",
        &ProjectSpec::default(),
    );
    let port = free_loopback_port();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_keildbg-rs"))
        .args([
            "--json",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "launch",
        ])
        .arg(project)
        .arg("--uv4")
        .arg(&rig.uv4)
        .args(["--allow-multi", "--timeout", "10", "--confirm", "launch"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["verified"], true);
    assert_eq!(reply["launched_new"], true);
    let pid = reply["pid"].as_u64().unwrap() as u32;
    assert!(pid_alive(pid), "CLI output waited for UV4 to exit");
    std::net::TcpStream::connect_timeout(
        &([127, 0, 0, 1], port).into(),
        std::time::Duration::from_secs(1),
    )
    .expect("UV4 must accept the next connection after launch");
    assert_eq!(rig.call_count(), 1);
}

#[test]
fn launch_chinese_space_path_creates_and_reuses_without_second_spawn() {
    let rig = TestRig::new("launch-reuse");
    let proj = m::write_project(
        &rig.project_dir("中文 工程 目录 (副本)"),
        "样例 工程",
        &ProjectSpec::default(),
    );
    let proj_s = proj.to_string_lossy().into_owned();
    let port = free_loopback_port();

    let first = launch_fake(&rig, port, &proj_s, &[]).expect("首次假 UV4 launch 成功");
    assert_eq!(first["ok"], json!(true));
    assert_eq!(first["reused"], json!(false));
    assert_eq!(first["launched_new"], json!(true));
    assert_eq!(first["sent"], json!(true));
    assert_eq!(first["uvsock_listening"], json!(true));
    assert_eq!(first["target_verified"], json!(false));
    let pid = first["pid"].as_u64().unwrap() as u32;
    assert!(pid_alive(pid));
    assert_eq!(rig.call_count(), 1);

    // 换一种等价路径写法（正斜杠与 ./sub/.. 混合）：必须识别为同工程并复用，不再新开。
    let alt = format!(
        "{}/./nonexist/../{}",
        rig.project_dir("中文 工程 目录 (副本)")
            .to_string_lossy()
            .replace('\\', "/"),
        "样例 工程.uvprojx"
    );
    let second = launch_fake(&rig, port, &alt, &[]).expect("同工程复用成功");
    assert_eq!(second["reused"], json!(true));
    assert_eq!(second["launched_new"], json!(false));
    assert_eq!(second["sent"], json!(false));
    assert_eq!(second["pid"].as_u64().unwrap() as u32, pid);
    assert_eq!(second["target_verified"], json!(false));
    assert_eq!(rig.call_count(), 1, "复用绝不能再启动第二个 UV4 进程");
    assert!(pid_alive(pid));
}

#[test]
fn launch_never_closes_other_project_instances() {
    let rig = TestRig::new("launch-others");
    let pa = m::write_project(&rig.project_dir("pA"), "ProjA", &ProjectSpec::default());
    let pb = m::write_project(&rig.project_dir("pB"), "ProjB", &ProjectSpec::default());
    let pa_s = pa.to_string_lossy().into_owned();
    let pb_s = pb.to_string_lossy().into_owned();

    let port_b = free_loopback_port();
    let b = launch_fake(&rig, port_b, &pb_s, &[]).unwrap();
    let pid_b = b["pid"].as_u64().unwrap() as u32;

    // 纯函数拒绝逻辑另在单测覆盖；此处端到端验证：已有其它工程假窗口时，未带 --allow-multi 拒绝新开且不动原进程。
    let port_a = free_loopback_port();
    let e = execute(
        "127.0.0.1",
        port_a,
        "launch",
        &sv(&[&pa_s, "--uv4", &rig.uv4_str(), "--timeout", "5"]),
    )
    .expect_err("未显式 --allow-multi 时已有其它 Keil 窗口须拒绝");
    assert_eq!(e["kind"], json!("other_keil_instances"));
    assert_eq!(e["exit_code"], json!(1));
    assert_eq!(e["sent"], json!(false));
    assert_eq!(rig.call_count(), 1, "拒绝时不应再启动 UV4");
    assert!(pid_alive(pid_b), "已有其它工程的进程必须原样保留");

    let a = launch_fake(&rig, port_a, &pa_s, &[]).expect("显式 --allow-multi 后可并存");
    let pid_a = a["pid"].as_u64().unwrap() as u32;
    assert_ne!(pid_a, pid_b);
    assert!(pid_alive(pid_a) && pid_alive(pid_b), "新开 A 不得关闭 B");
}

#[test]
fn launch_port_conflict_and_owner_mismatch_refuse_without_touching_owners() {
    let rig = TestRig::new("launch-port-guards");
    let pa = m::write_project(&rig.project_dir("pa"), "A", &ProjectSpec::default());
    let pb = m::write_project(&rig.project_dir("pb"), "B", &ProjectSpec::default());
    let pc = m::write_project(&rig.project_dir("pc"), "C", &ProjectSpec::default());
    let pa_s = pa.to_string_lossy().into_owned();
    let pb_s = pb.to_string_lossy().into_owned();
    let pc_s = pc.to_string_lossy().into_owned();

    // 普通非 UV4 TCP 监听占着端口：请求未打开的 C 工程时不得启动 UV4，也不得关监听者。
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = listener.local_addr().unwrap().port();
    assert_ne!(busy_port, 4823);
    let e = execute(
        "127.0.0.1",
        busy_port,
        "launch",
        &sv(&[&pc_s, "--uv4", &rig.uv4_str(), "--allow-multi"]),
    )
    .unwrap_err();
    assert_eq!(e["kind"], json!("port_conflict"));
    assert_eq!(e["exit_code"], json!(2));
    assert_eq!(e["sent"], json!(false));
    assert_eq!(rig.call_count(), 0);

    // 分别启动假工程 A、B（各自监听自己的随机回环端口）。
    let port_a = free_loopback_port();
    let port_b = free_loopback_port();
    let la = launch_fake(&rig, port_a, &pa_s, &[]).unwrap();
    let lb = launch_fake(&rig, port_b, &pb_s, &[]).unwrap();
    let pid_a = la["pid"].as_u64().unwrap() as u32;
    let pid_b = lb["pid"].as_u64().unwrap() as u32;
    assert_eq!(rig.call_count(), 2);

    // 用 A 的工程配 B 的端口：复用 A 窗口但端口属于 B，必须拒绝且绝不关闭 A/B 或新开进程。
    let e2 = execute(
        "127.0.0.1",
        port_b,
        "launch",
        &sv(&[
            &pa_s,
            "--uv4",
            &rig.uv4_str(),
            "--allow-multi",
            "--timeout",
            "5",
        ]),
    )
    .unwrap_err();
    assert_eq!(e2["kind"], json!("port_owner_mismatch"), "{e2}");
    assert_eq!(e2["exit_code"], json!(2));
    assert_eq!(e2["sent"], json!(false));
    assert_eq!(rig.call_count(), 2);
    assert!(pid_alive(pid_a) && pid_alive(pid_b));
}

#[test]
fn launch_verify_timeout_and_early_exit_cleanup_and_codes() {
    let rig = TestRig::new("launch-timeout-early");
    let pa = m::write_project(&rig.project_dir("pa"), "A", &ProjectSpec::default());
    let pb = m::write_project(&rig.project_dir("pb"), "B", &ProjectSpec::default());
    let pa_s = pa.to_string_lossy().into_owned();
    let pb_s = pb.to_string_lossy().into_owned();

    let port_b = free_loopback_port();
    let b = launch_fake(&rig, port_b, &pb_s, &[]).unwrap();
    let pid_b = b["pid"].as_u64().unwrap() as u32;

    // 1) 窗口标题故意写成别的工程：核验超时，只终止本次新建子进程，不动 B，不重试。
    rig.scenario(&[("window_title", r"C:\Other\Wrong.uvprojx - µVision")]);
    let port_a = free_loopback_port();
    let t0 = Instant::now();
    let e = execute(
        "127.0.0.1",
        port_a,
        "launch",
        &sv(&[
            &pa_s,
            "--uv4",
            &rig.uv4_str(),
            "--allow-multi",
            "--timeout",
            "2",
        ]),
    )
    .expect_err("窗口工程名不匹配时核验必须失败");
    assert!(
        t0.elapsed().as_secs() < 12,
        "超时返回过慢: {:?}",
        t0.elapsed()
    );
    assert_eq!(e["kind"], json!("launch_verify_timeout"));
    assert_eq!(e["sent"], json!(true));
    assert_eq!(e["exit_code"], json!(1));
    assert_eq!(e["terminated_own_child"], json!(true));
    assert_eq!(e["retried"], json!(false));
    let spawned_pid = e["spawned_pid"].as_u64().unwrap() as u32;
    assert_eq!(rig.call_count(), 2, "B 一次 + 超时这次一次，绝无重发");
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!pid_alive(spawned_pid));
    assert!(pid_alive(pid_b), "其它工程进程必须保留");

    // 2) 进程启动后立刻以原始码 23 退出：报告 sent=true、launch_exited_early、原始退出码 23。
    rig.scenario(&[("exit_now_code", "23")]);
    let e2 = execute(
        "127.0.0.1",
        free_loopback_port(),
        "launch",
        &sv(&[
            &pa_s,
            "--uv4",
            &rig.uv4_str(),
            "--allow-multi",
            "--timeout",
            "10",
        ]),
    )
    .expect_err("早退必须失败");
    assert_eq!(e2["kind"], json!("launch_exited_early"), "{e2}");
    assert_eq!(e2["sent"], json!(true));
    assert_eq!(e2["uv4_exit_code"], json!(23));
    assert_eq!(e2["process_exit_code"], json!(23));
    assert_eq!(rig.call_count(), 3);
    assert!(pid_alive(pid_b));
}

#[test]
fn build_multi_target_chinese_space_gbk_log_and_isolated_args() {
    let rig = TestRig::new("build-chinese-multi");
    let t_a = TargetSpec {
        name: "目标 A".into(),
        output_dir: r".\Output A".into(),
        output_name: "AppA".into(),
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let t_b = TargetSpec {
        name: "目标 B".into(),
        output_dir: r".\Output B".into(),
        output_name: "App B".into(),
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("中文 源码 (Keil 副本)"),
        "中文工程",
        &ProjectSpec {
            targets: vec![t_a, t_b],
            ..Default::default()
        },
    );
    let proj_s = proj.to_string_lossy().into_owned();
    let dir_b = proj.parent().unwrap().join("Output B");
    let dir_a = proj.parent().unwrap().join("Output A");
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_a).unwrap();
    let axf_b = dir_b.join("App B.axf");
    let old_a = dir_a.join("AppA.axf");
    fs::write(&old_a, b"target-A-old-image").unwrap();

    // GBK 日志含中文告警正文与 summary=1 Warning(s)，产物路径含空格（App B.axf）。
    let log_text = format!(
        "Build target '目标 B'\ncompiling 中文模块.c...\n链接提示\n\"{}\" - 0 Error(s), 1 Warning(s)\nmain.c(10): warning: #177-D: 未使用的变量\n",
        axf_b.to_string_lossy()
    );
    rig.scenario(&[
        ("log_text", &log_text),
        ("log_encoding", "gbk"),
        (
            "write_file_1",
            &format!("{}\t全新中文固件B内容", axf_b.to_string_lossy()),
        ),
        ("exit_code", "1"),
    ]);
    let uv4_s = rig.uv4_str();
    // 兼容 --target= 写法（target 名含中文和空格）。
    let target_eq = "--target=目标 B".to_string();
    let out = execute(
        "127.0.0.1",
        4823,
        "build",
        &sv(&[&proj_s, &target_eq, "--uv4", &uv4_s]),
    )
    .expect("带 1 个警告的 GBK 构建应成功且报告 warning");

    assert_eq!(out["ok"], json!(true));
    assert_eq!(out["status"], json!("warning"));
    assert_eq!(out["uv4_exit_code"], json!(1), "原始码 1 另存保留");
    assert_eq!(out["exit_code"], json!(0));
    assert_eq!(out["log_encoding"], json!("gbk"));
    assert_eq!(out["log_lossy"], json!(false));
    assert!(
        out["log"].as_str().unwrap().contains("未使用的变量"),
        "GBK 中文日志应正确解码: {}",
        out["log"]
    );
    assert_eq!(out["artifacts_updated"], json!(true));
    assert_eq!(out["artifacts"][0]["kind"], json!("axf"));
    assert!(out["artifacts"][0]["path"]
        .as_str()
        .unwrap()
        .contains("Output B"));
    assert_eq!(
        fs::read(&old_a).unwrap(),
        b"target-A-old-image",
        "不能误查或改动另一个 Target 的产物目录"
    );
    assert_eq!(out["sent"], json!(true));
    assert_eq!(out["retried"], json!(false));

    // 校验传给假 UV4 的原始参数：包含 -b、-t、中文 target、-j0、-o，中文路径原样无 shell 拼接破坏。
    let lines = rig.call_lines();
    assert_eq!(lines.len(), 1);
    let fields: Vec<&str> = lines[0].split('\t').collect();
    assert_eq!(fields.len(), 8, "应为 pid + 7 个 UV4 参数: {fields:?}");
    assert_eq!(fields[1], "-b");
    assert_eq!(
        fields[2],
        proj_s.as_str(),
        "工程路径（含中文和空格）必须逐字一致"
    );
    assert_eq!(fields[3], "-t");
    assert_eq!(fields[4], "目标 B");
    assert_eq!(fields[5], "-j0");
    assert_eq!(fields[6], "-o");
    assert_eq!(fields[7], out["log_path"].as_str().unwrap());
}

fn default_axf_dir(proj: &std::path::Path) -> PathBuf {
    proj.parent().unwrap().join("Out")
}

fn default_axf(proj: &std::path::Path) -> PathBuf {
    default_axf_dir(proj).join("Template.axf")
}

fn ok_build_log(proj: &std::path::Path, hex_also: bool) -> String {
    let axf = default_axf(proj);
    let mut s = format!(
        "Build target 'Debug_1'\ncompiling main.c...\nlinking...\n\"{}\" - 0 Error(s), 0 Warning(s)\n",
        axf.to_string_lossy()
    );
    if hex_also {
        let hex = default_axf_dir(proj).join("Template.hex");
        s.push_str(&format!(
            "FromELF: creating hex file \"{}\"\n",
            hex.to_string_lossy()
        ));
    }
    s
}

fn build_args(proj: &str, uv4: &str) -> Vec<String> {
    sv(&[proj, "-t", "Debug_1", "--uv4", uv4])
}

#[test]
fn build_incremental_up_to_date_without_rewrite_is_ok() {
    let rig = TestRig::new("build-incr-ok");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let axf = default_axf(&proj);
    fs::create_dir_all(axf.parent().unwrap()).unwrap();
    fs::write(&axf, b"identical-binary").unwrap();
    let log = "Build target 'Debug_1'\nTarget is up to date\n\"Template.axf\" - 0 Error(s), 0 Warning(s)\n";
    rig.scenario(&[("log_text", log), ("exit_code", "0")]);

    let out = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&m_p(&proj), &rig.uv4_str()),
    )
    .unwrap();
    assert_eq!(out["ok"], json!(true));
    assert_eq!(out["artifacts_updated"], json!(false));
    assert_eq!(out["incremental_or_same_unchanged"], json!(true));
    assert_eq!(out["evidence_kind"], json!("explicit_up_to_date"));
    assert_eq!(
        out["artifacts"][0]["status"],
        json!("unchanged_since_before")
    );
}

#[test]
fn build_missing_or_empty_log_with_only_old_artifact_fails() {
    let rig = TestRig::new("build-stale-empty-log");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let axf = default_axf(&proj);
    fs::create_dir_all(axf.parent().unwrap()).unwrap();
    fs::write(&axf, b"old-leftover-image").unwrap();
    let proj_s = m_p(&proj);

    // 子用例 1：本次日志 0 字节 + 旧文件在 + 退出码 0 -> 拒绝假成功。
    rig.scenario(&[("log_text", ""), ("exit_code", "0")]);
    let e1 = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&proj_s, &rig.uv4_str()),
    )
    .unwrap_err();
    assert_eq!(e1["kind"], json!("build_log_missing_or_empty"), "{e1}");
    assert_eq!(e1["sent"], json!(true));
    assert_eq!(e1["exit_code"], json!(1));
    assert_eq!(e1["uv4_exit_code"], json!(0), "保留 UV4 原始退出码");
    assert_eq!(e1["tool_exit_ok"], json!(true));
    assert_eq!(e1["tool_success"], json!(false));
    assert_eq!(e1["artifacts"][0]["status"], json!("stale_possible"));

    // 子用例 2：UV4 根本没产生日志文件（删掉预建空文件）+ 旧文件在 + 退出码 0 -> 拒绝。
    rig.scenario(&[("delete_log", "1"), ("exit_code", "0")]);
    let e2 = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&proj_s, &rig.uv4_str()),
    )
    .unwrap_err();
    assert_eq!(e2["kind"], json!("build_log_missing_or_empty"));
    assert_eq!(e2["log_exists"], json!(false));
    assert_eq!(e2["uv4_exit_code"], json!(0));
    assert_eq!(rig.call_count(), 2, "两次调用各执行一次，绝无自动重试");
}

#[test]
fn build_old_unchanged_artifact_without_evidence_fails() {
    let rig = TestRig::new("build-stale-no-evidence");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let axf = default_axf(&proj);
    fs::create_dir_all(axf.parent().unwrap()).unwrap();
    fs::write(&axf, b"old-leftover-image").unwrap();
    // 非空日志 + 0 Error(s) 汇总，但写的是别的产物名，且没有编译/链接/up-to-date 证据。
    let log = "license checked\n\"UnrelatedOther.axf\" - 0 Error(s), 0 Warning(s)\n";
    rig.scenario(&[("log_text", log), ("exit_code", "0")]);
    let e = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&m_p(&proj), &rig.uv4_str()),
    )
    .unwrap_err();
    assert_eq!(e["kind"], json!("stale_artifact_unconfirmed"), "{e}");
    assert_eq!(
        e["tool_success"],
        json!(true),
        "工具返回成功与产物核验通过必须区分"
    );
    assert_eq!(e["artifact_check_ok"], json!(false));
    assert_eq!(e["sent"], json!(true));
}

fn m_p(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn build_log_contradiction_and_nonzero_raw_exit_codes() {
    let rig = TestRig::new("build-contradict-codes");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let axf = default_axf(&proj);
    fs::create_dir_all(axf.parent().unwrap()).unwrap();
    fs::write(&axf, b"old").unwrap();
    let proj_s = m_p(&proj);

    let contra_log = "compiling main.c...\nmain.c(7): error: #20 identifier not found\n\"Template.axf\" - 0 Error(s), 0 Warning(s)\n";
    rig.scenario(&[("log_text", contra_log), ("exit_code", "0")]);
    let e1 = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&proj_s, &rig.uv4_str()),
    )
    .unwrap_err();
    assert_eq!(e1["kind"], json!("build_log_contradiction"), "{e1}");
    assert_eq!(e1["log_contradiction"], json!(true));
    assert_eq!(e1["uv4_exit_code"], json!(0));
    assert_eq!(e1["exit_code"], json!(1));
    assert_eq!(e1["sent"], json!(true));

    let err_log = "Build target 'Debug_1'\ncompiling main.c...\nmain.c(9): error: #5 cannot open source\n\"Template.axf\" - 1 Error(s), 0 Warning(s)\n";
    rig.scenario(&[("log_text", err_log), ("exit_code", "2")]);
    let e2 = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&proj_s, &rig.uv4_str()),
    )
    .unwrap_err();
    assert_eq!(e2["kind"], json!("uv4_build_failed"));
    assert_eq!(e2["uv4_exit_code"], json!(2));
    assert_eq!(e2["exit_code"], json!(1));
    assert!(e2["errors"][0]
        .as_str()
        .unwrap()
        .contains("cannot open source"));
    assert_eq!(e2["artifacts"][0]["status"], json!("stale_possible"));
    assert_eq!(e2["artifacts"][0]["may_be_stale"], json!(true));
    assert_eq!(rig.call_count(), 2);
}

#[test]
fn build_checks_hex_and_ambiguous_or_missing_target_rules() {
    let rig = TestRig::new("build-hex-target-select");
    let t1 = TargetSpec {
        name: "T1".into(),
        ..Default::default()
    };
    let t2 = TargetSpec {
        name: "T2".into(),
        output_dir: r".\Out2".into(),
        output_name: "Second".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t1, t2],
            ..Default::default()
        },
    );
    let proj_s = m_p(&proj);
    let dir = proj.parent().unwrap().join("Out");
    fs::create_dir_all(&dir).unwrap();
    let axf = dir.join("Template.axf");
    let hex = dir.join("Template.hex");

    let log = ok_build_log(&proj, false);
    rig.scenario(&[
        ("log_text", &log),
        ("write_file_1", &format!("{}\tAXF", axf.to_string_lossy())),
        ("exit_code", "0"),
    ]);
    let e_missing_hex = execute(
        "127.0.0.1",
        4823,
        "build",
        &sv(&[&proj_s, "-t", "T1", "--uv4", &rig.uv4_str()]),
    )
    .unwrap_err();
    assert_eq!(
        e_missing_hex["kind"],
        json!("build_artifact_missing"),
        "{e_missing_hex}"
    );

    let log2 = ok_build_log(&proj, true);
    rig.scenario(&[
        ("log_text", &log2),
        ("write_file_1", &format!("{}\tAXF2", axf.to_string_lossy())),
        (
            "write_file_2",
            &format!("{}\t:02000000...", hex.to_string_lossy()),
        ),
        ("exit_code", "0"),
    ]);
    let ok = execute(
        "127.0.0.1",
        4823,
        "build",
        &sv(&[&proj_s, "-t", "T1", "--uv4", &rig.uv4_str()]),
    )
    .unwrap();
    assert_eq!(ok["artifacts"].as_array().unwrap().len(), 2);

    let before = rig.call_count();
    let e_nf = execute(
        "127.0.0.1",
        4823,
        "build",
        &sv(&[&proj_s, "-t", "不存在Target", "--uv4", &rig.uv4_str()]),
    )
    .unwrap_err();
    assert_eq!(e_nf["kind"], json!("target_not_found"));
    assert_eq!(e_nf["exit_code"], json!(2));
    assert_eq!(e_nf["sent"], json!(false));
    assert_eq!(rig.call_count(), before);

    // 删除 .uvoptx 后多目标工程无法确定当前 Target，未指定 -t 拒绝执行。
    fs::remove_file(proj.with_extension("uvoptx")).unwrap();
    let e_no_t = execute(
        "127.0.0.1",
        4823,
        "build",
        &sv(&[&proj_s, "--uv4", &rig.uv4_str()]),
    )
    .unwrap_err();
    assert_eq!(e_no_t["kind"], json!("target_required"));
    assert_eq!(e_no_t["exit_code"], json!(2));
    assert_eq!(e_no_t["sent"], json!(false));
    assert_eq!(rig.call_count(), before);
}

#[test]
fn build_user_programs_default_refuse_explicit_allow_required() {
    let rig = TestRig::new("build-userprog");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        user_prog_before_make: Some("gen_table.exe".into()),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let proj_s = m_p(&proj);
    let axf = default_axf(&proj);
    let log = ok_build_log(&proj, false);
    rig.scenario(&[
        ("log_text", &log),
        (
            "write_file_1",
            &format!("{}\twith userprog", axf.to_string_lossy()),
        ),
        ("exit_code", "0"),
    ]);

    let e = execute(
        "127.0.0.1",
        4823,
        "build",
        &build_args(&proj_s, &rig.uv4_str()),
    )
    .unwrap_err();
    assert_eq!(e["kind"], json!("user_programs_blocked"), "{e}");
    assert_eq!(e["exit_code"], json!(2));
    assert_eq!(e["sent"], json!(false));
    assert_eq!(rig.call_count(), 0, "未显式放行外部脚本时绝不可启动 UV4");

    let mut args = build_args(&proj_s, &rig.uv4_str());
    args.push("--allow-user-programs".into());
    let ok = execute("127.0.0.1", 4823, "build", &args).expect("显式 --allow-user-programs 后执行");
    assert_eq!(ok["user_programs_allowed"], json!(true));
    assert_eq!(rig.call_count(), 1);
}

#[test]
fn build_timeout_kills_job_tree_and_never_retries() {
    let rig = TestRig::new("build-timeout-tree");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let axf = default_axf(&proj);
    fs::create_dir_all(axf.parent().unwrap()).unwrap();
    fs::write(&axf, b"old-before-timeout").unwrap();
    // 写入部分日志、派生一个持有 stdout/stderr 管道并睡眠的孙进程，然后主 UV4 睡眠 15 秒。
    rig.scenario(&[
        ("log_text", "Build target 'Debug_1'\ncompiling slow.c...\n"),
        ("spawn_child_sleeper", "1"),
        ("sleep_ms", "15000"),
        ("exit_code", "0"),
    ]);
    let t0 = Instant::now();
    let mut args = build_args(&m_p(&proj), &rig.uv4_str());
    args.extend(sv(&["--timeout", "1"]));
    let e = execute("127.0.0.1", 4823, "build", &args).expect_err("超过 1 秒应超时");
    assert!(
        t0.elapsed().as_secs() < 10,
        "超时回收进程树与管道应迅速完成: {:?}",
        t0.elapsed()
    );
    assert_eq!(e["kind"], json!("build_timeout"));
    assert_eq!(e["timeout"], json!(true));
    assert_eq!(e["sent"], json!(true));
    assert_eq!(e["retried"], json!(false));
    assert_eq!(e["uv4_exit_code"], Value::Null);
    assert_eq!(e["exit_code"], json!(1));
    assert_eq!(e["artifacts"][0]["status"], json!("stale_possible"));
    assert_eq!(rig.call_count(), 1, "超时也绝不重发 UV4");
}

#[test]
fn build_breakaway_pipe_holder_never_waits_forever() {
    let rig = TestRig::new("build-breakaway-pipe");
    let t = TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let proj = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let axf = default_axf(&proj);
    let log = ok_build_log(&proj, false);
    rig.scenario(&[
        ("log_text", &log),
        (
            "write_file_1",
            &format!("{}\tnew-axf-content", axf.to_string_lossy()),
        ),
        ("breakaway_pipe_sleeper", "1"),
        ("exit_code", "0"),
    ]);
    let t0 = Instant::now();
    let mut args = build_args(&m_p(&proj), &rig.uv4_str());
    args.extend(sv(&["--timeout", "10"]));
    let res = execute("127.0.0.1", 4823, "build", &args);
    let dt = t0.elapsed();
    assert!(
        dt.as_secs() < 8,
        "管道被外部孙进程持有时绝不能无限等待（实耗 {dt:?}）"
    );
    assert_eq!(rig.call_count(), 1);
    match res {
        Ok(v) => assert_eq!(v["io_error"], Value::Null, "成功时不应带 io_error"),
        Err(e) => {
            assert_eq!(
                e["tool_success"],
                json!(false),
                "io_error 或管道异常不得假成功"
            );
            assert_eq!(e["sent"], json!(true));
        }
    }
}

#[test]
fn cli_confirm_gate_refuses_before_any_uv4_spawn() {
    let rig = TestRig::new("cli-confirm-gate");
    let p = m::write_project(
        &rig.project_dir("p"),
        "P",
        &ProjectSpec {
            targets: vec![TargetSpec {
                create_hex_file: "0".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let proj_s = m_p(&p);
    let uv4_s = rig.uv4_str();

    let cases: Vec<Vec<&str>> = vec![
        vec!["--json", "build", &proj_s, "--uv4", &uv4_s],
        vec!["--json", "launch", &proj_s, "--uv4", &uv4_s],
        vec!["--json", "flash", &proj_s, "--uv4", &uv4_s],
        vec![
            "--json",
            "build",
            &proj_s,
            "--uv4",
            &uv4_s,
            "--confirm",
            "flash",
        ],
        vec![
            "--json",
            "flash",
            &proj_s,
            "--uv4",
            &uv4_s,
            "--confirm",
            "yes",
        ],
        vec![
            "--json",
            "flash",
            &proj_s,
            "--uv4",
            &uv4_s,
            "--confirm",
            "launch",
        ],
    ];
    for argv in cases {
        let out = keildbg_rs::run_cli(argv.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(out.exit_code, 2, "argv={argv:?} out={:?}", out);
        assert!(out.stderr.is_empty(), "--json 拒绝时 stderr 必须为空");
        let v: Value = serde_json::from_str(&out.stdout).expect("stdout 为单份 JSON");
        assert_eq!(v["ok"], json!(false));
        assert!(matches!(
            v["kind"].as_str().unwrap(),
            "confirmation_required" | "confirmation_mismatch"
        ));
        assert_eq!(v["exit_code"], json!(2));
    }
    assert_eq!(rig.call_count(), 0, "所有 --confirm 拒绝都不得启动假 UV4");

    // 经 run_cli 的正常 build（带 --confirm build）可用并返回纯 JSON。
    let axf = default_axf(&p);
    let log = ok_build_log(&p, false);
    rig.scenario(&[
        ("log_text", &log),
        (
            "write_file_1",
            &format!("{}\tcli-build", axf.to_string_lossy()),
        ),
        ("exit_code", "0"),
    ]);
    let out = keildbg_rs::run_cli(vec![
        "--json".into(),
        "build".into(),
        proj_s.clone(),
        "--uv4".into(),
        uv4_s,
        "--confirm".into(),
        "build".into(),
    ]);
    assert_eq!(
        out.exit_code, 0,
        "CLI 正常 build 应退出码 0: {}",
        out.stdout
    );
    assert!(out.stderr.is_empty());
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["uv4_exit_code"], json!(0));
    assert_eq!(rig.call_count(), 1);
}
