use super::m4_common as m;
use super::{check_enter, execute, model, proc, verify_open, winprobe, ProjectModel};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

struct XmlDir(PathBuf);

impl XmlDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "keildbg-xml-test-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for XmlDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pstr(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn check_enter_ufbd_fail_closed_and_allow_download() {
    let d = XmlDir::new("ufbd");
    let cases: Vec<(&str, Option<String>, &str, &str)> = vec![
        ("off", Some("0".into()), "disabled", ""),
        (
            "on",
            Some("1".into()),
            "enabled",
            "update_flash_before_debugging",
        ),
        ("missing", None, "missing", "ufbd_missing"),
        ("empty", Some(String::new()), "unknown", "ufbd_unknown"),
        ("bad", Some("yes".into()), "unknown", "ufbd_unknown"),
        ("two", Some("2".into()), "unknown", "ufbd_unknown"),
    ];
    for (tag, ufbd, expected_state, expected_code) in cases {
        let t = m::TargetSpec {
            ufbd,
            ..Default::default()
        };
        let p = m::write_project(
            &d.0.join(tag),
            "工程",
            &m::ProjectSpec {
                targets: vec![t],
                ..Default::default()
            },
        );
        let proj = pstr(&p);
        if expected_state == "disabled" {
            let ok = check_enter(&proj, "Debug_1", false).expect("UFBD=0 且无其它风险应通过");
            assert_eq!(ok["download_risk"], json!(false));
            assert_eq!(ok["risk_accepted"], json!(false));
            assert_eq!(ok["sent"], json!(false));
            continue;
        }
        let err = check_enter(&proj, "Debug_1", false).expect_err("非 0 或不明必须默认拒绝");
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["kind"], json!("download_risk"));
        assert_eq!(err["exit_code"], json!(1));
        assert_eq!(err["sent"], json!(false));
        assert_eq!(err["retried"], json!(false));
        assert_eq!(err["ufbd_state"], json!(expected_state));
        let codes = err["risk_codes"].as_array().unwrap();
        assert!(codes.iter().any(|c| c == expected_code));
        let ok = check_enter(&proj, "Debug_1", true).expect("allow_download=true 应显式放行");
        assert_eq!(ok["download_risk"], json!(true));
        assert_eq!(ok["risk_accepted"], json!(true));
        assert!(!ok["warnings"].as_array().unwrap().is_empty());
    }
}
#[test]
fn check_enter_tldapp_tifile_external_and_userprog_are_hard_risks() {
    let d = XmlDir::new("other-risks");
    let cases: Vec<(&str, m::TargetSpec, bool, &str)> = vec![
        (
            "tldapp1",
            m::TargetSpec {
                t_ld_app: Some("1".into()),
                ..Default::default()
            },
            true,
            "target_load_application",
        ),
        (
            "tldapp_missing",
            m::TargetSpec {
                t_ld_app: None,
                ..Default::default()
            },
            true,
            "tldapp_unknown",
        ),
        (
            "tifile_set",
            m::TargetSpec {
                t_ifile: Some(r".\init\start.ini".into()),
                ..Default::default()
            },
            true,
            "target_init_script",
        ),
        (
            "tifile_missing",
            m::TargetSpec {
                t_ifile: None,
                ..Default::default()
            },
            true,
            "tifile_unknown",
        ),
        (
            "ext_tool",
            m::TargetSpec {
                use_external_tool: "1".into(),
                ..Default::default()
            },
            true,
            "external_flash_tool",
        ),
        (
            "no_target_dll",
            m::TargetSpec {
                use_target_dll: "0".into(),
                ..Default::default()
            },
            true,
            "non_target_dll_flash",
        ),
        (
            "util_spec",
            m::TargetSpec {
                flash_util_spec: "my_flash.exe".into(),
                ..Default::default()
            },
            true,
            "flash_util_spec",
        ),
        (
            "user_prog",
            m::TargetSpec {
                user_prog_before_make: Some("pre_flash.bat".into()),
                ..Default::default()
            },
            true,
            "user_program",
        ),
        (
            "no_uvoptx",
            m::TargetSpec::default(),
            false,
            "debug_opt_missing",
        ),
        (
            "uvoptx_missing_target",
            m::TargetSpec {
                include_in_uvoptx: false,
                ..Default::default()
            },
            true,
            "debug_opt_missing",
        ),
        (
            "no_debug_opt",
            m::TargetSpec {
                has_debug_opt: false,
                ..Default::default()
            },
            true,
            "debug_opt_missing",
        ),
    ];
    for (name, t, write_opt, code) in cases {
        let p = m::write_project(
            &d.0.join(name),
            "demo",
            &m::ProjectSpec {
                targets: vec![t],
                write_uvoptx: write_opt,
                gbk: false,
            },
        );
        let proj = pstr(&p);
        let e = check_enter(&proj, "Debug_1", false)
            .expect_err("UFBD=0 时其它加载/外部工具/脚本风险也必须拒绝");
        assert_eq!(e["kind"], json!("download_risk"), "case {name}: {e}");
        assert_eq!(e["download_risk"], json!(true), "case {name}");
        assert!(
            e["risk_codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == code),
            "case {name}: {e}"
        );
        let ok = check_enter(&proj, "Debug_1", true).expect("allow_download=true 可显式放行并告警");
        assert_eq!(ok["risk_accepted"], json!(true));
        assert_eq!(ok["download_risk"], json!(true));
        assert!(!ok["warnings"].as_array().unwrap().is_empty());
    }
}

#[test]
fn check_enter_multi_target_gbk_and_bad_inputs() {
    let d = XmlDir::new("multi-gbk");
    let p = m::write_project(
        &d.0.join("中文 目录 (测试)"),
        "多目标",
        &m::ProjectSpec {
            gbk: true,
            targets: vec![
                m::TargetSpec {
                    name: "中文目标甲".into(),
                    ufbd: Some("0".into()),
                    t_ld_app: Some("0".into()),
                    ..Default::default()
                },
                m::TargetSpec {
                    name: "中文目标乙".into(),
                    ufbd: Some("1".into()),
                    ..Default::default()
                },
            ],
            write_uvoptx: true,
        },
    );
    let proj = pstr(&p);
    assert!(check_enter(&proj, "中文目标甲", false).is_ok());
    let e2 = check_enter(&proj, "中文目标乙", false)
        .expect_err("第二个 Target 的下载设置不能被第一个掩盖");
    assert_eq!(e2["ufbd_state"], json!("enabled"));
    assert_eq!(
        e2["available_targets"],
        json!(vec!["中文目标甲", "中文目标乙"])
    );

    for bad_target in [
        "",
        "-t",
        "--host",
        "/f",
        "-b",
        " 前导空格",
        "尾随空格 ",
        "a\"b",
    ] {
        let e = check_enter(&proj, bad_target, false).expect_err("非法 target 必须拒绝");
        assert_eq!(e["exit_code"], json!(2), "target={bad_target:?}");
        assert_eq!(e["sent"], json!(false));
    }
    let not_found = check_enter(&proj, "不存在的目标", false).unwrap_err();
    assert_eq!(not_found["kind"], json!("target_not_found"));
    assert_eq!(not_found["exit_code"], json!(2));
    assert_eq!(not_found["sent"], json!(false));

    let missing_file = pstr(&d.0.join("不存在.uvprojx"));
    let e_miss = check_enter(&missing_file, "中文目标甲", false).unwrap_err();
    assert_eq!(e_miss["exit_code"], json!(2));
    assert_eq!(e_miss["sent"], json!(false));

    let dup = m::write_project(
        &d.0.join("dup"),
        "dup",
        &m::ProjectSpec {
            targets: vec![
                m::TargetSpec {
                    name: "Same".into(),
                    ..Default::default()
                },
                m::TargetSpec {
                    name: "Same".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    );
    let e_dup = check_enter(&pstr(&dup), "Same", false).unwrap_err();
    assert_eq!(e_dup["kind"], json!("ambiguous_target"));
    assert_eq!(e_dup["exit_code"], json!(2));
}

#[test]
fn probe_and_axf_log_matching_are_exact_only() {
    let tokens = model::probe_driver_tokens(r"Segger\JL2CM3.dll");
    assert!(model::probe_matches("JL2CM3", &tokens));
    assert!(model::probe_matches("jl2cm3.dll", &tokens));
    assert!(model::probe_matches("segger/jl2cm3.dll", &tokens));
    for bad in [
        "JL2", "CM3", "2CM", "JL2CM", "JL2CM3X", "jlink", "ST-LINK", "UL2CM3", "",
    ] {
        assert!(!model::probe_matches(bad, &tokens), "不应匹配 {bad}");
    }
    assert!(model::probe_driver_tokens("").is_empty());

    use super::flash::{line_is_verify_ok, log_mentions_exact_axf};
    assert!(log_mentions_exact_axf(
        r#"Load "D:\work\Demo.axf""#,
        "Demo.axf"
    ));
    assert!(log_mentions_exact_axf("Load Demo.axf", "demo.axf"));
    for bad_log in [
        r#"Load "D:\work\otherDemo.axf""#,
        r#"Load "D:\work\Demo.axf.bak""#,
        r#"Load "D:\work\Demo.axf1""#,
        r#"Load "D:\work\MY_Demo.axf""#,
    ] {
        assert!(
            !log_mentions_exact_axf(bad_log, "Demo.axf"),
            "误中 {bad_log}"
        );
    }
    assert!(line_is_verify_ok("Erase Done.Programming Done.Verify OK."));
    assert!(line_is_verify_ok(" Programming Done. Verify OK. "));
    assert!(line_is_verify_ok(
        "Verify OK. * JLink Info: Setting AIRCR.SYSRESETREQ"
    ));
    assert!(line_is_verify_ok("Verify OK."));
    assert!(line_is_verify_ok("  verify ok "));
    for bad in [
        "Verify failed.",
        "Programming Done.",
        "Flash Load finished at 12:00:00",
        "Not Verify OK",
        "Verify OKAY.",
        "Verify OK. Verify failed.",
        "Erase Done.Programming Done.Not Verify OK.",
        "Verify OK.* JLink Info: Verify failed.",
        "Load Verify OK.axf",
        "Programming Done.Verify OK. ignored",
        "Erase Done.Programming Done.Verify OK without verification",
    ] {
        assert!(!line_is_verify_ok(bad), "{bad} 不是 Verify OK");
    }
}

fn synth_inst(pid: u32, project: Option<&str>) -> winprobe::Uv4Instance {
    let title = match project {
        Some(p) => format!("{p} - µVision"),
        None => "uVision 弹窗".into(),
    };
    winprobe::Uv4Instance {
        pid,
        created_ticks: pid as u64,
        project_path: project.map(str::to_string),
        title: title.clone(),
        hwnd: (pid * 10) as isize,
        has_window: true,
        modal_dialogs: Vec::new(),
        windows: vec![winprobe::WindowTitle {
            hwnd: (pid * 10) as isize,
            title,
            is_dialog: false,
        }],
    }
}

#[test]
fn winprobe_title_and_verify_open_pure_rules() {
    assert_eq!(
        winprobe::project_from_title(r"D:\中文 目录\Proj (1).uvprojx - µVision"),
        Some(r"D:\中文 目录\Proj (1).uvprojx".into())
    );
    assert_eq!(
        winprobe::project_from_title("JustProj.uvprojx - µVision"),
        Some("JustProj.uvprojx".into())
    );
    assert_eq!(winprobe::project_from_title("µVision"), None);

    let d = XmlDir::new("pure-verify");
    let pa = pstr(&m::write_project(
        &d.0.join("a"),
        "A",
        &m::ProjectSpec::default(),
    ));
    let pb = pstr(&m::write_project(
        &d.0.join("b"),
        "B",
        &m::ProjectSpec::default(),
    ));
    let insts = vec![synth_inst(101, Some(&pa)), synth_inst(202, Some(&pb))];

    assert!(winprobe::evaluate_verify_open(&insts, &[101], &pa, 40001).is_ok());
    let weird = format!("{}/./sub/../{}", pstr(&d.0), "a/A.uvprojx");
    assert!(winprobe::evaluate_verify_open(&insts, &[101], &weird, 40001).is_ok());

    assert_eq!(
        winprobe::evaluate_verify_open(&insts, &[], &pa, 40001)
            .unwrap_err()
            .0,
        "port_not_listening"
    );
    assert_eq!(
        winprobe::evaluate_verify_open(&insts, &[202], &pa, 40001)
            .unwrap_err()
            .0,
        "port_owner_mismatch"
    );
    assert_eq!(
        winprobe::evaluate_verify_open(&insts, &[999], &pa, 40001)
            .unwrap_err()
            .0,
        "port_owner_mismatch"
    );
    assert_eq!(
        winprobe::evaluate_verify_open(&insts, &[101, 202], &pa, 40001)
            .unwrap_err()
            .0,
        "port_owner_mismatch"
    );
}

#[test]
#[cfg(windows)]
fn tcp_listener_pids_real_loopback_ipv4_ipv6() {
    let l4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p4 = l4.local_addr().unwrap().port();
    assert_ne!(p4, 4823);
    let owners4 = winprobe::tcp_listener_pids(p4).expect("查询 IPv4 监听表");
    assert!(
        owners4.contains(&std::process::id()),
        "IPv4 监听归属应包含本进程: {owners4:?}"
    );
    let fake_proj = pstr(&std::env::temp_dir().join("nonexistent.uvprojx"));
    let e = verify_open(&fake_proj, p4).unwrap_err();
    assert_eq!(e["kind"], json!("port_owner_mismatch"));
    assert_eq!(e["exit_code"], json!(2));
    assert_eq!(e["sent"], json!(false));

    if let Ok(l6) = std::net::TcpListener::bind("[::1]:0") {
        let p6 = l6.local_addr().unwrap().port();
        let owners6 = winprobe::tcp_listener_pids(p6).expect("查询 IPv6 监听表");
        assert!(
            owners6.contains(&std::process::id()),
            "IPv6 监听归属应包含本进程: {owners6:?}"
        );
    }
}

#[test]
fn evaluate_launch_pure_matrix() {
    use super::launch::{evaluate_launch, LaunchAction};
    let d = XmlDir::new("launch-plan");
    let pa = pstr(&m::write_project(
        &d.0.join("a"),
        "A",
        &m::ProjectSpec::default(),
    ));
    let pb = pstr(&m::write_project(
        &d.0.join("b"),
        "B",
        &m::ProjectSpec::default(),
    ));

    assert!(matches!(
        evaluate_launch(&pa, 40010, &[], &[], false).unwrap(),
        LaunchAction::SpawnNew
    ));
    let insts = vec![synth_inst(101, Some(&pa)), synth_inst(202, Some(&pb))];
    match evaluate_launch(&pa, 40010, &insts, &[101], false).unwrap() {
        LaunchAction::Reuse(i, cnt) => {
            assert_eq!(i.pid, 101);
            assert_eq!(cnt, 1);
        }
        _ => panic!("应复用同工程实例"),
    }
    let e = evaluate_launch(&pa, 40010, &insts, &[202], false).unwrap_err();
    assert_eq!(e["kind"], json!("port_owner_mismatch"));
    assert_eq!(e["sent"], json!(false));

    let e_other =
        evaluate_launch(&pa, 40011, &[synth_inst(202, Some(&pb))], &[], false).unwrap_err();
    assert_eq!(e_other["kind"], json!("other_keil_instances"));
    assert_eq!(e_other["exit_code"], json!(1));
    assert!(matches!(
        evaluate_launch(&pa, 40011, &[synth_inst(202, Some(&pb))], &[], true).unwrap(),
        LaunchAction::SpawnNew
    ));
    let e_port =
        evaluate_launch(&pa, 40010, &[synth_inst(202, Some(&pb))], &[202], true).unwrap_err();
    assert_eq!(e_port["kind"], json!("port_conflict"));
    assert_eq!(e_port["sent"], json!(false));
}

#[test]
fn parse_opts_and_endpoint_rejections_before_spawn() {
    let d = XmlDir::new("arg-refuse");
    let p = m::write_project(&d.0.join("a"), "A", &m::ProjectSpec::default());
    let proj = pstr(&p);
    let uv4_missing = pstr(&d.0.join("missing-uv4").join("UV4.exe"));

    for bad_t in ["-b", "--rebuild", "/f", "-j0", "-cr"] {
        let args = m_vec(&[proj.as_str(), "-t", bad_t, "--uv4", uv4_missing.as_str()]);
        let e = execute("127.0.0.1", 4823, "build", &args).unwrap_err();
        assert_eq!(e["exit_code"], json!(2), "bad target {bad_t}: {e}");
        assert_eq!(e["sent"], json!(false));
        assert_eq!(e["ok"], json!(false));
        assert!(e["kind"].is_string() && e["stage"].is_string() && e["error"].is_string());
    }
    for t_form in [vec!["--target", "-t"], vec!["--target=-t"]] {
        let mut v = vec![proj.as_str()];
        v.extend(t_form);
        v.extend(["--uv4", uv4_missing.as_str()]);
        let e = execute("127.0.0.1", 4823, "build", &m_vec(&v)).unwrap_err();
        assert_eq!(e["exit_code"], json!(2));
        assert_eq!(e["sent"], json!(false));
    }

    let args = m_vec(&[
        proj.as_str(),
        "-t",
        "Debug_1",
        "--uv4",
        uv4_missing.as_str(),
    ]);
    let e_uv4 = execute("127.0.0.1", 4823, "build", &args).unwrap_err();
    assert_eq!(e_uv4["kind"], json!("uv4_not_found"));
    assert_eq!(e_uv4["exit_code"], json!(2));
    assert_eq!(e_uv4["sent"], json!(false));

    for (host, port, cmd) in [
        ("192.0.2.55", 4823u16, "build"),
        ("127.0.0.1", 4824u16, "build"),
        ("10.0.0.2", 4824u16, "flash"),
        ("127.0.0.1", 40001u16, "flash"),
    ] {
        let e = execute(host, port, cmd, &m_vec(&["not_exist.uvprojx"])).unwrap_err();
        assert_eq!(
            e["kind"],
            json!("unsupported_endpoint"),
            "{host}:{port} {cmd}"
        );
        assert_eq!(e["exit_code"], json!(2));
        assert_eq!(e["sent"], json!(false));
    }
    let e_host = execute("192.0.2.20", 4823, "launch", &m_vec(&[proj.as_str()])).unwrap_err();
    assert_eq!(e_host["exit_code"], json!(2));
    assert_eq!(e_host["sent"], json!(false));

    let e_conf = execute(
        "127.0.0.1",
        4823,
        "flash",
        &m_vec(&["a.uvprojx", "--confirm", "build"]),
    )
    .unwrap_err();
    assert_eq!(e_conf["exit_code"], json!(2));
    assert_eq!(e_conf["sent"], json!(false));

    let e_dup_opt = execute(
        "127.0.0.1",
        4823,
        "build",
        &m_vec(&[proj.as_str(), "-t", "A", "--target", "B"]),
    )
    .unwrap_err();
    assert_eq!(e_dup_opt["exit_code"], json!(2));
}

fn m_vec(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn project_lock_blocks_concurrent_operation() {
    let rig = m::TestRig::new("lock");
    let p = m::write_project(
        &rig.project_dir("proj"),
        "LockP",
        &m::ProjectSpec::default(),
    );
    let model = ProjectModel::load(&pstr(&p)).unwrap();
    let held = proc::acquire_project_lock(&model.path, "test").expect("第一次加锁成功");
    let e = proc::acquire_project_lock(&model.path, "test")
        .err()
        .expect("第二次加锁应失败");
    assert_eq!(e["kind"], json!("project_busy"));
    assert_eq!(e["sent"], json!(false));

    let e_build = execute(
        "127.0.0.1",
        4823,
        "build",
        &m_vec(&[
            pstr(&p).as_str(),
            "-t",
            "Debug_1",
            "--uv4",
            rig.uv4_str().as_str(),
        ]),
    )
    .unwrap_err();
    assert_eq!(e_build["kind"], json!("project_busy"));
    assert_eq!(e_build["sent"], json!(false));
    assert_eq!(rig.call_count(), 0);
    drop(held);
}

#[test]
#[cfg(windows)]
fn verify_open_end_to_end_with_fake_uv4() {
    let rig = m::TestRig::new("verify-open-e2e");
    let pa = m::write_project(
        &rig.project_dir("目录甲"),
        "项目A",
        &m::ProjectSpec::default(),
    );
    let pb = m::write_project(
        &rig.project_dir("目录乙"),
        "项目B",
        &m::ProjectSpec::default(),
    );
    let port_a = m::free_loopback_port();
    let port_b = m::free_loopback_port();

    let la = execute(
        "127.0.0.1",
        port_a,
        "launch",
        &m_vec(&[
            pstr(&pa).as_str(),
            "--uv4",
            rig.uv4_str().as_str(),
            "--allow-multi",
            "--timeout",
            "15",
        ]),
    )
    .expect("假 UV4 A 启动应通过核验");
    let pid_a = la["pid"].as_u64().unwrap() as u32;
    assert!(la["reused"].as_bool() == Some(false));

    let lb = execute(
        "127.0.0.1",
        port_b,
        "launch",
        &m_vec(&[
            pstr(&pb).as_str(),
            "--uv4",
            rig.uv4_str().as_str(),
            "--allow-multi",
            "--timeout",
            "15",
        ]),
    )
    .expect("假 UV4 B 启动应通过核验");
    let pid_b = lb["pid"].as_u64().unwrap() as u32;

    assert!(verify_open(&pstr(&pa), port_a).is_ok());
    assert!(verify_open(&pstr(&pb), port_b).is_ok());
    assert_eq!(
        verify_open(&pstr(&pa), port_b).unwrap_err()["kind"],
        json!("port_owner_mismatch")
    );
    assert_eq!(
        verify_open(&pstr(&pb), port_a).unwrap_err()["kind"],
        json!("port_owner_mismatch")
    );
    let free_port = m::free_loopback_port();
    assert_eq!(
        verify_open(&pstr(&pa), free_port).unwrap_err()["kind"],
        json!("port_not_listening")
    );
    assert!(m::pid_alive(pid_a) && m::pid_alive(pid_b));
}

#[cfg(windows)]
fn run_fake_build_log(
    tag: &str,
    log_text: &str,
    uv4_exit: i32,
    rewrite_axf: bool,
    gbk: bool,
) -> serde_json::Value {
    let rig = m::TestRig::new(tag);
    let t = m::TargetSpec {
        create_hex_file: "0".into(),
        ..Default::default()
    };
    let p = m::write_project(
        &rig.project_dir("中文 目录"),
        "日志 工程",
        &m::ProjectSpec {
            targets: vec![t],
            ..Default::default()
        },
    );
    let model = ProjectModel::load(&pstr(&p)).unwrap();
    let axf = model.targets[0]
        .candidate_artifacts(&model.dir, false)
        .unwrap()[0]
        .1
        .clone();
    fs::create_dir_all(axf.parent().unwrap()).unwrap();
    fs::write(&axf, b"previous-axf").unwrap();
    let exit_s = uv4_exit.to_string();
    let enc = if gbk { "gbk" } else { "utf-8" };
    let write_s = format!("{}\tnew-axf-image", axf.to_string_lossy());
    let uv4_s = rig.uv4_str();
    let proj_s = pstr(&p);
    let args = m_vec(&[&proj_s, "-t", "Debug_1", "--uv4", &uv4_s]);
    if rewrite_axf {
        rig.scenario(&[
            ("log_text", log_text),
            ("log_encoding", enc),
            ("exit_code", &exit_s),
            ("write_file_1", &write_s),
        ]);
    } else {
        rig.scenario(&[
            ("log_text", log_text),
            ("log_encoding", enc),
            ("exit_code", &exit_s),
        ]);
    }
    execute("127.0.0.1", 4823, "build", &args).unwrap_or_else(|e| e)
}

#[test]
#[cfg(windows)]
fn build_log_multi_summary_warning_success_uses_final_target_summary() {
    // 先出现一个其它/中间汇总 0 Warning，再出现单文件 1 warning, 0 errors，最后才是本目标 0 Error(s), 1 Warning(s)。
    let log = concat!(
        "Build target 'Alpha 甲'\n",
        "\".\\Old\\Other.axf\" - 0 Error(s), 0 Warning(s).\n",
        "compiling main.c...\n",
        "源 代码\\main.c(7): warning: #1-D: last line without newline\n",
        "源 代码\\main.c: 1 warning, 0 errors\n",
        "linking...\n",
        "Finished: 0 information, 1 warning and 0 error messages.\n",
        "\".\\Build\\Alpha\\AlphaOut.axf\" - 0 Error(s), 1 Warning(s).\n",
        "Build Time Elapsed:  00:00:01\n",
    );
    let out = run_fake_build_log("log-multi-warn-ok", log, 1, true, true);
    assert_eq!(out["ok"], json!(true), "{out}");
    assert_eq!(out["status"], json!("warning"), "{out}");
    assert_eq!(out["log_encoding"], json!("gbk"));
    assert_eq!(out["log_lossy"], json!(false));
    assert_eq!(out["uv4_exit_code"], json!(1));
    assert_eq!(out["summary_errors"], json!(0));
    assert_eq!(out["summary_warnings"], json!(1));
    assert_eq!(out["error_count"], json!(0));
    assert_eq!(out["warning_count"], json!(1));
    assert_eq!(out["log_contradiction"], json!(false));
    assert_eq!(out["errors"], json!([]));
    assert_eq!(out["warnings"].as_array().unwrap().len(), 1, "{out}");
    assert!(out["warnings"][0]
        .as_str()
        .unwrap()
        .contains("last line without newline"));
    assert!(out["warnings"][0]
        .as_str()
        .unwrap()
        .contains("源 代码\\main.c(7)"));
    assert_eq!(out["artifacts_updated"], json!(true));
}

#[test]
#[cfg(windows)]
fn build_log_per_file_summaries_never_mask_final_error_or_fake_contradiction() {
    // 真实 02-variantB 形态：单文件报 0 errors，但链接报 L6236E，最终目标汇总 1 Error(s), 1 Warning(s)，退出码 2。
    let log = concat!(
        "Build target 'Alpha 甲'\n",
        "compiling main.c...\n",
        "源 代码\\main.c(7): warning: #1-D: last line of file ends without a newline\n",
        "源 代码\\main.c: 1 warning, 0 errors\n",
        "linking...\n",
        ".\\Build\\Alpha\\AlphaOut.sct(7): error: L6236E: No section matches selector\n",
        "Finished: 2 information, 1 warning and 1 error messages.\n",
        "\".\\Build\\Alpha\\AlphaOut.axf\" - 1 Error(s), 1 Warning(s).\n",
        "Target not created.\n",
    );
    let out = run_fake_build_log("log-variantb-contradiction-fix", log, 2, false, true);
    assert_eq!(out["ok"], json!(false), "{out}");
    assert_eq!(out["kind"], json!("uv4_build_failed"), "{out}");
    assert_eq!(out["log_contradiction"], json!(false), "{out}");
    assert_eq!(out["uv4_exit_code"], json!(2));
    assert_eq!(out["summary_errors"], json!(1));
    assert_eq!(out["summary_warnings"], json!(1));
    assert_eq!(out["error_count"], json!(1));
    assert_eq!(out["warning_count"], json!(1));
    let errs: Vec<&str> = out["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("L6236E"), "{errs:?}");
    assert_eq!(out["warnings"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["artifacts"][0]["status"], json!("stale_possible"));
    assert_eq!(out["artifacts"][0]["may_be_stale"], json!(true));

    // 多个单文件统计（1 error、2 errors）后接最终目标汇总 3 Error(s), 2 Warning(s)。
    let multi_log = concat!(
        "compiling a.c...\n",
        "a.c(10): error: #20 identifier a_missing not found\n",
        "a.c: 0 warnings, 1 error\n",
        "compiling b.c...\n",
        "b.c(20): error: #5 cannot open source input file\n",
        "b.c(21): warning: #177-D: declared but not used\n",
        "b.c(22): error: #18 expected a declaration\n",
        "b.c(23): warning: #550-D: variable was set but never used\n",
        "b.c: 2 warnings, 2 errors\n",
        "linking...\n",
        "Finished: 1 information, 2 warning and 3 error messages.\n",
        "\"App.axf\" - 3 Error(s), 2 Warning(s).\n",
    );
    let multi = run_fake_build_log("log-multi-file-counts", multi_log, 2, false, false);
    assert_eq!(multi["kind"], json!("uv4_build_failed"), "{multi}");
    assert_eq!(multi["log_contradiction"], json!(false), "{multi}");
    assert_eq!(multi["summary_errors"], json!(3));
    assert_eq!(multi["summary_warnings"], json!(2));
    assert_eq!(multi["error_count"], json!(3));
    assert_eq!(multi["warning_count"], json!(2));
    assert_eq!(multi["errors"].as_array().unwrap().len(), 3, "{multi}");
    assert_eq!(multi["warnings"].as_array().unwrap().len(), 2, "{multi}");
}

#[test]
#[cfg(windows)]
fn build_log_clean_finished_summary_and_real_error_contradiction_still_enforced() {
    let clean_log = concat!(
        "Build target 'Clean'\n",
        "compiling main.c...\n",
        "main.c: 0 warnings, 0 errors\n",
        "linking...\n",
        "Finished: 0 information, 0 warning and 0 error messages.\n",
        "\".\\Out\\Template.axf\" - 0 Error(s), 0 Warning(s).\n",
    );
    let clean = run_fake_build_log("log-clean-finished", clean_log, 0, true, true);
    assert_eq!(clean["ok"], json!(true), "{clean}");
    assert_eq!(clean["status"], json!("ok"), "{clean}");
    assert_eq!(clean["error_count"], json!(0));
    assert_eq!(clean["warning_count"], json!(0));
    assert_eq!(clean["errors"], json!([]));
    assert_eq!(clean["warnings"], json!([]));

    // 真正正文 error 与最终 0 Error(s) 汇总冲突仍必须判 build_log_contradiction，不能被摘要排除掩盖。
    let contra = run_fake_build_log(
        "log-true-contradiction-kept",
        "compiling main.c...\nmain.c(7): error: #20 identifier missing\n\"Template.axf\" - 0 Error(s), 0 Warning(s).\n",
        0,
        false,
        false,
    );
    assert_eq!(contra["kind"], json!("build_log_contradiction"), "{contra}");
    assert_eq!(contra["log_contradiction"], json!(true));
    assert_eq!(contra["errors"].as_array().unwrap().len(), 1);
}
