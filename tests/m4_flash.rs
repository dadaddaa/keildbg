//! M5 flash 与 check_enter 门禁离线集成测试。
//! 全部经公开 run_cli 调用，自动携带 --json 与 --confirm；仅用隔离假 UV4 与随机回环端口。

#[allow(dead_code)]
#[path = "m4_common/mod.rs"]
mod m;

use m::{sha256_hex_bytes, ProjectSpec, TargetSpec, TestRig};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn sv(v: &[&str]) -> Vec<String> {
    m::strings(v)
}

fn pstr(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// 经公开 run_cli 调用（project 为私有模块），并核对退出码/JSON 契约一致。
fn call_cli(host: &str, port: u16, cmd: &str, args: &[String]) -> Result<Value, Value> {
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
        "CLI 与 JSON exit_code 不一致: {}",
        r.stdout
    );
    if r.value["ok"].as_bool() == Some(true) {
        assert_eq!(r.exit_code, 0);
        Ok(r.value)
    } else {
        Err(r.value)
    }
}

struct FlashCase {
    proj: PathBuf,
    proj_s: String,
    uv4_s: String,
    target: String,
    axf: PathBuf,
    hex: PathBuf,
    axf_sha: String,
    hex_sha: String,
    good_flash_log: String,
}

fn make_case(tag: &str, t: TargetSpec, write_uvoptx: bool) -> (TestRig, FlashCase) {
    let rig = TestRig::new(tag);
    let name = t.name.clone();
    let proj = m::write_project(
        &rig.project_dir("Demo 中文工程 (测试)"),
        "示例工程",
        &ProjectSpec {
            targets: vec![t],
            write_uvoptx,
            gbk: false,
        },
    );
    let out_dir = proj.parent().unwrap().join("Out");
    fs::create_dir_all(&out_dir).unwrap();
    let axf = out_dir.join("Template.axf");
    let hex = out_dir.join("Template.hex");
    fs::write(&axf, b"approved-axf-payload-v1").unwrap();
    fs::write(&hex, b"hex-image-different-bytes").unwrap();
    let axf_sha = sha256_hex_bytes(&fs::read(&axf).unwrap());
    let hex_sha = sha256_hex_bytes(&fs::read(&hex).unwrap());
    let good_flash_log = format!(
        "Load \"{}\"\nErase Done.\nProgramming Done.\nVerify OK.\nFlash Load finished at 12:00:00\n",
        axf.to_string_lossy()
    );
    rig.scenario(&[("log_text", &good_flash_log), ("exit_code", "0")]);
    let case = FlashCase {
        proj_s: pstr(&proj),
        uv4_s: rig.uv4_str(),
        target: name,
        proj,
        axf,
        hex,
        axf_sha,
        hex_sha,
        good_flash_log,
    };
    (rig, case)
}
fn flash_args(c: &FlashCase, probe: &str) -> Vec<String> {
    sv(&[
        c.proj_s.as_str(),
        "-t",
        c.target.as_str(),
        "--device",
        "STM32F407VE",
        "--probe",
        probe,
        "--board",
        "Demo-测试板-A",
        "--sha256",
        c.axf_sha.as_str(),
        "--uv4",
        c.uv4_s.as_str(),
    ])
}

#[test]
fn flash_keil_524_joined_verify_and_failure_precedence() {
    let (rig, c) = make_case("flash-joined", TargetSpec::default(), true);
    let args = flash_args(&c, "ST-LINKIII-KEIL_SWO");
    // Simulate concatenated status messages from the probe driver.
    let joined = "Erase Done.Programming Done.Verify OK.* JLink Info: Setting AIRCR.SYSRESETREQ";
    let replay = |text: &str| {
        let log = format!("Load \"{}\"\r\n{text}\r\nApplication running ...\r\nFlash Load finished at 12:00:00\r\n", c.axf.display());
        rig.scenario(&[("log_text", &log), ("exit_code", "0")]);
        call_cli("127.0.0.1", 4823, "flash", &args)
    };
    let ok = replay(joined).unwrap();
    assert_eq!(ok["device_verify_reported"], json!(true));
    assert_eq!(ok["tool"]["device_verify_reported"], json!(true));
    assert_eq!(ok["board_verified"], json!(false));
    let missing = replay("Erase Done.Programming Done.Not Verify OK.").unwrap();
    assert_eq!(missing["device_verify_reported"], json!(false));
    for failure in ["Verify failed.", "Flash Download failed."] {
        let bad = replay(&format!("{joined}\r\n{failure}")).unwrap_err();
        assert_eq!(bad["device_verify_reported"], json!(false));
        assert_eq!(bad["tool_success"], json!(false));
    }
    assert_eq!(rig.call_count(), 4);
}

#[test]
fn flash_success_axf_only_and_three_layers_and_verify_flag() {
    let (rig, c) = make_case("flash-ok", TargetSpec::default(), true);

    // 1) 有明确 Verify OK. -> device_verify_reported=true；板上验证仍 false。
    let ok = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&c, "ST-LINKIII-KEIL_SWO"),
    )
    .expect("完整指纹+AXF+Verify OK 的假烧录应成功");
    assert_eq!(ok["ok"], json!(true));
    assert_eq!(ok["exit_code"], json!(0));
    assert_eq!(ok["sent"], json!(true));
    assert_eq!(ok["retried"], json!(false));
    assert_eq!(ok["tool_success"], json!(true));
    assert_eq!(ok["tool"]["success"], json!(true));
    assert_eq!(ok["tool"]["uv4_exit_code"], json!(0));
    assert_eq!(ok["uv4_exit_code"], json!(0));
    assert_eq!(ok["device_verify_reported"], json!(true));
    assert_eq!(ok["tool"]["device_verify_reported"], json!(true));
    assert_eq!(ok["verification"]["ok"], json!(true));
    assert_eq!(ok["verification"]["artifact_kind"], json!("axf"));
    assert_eq!(ok["verification"]["sha256_after"], json!(c.axf_sha));
    assert_ne!(ok["verification"]["sha256_after"], json!(c.hex_sha));
    assert_eq!(ok["board_verified"], json!(false));
    assert_eq!(ok["board"]["verified"], json!(false));
    assert_eq!(ok["board"]["board_label"], json!("Demo-测试板-A"));
    assert_eq!(ok["board"]["physical_board_verified"], json!(false));
    assert_eq!(ok["built_automatically"], json!(false));
    assert_eq!(rig.call_count(), 1);
    let line0 = rig.call_lines()[0].clone();
    let argv: Vec<&str> = line0.split('\t').collect();
    assert_eq!(argv.len(), 8);
    assert_eq!(argv[1], "-f");
    assert!(!argv.contains(&"-b"), "flash 只用 -f 不自动编译: {line0}");

    // 2) 只有 Programming Done / Flash Load finished，无 Verify OK：工具可成功，但 device_verify_reported 必须 false。
    let log_no_verify = format!(
        "Load \"{}\"\nErase Done.\nProgramming Done.\nFlash Load finished at 12:01:00\n",
        c.axf.to_string_lossy()
    );
    rig.scenario(&[("log_text", &log_no_verify), ("exit_code", "0")]);
    let ok2 = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&c, "ST-LINKIII-KEIL_SWO.dll"),
    )
    .unwrap();
    assert_eq!(ok2["tool_success"], json!(true));
    assert_eq!(ok2["device_verify_reported"], json!(false));
    assert_eq!(ok2["board"]["verified"], json!(false));
    assert_eq!(rig.call_count(), 2);
}

#[test]
fn flash_debug_driver_quirk_only_selected_pmon_exact_match() {
    let (rig, c) = make_case("flash-driver-quirk", TargetSpec::default(), true);
    // 注入历史未选探针注册表项（模拟 TargetDriverDllRegistry 残留 JL2CM3），不得被当作当前探针。
    let opt_path = c.proj.with_extension("uvoptx");
    let mut opt_txt = fs::read_to_string(&opt_path).unwrap();
    opt_txt = opt_txt.replace(
        "</TargetOption>",
        "<TargetDriverDllRegistry><SetRegEntry><Key>JL2CM3</Key><Name>Segger\\JL2CM3.dll -SN123456</Name></SetRegEntry></TargetDriverDllRegistry></TargetOption>",
    );
    fs::write(&opt_path, opt_txt).unwrap();

    for bad_probe in [
        "UL2CM3",
        "ul2cm3.dll",
        "ST-LINK",
        "ST-LINKIII",
        "LINKIII-KEIL",
        "JL2CM3",
        "jl2cm3",
        "123456",
    ] {
        let e = call_cli("127.0.0.1", 4823, "flash", &flash_args(&c, bad_probe))
            .expect_err(&format!("非当前有效驱动/子串 {bad_probe} 必须拒绝"));
        assert_eq!(e["sent"], json!(false), "{bad_probe}");
        assert_eq!(e["exit_code"], json!(2), "参数约束拒绝 exit_code=2: {e}");
        assert_eq!(e["board_verified"], json!(false));
    }
    assert_eq!(rig.call_count(), 0, "所有探针约束拒绝都不启动 UV4");

    for good_probe in [
        "ST-LINKIII-KEIL_SWO",
        "ST-LINKIII-KEIL_SWO.dll",
        r"STLink\ST-LINKIII-KEIL_SWO.dll",
        "stlink/st-linkiii-keil_swo.dll",
    ] {
        let ok = call_cli("127.0.0.1", 4823, "flash", &flash_args(&c, good_probe))
            .expect("当前有效 pMon 的精确写法可通过");
        assert_eq!(ok["ok"], json!(true));
    }
    assert_eq!(rig.call_count(), 4);
}

#[test]
fn flash_probe_unknown_u_sim_and_missing_uvoptx_fail_closed() {
    for (tag, t, write_opt) in [
        (
            "usim1",
            TargetSpec {
                u_sim: "1".into(),
                ..Default::default()
            },
            true,
        ),
        (
            "usim_miss",
            TargetSpec {
                u_sim: String::new(),
                ..Default::default()
            },
            true,
        ),
        (
            "pmon_empty",
            TargetSpec {
                p_mon: String::new(),
                ..Default::default()
            },
            true,
        ),
        ("no_uvoptx", TargetSpec::default(), false),
        (
            "opt_missing_target",
            TargetSpec {
                include_in_uvoptx: false,
                ..Default::default()
            },
            true,
        ),
    ] {
        let (rig, c) = make_case(tag, t, write_opt);
        if tag == "usim_miss" {
            let p = fs::read_to_string(c.proj.with_extension("uvoptx"))
                .unwrap()
                .replace("<uSim></uSim>", "");
            fs::write(c.proj.with_extension("uvoptx"), p).unwrap();
        }
        let e = call_cli(
            "127.0.0.1",
            4823,
            "flash",
            &flash_args(&c, "ST-LINKIII-KEIL_SWO"),
        )
        .expect_err("探针状态不明必须拒绝");
        assert_eq!(e["sent"], json!(false), "case {tag}");
        assert_eq!(e["board_verified"], json!(false), "case {tag}");
        assert_eq!(rig.call_count(), 0, "case {tag} 不得启动 UV4");
    }
}

#[test]
fn flash_required_flags_switch_targets_board_and_device_checks() {
    let (rig, c) = make_case("flash-args", TargetSpec::default(), true);
    let good = flash_args(&c, "ST-LINKIII-KEIL_SWO");

    for omit in ["-t", "--device", "--probe", "--board", "--sha256"] {
        let mut filtered = Vec::new();
        let mut i = 0;
        while i < good.len() {
            if good[i] == omit {
                i += 2;
                continue;
            }
            filtered.push(good[i].clone());
            i += 1;
        }
        let e = call_cli("127.0.0.1", 4823, "flash", &filtered)
            .expect_err(&format!("缺 {omit} 必须拒绝"));
        assert_eq!(e["exit_code"], json!(2), "缺 {omit}: {e}");
        assert_eq!(e["sent"], json!(false));
        assert_eq!(e["board_verified"], json!(false));
    }
    assert_eq!(rig.call_count(), 0);

    let e_all = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &sv(&[c.proj_s.as_str(), "--uv4", c.uv4_s.as_str()]),
    )
    .unwrap_err();
    assert_eq!(e_all["exit_code"], json!(2));
    assert!(e_all["problems"].as_array().unwrap().len() >= 5);

    for sw in ["-b", "-r", "-f", "-j0", "-t", "--rebuild"] {
        let mut a = good.clone();
        a[1] = "--target".into();
        a[2] = sw.into();
        let e = call_cli("127.0.0.1", 4823, "flash", &a).unwrap_err();
        assert_eq!(e["exit_code"], json!(2), "target {sw} 应拒绝: {e}");
        assert_eq!(e["sent"], json!(false));
    }
    for eq_t in ["--target=-b", "--target=-j0", "--target=/f"] {
        let mut a = vec![c.proj_s.clone(), eq_t.to_string()];
        a.extend(good[3..].iter().cloned());
        let e = call_cli("127.0.0.1", 4823, "flash", &a).unwrap_err();
        assert_eq!(e["exit_code"], json!(2), "{eq_t} 应拒绝");
        assert_eq!(e["sent"], json!(false));
    }

    for bad_board in ["STM32F407VE", "stm32f407ve"] {
        let mut a = good.clone();
        let idx = a.iter().position(|x| x == "--board").unwrap();
        a[idx + 1] = bad_board.into();
        let e = call_cli("127.0.0.1", 4823, "flash", &a).unwrap_err();
        assert_eq!(e["exit_code"], json!(2));
        assert_eq!(e["sent"], json!(false));
    }
    let mut a_dev = good.clone();
    let didx = a_dev.iter().position(|x| x == "--device").unwrap();
    a_dev[didx + 1] = "STM32F103C8".into();
    assert_eq!(
        call_cli("127.0.0.1", 4823, "flash", &a_dev).unwrap_err()["sent"],
        json!(false)
    );

    let mut a_target = good.clone();
    a_target[2] = "OtherTarget".into();
    let e_nf = call_cli("127.0.0.1", 4823, "flash", &a_target).unwrap_err();
    assert_eq!(e_nf["kind"], json!("target_not_found"));
    assert_eq!(e_nf["sent"], json!(false));
    assert_eq!(rig.call_count(), 0);

    for (h, p) in [("192.0.2.77", 4823u16), ("127.0.0.1", 49999u16)] {
        let e = call_cli(h, p, "flash", &good).unwrap_err();
        assert_eq!(e["kind"], json!("unsupported_endpoint"));
        assert_eq!(e["exit_code"], json!(2));
        assert_eq!(e["sent"], json!(false));
    }
    assert_eq!(rig.call_count(), 0);
}

#[test]
fn flash_rejects_hex_substitution_wrong_artifact_and_hash_mismatch() {
    let (rig, c) = make_case("flash-artifact-hash", TargetSpec::default(), true);
    let base = flash_args(&c, "ST-LINKIII-KEIL_SWO");

    let mut a_hex = base.clone();
    a_hex.push("--artifact".into());
    a_hex.push(pstr(&c.hex));
    let e1 = call_cli("127.0.0.1", 4823, "flash", &a_hex).unwrap_err();
    assert_eq!(e1["exit_code"], json!(2));
    assert_eq!(e1["sent"], json!(false));

    let mut a_hexsha = base.clone();
    let sidx = a_hexsha.iter().position(|x| x == "--sha256").unwrap();
    a_hexsha[sidx + 1] = c.hex_sha.clone();
    let e2 = call_cli("127.0.0.1", 4823, "flash", &a_hexsha).unwrap_err();
    assert_eq!(e2["kind"], json!("artifact_hash_mismatch"));
    assert_eq!(e2["sent"], json!(false));
    assert_eq!(e2["actual_sha256"], json!(c.axf_sha));
    assert_eq!(e2["expected_sha256"], json!(c.hex_sha));

    let other_dir = c.proj.parent().unwrap().join("OtherDir");
    fs::create_dir_all(&other_dir).unwrap();
    let other_axf = other_dir.join("Template.axf");
    fs::write(&other_axf, b"other-axf").unwrap();
    let mut a_other = base.clone();
    a_other.push("--artifact".into());
    a_other.push(pstr(&other_axf));
    assert_eq!(
        call_cli("127.0.0.1", 4823, "flash", &a_other).unwrap_err()["sent"],
        json!(false)
    );

    let mut a_good_explicit = base.clone();
    a_good_explicit.push("--artifact".into());
    a_good_explicit.push(pstr(&c.axf));
    assert!(call_cli("127.0.0.1", 4823, "flash", &a_good_explicit).is_ok());
    assert_eq!(rig.call_count(), 1);
}

#[test]
fn flash_ambiguous_artifact_and_external_tools_and_userprogs_rejected() {
    let (rig, c) = make_case(
        "flash-no-exe-config",
        TargetSpec {
            create_executable: "0".into(),
            ..Default::default()
        },
        true,
    );
    let e1 = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&c, "ST-LINKIII-KEIL_SWO"),
    )
    .unwrap_err();
    assert_eq!(e1["sent"], json!(false));
    assert_eq!(e1["board_verified"], json!(false));

    for t in [
        TargetSpec {
            use_external_tool: "1".into(),
            ..Default::default()
        },
        TargetSpec {
            use_target_dll: "0".into(),
            ..Default::default()
        },
        TargetSpec {
            flash_util_spec: "my_prog.exe".into(),
            ..Default::default()
        },
        TargetSpec {
            user_prog_before_make: Some("post_script.exe".into()),
            ..Default::default()
        },
    ] {
        let (r, cc) = make_case("flash-cfg-refuse", t, true);
        let mut a = flash_args(&cc, "ST-LINKIII-KEIL_SWO");
        a.push("--allow-user-programs".into());
        let e = call_cli("127.0.0.1", 4823, "flash", &a).unwrap_err();
        assert_eq!(e["kind"], json!("unsafe_flash_config"), "{e}");
        assert_eq!(e["sent"], json!(false));
        assert_eq!(e["exit_code"], json!(1));
        assert_eq!(e["board_verified"], json!(false));
        assert_eq!(r.call_count(), 0);
    }

    let proj_path = c.proj.clone();
    let txt = fs::read_to_string(&proj_path)
        .unwrap()
        .replace("<UseExternalTool>0</UseExternalTool>", "");
    fs::write(&proj_path, txt).unwrap();
    let e_missing_ut = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&c, "ST-LINKIII-KEIL_SWO"),
    )
    .unwrap_err();
    assert_eq!(e_missing_ut["sent"], json!(false));
    assert_eq!(e_missing_ut["kind"], json!("unsafe_flash_config"));

    let proj2 = m::write_project(
        &rig.project_dir("bad-out"),
        "bad",
        &ProjectSpec {
            targets: vec![TargetSpec {
                output_name: "sub/Name".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let mut c_bad = c;
    c_bad.proj_s = pstr(&proj2);
    let e_bad_out = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&c_bad, "ST-LINKIII-KEIL_SWO"),
    )
    .unwrap_err();
    assert_eq!(e_bad_out["sent"], json!(false));
    assert_eq!(rig.call_count(), 0);
}

#[test]
fn flash_false_success_and_log_contradiction_regressions() {
    let (rig, c) = make_case("flash-fake-success", TargetSpec::default(), true);
    let args = flash_args(&c, "ST-LINKIII-KEIL_SWO");

    rig.scenario(&[("delete_log", "1"), ("exit_code", "0")]);
    let e1 = call_cli("127.0.0.1", 4823, "flash", &args).unwrap_err();
    assert_eq!(e1["kind"], json!("flash_log_missing_or_empty"), "{e1}");
    assert_eq!(e1["sent"], json!(true));
    assert_eq!(e1["tool_success"], json!(false));
    assert_eq!(e1["device_verify_reported"], json!(false));
    assert_eq!(e1["board_verified"], json!(false));

    let wrong_log =
        "Load \"D:\\other\\otherTemplate.axf\"\nVerify OK.\nFlash Load finished at 12:00:00\n";
    rig.scenario(&[("log_text", wrong_log), ("exit_code", "0")]);
    let e2 = call_cli("127.0.0.1", 4823, "flash", &args).unwrap_err();
    assert_eq!(e2["kind"], json!("flash_log_unconfirmed"), "{e2}");
    assert_eq!(e2["tool_success"], json!(false));

    let conflict_log = format!(
        "Load \"{}\"\nVerify OK.\nFlash Download failed.\n",
        c.axf.to_string_lossy()
    );
    rig.scenario(&[("log_text", &conflict_log), ("exit_code", "0")]);
    let e3 = call_cli("127.0.0.1", 4823, "flash", &args).unwrap_err();
    assert_eq!(e3["kind"], json!("flash_log_contradiction"), "{e3}");
    assert_eq!(e3["device_verify_reported"], json!(false));
    assert_eq!(e3["tool_success"], json!(false));

    let vfail_log = format!(
        "Load \"{}\"\nProgramming Done.\nVerify failed.\n",
        c.axf.to_string_lossy()
    );
    rig.scenario(&[("log_text", &vfail_log), ("exit_code", "0")]);
    let e4 = call_cli("127.0.0.1", 4823, "flash", &args).unwrap_err();
    assert_eq!(e4["device_verify_reported"], json!(false));
    assert_eq!(e4["tool_success"], json!(false));
    assert_eq!(rig.call_count(), 4);
}

#[test]
fn flash_verification_distinguishes_tool_success_from_mismatch() {
    // 子用例 A：烧录过程中 .uvprojx 被改动 -> 工具成功 + Verify OK，但配置一致性失败。
    let (rig_a, ca) = make_case("flash-cfg-mutate", TargetSpec::default(), true);
    let orig_xml = fs::read_to_string(&ca.proj).unwrap();
    let modified_xml = orig_xml.replace("STM32F407VE", "STM32F407VG");
    assert_ne!(orig_xml, modified_xml);
    rig_a.scenario(&[
        ("log_text", &ca.good_flash_log),
        ("write_file_1", &format!("{}\t{}", ca.proj_s, modified_xml)),
        ("exit_code", "0"),
    ]);
    let e_cfg = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&ca, "ST-LINKIII-KEIL_SWO"),
    )
    .unwrap_err();
    assert_eq!(e_cfg["kind"], json!("flash_verification_failed"), "{e_cfg}");
    assert_eq!(e_cfg["stage"], json!("flash_verify"));
    assert_eq!(
        e_cfg["tool_success"],
        json!(true),
        "工具成功与校验失败必须分开报告"
    );
    assert_eq!(e_cfg["device_verify_reported"], json!(true));
    assert_eq!(e_cfg["verification"]["ok"], json!(false));
    assert_eq!(e_cfg["verification"]["config_unchanged"], json!(false));
    assert_eq!(e_cfg["board"]["verified"], json!(false));
    assert_eq!(rig_a.call_count(), 1);

    // 子用例 B：烧录过程中 AXF 内容被改动 -> 工具成功，但指定产物指纹前后不一致。
    let (rig_b, cb) = make_case("flash-axf-mutate", TargetSpec::default(), true);
    rig_b.scenario(&[
        ("log_text", &cb.good_flash_log),
        (
            "write_file_1",
            &format!("{}\ttampered-axf-during-flash", pstr(&cb.axf)),
        ),
        ("exit_code", "0"),
    ]);
    let e_axf = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&cb, "ST-LINKIII-KEIL_SWO"),
    )
    .unwrap_err();
    assert_eq!(e_axf["kind"], json!("flash_verification_failed"));
    assert_eq!(e_axf["tool_success"], json!(true));
    assert_eq!(e_axf["verification"]["artifact_unchanged"], json!(false));
    assert_eq!(e_axf["board"]["verified"], json!(false));
    assert_eq!(rig_b.call_count(), 1);
}

#[test]
fn flash_timeout_and_nonzero_exit_never_retry_and_keep_raw_code() {
    // 超时：进程树终止 + 有界管道等待，绝不重发。
    let (rig, c) = make_case("flash-timeout", TargetSpec::default(), true);
    rig.scenario(&[
        (
            "log_text",
            &format!("Load \"{}\"\n", c.axf.to_string_lossy()),
        ),
        ("spawn_child_sleeper", "1"),
        ("sleep_ms", "15000"),
        ("exit_code", "0"),
    ]);
    let mut a = flash_args(&c, "ST-LINKIII-KEIL_SWO");
    a.extend(sv(&["--timeout", "1"]));
    let t0 = Instant::now();
    let e = call_cli("127.0.0.1", 4823, "flash", &a).expect_err("超时必须失败");
    assert!(
        t0.elapsed().as_secs() < 10,
        "flash 超时回收不应卡死: {:?}",
        t0.elapsed()
    );
    assert_eq!(e["kind"], json!("flash_timeout"), "{e}");
    assert_eq!(e["sent"], json!(true));
    assert_eq!(e["retried"], json!(false));
    assert_eq!(e["do_not_retry"], json!(true));
    assert_eq!(e["board_state_unknown"], json!(true));
    assert_eq!(e["board_verified"], json!(false));
    assert_eq!(e["uv4_exit_code"], Value::Null);
    assert_eq!(e["tool"]["timeout"], json!(true));
    assert_eq!(e["tool"]["uv4_exit_code"], Value::Null);
    assert_eq!(rig.call_count(), 1, "超时后绝不重发 UV4 -f");

    // 非零退出码：保留原始码 3，外层 exit_code=1，sent=true，不重发。
    let (rig2, c2) = make_case("flash-nonzero", TargetSpec::default(), true);
    let flog = format!(
        "Load \"{}\"\nFlash Download failed. Fatal error\n",
        c2.axf.to_string_lossy()
    );
    rig2.scenario(&[("log_text", &flog), ("exit_code", "3")]);
    let e2 = call_cli(
        "127.0.0.1",
        4823,
        "flash",
        &flash_args(&c2, "ST-LINKIII-KEIL_SWO"),
    )
    .unwrap_err();
    assert_eq!(e2["kind"], json!("uv4_flash_failed"));
    assert_eq!(e2["exit_code"], json!(1));
    assert_eq!(e2["uv4_exit_code"], json!(3));
    assert_eq!(e2["tool"]["uv4_exit_code"], json!(3));
    assert_eq!(e2["sent"], json!(true));
    assert_eq!(e2["board_verified"], json!(false));
    assert_eq!(rig2.call_count(), 1);
}

#[test]
fn enter_cli_gate_runs_check_enter_then_verify_open_before_connect() {
    let rig = TestRig::new("enter-gate-order");
    // 占用一个随机回环端口的是普通测试进程（非 UV4），一旦流程越过 verify_open 去尝试 TCP/UVSOCK 连接就会暴露。
    let dummy_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dummy_listener.local_addr().unwrap().port();
    assert_ne!(port, 4823);

    let p_risk = m::write_project(
        &rig.project_dir("risk"),
        "Risk",
        &ProjectSpec {
            targets: vec![TargetSpec {
                ufbd: Some("1".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let p_risk_s = pstr(&p_risk);
    // 1) 未 --allow-download：在 check_enter 阶段拒绝（stage=check_enter, outcome=not_sent, sent=false）。
    let e1 = call_cli(
        "127.0.0.1",
        port,
        "enter",
        &sv(&["--project", p_risk_s.as_str(), "--target", "Debug_1"]),
    )
    .expect_err("UFBD=1 未显式允许时必须拒绝");
    assert_eq!(e1["stage"], json!("check_enter"), "{e1}");
    assert_eq!(e1["sent"], json!(false));
    assert_eq!(e1["outcome"], json!("not_sent"));
    assert!(
        e1["error"]
            .as_str()
            .unwrap()
            .contains("UpdateFlashBeforeDebugging"),
        "{e1}"
    );

    // 2) 带 --allow-download：check_enter 放行后进入 verify_open（因该端口非目标 UV4 监听而拒绝，仍 sent=false）。
    let e2 = call_cli(
        "127.0.0.1",
        port,
        "enter",
        &sv(&[
            "--project",
            p_risk_s.as_str(),
            "--target",
            "Debug_1",
            "--allow-download",
        ]),
    )
    .expect_err("端口不是该工程 UV4 监听，verify_open 应拒绝");
    assert_eq!(e2["stage"], json!("verify_open"), "{e2}");
    assert_eq!(e2["sent"], json!(false));
    assert_eq!(e2["outcome"], json!("not_sent"));

    // 3) UFBD 缺失：fail closed，未 --allow-download 同样在 check_enter 拒绝。
    let p_miss = m::write_project(
        &rig.project_dir("miss"),
        "Miss",
        &ProjectSpec {
            targets: vec![TargetSpec {
                ufbd: None,
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let e3 = call_cli(
        "127.0.0.1",
        port,
        "enter",
        &sv(&["--project", pstr(&p_miss).as_str(), "--target", "Debug_1"]),
    )
    .unwrap_err();
    assert_eq!(e3["stage"], json!("check_enter"));
    assert_eq!(e3["sent"], json!(false));
    assert_eq!(rig.call_count(), 0);
}
