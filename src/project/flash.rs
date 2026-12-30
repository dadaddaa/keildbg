//! flash：UV4 -f 高影响下载，独立于编译，严格绑定目标 AXF 与当前有效驱动。
//!
//! 结果区分三层：tool（UV4 工具执行与原始退出码）、verification（指定 AXF 指纹与工程配置前后一致性）、
//! board（板上功能，本命令不做在线板上验证，恒为 unverified/verified=false）。

use super::model::{probe_driver_tokens, probe_matches, validate_target_name, ProjectModel};
use super::{
    err, err_with, lexical_abs, parse_opts, path_to_os, require_project_arg, same_path,
    sha256_file, valid_sha256_hex, DEFAULT_FLASH_TIMEOUT_SECS,
};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::time::Duration;

/// 按日志 token 精确匹配文件名（取最后一个路径分隔符后的部分），避免 Demo.axf 误中 otherDemo.axf / Demo.axf.bak。
pub(crate) fn log_mentions_exact_axf(log_text: &str, expected_axf_name: &str) -> bool {
    let expected = expected_axf_name.trim().to_ascii_lowercase();
    if expected.is_empty() {
        return false;
    }
    log_text.lines().any(|line| {
        line.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';' | '=' | '<' | '>' | '|'
                )
        })
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            let base = tok.rsplit(['\\', '/']).next().unwrap_or(tok);
            base.eq_ignore_ascii_case(&expected)
        })
    })
}

/// μVision 5.24 may concatenate progress messages and the J-Link reset notice.
/// Accept only complete messages in order, never a substring in arbitrary log text.
pub(crate) fn line_is_verify_ok(line: &str) -> bool {
    let line = line.trim().to_ascii_lowercase();
    let mut rest = line.as_str();
    for prefix in ["erase done.", "programming done."] {
        if let Some(tail) = rest.strip_prefix(prefix) {
            rest = tail.trim_start();
        }
    }
    let Some(tail) = rest.strip_prefix("verify ok") else {
        return false;
    };
    let tail = tail.trim_start();
    tail.is_empty()
        || tail.strip_prefix('.').is_some_and(|suffix| {
            matches!(
                suffix.trim(),
                "" | "* jlink info: setting aircr.sysresetreq"
            )
        })
}

pub(crate) fn run(args: &[String]) -> Result<Value, Value> {
    match run_inner(args) {
        Ok(v) => Ok(v),
        Err(e) => {
            let mut e = e;
            if let Some(m) = e.as_object_mut() {
                m.entry("board_verified".to_string())
                    .or_insert(json!(false));
            }
            Err(e)
        }
    }
}

fn run_inner(args: &[String]) -> Result<Value, Value> {
    let opts = parse_opts("flash", args)?;
    require_project_arg(&opts, "flash")?;
    let model = ProjectModel::load(opts.project.as_deref().unwrap_or(""))
        .map_err(|e| err("project_invalid", "load_project", e, 2, false))?;

    let mut base_problems: Vec<String> = Vec::new();
    match opts.target.as_deref() {
        None => {
            base_problems.push("flash 必须显式指定 -t/--target（拒绝使用工程默认/上次目标）".into())
        }
        Some(t) => {
            if let Err(e) = validate_target_name(t) {
                base_problems.push(e);
            }
        }
    }
    if opts
        .device
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        base_problems.push("缺少 --device <期望器件型号>".into());
    }
    if opts
        .probe
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        base_problems.push("缺少 --probe <当前有效探针驱动精确标识>".into());
    }
    if opts
        .board
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        base_problems.push("缺少 --board <人工确认的实际板卡标识（不得用芯片型号代替）>".into());
    }
    match opts.sha256.as_deref() {
        Some(s) if valid_sha256_hex(s.trim()) => {}
        _ => base_problems.push("缺少有效的 --sha256 <64位十六进制 AXF SHA-256>".into()),
    }

    if !base_problems.is_empty() {
        return Err(err_with(
            "flash_precheck_failed",
            "flash_precheck",
            format!("flash 前置参数检查未通过：{}", base_problems.join("；")),
            2,
            false,
            json!({
                "problems": base_problems,
                "project": model.path.to_string_lossy(),
                "available_targets": model.target_names(),
                "required_options": ["-t/--target", "--device", "--probe", "--board", "--sha256"],
                "note": "flash 独立执行，不自动编译；所有拒绝均发生在启动 UV4 之前",
            }),
        ));
    }

    let target_name = opts.target.as_deref().unwrap_or("");
    let info = model.find_target(target_name, "flash_precheck")?;
    let opt = model.opt_for_target(target_name);

    let mut arg_problems: Vec<String> = Vec::new();
    let mut config_problems: Vec<String> = Vec::new();

    let expected_device = info.device.as_deref().unwrap_or("");
    let dev_raw = opts.device.as_deref().unwrap_or("");
    let dev_arg = dev_raw.trim();
    if dev_arg.is_empty() || dev_arg != dev_raw {
        arg_problems.push("--device 不能为空或首尾含空白".into());
    } else if expected_device.is_empty() {
        config_problems
            .push("工程 Target 缺少 <Device> 器件型号，无法核对器件约束（fail closed）".into());
    } else if !expected_device.eq_ignore_ascii_case(dev_arg) {
        arg_problems.push(format!(
            "--device 指定的器件 {dev_arg:?} 与 Target <Device>={expected_device:?} 不一致"
        ));
    }
    let board_raw = opts.board.as_deref().unwrap_or("");
    let board_label = board_raw.trim();
    if board_label.is_empty() || board_label != board_raw {
        arg_problems.push("--board 不能为空或首尾含空白".into());
    } else if board_label.starts_with('-')
        || board_label.starts_with('/')
        || board_label.chars().count() > 128
        || board_label
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\'')
    {
        arg_problems.push(format!(
            "--board 含非法字符、引号、控制字符或以 -/ 开头: {board_label:?}"
        ));
    } else if (!expected_device.is_empty() && board_label.eq_ignore_ascii_case(expected_device))
        || board_label.eq_ignore_ascii_case(dev_arg)
    {
        arg_problems.push(format!(
            "--board {board_label:?} 只是芯片型号（与 Device 相同），不能代替独立人工确认的实际板卡标识"
        ));
    }

    // UseTargetDll=1 时只认已选 .uvoptx Target 的 uSim=0 与 pMon；Flash2/FlashDriverDll 仅作诊断展示，不作备选探针。
    let mut selected_p_mon: Option<String> = None;
    let mut probe_source_err: Option<String> = None;
    match opt {
        None => {
            probe_source_err = Some(format!(
                "在 {} 中找不到唯一匹配 Target「{target_name}」的配置，无法确认所选探针（fail closed）",
                model.uvoptx.error.clone().unwrap_or_else(|| ".uvoptx 选项文件缺失或不匹配".into())
            ));
        }
        Some(o) if !o.has_debug_opt => {
            probe_source_err =
                Some(".uvoptx 该 Target 缺少 DebugOpt 节点，无法确认 pMon/uSim".into());
        }
        Some(o) => {
            if o.u_sim.as_deref() != Some("0") {
                probe_source_err = Some(format!(
                    ".uvoptx 所选 Target 的 uSim={:?}（必须为 0 硬件目标，模拟器或状态不明均拒绝）",
                    o.u_sim
                ));
            } else {
                match o.p_mon.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(p) if !p.chars().any(|c| c.is_control() || c == '"') => {
                        selected_p_mon = Some(p.to_string());
                    }
                    _ => {
                        probe_source_err =
                            Some(".uvoptx 所选 Target 的 pMon 缺失、为空或含非法字符".into());
                    }
                }
            }
        }
    }
    let allowed_tokens = selected_p_mon
        .as_deref()
        .map(probe_driver_tokens)
        .unwrap_or_default();
    let probe_arg = opts.probe.as_deref().unwrap_or("").trim();
    if probe_arg.chars().count() < 2
        || probe_arg
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\'')
    {
        arg_problems.push(format!("--probe 值过短或含非法字符: {probe_arg:?}"));
    } else if let Some(e) = &probe_source_err {
        config_problems.push(format!("探针身份配置不明，拒绝：{e}"));
    } else if !probe_matches(probe_arg, &allowed_tokens) {
        arg_problems.push(format!(
            "--probe {probe_arg:?} 不匹配 .uvoptx 所选目标的 pMon（{:?}）精确路径/文件名/标识；Flash2/FlashDriverDll（如备用 UL2CM3）不作备选",
            selected_p_mon
        ));
    }

    if info.use_external_tool.as_deref() != Some("0") {
        config_problems.push(format!(
            "Utilities/Flash1/UseExternalTool={:?}（必须为 0，拒绝用户自定义外部烧录程序或状态不明）",
            info.use_external_tool
        ));
    }
    if info.use_target_dll.as_deref() != Some("1") {
        config_problems.push(format!(
            "Utilities/Flash1/UseTargetDll={:?}（必须为 1，确保使用目标探针 DLL 下载）",
            info.use_target_dll
        ));
    }
    if !info.flash_util_spec.trim().is_empty() {
        config_problems.push(format!(
            "TargetCommonOption/FlashUtilSpec={:?} 非空，拒绝自定义外部烧录配置",
            info.flash_util_spec
        ));
    }
    for p in info.enabled_user_programs() {
        config_problems.push(format!(
            "{} RunUserProg{}=1 启用了用户程序（{}），flash 前拒绝执行外部脚本",
            p.phase, p.slot, p.name
        ));
    }
    for p in info.unknown_user_programs() {
        config_problems.push(format!(
            "{} RunUserProg{} 开关缺失但命令非空（{}），用户程序状态不明",
            p.phase, p.slot, p.name
        ));
    }
    // 下载产物：严格绑定 UV4 -f 实际使用的该 Target AXF，拒绝 HEX 或任意路径替代。
    let axf_candidates = info.candidate_artifacts(&model.dir, true);
    let expected_axf = match &axf_candidates {
        Ok(list) if list.len() == 1 => list[0].1.clone(),
        Ok(_) => {
            config_problems.push("无法唯一确定目标下载 AXF 路径（产物配置含糊）".into());
            lexical_abs(&model.dir)
        }
        Err(e) => {
            config_problems.push(format!("下载 AXF 配置不明确：{e}"));
            lexical_abs(&model.dir)
        }
    };
    if let Some(a) = opts.artifact.as_deref() {
        let provided = lexical_abs(std::path::Path::new(a));
        if axf_candidates.is_err() || !same_path(&provided, &expected_axf) {
            arg_problems.push(format!(
                "--artifact 指向 {}，与本 Target UV4 -f 实际下载 AXF（{}）不一致；拒绝用同目录 HEX 或其它文件替代",
                provided.display(),
                expected_axf.display()
            ));
        }
    }

    if let Some(ps) = opts.project_sha256.as_deref() {
        if !valid_sha256_hex(ps.trim()) {
            arg_problems.push("--project-sha256 格式非法（须为 64 位十六进制）".into());
        } else if !ps.trim().eq_ignore_ascii_case(&model.project_sha256) {
            arg_problems.push(format!(
                "--project-sha256 与当前 .uvprojx 指纹不符（期望 {}，实际 {}），工程配置已被改动或拿错工程",
                ps.trim(),
                model.project_sha256
            ));
        }
    }

    if !arg_problems.is_empty() || !config_problems.is_empty() {
        let all: Vec<String> = arg_problems
            .iter()
            .chain(config_problems.iter())
            .cloned()
            .collect();
        let is_arg = !arg_problems.is_empty();
        return Err(err_with(
            if is_arg {
                "flash_precheck_failed"
            } else {
                "unsafe_flash_config"
            },
            "flash_precheck",
            format!("flash 前置安全约束未通过，未执行烧录：{}", all.join("；")),
            if is_arg { 2 } else { 1 },
            false,
            json!({
                "problems": all,
                "arg_problems": arg_problems,
                "config_problems": config_problems,
                "project": model.path.to_string_lossy(),
                "target": target_name,
                "expected_device": expected_device,
                "board_label": opts.board,
                "selected_p_mon": selected_p_mon,
                "allowed_probe_tokens": allowed_tokens,
                "expected_download_axf": expected_axf.to_string_lossy(),
                "target_info": info.summary_json(),
            }),
        ));
    }

    // 4) 启动前 AXF 存在性与指纹核对。
    let (sha_before, size_before) = match sha256_file(&expected_axf) {
        Ok((h, s)) if s > 0 => (h, s),
        Ok((_, s)) => {
            return Err(err_with(
                "artifact_invalid",
                "flash_precheck",
                format!(
                    "下载 AXF 为空文件（0 字节），拒绝烧录：{}",
                    expected_axf.display()
                ),
                1,
                false,
                json!({ "artifact": expected_axf.to_string_lossy(), "size": s }),
            ))
        }
        Err(e) => {
            return Err(err_with(
                "artifact_missing",
                "flash_precheck",
                format!("指定下载 AXF 不可读：{e}。flash 不自动编译，请先单独 build 并核对产物。"),
                1,
                false,
                json!({ "artifact": expected_axf.to_string_lossy() }),
            ));
        }
    };
    let expected_sha = opts
        .sha256
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !sha_before.eq_ignore_ascii_case(&expected_sha) {
        return Err(err_with(
            "artifact_hash_mismatch",
            "flash_precheck",
            format!(
                "AXF SHA-256 指纹不匹配（调用方指定 {expected_sha}，实际文件 {sha_before}），拒绝烧录非指定产物"
            ),
            2,
            false,
            json!({
                "artifact": expected_axf.to_string_lossy(),
                "expected_sha256": expected_sha,
                "actual_sha256": sha_before,
                "size": size_before,
            }),
        ));
    }

    let uv4 = super::proc::find_uv4(opts.uv4.as_deref())
        .map_err(|e| err("uv4_not_found", "precheck", e, 2, false))?;
    let _lock = super::proc::acquire_project_lock(&model.path, "flash_precheck")?;
    let (recheck_sha, recheck_size) = sha256_file(&expected_axf).map_err(|e| {
        err(
            "flash_state_changed",
            "flash_precheck",
            format!("加锁后复核 AXF 读取失败：{e}（未启动 UV4）"),
            1,
            false,
        )
    })?;
    let reloaded_pre = ProjectModel::load(&model.path.to_string_lossy()).ok();
    let config_still_same = reloaded_pre
        .as_ref()
        .map(|m| {
            m.project_sha256 == model.project_sha256
                && m.uvoptx.sha256 == model.uvoptx.sha256
                && m.find_target(target_name, "flash_precheck")
                    .ok()
                    .map(|t| t.target_xml_sha256 == info.target_xml_sha256)
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if recheck_sha != sha_before || recheck_size != size_before || !config_still_same {
        return Err(err(
            "flash_state_changed",
            "flash_precheck",
            "取得锁后复核发现 AXF 或工程/选项配置在预检后发生变化，已拒绝烧录（未启动 UV4）",
            1,
            false,
        ));
    }

    let log_path = super::proc::isolated_log_path("flash")
        .map_err(|e| err("log_error", "precheck", e, 1, false))?;
    let cmd_args: Vec<OsString> = vec![
        OsString::from("-f"),
        path_to_os(&model.path),
        OsString::from("-t"),
        OsString::from(target_name),
        OsString::from("-j0"),
        OsString::from("-o"),
        log_path.as_os_str().to_os_string(),
    ];
    let display_args: Vec<String> = cmd_args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let timeout_secs = opts.timeout_secs.unwrap_or(DEFAULT_FLASH_TIMEOUT_SECS);
    let run = super::proc::run_uv4_capture(&uv4, &cmd_args, Duration::from_secs(timeout_secs));
    let log = super::proc::make_log_report(&log_path, &run.stdout, &run.stderr);

    let after_axf = sha256_file(&expected_axf).ok();
    let sha_after = after_axf.as_ref().map(|(h, _)| h.clone());
    let size_after = after_axf.as_ref().map(|(_, s)| *s);
    let artifact_unchanged =
        sha_after.as_deref() == Some(expected_sha.as_str()) && size_after == Some(size_before);

    let reloaded_post = ProjectModel::load(&model.path.to_string_lossy()).ok();
    let project_sha_after = reloaded_post.as_ref().map(|m| m.project_sha256.clone());
    let uvoptx_sha_after = reloaded_post.as_ref().and_then(|m| m.uvoptx.sha256.clone());
    let target_xml_sha_after = reloaded_post.as_ref().and_then(|m| {
        m.find_target(target_name, "flash_verify")
            .ok()
            .map(|t| t.target_xml_sha256.clone())
    });
    let config_unchanged = project_sha_after.as_deref() == Some(model.project_sha256.as_str())
        && uvoptx_sha_after == model.uvoptx.sha256
        && target_xml_sha_after.as_deref() == Some(info.target_xml_sha256.as_str());

    let lower_out = log.log_text.to_ascii_lowercase();
    let markers_all = [
        "flash download failed",
        "flash programming failed",
        "erase failed",
        "programming failed",
        "verify failed",
        "cannot load",
        "failed to load",
    ];
    let log_failure_markers: Vec<&str> = markers_all
        .iter()
        .copied()
        .filter(|m| lower_out.contains(m))
        .collect();

    let log_valid = log.log_exists && log.log_bytes > 0 && !log.log_text.trim().is_empty();
    let summary_ok = log.summary_errors.map(|n| n == 0).unwrap_or(true);
    let no_error_lines = log.errors.is_empty();
    let log_contradiction = log_valid
        && ((log.summary_errors == Some(0) && !no_error_lines)
            || (run.exit_code == Some(0)
                && (log.summary_errors.map(|n| n > 0).unwrap_or(false)
                    || !log_failure_markers.is_empty())));

    // UV4 -f 成功日志的正向证据：明确成功阶段标记 + 日志提到本目标 AXF（而非凭退出码 0 或目录有 HEX 放行）。
    let axf_file_name = format!(
        "{}.axf",
        info.output_name
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    );
    let success_markers = [
        "flash load finished",
        "programming done",
        "programmed successfully",
    ];
    let mentions_target_axf =
        !axf_file_name.starts_with('.') && log_mentions_exact_axf(&log.log_text, &axf_file_name);
    let verify_ok_seen = log.log_text.lines().any(line_is_verify_ok);
    let has_success_marker =
        verify_ok_seen || success_markers.iter().any(|m| lower_out.contains(m));
    let positive_flash_log = log_valid && has_success_marker && mentions_target_axf;
    let device_verify_reported = log_valid
        && summary_ok
        && verify_ok_seen
        && log_failure_markers.is_empty()
        && no_error_lines;

    let tool_success = run.spawned
        && !run.timeout
        && run.io_error.is_none()
        && run.exit_code == Some(0)
        && log_valid
        && summary_ok
        && no_error_lines
        && log_failure_markers.is_empty()
        && positive_flash_log
        && !log_contradiction;
    let verification_ok = tool_success && artifact_unchanged && config_unchanged;

    let (meaning_key, meaning_text) = super::proc::uv4_exit_meaning(run.exit_code, run.timeout);
    let tool = json!({
        "success": tool_success,
        "sent": run.spawned,
        "pid": run.pid,
        "uv4_exit_code": run.exit_code,
        "process_exit_code": run.exit_code,
        "exit_code_meaning": meaning_key,
        "exit_code_text": meaning_text,
        "timeout": run.timeout,
        "killed_on_timeout": run.timeout,
        "elapsed_ms": run.elapsed_ms,
        "job_assigned": run.job_assigned,
        "io_error": run.io_error,
        "warnings": log.warnings,
        "errors": log.errors,
        "warning_count": log.warning_count,
        "error_count": log.error_count,
        "output": log.output,
        "log": log.log_text,
        "log_path": log.log_path.to_string_lossy(),
        "log_exists": log.log_exists,
        "log_valid": log_valid,
        "log_contradiction": log_contradiction,
        "positive_flash_log": positive_flash_log,
        "device_verify_reported": device_verify_reported,
        "log_bytes": log.log_bytes,
        "log_encoding": log.log_encoding,
        "log_lossy": log.log_lossy,
        "retried": false,
    });
    let verification = json!({
        "ok": verification_ok,
        "artifact_path": expected_axf.to_string_lossy(),
        "artifact_kind": "axf",
        "expected_sha256": expected_sha,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
        "artifact_size_before": size_before,
        "artifact_size_after": size_after,
        "artifact_unchanged": artifact_unchanged,
        "project_sha256_before": model.project_sha256,
        "project_sha256_after": project_sha_after,
        "target_config_sha256_before": info.target_xml_sha256,
        "target_config_sha256_after": target_xml_sha_after,
        "uvoptx_sha256_before": model.uvoptx.sha256,
        "uvoptx_sha256_after": uvoptx_sha_after,
        "config_unchanged": config_unchanged,
    });
    let board = json!({
        "board_label": board_label,
        "board_label_source": "human_supplied_argument",
        "verified": false,
        "status": "unverified",
        "functional_check_done": false,
        "physical_probe_verified": false,
        "physical_board_verified": false,
        "probe_config_basis": {
            "source": ".uvoptx Target DebugOpt pMon（UseTargetDll=1、uSim=0）",
            "p_mon": selected_p_mon,
            "matched_probe_argument": probe_arg,
        },
        "note": "--board 仅记录人工确认填入的板卡标识；pMon/Device 核对仅是静态配置约束。物理探针/板上芯片身份与板上程序功能均未由本命令在线证实，board_verified 恒为 false",
    });
    let base_json = || {
        json!({
            "action": "flash",
            "command": "flash",
            "project": model.path.to_string_lossy(),
            "target": target_name,
            "target_info": info.summary_json(),
            "uv4": uv4.to_string_lossy(),
            "uv4_args": display_args,
            "artifact": expected_axf.to_string_lossy(),
            "artifact_kind": "axf",
            "expected_sha256": expected_sha,
            "board_label": board_label,
            "board_verified": false,
            "physical_board_verified": false,
            "timeout_secs": timeout_secs,
            "built_automatically": false,
            "tool": tool,
            "tool_success": tool_success,
            "device_verify_reported": device_verify_reported,
            "uv4_exit_code": run.exit_code,
            "uv4_exit_meaning": meaning_key,
            "verification": verification,
            "verification_ok": verification_ok,
            "board": board,
        })
    };
    let combine = |mut a: Value, b: Value| -> Value {
        if let (Some(am), Some(bm)) = (a.as_object_mut(), b.as_object()) {
            for (k, v) in bm {
                am.insert(k.clone(), v.clone());
            }
        }
        a
    };

    if !run.spawned {
        return Err(err_with(
            "uv4_spawn_failed",
            "flash_spawn",
            run.spawn_error.unwrap_or_else(|| "启动 UV4 失败".into()),
            1,
            false,
            base_json(),
        ));
    }
    if run.timeout {
        return Err(err_with(
            "flash_timeout",
            "flash_run",
            format!(
                "烧录超时（超过 {timeout_secs} 秒）：已终止本次 UV4 进程及其子进程，绝不重发。板上 Flash 可能部分写入，状态未知，必须先人工核实现场。"
            ),
            1,
            true,
            combine(
                base_json(),
                json!({
                    "board_state_unknown": true,
                    "do_not_retry": true,
                    "warning": "下载超时后禁止自动重试或自动断电复位；请检查硬件与探针状态后再人工决策",
                }),
            ),
        ));
    }
    if !tool_success {
        let (kind, msg) = if log_contradiction {
            (
                "flash_log_contradiction",
                format!(
                    "烧录结果自相矛盾（UV4 退出码 {:?}，日志正文错误行 {} 条，失败标记 {:?}），拒绝判定成功",
                    run.exit_code,
                    log.errors.len(),
                    log_failure_markers
                ),
            )
        } else if run.exit_code != Some(0) {
            (
                "uv4_flash_failed",
                format!(
                    "UV4 -f 返回非零退出码 {:?}：{}",
                    run.exit_code,
                    log.errors
                        .first()
                        .cloned()
                        .unwrap_or_else(|| meaning_text.clone())
                ),
            )
        } else if !log_valid {
            (
                "flash_log_missing_or_empty",
                "UV4 返回退出码 0，但本次烧录日志缺失或为空，无法确认下载发生，拒绝假成功".into(),
            )
        } else {
            (
                "flash_log_unconfirmed",
                format!(
                    "UV4 返回退出码 0，但日志缺少明确烧录成功标记或未关联目标 AXF（{axf_file_name}）或存在错误线索，拒绝假成功"
                ),
            )
        };
        return Err(err_with(
            kind,
            if kind == "uv4_flash_failed" {
                "flash_run"
            } else {
                "flash_log_check"
            },
            msg,
            1,
            true,
            combine(
                base_json(),
                json!({
                    "board_state_unknown": true,
                    "do_not_retry": true,
                }),
            ),
        ));
    }
    if !verification_ok {
        return Err(err_with(
            "flash_verification_failed",
            "flash_verify",
            format!(
                "UV4 工具返回成功，但下载后核对未通过（AXF 指纹前后一致={artifact_unchanged}，工程配置未变={config_unchanged}）；结果不作成功处理"
            ),
            1,
            true,
            combine(
                base_json(),
                json!({
                    "board_state_unknown": true,
                    "do_not_retry": true,
                }),
            ),
        ));
    }

    Ok(combine(
        base_json(),
        json!({
            "ok": true,
            "stage": "complete",
            "exit_code": 0,
            "sent": true,
            "retried": false,
            "warnings": tool["warnings"],
            "note": "UV4 -f 工具成功，本次指定 AXF 指纹与工程/选项配置前后一致；板上功能与物理板/探针身份未验证（board_verified=false）",
        }),
    ))
}
