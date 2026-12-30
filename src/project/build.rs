//! build：UV4 -b，中文路径/空格/多目标、独立新日志、超时处理、原始退出码与本次/旧产物核对。

use super::model::{validate_target_name, ProjectModel, TargetInfo};
use super::proc::{self, ProjectLock};
use super::{
    err, err_with, parse_opts, path_to_os, require_project_arg, sha256_file,
    DEFAULT_BUILD_TIMEOUT_SECS,
};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

pub(crate) struct ArtifactSnap {
    pub exists: bool,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub mtime_unix_ms: Option<i128>,
}

fn snapshot(path: &Path) -> ArtifactSnap {
    match fs::metadata(path) {
        Ok(m) if m.is_file() => {
            let sha256 = sha256_file(path).ok().map(|(h, _)| h);
            let mtime_unix_ms = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i128);
            ArtifactSnap {
                exists: true,
                size: Some(m.len()),
                sha256,
                mtime_unix_ms,
            }
        }
        _ => ArtifactSnap {
            exists: false,
            size: None,
            sha256: None,
            mtime_unix_ms: None,
        },
    }
}

fn artifact_entry(kind: &str, path: &Path, pre: &ArtifactSnap, tool_success: bool) -> Value {
    let post = snapshot(path);
    let updated = post.exists
        && (!pre.exists
            || (post.sha256.is_some() && pre.sha256 != post.sha256)
            || (post.sha256.is_none()
                && (pre.size != post.size || pre.mtime_unix_ms != post.mtime_unix_ms)));
    let status = if !post.exists {
        "missing"
    } else if !tool_success {
        "stale_possible"
    } else if updated {
        "updated_this_run"
    } else {
        "unchanged_since_before"
    };
    json!({
        "kind": kind,
        "path": path.to_string_lossy(),
        "pre_existed": pre.exists,
        "pre_size": pre.size,
        "pre_sha256": pre.sha256,
        "pre_mtime_unix_ms": pre.mtime_unix_ms,
        "exists": post.exists,
        "size": post.size,
        "sha256": post.sha256,
        "mtime_unix_ms": post.mtime_unix_ms,
        "updated": updated,
        "status": status,
        "may_be_stale": !tool_success && post.exists,
    })
}

/// 判断日志是否包含本次实际编译/链接，或明确增量无改动/本目标产物的证据。
/// 用于区分「合法的增量未重编」与「旧文件残留 + 退出码 0」。
fn build_log_evidence(
    log_text: &str,
    _info: &TargetInfo,
    expected: &[(&str, std::path::PathBuf)],
) -> Option<&'static str> {
    let low = log_text.to_ascii_lowercase();
    if low.contains("up to date")
        || low.contains("up-to-date")
        || low.contains("nothing to be done")
        || low.contains("nothing to compile")
        || low.contains("no files to compile")
    {
        return Some("explicit_up_to_date");
    }
    if low.contains("compiling ") || low.contains("assembling ") || low.contains("linking") {
        return Some("compiled_or_linked_this_run");
    }
    // 本目标产物名对应的 0 Error(s) 汇总行（例如 `"Template.axf" - 0 Error(s), 0 Warning(s)`）。
    for (_, path) in expected {
        if let Some(fname) = path.file_name() {
            let f = fname.to_string_lossy().to_ascii_lowercase();
            if low.lines().any(|l| l.contains(&f) && l.contains("0 error")) {
                return Some("target_output_summary");
            }
        }
    }
    None
}

pub(crate) fn run(args: &[String]) -> Result<Value, Value> {
    let opts = parse_opts("build", args)?;
    require_project_arg(&opts, "build")?;
    let model = ProjectModel::load(opts.project.as_deref().unwrap_or(""))
        .map_err(|e| err("project_invalid", "load_project", e, 2, false))?;

    let info = if let Some(t) = opts.target.as_deref() {
        validate_target_name(t).map_err(|e| err("invalid_target", "precheck", e, 2, false))?;
        model.find_target(t, "precheck")?
    } else {
        model.resolve_default_target("precheck")?
    };

    // 外部用户程序（BeforeCompile/BeforeMake/AfterMake）默认拒绝，必须显式 --allow-user-programs。
    let enabled_progs = info.enabled_user_programs();
    let unknown_progs = info.unknown_user_programs();
    if (!enabled_progs.is_empty() || !unknown_progs.is_empty()) && !opts.allow_user_programs {
        return Err(err_with(
            "user_programs_blocked",
            "precheck",
            format!(
                "Target「{}」启用了 {} 项构建用户程序（或状态不明 {} 项），build 默认不静默执行外部脚本；确认放行后请显式加 --allow-user-programs",
                info.name,
                enabled_progs.len(),
                unknown_progs.len()
            ),
            2,
            false,
            json!({
                "project": model.path.to_string_lossy(),
                "target": info.name,
                "enabled_user_programs": enabled_progs.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
                "unknown_user_programs": unknown_progs.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        ));
    }

    let uv4 = proc::find_uv4(opts.uv4.as_deref())
        .map_err(|e| err("uv4_not_found", "precheck", e, 2, false))?;
    let expected = info
        .candidate_artifacts(&model.dir, false)
        .map_err(|e| err("artifact_config_invalid", "precheck", e, 2, false))?;
    let _lock: ProjectLock = proc::acquire_project_lock(&model.path, "precheck")?;

    let pre: Vec<ArtifactSnap> = expected.iter().map(|(_, p)| snapshot(p)).collect();
    let log_path =
        proc::isolated_log_path("build").map_err(|e| err("log_error", "precheck", e, 1, false))?;

    let cmd_args: Vec<OsString> = vec![
        OsString::from("-b"),
        path_to_os(&model.path),
        OsString::from("-t"),
        OsString::from(&info.name),
        OsString::from("-j0"),
        OsString::from("-o"),
        log_path.as_os_str().to_os_string(),
    ];
    let display_args: Vec<String> = cmd_args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let timeout_secs = opts.timeout_secs.unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS);
    let run = proc::run_uv4_capture(&uv4, &cmd_args, Duration::from_secs(timeout_secs));
    let log = proc::make_log_report(&log_path, &run.stdout, &run.stderr);

    let user_programs_note = if enabled_progs.is_empty() && unknown_progs.is_empty() {
        Value::Null
    } else {
        json!("用户程序已由调用方显式 --allow-user-programs 放行，其执行计入 UV4 日志与退出码")
    };

    let common_meta = json!({
        "action": "build",
        "command": "build",
        "project": model.path.to_string_lossy(),
        "target": info.name,
        "target_info": info.summary_json(),
        "uv4": uv4.to_string_lossy(),
        "uv4_args": display_args,
        "timeout_secs": timeout_secs,
        "elapsed_ms": run.elapsed_ms,
        "pid": run.pid,
        "job_assigned": run.job_assigned,
        "io_error": run.io_error,
        "user_programs_allowed": opts.allow_user_programs,
        "user_programs": info.enabled_user_programs_json(),
        "user_programs_note": user_programs_note,
        "keil_auto_restarted": false,
        "board_verified": false,
    });
    let log_meta = json!({
        "log_path": log.log_path.to_string_lossy(),
        "log": log.log_text,
        "output": log.output,
        "log_exists": log.log_exists,
        "log_bytes": log.log_bytes,
        "log_encoding": log.log_encoding,
        "log_lossy": log.log_lossy,
        "warnings": log.warnings,
        "errors": log.errors,
        "warning_count": log.warning_count,
        "error_count": log.error_count,
        "summary_errors": log.summary_errors,
        "summary_warnings": log.summary_warnings,
    });
    let merge = |mut a: Value, b: Value| -> Value {
        if let (Some(am), Some(bm)) = (a.as_object_mut(), b.as_object()) {
            for (k, v) in bm {
                am.insert(k.clone(), v.clone());
            }
        }
        a
    };
    let base_err =
        |kind: &str, stage: &str, msg: String, exit_code: i32, sent: bool, extra: Value| {
            err_with(
                kind,
                stage,
                msg,
                exit_code,
                sent,
                merge(merge(common_meta.clone(), log_meta.clone()), extra),
            )
        };
    let art_entries_with = |tool_ok: bool| -> Vec<Value> {
        expected
            .iter()
            .zip(pre.iter())
            .map(|((k, p), s)| artifact_entry(k, p, s, tool_ok))
            .collect()
    };

    if !run.spawned {
        return Err(base_err(
            "uv4_spawn_failed",
            "build_spawn",
            run.spawn_error.unwrap_or_else(|| "启动 UV4 失败".into()),
            1,
            false,
            json!({
                "uv4_exit_code": Value::Null,
                "process_exit_code": Value::Null,
                "tool_success": false,
                "artifacts": art_entries_with(false),
            }),
        ));
    }

    if run.timeout {
        return Err(base_err(
            "build_timeout",
            "build_run",
            format!(
                "编译超时（超过 {timeout_secs} 秒）：已终止本次 UV4 进程及其子进程，未重试。列出的旧产物不是本次成功证明。"
            ),
            1,
            true,
            json!({
                "timeout": true,
                "process_killed": true,
                "tool_success": false,
                "uv4_exit_code": Value::Null,
                "process_exit_code": Value::Null,
                "uv4_exit_meaning": "timeout",
                "artifacts": art_entries_with(false),
                "artifacts_note": "本次构建超时未成功，列出的产物可能是旧文件残留或部分写入，禁止据此直接烧录",
            }),
        ));
    }

    let raw_code = run.exit_code;
    let (meaning_key, meaning_text) = proc::uv4_exit_meaning(raw_code, false);
    let code_ok = matches!(raw_code, Some(0) | Some(1));
    // 本次隔离日志在运行前为 0 字节空文件；必须真实存在、非空且含非空白正文才算可确认日志。
    let log_valid = log.log_exists && log.log_bytes > 0 && !log.log_text.trim().is_empty();
    let summary_zero = log.summary_errors == Some(0);
    let no_error_lines = log.errors.is_empty();
    let log_contradiction = log_valid
        && ((summary_zero && !no_error_lines)
            || (code_ok && log.summary_errors.map(|n| n > 0).unwrap_or(false))
            || (!code_ok && summary_zero));
    let tool_success =
        run.io_error.is_none() && code_ok && log_valid && summary_zero && no_error_lines;

    if !tool_success {
        let (kind, msg) = if log_contradiction {
            (
                "build_log_contradiction",
                format!(
                    "构建结果自相矛盾（UV4 退出码 {raw_code:?}，汇总 Error 数 {:?}，正文错误行 {} 条），拒绝判定成功",
                    log.summary_errors,
                    log.errors.len()
                ),
            )
        } else if !code_ok {
            (
                "uv4_build_failed",
                format!(
                    "编译未通过（UV4 原始退出码 {raw_code:?}）：{}",
                    log.errors
                        .first()
                        .cloned()
                        .unwrap_or_else(|| meaning_text.clone())
                ),
            )
        } else if !log_valid {
            (
                "build_log_missing_or_empty",
                "UV4 返回退出码 0/1，但本次隔离日志缺失或为空，旧产物存在也不能作为构建成功依据"
                    .into(),
            )
        } else {
            (
                "build_log_unconfirmed",
                format!(
                    "UV4 返回退出码 {raw_code:?}，但日志缺少明确的 0 Error(s) 汇总或正文含错误线索（汇总={:?}），不作假成功",
                    log.summary_errors
                ),
            )
        };
        return Err(base_err(
            kind,
            "build_run",
            msg,
            1,
            true,
            json!({
                "timeout": false,
                "log_contradiction": log_contradiction,
                "log_valid": log_valid,
                "tool_exit_ok": code_ok,
                "tool_success": false,
                "artifact_check_ok": false,
                "uv4_exit_code": raw_code,
                "process_exit_code": raw_code,
                "uv4_exit_meaning": meaning_key,
                "exit_code_text": meaning_text,
                "artifacts": art_entries_with(false),
                "artifacts_note": "本次未确认构建成功，列出的产物可能是上一次留下的旧产物，不能据此认为镜像已更新或直接烧录",
            }),
        ));
    }

    let mut art_entries = art_entries_with(true);
    let missing: Vec<String> = expected
        .iter()
        .zip(art_entries.iter())
        .filter(|(_, e)| {
            !e.get("exists").and_then(Value::as_bool).unwrap_or(false)
                || e.get("size").and_then(Value::as_u64).unwrap_or(0) == 0
        })
        .map(|((_, p), _)| p.to_string_lossy().into_owned())
        .collect();

    if !missing.is_empty() {
        return Err(base_err(
            "build_artifact_missing",
            "build_artifact_check",
            format!(
                "日志与退出码显示成功，但期望产物缺失或为空：{}",
                missing.join("、")
            ),
            1,
            true,
            json!({
                "tool_success": true,
                "artifact_check_ok": false,
                "uv4_exit_code": raw_code,
                "process_exit_code": raw_code,
                "uv4_exit_meaning": meaning_key,
                "exit_code_text": meaning_text,
                "missing_artifacts": missing,
                "artifacts": art_entries,
            }),
        ));
    }

    let updated_any = art_entries
        .iter()
        .any(|a| a.get("updated").and_then(Value::as_bool) == Some(true));
    let evidence = build_log_evidence(&log.log_text, info, &expected);
    if !updated_any && evidence.is_none() {
        art_entries = art_entries_with(false);
        return Err(base_err(
            "stale_artifact_unconfirmed",
            "build_artifact_check",
            "退出码与汇总显示成功，但期望旧产物内容/哈希与构建前完全一致，且日志没有本次编译/链接或明确增量无改动证据；拒绝把旧产物残留当作成功".to_string(),
            1,
            true,
            json!({
                "tool_success": true,
                "artifact_check_ok": false,
                "evidence_kind": Value::Null,
                "uv4_exit_code": raw_code,
                "process_exit_code": raw_code,
                "uv4_exit_meaning": meaning_key,
                "exit_code_text": meaning_text,
                "artifacts": art_entries,
                "artifacts_note": "仅旧文件未变且无本次编译/增量证据，不足以证明本次构建有效",
            }),
        ));
    }

    let evidence_kind = if updated_any {
        Some("artifact_updated_this_run")
    } else {
        evidence
    };
    let note = if updated_any {
        "构建确认成功，期望产物均存在且非空，至少一个产物内容/哈希本次有更新。"
    } else {
        "构建确认成功，产物均存在且非空；哈希未变但有日志中的增量/本次编译证据支持（属正常增量未重编或确定性同内容构建）。"
    };
    let status = if raw_code == Some(1) || log.warning_count > 0 {
        "warning"
    } else {
        "ok"
    };

    Ok(merge(
        merge(common_meta, log_meta),
        json!({
            "ok": true,
            "stage": "complete",
            "exit_code": 0,
            "sent": true,
            "retried": false,
            "timeout": false,
            "log_valid": true,
            "log_contradiction": false,
            "status": status,
            "tool_success": true,
            "artifact_check_ok": true,
            "uv4_exit_code": raw_code,
            "process_exit_code": raw_code,
            "uv4_exit_meaning": meaning_key,
            "exit_code_text": meaning_text,
            "artifacts": art_entries,
            "artifacts_updated": updated_any,
            "incremental_or_same_unchanged": !updated_any,
            "evidence_kind": evidence_kind,
            "note": note,
        }),
    ))
}
