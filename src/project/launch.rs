//! launch：拉起或复用同工程 Keil，防误开多实例，核验窗口标题与 UVSOCK 端口归属。
//! 绝不关闭或结束其它工程/其它 Keil 实例；启动核验失败时仅终止本次新建的那一个子进程。

use super::model::{validate_target_name, ProjectModel};
use super::winprobe::{self, Uv4Instance};
use super::{err, err_with, parse_opts, require_project_arg, DEFAULT_LAUNCH_TIMEOUT_SECS};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) enum LaunchAction {
    Reuse(Uv4Instance, usize),
    SpawnNew,
}

/// 纯函数启动决策（不碰 OS、不启进程），便于离线确定性覆盖各种实例/端口组合。
pub(crate) fn evaluate_launch(
    project: &str,
    port: u16,
    instances: &[Uv4Instance],
    listener_pids: &[u32],
    allow_multi: bool,
) -> Result<LaunchAction, Value> {
    let same: Vec<&Uv4Instance> = instances
        .iter()
        .filter(|i| i.matching_hwnd(project).is_some())
        .collect();
    let others_gui: Vec<&Uv4Instance> = instances
        .iter()
        .filter(|i| i.has_window && i.matching_hwnd(project).is_none())
        .collect();
    let headless_pids: Vec<u32> = instances
        .iter()
        .filter(|i| !i.has_window)
        .map(|i| i.pid)
        .collect();

    if !same.is_empty() {
        let chosen = same
            .iter()
            .find(|s| listener_pids.contains(&s.pid))
            .copied()
            .unwrap_or(same[0]);
        let foreign_owners: Vec<u32> = listener_pids
            .iter()
            .copied()
            .filter(|lpid| !same.iter().any(|s| s.pid == *lpid))
            .collect();
        if !foreign_owners.is_empty() {
            return Err(err_with(
                "port_owner_mismatch",
                "launch_precheck",
                format!(
                    "目标工程窗口已在 PID={} 打开（复用，不新开），但端口 {port} 的监听者 {:?} 不属于打开该工程的实例；拒绝指错实例",
                    chosen.pid, foreign_owners
                ),
                2,
                false,
                json!({
                    "port": port,
                    "foreign_owner_pids": foreign_owners,
                    "same_project_pids": same.iter().map(|s| s.pid).collect::<Vec<_>>(),
                    "open_uv4_instances": instances.iter().map(Uv4Instance::brief_json).collect::<Vec<_>>(),
                }),
            ));
        }
        return Ok(LaunchAction::Reuse(chosen.clone(), same.len()));
    }

    if !listener_pids.is_empty() {
        return Err(err_with(
            "port_conflict",
            "launch_precheck",
            format!(
                "请求端口 {port} 已被 PID={listener_pids:?} 监听；带 -s {port} 新开 Keil 会导致 UVSOCK 绑定失败或误连到其它实例，已拒绝（未关闭任何进程）"
            ),
            2,
            false,
            json!({
                "port": port,
                "listener_pids": listener_pids,
                "open_uv4_instances": instances.iter().map(Uv4Instance::brief_json).collect::<Vec<_>>(),
            }),
        ));
    }

    if !others_gui.is_empty() && !allow_multi {
        return Err(err_with(
            "other_keil_instances",
            "launch_precheck",
            format!(
                "当前已有 {} 个其它工程/其它窗口的 Keil 实例；默认拒绝再开新窗口以防多实例误操作（绝不关闭已有实例）。确需并存请显式加 --allow-multi",
                others_gui.len()
            ),
            1,
            false,
            json!({
                "requested_project": project,
                "other_instances": others_gui.iter().map(|i| i.brief_json()).collect::<Vec<_>>(),
                "headless_uv4_pids": headless_pids,
                "port": port,
            }),
        ));
    }

    Ok(LaunchAction::SpawnNew)
}

pub(crate) fn run(port: u16, args: &[String]) -> Result<Value, Value> {
    let opts = parse_opts("launch", args)?;
    require_project_arg(&opts, "launch")?;
    let model = ProjectModel::load(opts.project.as_deref().unwrap_or(""))
        .map_err(|e| err("project_invalid", "load_project", e, 2, false))?;
    if let Some(t) = opts.target.as_deref() {
        validate_target_name(t).map_err(|e| err("invalid_target", "precheck", e, 2, false))?;
        model.find_target(t, "precheck")?;
    }
    let project_str = model.path.to_string_lossy().into_owned();
    let uv4 = super::proc::find_uv4(opts.uv4.as_deref())
        .map_err(|e| err("uv4_not_found", "precheck", e, 2, false))?;
    let timeout_secs = opts.timeout_secs.unwrap_or(DEFAULT_LAUNCH_TIMEOUT_SECS);

    let instances = winprobe::enum_uv4_instances().map_err(|e| {
        err(
            "launch_precheck_failed",
            "launch_precheck",
            format!("枚举本机 UV4 实例失败：{e}（未启动或关闭任何进程）"),
            1,
            false,
        )
    })?;
    let listener_pids = winprobe::tcp_listener_pids(port).map_err(|e| {
        err(
            "launch_precheck_failed",
            "launch_precheck",
            format!("查询端口 {port} 监听归属失败：{e}（未启动或关闭任何进程）"),
            1,
            false,
        )
    })?;

    match evaluate_launch(
        &project_str,
        port,
        &instances,
        &listener_pids,
        opts.allow_multi,
    )? {
        LaunchAction::Reuse(inst, same_count) => {
            let focused = winprobe::focus_window(inst.hwnd);
            let current = winprobe::enum_uv4_instances()
                .ok()
                .and_then(|v| {
                    v.into_iter()
                        .find(|x| x.pid == inst.pid && x.matching_hwnd(&project_str).is_some())
                })
                .ok_or_else(|| {
                    err(
                        "launch_reuse_lost",
                        "launch_verify",
                        "复用前确认已有窗口在核验瞬间消失；未新开或关闭任何实例",
                        1,
                        false,
                    )
                })?;
            let listeners_now = winprobe::tcp_listener_pids(port).unwrap_or_default();
            let uvsock_ok = super::verify_open(&project_str, port).is_ok();
            if !listeners_now.is_empty() && !uvsock_ok {
                return Err(err_with(
                    "port_owner_mismatch",
                    "launch_verify",
                    format!("复用窗口后复核发现端口 {port} 的监听归属异常，拒绝报告可调试连接"),
                    2,
                    false,
                    json!({
                        "pid": current.pid,
                        "port": port,
                        "listener_pids": listeners_now,
                    }),
                ));
            }
            Ok(json!({
                "ok": true,
                "action": "launch",
                "command": "launch",
                "stage": "complete",
                "exit_code": 0,
                "sent": false,
                "retried": false,
                "reused": true,
                "launched_new": false,
                "verified_window": true,
                "pid": current.pid,
                "hwnd": current.matching_hwnd(&project_str).unwrap_or(inst.hwnd),
                "title": current.title,
                "same_project_instances": same_count,
                "project": project_str,
                "port": port,
                "uvsock_listening": uvsock_ok,
                "focused": focused,
                "target": opts.target,
                "target_verified": false,
                "target_switch_note": "复用已打开窗口不会切换其当前 Target；本模块未通过 UVSOCK 核对当前 Target，在线操作前须另行核对 Target",
                "uv4": uv4.to_string_lossy(),
                "uv4_args": Value::Null,
                "other_instances_untouched": true,
                "warning": if uvsock_ok {
                    Value::Null
                } else {
                    json!("同工程窗口已复用且未新开进程，但 UVSOCK 端口当前未监听；请确认 Keil 的 UVSOCK 设置后再 enter")
                },
            }))
        }
        LaunchAction::SpawnNew => {
            let mut uv4_args_os: Vec<OsString> = vec![model.path.as_os_str().to_os_string()];
            if let Some(t) = opts.target.as_deref() {
                uv4_args_os.push(OsString::from("-t"));
                uv4_args_os.push(OsString::from(t));
            }
            uv4_args_os.push(OsString::from("-s"));
            uv4_args_os.push(OsString::from(port.to_string()));
            let display_args: Vec<String> = uv4_args_os
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();

            let mut cmd = Command::new(&uv4);
            cmd.args(&uv4_args_os)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .env_remove("PYTHONHOME")
                .env_remove("PYTHONPATH");
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // Stdio::null() 只更换标准流。若 UV4 继承调用方管道的写端，
                // PowerShell 捕获输出时会一直等到 UV4 退出才收到 EOF。
                cmd.inherit_handles(false)
                    .creation_flags(0x0000_0008 | 0x0000_0200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            }
            let mut child = cmd.spawn().map_err(|e| {
                err(
                    "launch_spawn_failed",
                    "launch_spawn",
                    format!(
                        "启动 UV4 失败（{}）：{e}（未重试，未触碰其它进程）",
                        uv4.display()
                    ),
                    1,
                    false,
                )
            })?;
            let spawned_pid = child.id();
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            let mut last_title: Option<String> = None;
            let mut last_listeners: Vec<u32>;

            loop {
                match child.try_wait() {
                    Ok(Some(st)) => {
                        return Err(err_with(
                            "launch_exited_early",
                            "launch_verify",
                            format!(
                                "新启动的 UV4（PID={spawned_pid}）提前退出（退出码 {:?}），未保持工程窗口打开",
                                st.code()
                            ),
                            1,
                            true,
                            json!({
                                "reused": false,
                                "launched_new": true,
                                "spawned_pid": spawned_pid,
                                "uv4_exit_code": st.code(),
                                "process_exit_code": st.code(),
                                "last_seen_window_title": last_title,
                                "uv4_args": display_args,
                            }),
                        ));
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }

                let found = winprobe::enum_uv4_instances().ok().and_then(|v| {
                    let own: Vec<Uv4Instance> =
                        v.into_iter().filter(|i| i.pid == spawned_pid).collect();
                    if let Some(first) = own.first() {
                        last_title = Some(first.title.clone());
                    }
                    own.iter()
                        .find(|i| i.matching_hwnd(&project_str).is_some())
                        .map(|i| (i.hwnd, i.title.clone(), i.matching_hwnd(&project_str)))
                });
                last_listeners = winprobe::tcp_listener_pids(port).unwrap_or_default();
                if let Some((hwnd_main, title, matched_hwnd)) = found {
                    if super::verify_open(&project_str, port).is_ok() {
                        let hwnd_use = matched_hwnd.unwrap_or(hwnd_main);
                        let focused = winprobe::focus_window(hwnd_use);
                        return Ok(json!({
                            "ok": true,
                            "action": "launch",
                            "command": "launch",
                            "stage": "complete",
                            "exit_code": 0,
                            "sent": true,
                            "retried": false,
                            "reused": false,
                            "launched_new": true,
                            "verified": true,
                            "pid": spawned_pid,
                            "hwnd": hwnd_use,
                            "title": title,
                            "project": project_str,
                            "port": port,
                            "uvsock_listening": true,
                            "port_owner_pids": last_listeners,
                            "uv4": uv4.to_string_lossy(),
                            "uv4_args": display_args,
                            "focused": focused,
                            "target": opts.target,
                            "target_verified": false,
                            "target_switch_note": "launch 未通过 UVSOCK 0x1017 核对当前 Target（target_verified=false），进入调试/读写前须由在线层核对 Target",
                            "other_instances_untouched": true,
                            "note": "已核验新启动进程窗口标题工程与 UVSOCK 端口监听 PID 归属一致；未进入调试",
                        }));
                    }
                }

                if Instant::now() >= deadline {
                    // 只终止本次由本函数 spawn 的 child 句柄，绝不按进程名批量结束或关闭其它窗口。
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err_with(
                        "launch_verify_timeout",
                        "launch_verify",
                        format!(
                            "新启动的 UV4（PID={spawned_pid}）在 {timeout_secs} 秒内未同时满足「窗口标题匹配工程」与「端口 {port} 归属该进程」，已仅终止本次新建子进程"
                        ),
                        1,
                        true,
                        json!({
                            "reused": false,
                            "launched_new": true,
                            "spawned_pid": spawned_pid,
                            "terminated_own_child": true,
                            "last_seen_window_title": last_title,
                            "port": port,
                            "port_listener_pids": last_listeners,
                            "uv4": uv4.to_string_lossy(),
                            "uv4_args": display_args,
                            "other_instances_untouched": true,
                            "do_not_retry": true,
                        }),
                    ));
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
}
