//! M4/M5 离线测试公共辅助：假 UV4、工程样本、安全进程清理、随机回环端口。
//! 本文件不引用 keildbg_rs，因此既能用于 tests/m4* 集成测试，也能被 src/project/tests.rs 包含用于单元测试。

use encoding_rs::GBK;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut s = String::new();
    for b in Sha256::digest(data) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn sha256_hex_file(path: &Path) -> String {
    sha256_hex_bytes(&fs::read(path).unwrap())
}

pub fn free_loopback_port() -> u16 {
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if port != 4823 {
            return port;
        }
    }
}

#[derive(Debug)]
pub struct CliRun {
    pub value: serde_json::Value,
    pub exit_code: i32,
    pub stdout: String,
}

/// 通过调用方提供的 run_cli 包装调用子命令：自动附加 --json、--host、--port 与 --confirm <cmd>。
/// 校验 --json 标准输出只有一份可解析 JSON、stderr 无噪声、CLI 退出码与 JSON exit_code 一致。
pub fn run_module_cli<F>(runner: F, host: &str, port: u16, cmd: &str, args: &[String]) -> CliRun
where
    F: Fn(&[String]) -> (String, String, i32),
{
    let mut argv = vec![
        "--json".to_string(),
        "--host".to_string(),
        host.to_string(),
        "--port".to_string(),
        port.to_string(),
        cmd.to_string(),
    ];
    argv.extend(args.iter().cloned());
    argv.push("--confirm".to_string());
    argv.push(cmd.to_string());
    let (stdout, stderr, exit_code) = runner(&argv);
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("--json 标准输出必须是唯一 JSON（解析失败 {e}）：\nstdout={stdout}\nstderr={stderr}")
    });
    assert!(
        stderr.trim().is_empty(),
        "--json 模式 stderr 不应混入输出: {stderr}"
    );
    CliRun {
        value,
        exit_code,
        stdout,
    }
}

pub fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

pub fn esc_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn esc_scenario(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

pub fn no_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

#[derive(Debug, Clone)]
pub struct TargetSpec {
    pub name: String,
    pub device: String,
    pub ufbd: Option<String>,
    pub output_dir: String,
    pub output_name: String,
    pub create_executable: String,
    pub create_hex_file: String,
    pub create_lib: String,
    pub use_target_dll: String,
    pub use_external_tool: String,
    pub flash_util_spec: String,
    pub flash_driver_dll: String,
    pub flash2: String,
    pub user_prog_before_make: Option<String>,
    pub u_sim: String,
    pub p_mon: String,
    pub t_ld_app: Option<String>,
    pub t_ifile: Option<String>,
    pub has_debug_opt: bool,
    pub include_in_uvoptx: bool,
}

impl Default for TargetSpec {
    fn default() -> Self {
        Self {
            name: "Debug_1".into(),
            device: "STM32F407VE".into(),
            ufbd: Some("0".into()),
            output_dir: r".\Out".into(),
            output_name: "Template".into(),
            create_executable: "1".into(),
            create_hex_file: "1".into(),
            create_lib: "0".into(),
            use_target_dll: "1".into(),
            use_external_tool: "0".into(),
            flash_util_spec: String::new(),
            flash_driver_dll: "UL2CM3(-S0 -C0 -P0 -FD20000000)".into(),
            flash2: r"BIN\UL2CM3.DLL".into(),
            user_prog_before_make: None,
            u_sim: "0".into(),
            p_mon: r"STLink\ST-LINKIII-KEIL_SWO.dll".into(),
            t_ld_app: Some("0".into()),
            t_ifile: Some(String::new()),
            has_debug_opt: true,
            include_in_uvoptx: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProjectSpec {
    pub targets: Vec<TargetSpec>,
    pub write_uvoptx: bool,
    pub gbk: bool,
}

impl Default for ProjectSpec {
    fn default() -> Self {
        Self {
            targets: vec![TargetSpec::default()],
            write_uvoptx: true,
            gbk: false,
        }
    }
}
fn opt_tag(tag: &str, val: &Option<String>) -> String {
    match val {
        Some(v) => format!("<{tag}>{}</{tag}>", esc_xml(v)),
        None => String::new(),
    }
}

pub fn write_project(dir: &Path, stem: &str, spec: &ProjectSpec) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let mut body = String::new();
    body.push_str("<Project><Targets>\n");
    let mut opt_body = String::new();
    opt_body.push_str("<ProjectOpt>\n");
    for (idx, t) in spec.targets.iter().enumerate() {
        let ufbd = opt_tag("UpdateFlashBeforeDebugging", &t.ufbd);
        let up_run = if t.user_prog_before_make.is_some() {
            "1"
        } else {
            "0"
        };
        let up_name = t.user_prog_before_make.clone().unwrap_or_default();
        body.push_str(&format!(
            "<Target>\n<TargetName>{}</TargetName>\n<TargetOption>\n<TargetCommonOption>\n\
             <Device>{}</Device>\n<FlashUtilSpec>{}</FlashUtilSpec>\n<FlashDriverDll>{}</FlashDriverDll>\n\
             <OutputDirectory>{}</OutputDirectory>\n<OutputName>{}</OutputName>\n\
             <CreateExecutable>{}</CreateExecutable>\n<CreateHexFile>{}</CreateHexFile>\n<CreateLib>{}</CreateLib>\n\
             <BeforeCompile><RunUserProg1>0</RunUserProg1><UserProg1Name></UserProg1Name></BeforeCompile>\n\
             <BeforeMake><RunUserProg1>{up_run}</RunUserProg1><UserProg1Name>{}</UserProg1Name></BeforeMake>\n\
             <AfterMake><RunUserProg1>0</RunUserProg1><UserProg1Name></UserProg1Name></AfterMake>\n\
             </TargetCommonOption>\n<Utilities>\n<Flash1>\n\
             <UseTargetDll>{}</UseTargetDll>\n<UseExternalTool>{}</UseExternalTool>\n{ufbd}\n\
             </Flash1>\n<Flash2>{}</Flash2>\n</Utilities>\n</TargetOption>\n</Target>\n",
            esc_xml(&t.name),
            esc_xml(&t.device),
            esc_xml(&t.flash_util_spec),
            esc_xml(&t.flash_driver_dll),
            esc_xml(&t.output_dir),
            esc_xml(&t.output_name),
            t.create_executable,
            t.create_hex_file,
            t.create_lib,
            esc_xml(&up_name),
            t.use_target_dll,
            t.use_external_tool,
            esc_xml(&t.flash2),
        ));

        if t.include_in_uvoptx {
            let debug_opt = if t.has_debug_opt {
                format!(
                    "<DebugOpt><uSim>{}</uSim><uTrg>1</uTrg>{}{}<pMon>{}</pMon></DebugOpt>",
                    t.u_sim,
                    opt_tag("tLdApp", &t.t_ld_app),
                    opt_tag("tIfile", &t.t_ifile),
                    esc_xml(&t.p_mon)
                )
            } else {
                String::new()
            };
            let is_cur = if idx == 0 { "1" } else { "0" };
            opt_body.push_str(&format!(
                "<Target><TargetName>{}</TargetName><TargetOption><OPTFL><IsCurrentTarget>{is_cur}</IsCurrentTarget></OPTFL>{debug_opt}</TargetOption></Target>\n",
                esc_xml(&t.name)
            ));
        }
    }
    body.push_str("</Targets></Project>\n");
    opt_body.push_str("</ProjectOpt>\n");

    let enc_decl = if spec.gbk { "gb2312" } else { "UTF-8" };
    let proj_xml =
        format!("<?xml version=\"1.0\" encoding=\"{enc_decl}\" standalone=\"no\" ?>\n{body}");
    let opt_xml =
        format!("<?xml version=\"1.0\" encoding=\"{enc_decl}\" standalone=\"no\" ?>\n{opt_body}");

    let proj_path = dir.join(format!("{stem}.uvprojx"));
    let opt_path = dir.join(format!("{stem}.uvoptx"));
    if spec.gbk {
        let (b, _, _) = GBK.encode(&proj_xml);
        fs::write(&proj_path, b.as_ref()).unwrap();
        if spec.write_uvoptx {
            let (ob, _, _) = GBK.encode(&opt_xml);
            fs::write(&opt_path, ob.as_ref()).unwrap();
        }
    } else {
        fs::write(&proj_path, proj_xml.as_bytes()).unwrap();
        if spec.write_uvoptx {
            fs::write(&opt_path, opt_xml.as_bytes()).unwrap();
        }
    }
    no_verbatim(&fs::canonicalize(&proj_path).unwrap())
}

pub fn fake_uv4_base_exe() -> PathBuf {
    static BASE: OnceLock<PathBuf> = OnceLock::new();
    BASE.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("keildbg-fake-uv4-build-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("fake_uv4_src.rs");
        let exe = dir.join("fake_uv4_base.exe");
        fs::write(&src, include_str!("fake_uv4.rs").as_bytes()).unwrap();
        let out = Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg("-C")
            .arg("opt-level=1")
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("spawn rustc to build fake UV4");
        assert!(
            out.status.success(),
            "编译假 UV4 失败：\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    })
    .clone()
}

pub struct TestRig {
    pub root: PathBuf,
    pub uv4: PathBuf,
    pub calls_file: PathBuf,
}

impl TestRig {
    pub fn new(tag: &str) -> Self {
        let unique = format!(
            "{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(format!("keildbg-m4-test-{unique}"));
        fs::create_dir_all(&root).unwrap();
        let root = no_verbatim(&fs::canonicalize(&root).unwrap());
        let bin = root.join("fake-keil").join("UV4");
        fs::create_dir_all(&bin).unwrap();
        let uv4 = bin.join("UV4.exe");
        fs::copy(fake_uv4_base_exe(), &uv4).unwrap();
        let calls_file = root.join("uv4_calls.log");
        let rig = Self {
            root,
            uv4,
            calls_file,
        };
        rig.scenario(&[]);
        rig
    }

    pub fn scenario(&self, extra: &[(&str, &str)]) {
        let mut text = String::new();
        text.push_str(&format!(
            "call_log={}\n",
            esc_scenario(&self.calls_file.to_string_lossy())
        ));
        for (k, v) in extra {
            text.push_str(&format!("{k}={}\n", esc_scenario(v)));
        }
        let mut p = self.uv4.clone().into_os_string();
        p.push(".scenario");
        fs::write(PathBuf::from(p), text).unwrap();
    }

    pub fn call_count(&self) -> usize {
        fs::read_to_string(&self.calls_file)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    pub fn call_lines(&self) -> Vec<String> {
        fs::read_to_string(&self.calls_file)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn strings(&self, v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    pub fn project_dir(&self, sub: &str) -> PathBuf {
        self.root.join(sub)
    }

    pub fn uv4_str(&self) -> String {
        self.uv4.to_string_lossy().into_owned()
    }
}

impl Drop for TestRig {
    fn drop(&mut self) {
        kill_processes_under(&self.root);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(windows)]
pub fn pid_alive(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let alive = !process_image_path(h).is_empty();
        CloseHandle(h);
        alive
    }
}

#[cfg(not(windows))]
pub fn pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(windows)]
fn process_image_path(h: *mut core::ffi::c_void) -> String {
    unsafe {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        if ok == 0 || len == 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&buf[..len as usize])
        }
    }
}

#[cfg(windows)]
type Handle = *mut core::ffi::c_void;

#[cfg(windows)]
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
#[cfg(windows)]
const PROCESS_TERMINATE: u32 = 0x0001;
#[cfg(windows)]
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

#[cfg(windows)]
#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
    fn TerminateProcess(h: Handle, code: u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Process32FirstW(h: Handle, e: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h: Handle, e: *mut ProcessEntry32W) -> i32;
}

/// 仅结束可执行映像路径位于本测试 root 下的进程；绝不触碰其它路径的 UV4.exe 或任何其它进程。
#[cfg(windows)]
pub fn kill_processes_under(root: &Path) {
    let prefix = format!(
        "{}\\",
        no_verbatim(root)
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase()
    );
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == -1isize as Handle {
            return;
        }
        let mut pe = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        };
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let pid = pe.th32_process_id;
                if pid != std::process::id() {
                    let h = OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                        0,
                        pid,
                    );
                    if !h.is_null() {
                        let img = process_image_path(h)
                            .replace('/', "\\")
                            .to_ascii_lowercase();
                        if img.starts_with(&prefix) {
                            TerminateProcess(h, 1);
                        }
                        CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
}

#[cfg(not(windows))]
pub fn kill_processes_under(_root: &Path) {}
