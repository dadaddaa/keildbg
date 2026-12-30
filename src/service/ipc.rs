//! One local, byte-mode Windows pipe per user, interactive session, privilege and binary.
//! No TCP listener, state file, credentials on argv, or inherited standard handles.
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Error, ErrorKind},
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::PathBuf,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Memory::LocalFree, Pipes::*, RemoteDesktop::ProcessIdToSessionId, Threading::*},
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn check(b: BOOL) -> io::Result<()> {
    if b == 0 {
        Err(Error::last_os_error())
    } else {
        Ok(())
    }
}
fn handle(f: &File) -> HANDLE {
    f.as_raw_handle() as HANDLE
}
fn owned(h: HANDLE) -> io::Result<File> {
    if h == INVALID_HANDLE_VALUE || h == 0 {
        return Err(Error::last_os_error());
    }
    // Kernel transfers a single owned handle to the caller. File closes it once.
    Ok(unsafe { File::from_raw_handle(h as _) })
}

pub struct Local {
    name: Vec<u16>,
    sid: String,
    exe: PathBuf,
}

impl Local {
    pub fn new() -> io::Result<Self> {
        let exe = env::current_exe()?;
        let mut session = 0;
        let mut elevated = 0u32;
        let mut buf = [0usize; 64];
        let mut sid_text = null_mut();
        // TOKEN_USER is pointer-aligned. Keep the backing storage alive through SID conversion.
        let sid = unsafe {
            let mut raw = 0;
            check(ProcessIdToSessionId(std::process::id(), &mut session))?;
            check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw))?;
            let token = owned(raw)?;
            let mut size = 0;
            check(GetTokenInformation(
                handle(&token),
                TokenElevation,
                (&mut elevated as *mut u32).cast(),
                4,
                &mut size,
            ))?;
            check(GetTokenInformation(
                handle(&token),
                TokenUser,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&buf) as u32,
                &mut size,
            ))?;
            let user = &*buf.as_ptr().cast::<TOKEN_USER>();
            check(ConvertSidToStringSidW(user.User.Sid, &mut sid_text))?;
            let mut n = 0;
            while *sid_text.add(n) != 0 {
                n += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, n));
            LocalFree(sid_text as _);
            sid
        };
        let key = format!(
            "{}|{sid}|{session}|{elevated}|{}",
            env!("CARGO_PKG_VERSION"),
            exe.display()
        );
        let name = wide(&format!(
            r"\\.\pipe\keildbg-m7-{:x}",
            Sha256::digest(key.as_bytes())
        ));
        Ok(Self { name, sid, exe })
    }

    pub fn listen(&self) -> io::Result<File> {
        let sddl = wide(&format!("D:P(A;;GA;;;{})", self.sid));
        let mut sd = null_mut();
        // CreateNamedPipe copies the descriptor. Reject remote clients even with the same SID.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ))?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let result = owned(CreateNamedPipeW(
                self.name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65536,
                16384,
                3000,
                &sa,
            ));
            LocalFree(sd as _);
            result
        }
    }

    fn verify_peer(&self, file: &File, server: bool) -> io::Result<()> {
        let mut pid = 0;
        let mut image = vec![0u16; 32768];
        let mut len = image.len() as u32;
        unsafe {
            check(if server {
                GetNamedPipeServerProcessId(handle(file), &mut pid)
            } else {
                GetNamedPipeClientProcessId(handle(file), &mut pid)
            })?;
            let proc = owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid))?;
            check(QueryFullProcessImageNameW(
                handle(&proc),
                0,
                image.as_mut_ptr(),
                &mut len,
            ))?;
        }
        use std::os::windows::ffi::OsStringExt;
        if self.exe != std::ffi::OsString::from_wide(&image[..len as usize]) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "服务与客户端程序路径不一致",
            ));
        }
        Ok(())
    }

    pub fn connect(&self, start: bool) -> io::Result<Option<File>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut child = None;
        loop {
            let f = owned(unsafe {
                CreateFileW(
                    self.name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    0,
                )
            });
            match f {
                Ok(f) => {
                    self.verify_peer(&f, true)?;
                    mode(&f, PIPE_NOWAIT)?;
                    return Ok(Some(f));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if !start {
                        return Ok(None);
                    }
                    if child.is_none() {
                        use std::{
                            os::windows::process::CommandExt,
                            process::{Command, Stdio},
                        };
                        child = Some(
                            Command::new(&self.exe)
                                .arg("--m7-worker")
                                .current_dir(self.exe.parent().unwrap())
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .inherit_handles(false)
                                .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
                                .spawn()?,
                        );
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => unsafe {
                    WaitNamedPipeW(self.name.as_ptr(), 100);
                },
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    ErrorKind::TimedOut,
                    "本地服务未就绪或忙，未提交命令",
                ));
            }
        }
    }
    pub fn accept(&self, f: &File) -> io::Result<()> {
        mode(f, PIPE_WAIT)?;
        let ret = unsafe { ConnectNamedPipe(handle(f), null_mut()) };
        if ret == 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                return Err(e);
            }
        }
        mode(f, PIPE_NOWAIT)?;
        self.verify_peer(f, false)
    }
}
pub fn disconnect(f: &File) {
    unsafe {
        DisconnectNamedPipe(handle(f));
    }
}
fn mode(f: &File, m: u32) -> io::Result<()> {
    check(unsafe { SetNamedPipeHandleState(handle(f), &m, null(), null()) })
}

// Length prefix + JSON. Bounded nonblocking reads and writes prevent a stalled peer
// from holding the worker indefinitely. Idle accept itself blocks in the OS.
const MAX_REPLY: usize = 16 * 1024 * 1024;
const MAX_REQUEST: usize = 16 * 1024;
fn transfer(f: &File, buf: &mut [u8], writing: bool, deadline: Instant) -> io::Result<()> {
    let mut pos = 0;
    let since = Instant::now();
    while pos < buf.len() {
        if Instant::now() >= deadline {
            return Err(Error::new(ErrorKind::TimedOut, "本地服务通信超时"));
        }
        let mut n = 0;
        let chunk = &mut buf[pos..];
        let len = chunk.len().min(32768) as u32;
        let ok = unsafe {
            if writing {
                WriteFile(handle(f), chunk.as_ptr(), len, &mut n, null_mut())
            } else {
                ReadFile(
                    handle(f),
                    chunk.as_mut_ptr().cast(),
                    len,
                    &mut n,
                    null_mut(),
                )
            }
        };
        if ok == 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_NO_DATA as i32) {
                return Err(e);
            }
        }
        if n == 0 {
            if since.elapsed() < Duration::from_micros(250) {
                thread::yield_now()
            } else {
                thread::sleep(Duration::from_millis(1))
            }
        } else {
            pos += n as usize;
        }
    }
    Ok(())
}
fn send(f: &File, data: &mut [u8], max: usize) -> io::Result<()> {
    if data.len() > max {
        return Err(Error::new(ErrorKind::InvalidInput, "本地服务消息过长"));
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    transfer(f, &mut (data.len() as u32).to_le_bytes(), true, deadline)?;
    transfer(f, data, true, deadline)
}
fn receive(f: &File, max: usize, seconds: u64) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    transfer(
        f,
        &mut size,
        false,
        Instant::now() + Duration::from_secs(seconds),
    )?;
    let n = u32::from_le_bytes(size) as usize;
    if n == 0 || n > max {
        return Err(Error::new(ErrorKind::InvalidData, "本地服务帧长度无效"));
    }
    let mut data = vec![0; n];
    transfer(f, &mut data, false, Instant::now() + Duration::from_secs(4))?;
    Ok(data)
}
pub fn request(f: &File, mut data: Vec<u8>) -> io::Result<Vec<u8>> {
    send(f, &mut data, MAX_REQUEST)?;
    let reply = receive(f, MAX_REPLY, 360)?;
    // Tell the server that it may discard the pipe buffers.
    transfer(f, &mut [1], true, Instant::now() + Duration::from_secs(1))?;
    Ok(reply)
}
pub fn take(f: &File) -> io::Result<Vec<u8>> {
    receive(f, MAX_REQUEST, 2)
}
pub fn reply(f: &File, mut data: Vec<u8>) -> io::Result<()> {
    send(f, &mut data, MAX_REPLY)?;
    transfer(f, &mut [0], false, Instant::now() + Duration::from_secs(1))
}
