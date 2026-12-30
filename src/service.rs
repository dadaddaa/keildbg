//! M7 desktop routing. Only immutable, validated local queries can reach the worker.
//! Project commands and target control retain the foreground CLI's gates, cwd and lock.
mod ipc;
use super::*;
use std::io::{self, BufRead, Read, Write};
use std::sync::mpsc;
use std::thread;

type Reply = Result<Value, Value>;
const WORKER: &str = "--m7-worker";
fn fault(msg: impl ToString) -> Value {
    json!({"ok":false,"kind":"service_error","stage":"local_ipc","error":msg.to_string(),"exit_code":2})
}
fn local_host(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}
fn eligible(cmd: &str) -> bool {
    matches!(cmd, "status" | "read" | "mem" | "regs")
}

fn exchange(req: Value, auto: bool) -> Reply {
    let pipe = ipc::Local::new()
        .and_then(|s| s.connect(auto))
        .map_err(fault)?;
    let Some(f) = pipe else {
        return Ok(json!({"ok":true,"running":false,"connected":false,"pid":null}));
    };
    let bytes = ipc::request(&f, serde_json::to_vec(&req).map_err(fault)?).map_err(fault)?;
    let (ok, value): (bool, Value) = serde_json::from_slice(&bytes).map_err(fault)?;
    if ok {
        Ok(value)
    } else {
        Err(value)
    }
}
fn release() -> Result<(), Value> {
    exchange(json!({"op":"disconnect"}), false).map(|_| ())
}

fn query(host: &str, port: u16, cmd: &str, args: &[String]) -> Reply {
    if !local_host(host) {
        return session::execute(host, port, cmd, args);
    }
    run_exclusive(&LockConfig::from_env(), || {
        if eligible(cmd) {
            session::validate_query(cmd, args)?;
            exchange(
                json!({"op":"query","cmd":cmd,"port":port,"args":args}),
                true,
            )
        } else {
            release()?;
            session::execute(host, port, cmd, args)
        }
    })
}

// Optional JSON-lines adapter: multiple calls share the client process too. No raw
// command line is passed to the worker, even for malformed or nested input.
fn stream_client(host: &str, port: u16) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = Vec::new();
        if input.by_ref().take(16385).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.len() > 16384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "输入行过长"));
        }
        let result = (|| -> Reply {
            let args: Vec<String> = serde_json::from_slice(&line).map_err(fault)?;
            let (cmd, tail) = args.split_first().ok_or_else(|| fault("命令为空"))?;
            session::validate_query(cmd, tail)?;
            query(host, port, cmd, tail)
        })()
        .unwrap_or_else(|e| e);
        writeln!(output, "{result}")?;
        output.flush()?;
    }
    Ok(())
}

fn manage(parsed: &ParsedGlobal) -> CliOutput {
    let json = parsed.global.json;
    let args = &parsed.rest;
    if args.len() != 2 || parsed.confirm.is_some() || !local_host(&parsed.global.host) {
        return cli_error_output(
            &CliError::param("仅本机 service status/start/disconnect/stop/client"),
            json,
        );
    }
    let op = args[1].as_str();
    let response = match op {
        "status" | "start" | "disconnect" | "stop" => exchange(json!({"op":op}), op == "start"),
        "client" => match stream_client(&parsed.global.host, parsed.global.port) {
            Ok(()) => {
                return CliOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                }
            }
            Err(e) => Err(fault(e)),
        },
        _ => return cli_error_output(&CliError::param("未知服务操作"), json),
    };
    match response {
        Ok(v) => json_output(v, 0),
        Err(e) => error_value_output(e, json),
    }
}

pub fn run_desktop(args: Vec<String>) -> CliOutput {
    if args.len() == 1 && args[0] == WORKER {
        return match serve() {
            Ok(()) => CliOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
            Err(e) => stderr_output(e.to_string(), 2),
        };
    }
    let direct = args.first().is_some_and(|x| x == "--direct");
    let args = if direct { &args[1..] } else { &args[..] };
    if let Ok(p) = parse_global_options(args) {
        if p.early.is_none() && p.rest.first().is_some_and(|x| x == "service") {
            return manage(&p);
        }
    }
    let deps = DispatchDeps {
        session: &|h, p, c, a| {
            if direct && local_host(h) {
                run_exclusive(&LockConfig::from_env(), || {
                    release()?;
                    session::execute(h, p, c, a)
                })
            } else {
                query(h, p, c, a)
            }
        },
        control: &|h, p, c, a| {
            release()?;
            control::execute(h, p, c, a)
        },
        project: &|h, p, c, a| {
            release()?;
            project::execute(h, p, c, a)
        },
        actions: &|h, p, c, a| {
            release()?;
            actions::execute(h, p, c, a)
        },
    };
    run_cli_dispatch(args, &deps, &LockConfig::from_env())
}

struct Worker {
    session: session::CachedSession,
    last: Instant,
    disconnect: Duration,
    quit: Duration,
    queries: u64,
}
impl Worker {
    fn new() -> Self {
        fn seconds(name: &str, default: u64) -> Duration {
            Duration::from_secs(
                std::env::var(name)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (1..=default).contains(n))
                    .unwrap_or(default),
            )
        }
        Self {
            session: Default::default(),
            last: Instant::now(),
            disconnect: seconds("KEILDBG_M7_DISCONNECT_SECS", 30),
            quit: seconds("KEILDBG_M7_EXIT_SECS", 1800),
            queries: 0,
        }
    }
    fn next_wait(&mut self) -> Duration {
        let idle = self.last.elapsed();
        if idle >= self.disconnect {
            self.session.release();
        }
        let timeout = if self.session.port().is_some() {
            self.disconnect.min(self.quit)
        } else {
            self.quit
        };
        timeout.saturating_sub(idle)
    }
    fn info(&self, stopping: bool) -> Value {
        json!({"ok":true,"running":!stopping,"version":env!("CARGO_PKG_VERSION"),"pid":std::process::id(),
            "connected":self.session.port().is_some(),"port":self.session.port(),
            "queries":self.queries,"connections":self.session.opens,"reused":self.session.reused,
            "idle_ms":self.last.elapsed().as_millis(),"disconnect_seconds":self.disconnect.as_secs(),
            "exit_seconds":self.quit.as_secs()})
    }
    fn handle(&mut self, req: &Value) -> Reply {
        match req["op"].as_str() {
            Some("start") => {
                self.last = Instant::now();
                Ok(self.info(false))
            }
            Some("status") => Ok(self.info(false)),
            Some("disconnect" | "stop") => {
                self.session.release();
                Ok(self.info(req["op"] == "stop"))
            }
            Some("query") => {
                let cmd = req["cmd"].as_str().ok_or_else(|| fault("缺少命令"))?;
                let args: Vec<String> =
                    serde_json::from_value(req["args"].clone()).map_err(fault)?;
                let port: u16 = serde_json::from_value(req["port"].clone()).map_err(fault)?;
                if port == 0 {
                    return Err(fault("端口无效"));
                }
                session::validate_query(cmd, &args)?;
                self.queries += 1;
                let result = self.session.query(port, cmd, &args);
                self.last = Instant::now();
                result
            }
            _ => Err(fault("不允许的服务操作")),
        }
    }
}

fn serve() -> io::Result<()> {
    let ipc = ipc::Local::new()?;
    let listener = ipc.listen()?;
    let (ready, rx) = mpsc::sync_channel(1);
    let (back, wait) = mpsc::sync_channel(1);
    // Block in ConnectNamedPipe off the session thread. No heartbeat or Keil polling.
    thread::spawn(move || {
        let mut file = listener;
        loop {
            if ipc.accept(&file).is_err() {
                ipc::disconnect(&file);
                continue;
            }
            if ready.send(file).is_err() {
                break;
            }
            match wait.recv() {
                Ok(f) => file = f,
                Err(_) => break,
            }
        }
    });
    let mut worker = Worker::new();
    loop {
        let delay = worker.next_wait();
        if delay.is_zero() {
            break;
        }
        let f = match rx.recv_timeout(delay) {
            Ok(f) => f,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        };
        let mut stop = false;
        if let Ok(raw) = ipc::take(&f) {
            worker.next_wait();
            let result = match serde_json::from_slice::<Value>(&raw) {
                Ok(req) => {
                    stop = req["op"] == "stop";
                    worker.handle(&req)
                }
                Err(e) => Err(fault(e)),
            };
            let reply = match result {
                Ok(value) => (true, value),
                Err(err) => (false, err),
            };
            let _ = ipc::reply(&f, serde_json::to_vec(&reply)?);
        }
        ipc::disconnect(&f);
        if stop || back.send(f).is_err() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_rejects_control_and_malformed_queries_before_connect() {
        let mut worker = Worker::new();
        for cmd in [
            "cmd", "bp", "run", "write", "reset", "enter", "stop", "exit", "eval", "launch",
            "build", "flash", "console", "read", "mem",
        ] {
            let result = worker.handle(&json!({"op":"query","cmd":cmd,"port":0,"args":[]}));
            assert!(result.is_err());
            let result =
                worker.handle(&json!({"op":"query","cmd":cmd,"port":54321,"args":["a=1"]}));
            assert!(result.is_err());
        }
        assert_eq!(worker.session.opens, 0);
        assert_eq!(worker.queries, 0);
    }
    #[test]
    fn management_status_does_not_prolong_lifetime() {
        let mut worker = Worker::new();
        worker.quit = Duration::from_secs(1800);
        worker.last = Instant::now() - Duration::from_secs(1799);
        let stamp = worker.last;
        assert!(worker.handle(&json!({"op":"status"})).is_ok());
        assert_eq!(worker.last, stamp);
        assert!(worker.next_wait() <= Duration::from_secs(1));
        worker.last = Instant::now() - Duration::from_secs(1800);
        assert_eq!(worker.next_wait(), Duration::ZERO);
    }
}
