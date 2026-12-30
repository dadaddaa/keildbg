use std::borrow::Cow;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

// TCP UVSOCK header: <3IQdI (4+4+4+8+8+4 = 32 bytes, little-endian).
const HEADER_SIZE: usize = 32;
// Response body starts after the 32-byte header plus r_cmd(u32) and r_status(u32).
const RESPONSE_DATA_OFFSET: usize = 40;
// Matches interface.MAX_RECV and leaves room for protocol payloads (AMEM chunks are <= 16 KiB).
const MAX_FRAME_LEN: usize = 65_536;
// Keep Python's stale-frame allowance, but fail closed instead of returning frame #65.
const MAX_STALE_FRAMES: usize = 64;
const READ_CHUNK_SIZE: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_POLL_SLEEP: Duration = Duration::from_millis(2);
const COLLECT_POLL_SLEEP: Duration = Duration::from_millis(5);
const MAX_CONSOLE_ITEMS: usize = 16_384;
const MAX_CONSOLE_BYTES: usize = 8 * 1024 * 1024;

const CMD_GET_VERSION: u32 = 0x0001;
const CMD_GET_CUR_TARGET: u32 = 0x1017;
const CMD_DBG_ENTER: u32 = 0x2000;
const CMD_DBG_EXIT: u32 = 0x2001;
const CMD_DBG_START_EXECUTION: u32 = 0x2002;
const CMD_DBG_STOP_EXECUTION: u32 = 0x2003;
const CMD_DBG_STATUS: u32 = 0x2004;
const CMD_DBG_RESET: u32 = 0x2005;
const CMD_DBG_STEP_HLL: u32 = 0x2006;
const CMD_DBG_STEP_INTO: u32 = 0x2007;
const CMD_DBG_STEP_INSTRUCTION: u32 = 0x2008;
const CMD_DBG_STEP_OUT: u32 = 0x2009;
const CMD_CALC_EXPRESSION: u32 = 0x200A;
const CMD_MEM_READ: u32 = 0x200B;
const CMD_MEM_WRITE: u32 = 0x200C;
const CMD_EXEC_CMD: u32 = 0x2020;
const CMD_EVAL_TO_STR: u32 = 0x2024;

// Async frame command codes from interface.py. None of these is a command response.
const UV_ASYNC_MSG: u32 = 0x4000;
const UV_DBG_CALLBACK: u32 = 0x5002;
const UV_DBG_CMD_OUTPUT: u32 = 0x5020;
const UV_CMD_RESPONSE: u32 = 0x3000;

// μVision 5.24 has no "No breakpoints" line. Only a BL echo immediately
// followed by its structured completion can substitute for that line.
#[derive(Debug, PartialEq, Eq)]
enum BlTrace {
    Inactive,
    Waiting,
    Echo,
    Complete,
}

impl BlTrace {
    fn observe(&mut self, opcode: u32, body: &[u8]) {
        *self = match (&*self, opcode) {
            (Self::Waiting, UV_DBG_CMD_OUTPUT) if body == b"\x03\0\0\0BL\0" => Self::Echo,
            // cmd_code, status, 8 opaque bytes, length-prefixed NUL-terminated text.
            // The opaque bytes sometimes contain a fragment of the previous line.
            (Self::Echo, UV_ASYNC_MSG)
                if body.len() == 40
                    && le_u32(&body[..4]) == CMD_EXEC_CMD
                    && le_u32(&body[4..8]) == 0
                    && le_u32(&body[16..20]) == 20
                    && &body[20..] == b"Command Executed OK\0" =>
            {
                Self::Complete
            }
            // Rows, errors, unrelated output or an out-of-order completion
            // invalidate this fallback. Normal row parsing remains independent.
            _ => Self::Inactive,
        };
    }
}

// Read-only UVSOCK transport over a single serial TCP connection.
//
// UV status codes (including non-zero statuses) are returned as Ok((status, payload)).
// Err(Value) is reserved for local policy rejection, transport failure, timeout, or framing errors.
#[derive(Debug)]
pub struct Wire {
    stream: Option<TcpStream>,
    // Bytes not yet consumed as complete frames. Never discarded on a successful operation.
    rx_buf: Vec<u8>,
    // Local-only async text accumulated since connection or the previous successful collect.
    console: Vec<String>,
    console_bytes: usize,
    endpoint: String,
    // Bounded capture window after an active 0x2020 request; read-only console never enables it.
    exec_error_capture_until: Option<Instant>,
    bl_trace: BlTrace,
}

impl Wire {
    // Never carry a partial frame, console backlog or a half-closed socket into a new call.
    #[cfg(windows)]
    pub(crate) fn clean_for_reuse(&self) -> bool {
        self.rx_buf.is_empty()
            && self.console.is_empty()
            && self.stream.as_ref().is_some_and(
                |s| matches!(s.peek(&mut [0u8;1]), Err(e) if e.kind()==ErrorKind::WouldBlock),
            )
    }

    pub(crate) fn bl_completed_empty(&self) -> bool {
        self.bl_trace == BlTrace::Complete && self.rx_buf.is_empty()
    }

    pub fn connect(host: &str, port: u16) -> Result<Self, Value> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let resolved = (host, port).to_socket_addrs().map_err(|e| {
            make_error(
                "connect_failed",
                "connect",
                format!("cannot resolve UVSOCK endpoint {host}:{port}: {e}"),
                2,
            )
        })?;

        // Deduplicate resolved addresses and try each at most once under one shared budget.
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for addr in resolved {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        if addrs.is_empty() {
            return Err(make_error(
                "connect_failed",
                "connect",
                format!("no socket addresses resolved for {host}:{port}"),
                2,
            ));
        }

        let mut last_error: Option<String> = None;
        let mut saw_timeout = false;
        for addr in addrs {
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(d) if !d.is_zero() => d,
                _ => {
                    saw_timeout = true;
                    break;
                }
            };
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(stream) => {
                    stream.set_nonblocking(true).map_err(|e| {
                        make_error(
                            "connect_failed",
                            "connect",
                            format!("failed to enable nonblocking socket for {host}:{port}: {e}"),
                            2,
                        )
                    })?;
                    let _ = stream.set_nodelay(true);
                    return Ok(Self {
                        stream: Some(stream),
                        rx_buf: Vec::new(),
                        console: Vec::new(),
                        console_bytes: 0,
                        endpoint: format!("{host}:{port}"),
                        exec_error_capture_until: None,
                        bl_trace: BlTrace::Inactive,
                    });
                }
                Err(e) => {
                    if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                        saw_timeout = true;
                    }
                    last_error = Some(format!("{addr}: {e}"));
                }
            }
        }

        let kind = if saw_timeout {
            "connect_timeout"
        } else {
            "connect_failed"
        };
        let detail = last_error.unwrap_or_else(|| "connect deadline exceeded".to_string());
        Err(make_error(
            kind,
            "connect",
            format!("cannot connect to UVSOCK at {host}:{port}: {detail}"),
            2,
        ))
    }

    // Send one allowed read-only command and wait for its matching r_cmd response.
    //
    // For 0x2020 only BL is permitted: an empty slice, b"BL"/b"BL\0", or a 292-byte BL EXECCMD
    // is normalized to canonical EXECCMD.pack("BL"). No other command text can be emitted.
    pub fn request(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.request_inner(cmd, data, REQUEST_TIMEOUT)
    }

    // Explicit entry point for M3+ operations. Original read-only request() keeps its own
    // whitelist; callers of request_active() must already have passed their confirm/target gates.
    pub fn request_active(&mut self, cmd: u32, data: &[u8]) -> Result<(u32, Vec<u8>), Value> {
        self.request_inner_mode(cmd, data, REQUEST_TIMEOUT, true)
    }

    // Return console/async text cached since connect or the last successful collect, and keep
    // receiving asynchronously up to wait_ms. Only the local text cache is cleared afterwards:
    // no Keil command is sent, and any partial frame or remaining connection state is preserved.
    pub fn collect(&mut self, wait_ms: u64) -> Result<Vec<String>, Value> {
        let timeout = Duration::from_millis(wait_ms);
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            make_error(
                "invalid_timeout",
                "collect",
                "collect wait_ms exceeds representable deadline",
                1,
            )
        })?;
        if self.stream.is_none() {
            return Err(make_error(
                "disconnected",
                "collect",
                format!("UVSOCK connection {} is closed", self.endpoint),
                1,
            ));
        }

        // One pass always runs so collect(0) still drains bytes already queued in the OS socket.
        loop {
            self.process_idle_buffered("collect")?;
            let _ = self.read_into_buffer("collect")?;
            self.process_idle_buffered("collect")?;
            if Instant::now() >= deadline {
                break;
            }
            sleep_within(deadline, COLLECT_POLL_SLEEP);
        }

        // Bounded nonblocking final sweep of bytes that arrived before the deadline. The read
        // count and time caps prevent an endlessly streaming peer from trapping this loop.
        let sweep_deadline = Instant::now() + Duration::from_millis(5);
        for _ in 0..256 {
            if Instant::now() >= sweep_deadline {
                break;
            }
            self.process_idle_buffered("collect")?;
            if !self.read_into_buffer("collect")? {
                break;
            }
        }
        self.process_idle_buffered("collect")?;

        let out = std::mem::take(&mut self.console);
        self.console_bytes = 0;
        Ok(out)
    }

    fn request_inner(
        &mut self,
        cmd: u32,
        data: &[u8],
        timeout: Duration,
    ) -> Result<(u32, Vec<u8>), Value> {
        self.request_inner_mode(cmd, data, timeout, false)
    }

    fn request_inner_mode(
        &mut self,
        cmd: u32,
        data: &[u8],
        timeout: Duration,
        active: bool,
    ) -> Result<(u32, Vec<u8>), Value> {
        self.exec_error_capture_until = None;
        let mark = |e: Value, sent: bool| if active { with_sent(e, sent) } else { e };
        // Validate locally before touching socket state, so rejected requests never emit bytes
        // or disturb an otherwise healthy connection.
        let payload = if active {
            validate_active_request(cmd, data)
        } else {
            validate_request(cmd, data)
        }
        .map_err(|e| mark(e, false))?;
        if self.stream.is_none() {
            return Err(mark(
                make_error(
                    "disconnected",
                    "send",
                    format!("UVSOCK connection {} is closed", self.endpoint),
                    1,
                ),
                false,
            ));
        }
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            mark(
                make_error(
                    "invalid_timeout",
                    "validate",
                    "request timeout exceeds representable deadline",
                    1,
                ),
                false,
            )
        })?;

        // Drain bytes/frames that arrived before this request. Any non-async response already
        // arriving before send is unsolicited/stale; async text is retained in local cache.
        self.process_idle_buffered("recv")
            .map_err(|e| mark(e, false))?;
        loop {
            if Instant::now() >= deadline {
                return Err(mark(
                    self.fail_connection(
                        "timeout",
                        "send",
                        "pre-send receive drain reached deadline; request was not sent",
                    ),
                    false,
                ));
            }
            if !self.read_into_buffer("recv").map_err(|e| mark(e, false))? {
                break;
            }
            self.process_idle_buffered("recv")
                .map_err(|e| mark(e, false))?;
        }

        // Arm after draining stale traffic, only for the fixed read-only BL.
        self.bl_trace = if !active && cmd == CMD_EXEC_CMD && self.rx_buf.is_empty() {
            BlTrace::Waiting
        } else {
            BlTrace::Inactive
        };
        let frame = encode_request(cmd, &payload);
        let mut write_attempted = false;
        self.write_frame(&frame, deadline, &mut write_attempted)
            .map_err(|e| mark(e, write_attempted))?;
        if active && cmd == CMD_EXEC_CMD {
            // 10s 初始窗口长于单次请求超时（5s），请求结束后再刷新为完整的后续收集窗口。
            self.exec_error_capture_until = Instant::now().checked_add(Duration::from_secs(10));
        }
        let result = self.await_response(cmd, deadline, timeout);
        if active && cmd == CMD_EXEC_CMD {
            self.exec_error_capture_until = Instant::now().checked_add(Duration::from_secs(5));
        }
        result.map_err(|e| mark(e, true))
    }

    fn await_response(
        &mut self,
        cmd: u32,
        deadline: Instant,
        timeout: Duration,
    ) -> Result<(u32, Vec<u8>), Value> {
        let mut stale_count = 0usize;
        let mut last_stale_cmd: Option<u32> = None;
        loop {
            while let Some(frame) = self.next_frame("recv")? {
                let ecmd = le_u32(&frame[4..8]);
                if is_async_cmd(ecmd) {
                    self.handle_async_frame(&frame, "recv")?;
                    if Instant::now() >= deadline {
                        return Err(self.fail_connection(
                            "timeout",
                            "recv",
                            format!("response deadline exceeded while handling async frames for 0x{cmd:04X}"),
                        ));
                    }
                    continue;
                }

                // Python interface.py pairs responses by r_cmd (offset 32), not m_eCmd.
                // Mock responses put the request cmd in m_eCmd; real Keil may use 0x3000.
                let r_cmd = le_u32(&frame[32..36]);
                if r_cmd != cmd {
                    stale_count += 1;
                    last_stale_cmd = Some(r_cmd);
                    if stale_count > MAX_STALE_FRAMES {
                        return Err(self.fail_connection(
                            "response_mismatch",
                            "recv",
                            format!(
                                "discarded {stale_count} responses with mismatched r_cmd (expected 0x{cmd:04X}, last 0x{r_cmd:04X}); connection closed without returning a mismatched response"
                            ),
                        ));
                    }
                    if Instant::now() >= deadline {
                        return Err(self.fail_connection(
                            "timeout",
                            "recv",
                            format!(
                                "response deadline exceeded after skipping {stale_count} mismatched responses for 0x{cmd:04X}"
                            ),
                        ));
                    }
                    continue;
                }

                let status = le_u32(&frame[36..40]);
                let body = frame[RESPONSE_DATA_OFFSET..].to_vec();
                // Any complete frames after this one stay in self.rx_buf for collect/next request.
                return Ok((status, body));
            }

            if Instant::now() >= deadline {
                let stale_note = match last_stale_cmd {
                    Some(last) => format!(
                        "; skipped {stale_count} mismatched responses (last r_cmd=0x{last:04X})"
                    ),
                    None => String::new(),
                };
                return Err(self.fail_connection(
                    "timeout",
                    "recv",
                    format!(
                        "timed out after {} ms waiting for r_cmd=0x{cmd:04X}{stale_note}; connection closed and command was not retried",
                        timeout.as_millis()
                    ),
                ));
            }

            if !self.read_into_buffer("recv")? {
                sleep_within(deadline, REQUEST_POLL_SLEEP);
            }
        }
    }

    fn write_frame(
        &mut self,
        frame: &[u8],
        deadline: Instant,
        write_attempted: &mut bool,
    ) -> Result<(), Value> {
        let mut written = 0usize;
        while written < frame.len() {
            if Instant::now() >= deadline {
                return Err(self.fail_connection(
                    "timeout",
                    "send",
                    "send deadline exceeded; whether the command reached Keil is unknown, connection closed without retry",
                ));
            }
            let result = self.stream.as_mut().map(|s| {
                // Once write() is entered the OS may have accepted bytes even on an error.
                *write_attempted = true;
                s.write(&frame[written..])
            });
            match result {
                None => {
                    return Err(self.fail_connection(
                        "disconnected",
                        "send",
                        "connection closed while sending request",
                    ));
                }
                Some(Ok(0)) => {
                    return Err(self.fail_connection(
                        "send_failed",
                        "send",
                        "socket write returned 0 bytes before request completed",
                    ));
                }
                Some(Ok(n)) => written += n,
                Some(Err(e))
                    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                {
                    sleep_within(deadline, REQUEST_POLL_SLEEP);
                }
                Some(Err(e)) => {
                    let kind = if is_disconnect_kind(e.kind()) {
                        "disconnected"
                    } else {
                        "send_failed"
                    };
                    let msg = format!("UVSOCK send failed: {e}");
                    return Err(self.fail_connection(kind, "send", msg));
                }
            }
        }
        Ok(())
    }

    fn read_into_buffer(&mut self, stage: &str) -> Result<bool, Value> {
        let mut chunk = [0u8; READ_CHUNK_SIZE];
        let result = self.stream.as_mut().map(|s| s.read(&mut chunk));
        match result {
            None => Err(self.fail_connection("disconnected", stage, "UVSOCK stream is closed")),
            Some(Ok(0)) => {
                let pending = self.rx_buf.len();
                if pending > 0 {
                    Err(self.fail_connection(
                        "truncated_frame",
                        stage,
                        format!(
                            "peer closed UVSOCK connection in the middle of a frame ({pending} frame bytes buffered)"
                        ),
                    ))
                } else {
                    Err(self.fail_connection(
                        "disconnected",
                        stage,
                        "peer closed UVSOCK connection (EOF)",
                    ))
                }
            }
            Some(Ok(n)) => {
                self.rx_buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Some(Err(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Some(Err(e)) => {
                let kind = if is_disconnect_kind(e.kind()) {
                    "disconnected"
                } else {
                    "recv_failed"
                };
                let msg = format!("UVSOCK read failed: {e}");
                Err(self.fail_connection(kind, stage, msg))
            }
        }
    }

    // Extract one complete frame using m_nTotalLen, preserving all following bytes in rx_buf.
    // Length fields are validated before waiting for or allocating a large body.
    fn next_frame(&mut self, stage: &str) -> Result<Option<Vec<u8>>, Value> {
        if self.rx_buf.len() < 4 {
            return Ok(None);
        }
        let total = le_u32(&self.rx_buf[0..4]) as usize;
        if total < HEADER_SIZE {
            return Err(self.fail_connection(
                "invalid_frame_length",
                stage,
                format!("frame m_nTotalLen={total} is smaller than {HEADER_SIZE}-byte header"),
            ));
        }
        if total > MAX_FRAME_LEN {
            return Err(self.fail_connection(
                "frame_too_large",
                stage,
                format!("frame m_nTotalLen={total} exceeds limit {MAX_FRAME_LEN}"),
            ));
        }
        // ecmd is available after 8 bytes; reject undersized non-async frames immediately
        // without waiting for m_nBufLen (bytes 8..12) that may never arrive.
        if self.rx_buf.len() >= 8 {
            let ecmd = le_u32(&self.rx_buf[4..8]);
            if !is_async_cmd(ecmd) && total < RESPONSE_DATA_OFFSET {
                return Err(self.fail_connection(
                    "invalid_frame_length",
                    stage,
                    format!(
                        "response frame m_nTotalLen={total} cannot hold header plus r_cmd/r_status ({RESPONSE_DATA_OFFSET} bytes)"
                    ),
                ));
            }
        }
        if self.rx_buf.len() < 12 {
            return Ok(None);
        }

        let ecmd = le_u32(&self.rx_buf[4..8]);
        let buf_len = le_u32(&self.rx_buf[8..12]) as usize;
        if is_async_cmd(ecmd) {
            // Async frames are 32-byte header + payload, and m_nBufLen must be exact.
            if buf_len != total - HEADER_SIZE {
                return Err(self.fail_connection(
                    "invalid_frame_length",
                    stage,
                    format!(
                        "async frame m_nBufLen={buf_len} != actual payload length {}",
                        total - HEADER_SIZE
                    ),
                ));
            }
        } else {
            // total >= RESPONSE_DATA_OFFSET (40) already checked once ecmd was available.
            let payload_len = total - RESPONSE_DATA_OFFSET;
            // Response m_nBufLen is either business payload length (mock) or business payload
            // plus the 8-byte r_cmd/r_status fields. Zero with non-empty payload is rejected.
            if buf_len != payload_len && buf_len != payload_len + 8 {
                return Err(self.fail_connection(
                    "invalid_frame_length",
                    stage,
                    format!(
                        "response m_nBufLen={buf_len} must equal payload length {payload_len} or {}",
                        payload_len + 8
                    ),
                ));
            }
        }

        if !is_async_cmd(ecmd) && self.rx_buf.len() >= 36 {
            let r_cmd = le_u32(&self.rx_buf[32..36]);
            if ecmd != UV_CMD_RESPONSE && ecmd != r_cmd {
                return Err(self.fail_connection(
                    "unexpected_frame",
                    stage,
                    format!(
                        "synchronous response m_eCmd=0x{ecmd:04X} must be 0x3000 or r_cmd=0x{r_cmd:04X}"
                    ),
                ));
            }
        }

        if self.rx_buf.len() < total {
            return Ok(None);
        }
        let frame: Vec<u8> = self.rx_buf.drain(..total).collect();
        Ok(Some(frame))
    }

    // Process complete frames outside a pending request: cache async text and discard stale
    // non-async responses (serial &mut self ownership means no response is currently awaited).
    fn process_idle_buffered(&mut self, stage: &str) -> Result<(), Value> {
        while let Some(frame) = self.next_frame(stage)? {
            let ecmd = le_u32(&frame[4..8]);
            if is_async_cmd(ecmd) {
                self.handle_async_frame(&frame, stage)?;
            }
        }
        Ok(())
    }

    fn handle_async_frame(&mut self, frame: &[u8], stage: &str) -> Result<(), Value> {
        let ecmd = le_u32(&frame[4..8]);
        let body = &frame[HEADER_SIZE..];
        self.bl_trace.observe(ecmd, body);
        match ecmd {
            UV_DBG_CMD_OUTPUT => {
                // 0x5020 payload is SSTR (i32 nLen + bytes, usually NUL-terminated).
                // Bad lengths are protocol errors: never silently drop them and let bp list
                // or console report partial output as success.
                match decode_sstr(body) {
                    Ok(Some(text)) => self.push_console(text, stage)?,
                    Ok(None) => {} // Valid zero-length SSTR has no text.
                    Err(reason) => {
                        return Err(self.fail_connection(
                            "malformed_async",
                            stage,
                            format!("invalid 0x5020 SSTR: {reason}"),
                        ));
                    }
                }
            }
            UV_ASYNC_MSG => {
                // 0x4000 payload: cmd_code(4) + status(4) + text. Surface non-empty text in
                // collect so callers can see errors delivered only on the async channel.
                let raw = if self.bl_trace == BlTrace::Complete {
                    &body[20..]
                } else if body.len() >= 8 {
                    &body[8..]
                } else {
                    body
                };
                let text = extract_text(raw);
                let text_has_error = contains_cmd_error(&text);
                let detail_text = text.trim().to_string();
                if !text.is_empty() {
                    self.push_console(text, stage)?;
                }
                let capturing = self
                    .exec_error_capture_until
                    .map(|until| Instant::now() <= until)
                    .unwrap_or(false);
                if !capturing {
                    self.exec_error_capture_until = None;
                } else if body.len() >= 8 {
                    let origin = le_u32(&body[0..4]);
                    let status = le_u32(&body[4..8]);
                    if origin == CMD_EXEC_CMD && is_exec_async_failure(status) {
                        let code_marker = format!("error {status}:");
                        let already_reported = self.console.iter().rev().take(32).any(|line| {
                            line.to_ascii_lowercase()
                                .contains(&code_marker.to_ascii_lowercase())
                        });
                        if !text_has_error && !already_reported {
                            let detail = if detail_text.is_empty() {
                                crate::values::uv_status_text(status)
                            } else {
                                detail_text
                            };
                            self.push_console(format!("*** error {status}: {detail}"), stage)?;
                        }
                    }
                }
            }
            UV_DBG_CALLBACK => {
                // Python treats 0x5002 as async for framing and does not decode it as console text.
            }
            _ => {}
        }
        Ok(())
    }

    fn push_console(&mut self, text: String, stage: &str) -> Result<(), Value> {
        if self.console.len() >= MAX_CONSOLE_ITEMS
            || self.console_bytes.saturating_add(text.len()) > MAX_CONSOLE_BYTES
        {
            self.console.clear();
            self.console_bytes = 0;
            return Err(make_error(
                "buffer_overflow",
                stage,
                "local console cache limit exceeded; local text cache was cleared",
                1,
            ));
        }
        self.console_bytes += text.len();
        self.console.push(text);
        Ok(())
    }

    fn abort_connection(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(Shutdown::Both);
            drop(stream);
        }
        self.rx_buf.clear();
    }

    fn fail_connection(&mut self, kind: &str, stage: &str, message: impl Into<String>) -> Value {
        self.abort_connection();
        make_error(kind, stage, message, 1)
    }
}

fn make_error(kind: &str, stage: &str, message: impl Into<String>, exit_code: i32) -> Value {
    json!({
        "ok": false,
        "kind": kind,
        "stage": stage,
        "error": message.into(),
        "exit_code": exit_code,
    })
}

fn with_sent(mut err: Value, sent: bool) -> Value {
    if let Value::Object(map) = &mut err {
        map.insert("sent".to_string(), Value::Bool(sent));
    }
    err
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le_i32(bytes: &[u8]) -> i32 {
    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn is_async_cmd(cmd: u32) -> bool {
    matches!(cmd, UV_DBG_CMD_OUTPUT | UV_ASYNC_MSG | UV_DBG_CALLBACK)
}

fn is_exec_async_failure(status: u32) -> bool {
    // Exclude UV_STATUS_SUCCESS, target running/stopped state reports, BP status codes
    // (including BP_CREATED=22 and BP_DELETED=23), and informational/progress codes.
    !matches!(
        status,
        0 | 11 | 12 | 20 | 21 | 22 | 23 | 33 | 35 | 36 | 37 | 38
    )
}

fn contains_cmd_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("***") {
        let mut i = pos + rel + 3;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes[i..].starts_with(b"error") {
            i += 5;
            if i < bytes.len() && bytes[i].is_ascii_whitespace() {
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i > start {
                    while i < bytes.len() && bytes[i] == b' ' {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b':' {
                        return true;
                    }
                }
            }
        }
        pos += rel + 3;
    }
    false
}

fn is_disconnect_kind(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

fn sleep_within(deadline: Instant, max_sleep: Duration) {
    if let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if !remaining.is_zero() {
            thread::sleep(remaining.min(max_sleep));
        }
    }
}

fn bl_execcmd() -> Vec<u8> {
    // EXECCMD: flags(4) + reserved[7](28) + SSTR { nLen(4) + szStr[256] } = 292 bytes.
    let mut data = vec![0u8; 292];
    data[32..36].copy_from_slice(&3i32.to_le_bytes());
    data[36..39].copy_from_slice(b"BL\0");
    data
}

fn is_bl_execcmd(data: &[u8]) -> bool {
    if data.len() != 292 {
        return false;
    }
    let nlen = le_i32(&data[32..36]);
    if !(2..=256).contains(&nlen) {
        return false;
    }
    // Everything after "BL" across the whole 256-byte field must be NUL, so neither an
    // embedded command after NUL nor undeclared trailing text can slip through.
    &data[36..38] == b"BL" && data[38..].iter().all(|&b| b == 0)
}

fn validate_request<'a>(cmd: u32, data: &'a [u8]) -> Result<Cow<'a, [u8]>, Value> {
    let payload = match cmd {
        CMD_GET_VERSION | CMD_DBG_STATUS | CMD_CALC_EXPRESSION | CMD_MEM_READ => {
            Cow::Borrowed(data)
        }
        CMD_EXEC_CMD => {
            if data.is_empty() || data == b"BL" || data == b"BL\0" || is_bl_execcmd(data) {
                Cow::Owned(bl_execcmd())
            } else {
                return Err(make_error(
                    "invalid_payload",
                    "validate",
                    "0x2020 is restricted to the fixed read-only BL command",
                    1,
                ));
            }
        }
        _ => {
            return Err(make_error(
                "command_not_allowed",
                "validate",
                format!("command 0x{cmd:04X} is outside the M2 read-only whitelist"),
                1,
            ));
        }
    };

    if payload.len() > MAX_FRAME_LEN - HEADER_SIZE {
        return Err(make_error(
            "frame_too_large",
            "validate",
            format!(
                "request payload {} bytes exceeds maximum {}",
                payload.len(),
                MAX_FRAME_LEN - HEADER_SIZE
            ),
            1,
        ));
    }
    Ok(payload)
}

fn pack_exec_cmd(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = vec![0u8; 292];
    let nlen = bytes.len() + 1;
    out[32..36].copy_from_slice(&(nlen as i32).to_le_bytes());
    out[36..36 + bytes.len()].copy_from_slice(bytes);
    out
}

fn validate_exec_cmd_active(data: &[u8]) -> Result<Vec<u8>, Value> {
    let text: &str = if data.len() == 292 {
        let nlen = le_i32(&data[32..36]);
        if !(2..=256).contains(&nlen) {
            return Err(make_error(
                "invalid_payload",
                "validate",
                format!("0x2020 EXECCMD nLen={nlen} invalid"),
                1,
            ));
        }
        let n = nlen as usize;
        if data[36 + n - 1] != 0 || data[36 + n..].iter().any(|&b| b != 0) {
            return Err(make_error(
                "invalid_payload",
                "validate",
                "0x2020 EXECCMD must contain one NUL-terminated string and zero padding",
                1,
            ));
        }
        std::str::from_utf8(&data[36..36 + n - 1]).map_err(|_| {
            make_error(
                "invalid_payload",
                "validate",
                "0x2020 EXECCMD command must be valid UTF-8",
                1,
            )
        })?
    } else {
        let raw = if data.last() == Some(&0) {
            &data[..data.len() - 1]
        } else {
            data
        };
        std::str::from_utf8(raw).map_err(|_| {
            make_error(
                "invalid_payload",
                "validate",
                "0x2020 command text must be valid UTF-8",
                1,
            )
        })?
    };

    if text.trim().is_empty()
        || text.len() > 255
        || text.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
    {
        return Err(make_error(
            "invalid_payload",
            "validate",
            "0x2020 request_active allows one non-empty command line without NUL/CR/LF (max 255 bytes)",
            1,
        ));
    }
    Ok(pack_exec_cmd(text))
}

fn validate_active_request<'a>(cmd: u32, data: &'a [u8]) -> Result<Cow<'a, [u8]>, Value> {
    let payload = match cmd {
        CMD_GET_VERSION
        | CMD_GET_CUR_TARGET
        | CMD_DBG_ENTER
        | CMD_DBG_EXIT
        | CMD_DBG_START_EXECUTION
        | CMD_DBG_STOP_EXECUTION
        | CMD_DBG_STATUS
        | CMD_DBG_RESET
        | CMD_DBG_STEP_HLL
        | CMD_DBG_STEP_INTO
        | CMD_DBG_STEP_INSTRUCTION
        | CMD_DBG_STEP_OUT => {
            if !data.is_empty() {
                return Err(make_error(
                    "invalid_payload",
                    "validate",
                    format!("command 0x{cmd:04X} takes no request payload"),
                    1,
                ));
            }
            Cow::Borrowed(data)
        }
        CMD_CALC_EXPRESSION | CMD_MEM_READ => validate_request(cmd, data)?,
        CMD_MEM_WRITE => {
            if data.len() < 24 {
                return Err(make_error(
                    "invalid_payload",
                    "validate",
                    format!(
                        "0x200C AMEM payload needs at least 24-byte header, got {}",
                        data.len()
                    ),
                    1,
                ));
            }
            let n_bytes = le_u32(&data[8..12]) as usize;
            if n_bytes != data.len() - 24 {
                return Err(make_error(
                    "invalid_payload",
                    "validate",
                    format!(
                        "0x200C AMEM nBytes={n_bytes} != payload bytes {}",
                        data.len() - 24
                    ),
                    1,
                ));
            }
            Cow::Borrowed(data)
        }
        CMD_EXEC_CMD => Cow::Owned(validate_exec_cmd_active(data)?),
        CMD_EVAL_TO_STR => {
            if data.is_empty() {
                return Err(make_error(
                    "invalid_payload",
                    "validate",
                    "0x2024 EVAL_EXPRESSION_TO_STR payload cannot be empty",
                    1,
                ));
            }
            Cow::Borrowed(data)
        }
        _ => {
            return Err(make_error(
                "command_not_allowed",
                "validate",
                format!("command 0x{cmd:04X} is not in the explicit M3+ active whitelist"),
                1,
            ));
        }
    };

    if payload.len() > MAX_FRAME_LEN - HEADER_SIZE {
        return Err(make_error(
            "frame_too_large",
            "validate",
            format!(
                "request payload {} bytes exceeds maximum {}",
                payload.len(),
                MAX_FRAME_LEN - HEADER_SIZE
            ),
            1,
        ));
    }
    Ok(payload)
}

fn encode_request(cmd: u32, data: &[u8]) -> Vec<u8> {
    let total = HEADER_SIZE + data.len();
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&(total as u32).to_le_bytes());
    frame.extend_from_slice(&cmd.to_le_bytes());
    frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
    frame.extend_from_slice(&0u64.to_le_bytes()); // cycles
    frame.extend_from_slice(&0f64.to_le_bytes()); // tStamp
    frame.extend_from_slice(&0u32.to_le_bytes()); // m_Id
    frame.extend_from_slice(data);
    frame
}

fn decode_sstr(data: &[u8]) -> Result<Option<String>, String> {
    if data.len() < 4 {
        return Err(format!(
            "SSTR header needs 4 bytes, got {} bytes",
            data.len()
        ));
    }
    let nlen = le_i32(data);
    if nlen < 0 {
        return Err(format!("negative SSTR nLen={nlen}"));
    }
    if nlen == 0 {
        return Ok(None);
    }
    let n = nlen as usize;
    if n > data.len() - 4 {
        return Err(format!(
            "SSTR nLen={n} exceeds available {} bytes",
            data.len() - 4
        ));
    }
    let mut raw = &data[4..4 + n];
    while raw.last() == Some(&0) {
        raw = &raw[..raw.len() - 1];
    }
    Ok(Some(String::from_utf8_lossy(raw).into_owned()))
}

// Extract readable runs like Python interface._extract_text so NUL/control separators from
// async messages do not turn into control characters in returned strings.
fn extract_text(raw: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let flush = |cur: &mut Vec<u8>, parts: &mut Vec<String>| {
        if !cur.is_empty() {
            let s = String::from_utf8_lossy(cur).into_owned();
            if !s.trim().is_empty() {
                parts.push(s);
            }
            cur.clear();
        }
    };
    for &b in raw {
        if (32..127).contains(&b) || b >= 0x80 {
            cur.push(b);
        } else {
            flush(&mut cur, &mut parts);
        }
    }
    flush(&mut cur, &mut parts);
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};

    #[test]
    fn bl_requires_ordered_echo_and_structured_success() {
        let echo = b"\x03\0\0\0BL\0";
        let done = b"\x20\x20\0\0\0\0\0\0DEMO\0\0\0\0\x14\0\0\0Command Executed OK\0";
        let mut trace = BlTrace::Waiting;
        trace.observe(UV_DBG_CMD_OUTPUT, echo);
        assert_eq!(trace, BlTrace::Echo);
        trace.observe(UV_ASYNC_MSG, done);
        assert_eq!(trace, BlTrace::Complete);
        trace.observe(UV_DBG_CMD_OUTPUT, b"late row");
        assert_eq!(trace, BlTrace::Inactive);
        let mut reversed = BlTrace::Waiting;
        reversed.observe(UV_ASYNC_MSG, done);
        reversed.observe(UV_DBG_CMD_OUTPUT, echo);
        assert_eq!(reversed, BlTrace::Inactive);
        // Wrong origin/status, broken length, different text, missing terminator.
        for pos in [0, 4, 16, 20, 39] {
            let mut bad = *done;
            bad[pos] ^= 1;
            let mut trace = BlTrace::Waiting;
            trace.observe(UV_DBG_CMD_OUTPUT, echo);
            trace.observe(UV_ASYNC_MSG, &bad);
            assert_eq!(trace, BlTrace::Inactive);
        }
    }

    fn io_read_exact(stream: &mut TcpStream, len: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn try_read_request(stream: &mut TcpStream) -> io::Result<(u32, Vec<u8>)> {
        let header = io_read_exact(stream, 32)?;
        let total = le_u32(&header[0..4]) as usize;
        assert!(
            (32..=MAX_FRAME_LEN).contains(&total),
            "bad request total {total}"
        );
        let body = io_read_exact(stream, total - 32)?;
        Ok((le_u32(&header[4..8]), body))
    }

    fn read_request(stream: &mut TcpStream) -> (u32, Vec<u8>) {
        try_read_request(stream).expect("expected request frame")
    }

    fn start_server<F, T>(f: F) -> (u16, thread::JoinHandle<T>)
    where
        F: FnOnce(TcpStream) -> T + Send + 'static,
        T: Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback listener");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept loopback client");
            let _ = stream.set_nodelay(true);
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            f(stream)
        });
        (port, handle)
    }

    fn connect_ok(port: u16) -> Wire {
        Wire::connect("127.0.0.1", port).expect("connect to loopback mock")
    }

    fn header_bytes(total: usize, ecmd: u32, buf_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&ecmd.to_le_bytes());
        out.extend_from_slice(&(buf_len as u32).to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0f64.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(out.len(), 32);
        out
    }

    fn response_custom(
        ecmd: u32,
        r_cmd: u32,
        status: u32,
        payload: &[u8],
        declared_buf_len: usize,
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut out = header_bytes(total, ecmd, declared_buf_len);
        out.extend_from_slice(&r_cmd.to_le_bytes());
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(payload);
        assert_eq!(out.len(), total);
        out
    }

    fn response(cmd: u32, status: u32, payload: &[u8]) -> Vec<u8> {
        // Exact layout emitted by MockUVSOCKServer._pack_response.
        response_custom(cmd, cmd, status, payload, payload.len())
    }

    fn response_3000(cmd: u32, status: u32, payload: &[u8]) -> Vec<u8> {
        response_custom(0x3000, cmd, status, payload, payload.len())
    }

    fn async_output(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut body = Vec::new();
        body.extend_from_slice(&((bytes.len() + 1) as i32).to_le_bytes());
        body.extend_from_slice(bytes);
        body.push(0);
        let mut out = header_bytes(32 + body.len(), UV_DBG_CMD_OUTPUT, body.len());
        out.extend_from_slice(&body);
        out
    }

    fn async_msg(text: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x2020u32.to_le_bytes());
        body.extend_from_slice(&13u32.to_le_bytes());
        body.extend_from_slice(text.as_bytes());
        let mut out = header_bytes(32 + body.len(), UV_ASYNC_MSG, body.len());
        out.extend_from_slice(&body);
        out
    }

    fn exec_payload(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        assert!(bytes.len() < 256);
        let mut out = vec![0u8; 292];
        out[32..36].copy_from_slice(&((bytes.len() + 1) as i32).to_le_bytes());
        out[36..36 + bytes.len()].copy_from_slice(bytes);
        out
    }

    fn assert_error_json(err: &Value, expected_exit: i64) {
        let obj = err.as_object().expect("error must be a JSON object");
        assert_eq!(obj.len(), 5, "unexpected error fields: {err}");
        assert_eq!(obj.get("ok").and_then(Value::as_bool), Some(false));
        assert!(obj
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()));
        assert!(obj
            .get("stage")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()));
        assert!(obj
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()));
        assert_eq!(
            obj.get("exit_code").and_then(Value::as_i64),
            Some(expected_exit)
        );
    }

    #[test]
    fn connect_failure_json_has_exit_code_2() {
        // Reserve an ephemeral loopback port and close its listener so connect is refused.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let err = Wire::connect("127.0.0.1", port).expect_err("connect must fail");
        assert_error_json(&err, 2);
        assert_eq!(err["stage"], "connect");
    }

    #[test]
    fn request_header_exact_and_uv_status_passthrough() {
        let (port, handle) = start_server(|mut s| {
            let (cmd1, body1) = read_request(&mut s);
            assert_eq!(cmd1, 0x200A);
            assert_eq!(body1, b"\x78\x56\x34\x12expr");
            s.write_all(&response_3000(0x200A, 13, b"parse error"))
                .unwrap();

            let (cmd2, body2) = read_request(&mut s);
            assert_eq!(cmd2, 1);
            assert!(body2.is_empty());
            s.write_all(&response(1, 0, b"V5.24.2")).unwrap();
        });

        let mut wire = connect_ok(port);
        let (status, payload) = wire.request(0x200A, b"\x78\x56\x34\x12expr").unwrap();
        assert_eq!(status, 13);
        assert_eq!(payload, b"parse error");

        let (status2, payload2) = wire.request(1, &[]).unwrap();
        assert_eq!(status2, 0);
        assert_eq!(payload2, b"V5.24.2");
        handle.join().unwrap();
    }

    #[test]
    fn collect_zero_drains_multi_chunk_backlog() {
        let count = 500usize; // > 16 KiB total, spans multiple socket read chunks.
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let (port, handle) = start_server(move |mut s| {
            let mut burst = Vec::new();
            for i in 0..count {
                burst.extend_from_slice(&async_output(&format!("line-{i:04}")));
            }
            s.write_all(&burst).unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        });

        let mut wire = connect_ok(port);
        // Allow server thread one scheduling slot to write; collect(0) itself never sleeps.
        thread::sleep(Duration::from_millis(20));
        let t0 = Instant::now();
        let lines = wire.collect(0).unwrap();
        assert_eq!(lines.len(), count, "collect(0) missed queued frames");
        assert_eq!(lines[0], "line-0000");
        assert_eq!(lines[count - 1], format!("line-{:04}", count - 1));
        assert!(t0.elapsed() < Duration::from_millis(100));
        assert!(wire.stream.is_some());
        done_tx.send(()).unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn rejected_commands_and_non_bl_never_reach_socket_and_keep_connection() {
        let (port, handle) = start_server(|mut s| {
            // If any rejected request leaked bytes, this first read would see it instead of cmd=1.
            let (cmd, body) = read_request(&mut s);
            assert_eq!(cmd, 1, "unexpected leaked command 0x{cmd:04X}");
            assert!(body.is_empty());
            s.write_all(&response(1, 0, b"ok")).unwrap();
        });

        let mut wire = connect_ok(port);
        for cmd in [0x2000, 0x2002, 0x200C, 0x2014, 0x2011, 0x3000, 0xFFFF_FFFF] {
            let err = wire.request(cmd, &[]).expect_err("command must be blocked");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], "command_not_allowed");
        }

        let mut sneaky_bl = exec_payload("BL");
        sneaky_bl[40] = b'X'; // Extra non-NUL byte after BL\0.
        let bl_bk = exec_payload("BK *");
        let bl_eval = exec_payload("EVAL x=1");
        let bl_extra = exec_payload("BL extra");
        let short_exec = [0u8; 36];
        let bad_bl_payloads: Vec<&[u8]> = vec![
            b"BK *",
            b"BS main",
            &bl_bk,
            &bl_eval,
            &bl_extra,
            &sneaky_bl,
            &short_exec,
        ];
        for data in bad_bl_payloads {
            let err = wire
                .request(0x2020, data)
                .expect_err("non-BL EXEC_CMD must be blocked");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], "invalid_payload");
        }

        let too_big = vec![0u8; MAX_FRAME_LEN - HEADER_SIZE + 1];
        let err = wire
            .request(0x200B, &too_big)
            .expect_err("oversized request must be rejected");
        assert_error_json(&err, 1);
        assert_eq!(err["kind"], "frame_too_large");

        assert!(wire.stream.is_some());
        let (status, payload) = wire.request(1, &[]).unwrap();
        assert_eq!((status, payload.as_slice()), (0, &b"ok"[..]));
        handle.join().unwrap();
    }

    #[test]
    fn bl_forms_normalize_and_coalesced_async_survive_between_requests() {
        let canonical = bl_execcmd();
        let server_expected = canonical.clone();
        let (port, handle) = start_server(move |mut s| {
            for i in 0..3u32 {
                let (cmd, body) = read_request(&mut s);
                assert_eq!(cmd, 0x2020);
                assert_eq!(body.len(), 292);
                assert_eq!(body, server_expected);
                assert_eq!(&body[32..36], &3i32.to_le_bytes());
                assert_eq!(&body[36..39], b"BL\0");

                let mut burst = Vec::new();
                burst.extend_from_slice(&async_output("BL"));
                burst.extend_from_slice(&async_output(&format!(
                    "{}: (E 0x08000DB4) 'main.c\\77', CNT=1, enabled",
                    i
                )));
                burst.extend_from_slice(&response(0x2020, 0, &[]));
                burst.extend_from_slice(&async_output(&format!("tail-{i}")));
                // Everything is coalesced into a single TCP write per request.
                s.write_all(&burst).unwrap();
            }

            let (cmd, _) = read_request(&mut s);
            assert_eq!(cmd, 1);
            s.write_all(&response(1, 0, b"alive")).unwrap();
        });

        let mut wire = connect_ok(port);
        wire.request(0x2020, &[]).unwrap();
        wire.request(0x2020, b"BL").unwrap();
        wire.request(0x2020, &canonical).unwrap();

        let lines = wire.collect(80).unwrap();
        let mut expected = Vec::new();
        for i in 0..3 {
            expected.push("BL".to_string());
            expected.push(format!("{i}: (E 0x08000DB4) 'main.c\\77', CNT=1, enabled"));
            expected.push(format!("tail-{i}"));
        }
        assert_eq!(lines, expected);
        assert!(wire.collect(0).unwrap().is_empty());
        assert!(wire.stream.is_some());

        // Collect only cleared local cache: the TCP session and request path remain usable.
        let (st, body) = wire.request(1, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body, b"alive");
        handle.join().unwrap();
    }

    #[test]
    fn fragmented_stream_skips_stale_and_callback_and_keeps_trailing_async() {
        let (port, handle) = start_server(|mut s| {
            let _ = read_request(&mut s);
            let mut stream = Vec::new();
            stream.extend_from_slice(&response_custom(0x3000, 0x7F01, 6, b"stale-wrong-cmd", 15));
            stream.extend_from_slice(&async_output("first"));
            // 0x5002 callback payload intentionally >=40 bytes with fake r_cmd at offset 32.
            let mut cb_body = vec![0xA5u8; 64];
            cb_body[0..4].copy_from_slice(&0x2004u32.to_le_bytes());
            let mut cb = header_bytes(32 + cb_body.len(), UV_DBG_CALLBACK, cb_body.len());
            cb.append(&mut cb_body);
            stream.extend_from_slice(&cb);
            stream.extend_from_slice(&response_3000(0x2004, 0, b"\x00\x01real"));
            stream.extend_from_slice(&async_output("second"));

            // Deliberately irregular fragments to exercise header/body splits and stickiness.
            let pattern = [1usize, 2, 7, 3, 41, 5, 2, 19, 64, 4, 11];
            let mut off = 0usize;
            let mut idx = 0usize;
            while off < stream.len() {
                let n = pattern[idx % pattern.len()].min(stream.len() - off);
                s.write_all(&stream[off..off + n]).unwrap();
                off += n;
                idx += 1;
                thread::sleep(Duration::from_millis(1));
            }
            // Keep the connection open while client runs collect; finish via a normal request.
            let (next_cmd, _) = read_request(&mut s);
            assert_eq!(next_cmd, 1);
            s.write_all(&response(1, 0, b"still-connected")).unwrap();
        });

        let mut wire = connect_ok(port);
        let (st, body) = wire.request(0x2004, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body, b"\x00\x01real");

        let lines = wire.collect(50).unwrap();
        assert_eq!(lines, vec!["first".to_string(), "second".to_string()]);
        assert_eq!(wire.request(1, &[]).unwrap().1, b"still-connected");
        handle.join().unwrap();
    }

    #[test]
    fn collect_preserves_partial_frame_and_clears_only_local_text() {
        let (part1_tx, part1_rx) = mpsc::channel::<()>();
        let (part2_tx, part2_rx) = mpsc::channel::<()>();
        let (port, handle) = start_server(move |mut s| {
            s.write_all(&async_output("early")).unwrap();
            let frame = async_output("complete-after-split");
            s.write_all(&frame[..15]).unwrap();
            part1_tx.send(()).unwrap();
            part2_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            s.write_all(&frame[15..]).unwrap();
            s.write_all(&async_output("next")).unwrap();

            let (cmd, _) = read_request(&mut s);
            assert_eq!(cmd, 1);
            s.write_all(&response(1, 0, b"still-open")).unwrap();
        });

        let mut wire = connect_ok(port);
        let first = wire.collect(100).unwrap();
        assert_eq!(first, vec!["early".to_string()]);
        assert!(wire.collect(0).unwrap().is_empty());

        // Ensure the partial bytes are read before collect's deadline, deterministically.
        part1_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let partial_collect = wire.collect(80).unwrap();
        assert!(
            partial_collect.is_empty(),
            "partial SSTR must not leak: {partial_collect:?}"
        );
        assert!(
            !wire.rx_buf.is_empty(),
            "partial frame bytes must stay buffered"
        );
        assert!(wire.stream.is_some());

        part2_tx.send(()).unwrap();
        let rest = wire.collect(400).unwrap();
        assert_eq!(
            rest,
            vec!["complete-after-split".to_string(), "next".to_string()]
        );
        assert!(wire.rx_buf.is_empty());

        let (st, body) = wire.request(1, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body, b"still-open");
        handle.join().unwrap();
    }

    #[test]
    fn async_messages_utf8_and_short_async_text_collect_in_order() {
        let (port, handle) = start_server(|mut s| {
            let _ = read_request(&mut s);
            let mut burst = Vec::new();
            burst.extend_from_slice(&async_msg("*** error 34: undefined identifier 'x'"));

            // Short 0x4000 body (<8 bytes) is tolerated as text instead of panicking.
            let short_body = b"oops";
            let mut short_frame =
                header_bytes(32 + short_body.len(), UV_ASYNC_MSG, short_body.len());
            short_frame.extend_from_slice(short_body);
            burst.extend_from_slice(&short_frame);

            burst.extend_from_slice(&async_output("\u{4E2D}\u{6587}\u{8F93}\u{51FA}"));
            burst.extend_from_slice(&response(1, 0, b"ok"));
            s.write_all(&burst).unwrap();
            let (next_cmd, _) = read_request(&mut s);
            assert_eq!(next_cmd, 1);
            s.write_all(&response(1, 0, b"after-collect")).unwrap();
        });

        let mut wire = connect_ok(port);
        let (st, body) = wire.request(1, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body, b"ok");
        let lines = wire.collect(30).unwrap();
        assert_eq!(
            lines,
            vec![
                "*** error 34: undefined identifier 'x'".to_string(),
                "oops".to_string(),
                "\u{4E2D}\u{6587}\u{8F93}\u{51FA}".to_string(),
            ]
        );
        assert_eq!(wire.request(1, &[]).unwrap().1, b"after-collect");
        handle.join().unwrap();
    }

    #[test]
    fn invalid_sstr_length_fails_without_partial_success() {
        let mut negative = Vec::new();
        negative.extend_from_slice(&(-1i32).to_le_bytes());
        negative.extend_from_slice(b"abc");

        let mut out_of_bounds = Vec::new();
        out_of_bounds.extend_from_slice(&50i32.to_le_bytes());
        out_of_bounds.extend_from_slice(b"xy");

        let short_header = vec![3u8, 0, 0]; // <4 bytes

        for bad_body in [negative, out_of_bounds, short_header] {
            // Case A: bad 0x5020 arrives before a matching response in the same burst.
            // request must fail rather than returning the response after dropping the bad frame.
            let bad_for_req = bad_body.clone();
            let (port, handle) = start_server(move |mut s| {
                let _ = read_request(&mut s);
                let mut burst = Vec::new();
                burst.extend_from_slice(&async_output("line-before-bad"));
                let mut bad_frame =
                    header_bytes(32 + bad_for_req.len(), UV_DBG_CMD_OUTPUT, bad_for_req.len());
                bad_frame.extend_from_slice(&bad_for_req);
                burst.extend_from_slice(&bad_frame);
                burst.extend_from_slice(&response(0x2020, 0, b""));
                s.write_all(&burst).unwrap();
                let mut b = [0u8; 8];
                let _ = s.read(&mut b);
            });
            let mut wire = connect_ok(port);
            let err = wire
                .request(0x2020, &[])
                .expect_err("bad SSTR must fail request even if response follows");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], "malformed_async");
            assert!(wire.stream.is_none());
            handle.join().unwrap();

            // Case B: collect must return Err, never Ok(vec!["line-before-bad"]).
            let (port, handle) = start_server(move |mut s| {
                let mut burst = async_output("partial-line");
                let mut bad_frame =
                    header_bytes(32 + bad_body.len(), UV_DBG_CMD_OUTPUT, bad_body.len());
                bad_frame.extend_from_slice(&bad_body);
                burst.extend_from_slice(&bad_frame);
                s.write_all(&burst).unwrap();
                let mut b = [0u8; 8];
                let _ = s.read(&mut b);
            });
            let mut wire = connect_ok(port);
            let err = wire
                .collect(100)
                .expect_err("bad SSTR must not return partial console Vec");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], "malformed_async");
            assert!(wire.stream.is_none());
            handle.join().unwrap();
        }
    }

    #[test]
    fn zero_length_sstr_is_valid_empty_and_not_an_error() {
        let mut body = 0i32.to_le_bytes().to_vec();
        let mut frame = header_bytes(32 + body.len(), UV_DBG_CMD_OUTPUT, body.len());
        frame.append(&mut body);
        let parsed = decode_sstr(&frame[32..]);
        assert_eq!(parsed, Ok(None));
    }

    #[test]
    fn complete_response_followed_by_fin_still_succeeds() {
        let (port, handle) = start_server(|mut s| {
            let _ = read_request(&mut s);
            s.write_all(&response(1, 0, b"last-frame")).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        });

        let mut wire = connect_ok(port);
        let (st, body) = wire.request(1, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body, b"last-frame");
        handle.join().unwrap();
    }

    #[test]
    fn eof_mid_frame_reports_truncation_and_poisons_wire() {
        for sent_bytes in [11usize, 47usize] {
            let (port, handle) = start_server(move |mut s| {
                let _ = read_request(&mut s);
                let full = response(1, 0, &[0x55u8; 32]); // total = 72 bytes
                s.write_all(&full[..sent_bytes]).unwrap();
                s.shutdown(Shutdown::Write).unwrap();
            });

            let mut wire = connect_ok(port);
            let err = wire
                .request_inner(1, &[], Duration::from_millis(500))
                .expect_err("truncated EOF must fail");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], "truncated_frame", "sent={sent_bytes}: {err}");
            assert!(wire.stream.is_none());

            // No reconnect and no retry on a poisoned Wire.
            let err2 = wire.request(1, &[]).expect_err("must stay disconnected");
            assert_error_json(&err2, 1);
            assert_eq!(err2["kind"], "disconnected");
            handle.join().unwrap();
        }
    }

    #[test]
    fn invalid_and_oversized_lengths_fail_fast_without_waiting_body() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            // total_len = 20 (<32)
            (20u32.to_le_bytes().to_vec(), "invalid_frame_length"),
            // Non-async total_len = 36 (<40, cannot hold r_cmd/r_status)
            (
                {
                    let mut v = 36u32.to_le_bytes().to_vec();
                    v.extend_from_slice(&0x3000u32.to_le_bytes());
                    v
                },
                "invalid_frame_length",
            ),
            // total_len = MAX+1, only 4 length bytes sent; must not wait for body
            (
                ((MAX_FRAME_LEN + 1) as u32).to_le_bytes().to_vec(),
                "frame_too_large",
            ),
            // m_nBufLen exceeds bytes after the 32-byte header
            (
                {
                    let mut v = 64u32.to_le_bytes().to_vec();
                    v.extend_from_slice(&0x5020u32.to_le_bytes());
                    v.extend_from_slice(&31u32.to_le_bytes());
                    v
                },
                "invalid_frame_length",
            ),
        ];

        for (prefix, expected_kind) in cases {
            let (port, handle) = start_server(move |mut s| {
                let _ = read_request(&mut s);
                s.write_all(&prefix).unwrap();
                // Hold socket open until client aborts (or server read timeout).
                let mut buf = [0u8; 16];
                let _ = s.read(&mut buf);
            });

            let mut wire = connect_ok(port);
            let t0 = Instant::now();
            let err = wire
                .request_inner(1, &[], Duration::from_secs(3))
                .expect_err("bad frame header must fail");
            assert_error_json(&err, 1);
            assert_eq!(
                err["kind"],
                expected_kind,
                "elapsed={:?}, err={err}",
                t0.elapsed()
            );
            assert!(
                t0.elapsed() < Duration::from_millis(1500),
                "must fail fast, took {:?}, err={err}",
                t0.elapsed()
            );
            assert!(wire.stream.is_none());
            handle.join().unwrap();
        }
    }

    #[test]
    fn strict_response_buf_len_variants_accepted_and_other_cases_rejected() {
        let (port, handle) = start_server(|mut s| {
            let replies = [
                response_custom(0x3000, 1, 0, b"one", 3), // m_nBufLen = business data
                response_custom(0x3000, 1, 0, b"two", 11), // m_nBufLen includes r_cmd/r_status
                response_custom(1, 1, 0, b"", 0),         // empty payload with m_nBufLen=0
                response_custom(1, 1, 0, b"", 8),         // empty payload with m_nBufLen=payload+8
            ];
            for reply in &replies {
                let (cmd, _) = read_request(&mut s);
                assert_eq!(cmd, 1);
                s.write_all(reply).unwrap();
            }
        });

        let mut wire = connect_ok(port);
        assert_eq!(wire.request(1, &[]).unwrap(), (0, b"one".to_vec()));
        assert_eq!(wire.request(1, &[]).unwrap(), (0, b"two".to_vec()));
        assert_eq!(wire.request(1, &[]).unwrap(), (0, Vec::<u8>::new()));
        assert_eq!(wire.request(1, &[]).unwrap(), (0, Vec::<u8>::new()));
        handle.join().unwrap();

        // Every non-matching m_nBufLen (including non-empty payload declaring 0) is rejected.
        let bad_ecmd = response_custom(0x2004, 1, 0, b"abc", 3);
        assert_ne!(le_u32(&bad_ecmd[4..8]), 0x3000);
        let bad_cases = vec![
            (
                response_custom(0x3000, 1, 0, b"abc", 0),
                "invalid_frame_length",
            ),
            (
                response_custom(0x3000, 1, 0, b"abc", 4),
                "invalid_frame_length",
            ),
            (
                response_custom(0x3000, 1, 0, b"abc", 12),
                "invalid_frame_length",
            ),
            (bad_ecmd, "unexpected_frame"),
        ];
        for (frame, expected_kind) in bad_cases {
            let (port, handle) = start_server(move |mut s| {
                let _ = read_request(&mut s);
                s.write_all(&frame).unwrap();
                let mut b = [0u8; 8];
                let _ = s.read(&mut b);
            });
            let mut wire = connect_ok(port);
            let err = wire
                .request_inner(1, &[], Duration::from_millis(500))
                .expect_err("strict response header rule must reject frame");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], expected_kind, "err={err}");
            assert!(wire.stream.is_none());
            handle.join().unwrap();
        }

        // Async m_nBufLen must equal the exact payload length, neither less nor more.
        let valid_async = async_output("abc");
        let body_len = valid_async.len() - 32;
        for declared in [body_len - 1, body_len + 1] {
            let mut frame = valid_async.clone();
            frame[8..12].copy_from_slice(&(declared as u32).to_le_bytes());
            let (port, handle) = start_server(move |mut s| {
                let _ = read_request(&mut s);
                s.write_all(&frame).unwrap();
                let mut b = [0u8; 8];
                let _ = s.read(&mut b);
            });
            let mut wire = connect_ok(port);
            let err = wire
                .request_inner(1, &[], Duration::from_millis(500))
                .expect_err("async m_nBufLen mismatch must reject");
            assert_error_json(&err, 1);
            assert_eq!(err["kind"], "invalid_frame_length");
            handle.join().unwrap();
        }
    }

    #[test]
    fn mismatched_r_cmd_is_skipped_bounded_and_never_returned() {
        // A few stale responses are skipped; the matching r_cmd is returned.
        let (port, handle) = start_server(|mut s| {
            let _ = read_request(&mut s);
            let mut burst = Vec::new();
            for _ in 0..3 {
                burst.extend_from_slice(&response_custom(0x3000, 0x7F01, 6, b"stale", 5));
            }
            // Mock stale frames also carry m_eCmd == r_cmd (both != current request cmd).
            burst.extend_from_slice(&response(0x7F01, 6, b"mock-stale"));
            burst.extend_from_slice(&response(1, 0, b"matched"));
            s.write_all(&burst).unwrap();
        });
        let mut wire = connect_ok(port);
        let (st, body) = wire.request(1, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body, b"matched");
        handle.join().unwrap();

        // Wrong r_cmd alone must never be returned as success.
        let (port, handle) = start_server(|mut s| {
            let _ = read_request(&mut s);
            s.write_all(&response_custom(0x3000, 0x7F01, 0, b"wrong", 5))
                .unwrap();
            let mut b = [0u8; 8];
            let _ = s.read(&mut b);
        });
        let mut wire = connect_ok(port);
        let err = wire
            .request_inner(1, &[], Duration::from_millis(100))
            .expect_err("wrong r_cmd alone must not be returned");
        assert_error_json(&err, 1);
        assert_eq!(err["kind"], "timeout");
        handle.join().unwrap();

        // Exceeding stale cap fails closed even when a matching response follows.
        let (port, handle) = start_server(move |mut s| {
            let _ = read_request(&mut s);
            let mut burst = Vec::new();
            for _ in 0..=MAX_STALE_FRAMES {
                burst.extend_from_slice(&response_custom(0x3000, 0x7F01, 0, b"", 0));
            }
            burst.extend_from_slice(&response(1, 0, b"too-late"));
            s.write_all(&burst).unwrap();
            let mut b = [0u8; 8];
            let _ = s.read(&mut b);
        });
        let mut wire = connect_ok(port);
        let err = wire
            .request_inner(1, &[], Duration::from_secs(2))
            .expect_err("stale flood must fail closed");
        assert_error_json(&err, 1);
        assert_eq!(err["kind"], "response_mismatch");
        assert!(wire.stream.is_none());
        handle.join().unwrap();
    }

    #[test]
    fn absolute_timeout_not_extended_by_trickle_and_never_retries() {
        let extra_bytes = Arc::new(AtomicUsize::new(0));
        let extra_clone = Arc::clone(&extra_bytes);
        let (port, handle) = start_server(move |mut s| {
            let (cmd, _) = read_request(&mut s);
            assert_eq!(cmd, 1);
            let full = response(1, 0, b"slow-response");
            for b in full {
                if s.write_all(&[b]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            s.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        extra_clone.fetch_add(n, Ordering::SeqCst);
                    }
                }
            }
        });

        let mut wire = connect_ok(port);
        let t0 = Instant::now();
        let err = wire
            .request_inner(1, &[], Duration::from_millis(140))
            .expect_err("trickled response must hit absolute deadline");
        let elapsed = t0.elapsed();
        assert_error_json(&err, 1);
        assert_eq!(err["kind"], "timeout");
        assert!(
            elapsed >= Duration::from_millis(100),
            "too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "not absolute: {elapsed:?}"
        );
        assert!(wire.stream.is_none());

        let err2 = wire.request(1, &[]).expect_err("no reuse after timeout");
        assert_eq!(err2["kind"], "disconnected");
        handle.join().unwrap();
        assert_eq!(
            extra_bytes.load(Ordering::SeqCst),
            0,
            "no command resend allowed"
        );
    }

    #[test]
    fn collect_window_is_absolute_under_continuous_async_traffic() {
        let (port, handle) = start_server(|mut s| {
            for _ in 0..60 {
                if s.write_all(&async_output("tick")).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        });

        let mut wire = connect_ok(port);
        let t0 = Instant::now();
        let lines = wire.collect(100).unwrap();
        let elapsed = t0.elapsed();
        assert!(!lines.is_empty());
        assert!(lines.iter().all(|s| s == "tick"));
        assert!(
            elapsed >= Duration::from_millis(80),
            "returned too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "window extended: {elapsed:?}"
        );
        assert!(
            wire.stream.is_some(),
            "collect timeout is normal completion"
        );
        handle.join().unwrap();
    }

    #[test]
    fn peer_eof_detected_before_send_and_no_bytes_written() {
        let (port, handle) = start_server(|mut s| {
            s.write_all(&async_output("queued-before-close")).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(800)))
                .unwrap();
            let mut count = 0usize;
            let mut buf = [0u8; 256];
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => count += n,
                    Err(_) => break,
                }
            }
            count
        });

        let mut wire = connect_ok(port);
        thread::sleep(Duration::from_millis(40));
        let err = wire
            .request(1, &[])
            .expect_err("closed peer must reject send");
        assert_error_json(&err, 1);
        assert_eq!(err["kind"], "disconnected");
        let received = handle.join().unwrap();
        assert_eq!(received, 0, "client wrote request after detecting EOF");
    }

    #[test]
    fn max_frame_length_boundary_roundtrips() {
        let payload_len = MAX_FRAME_LEN - 40; // Makes m_nTotalLen exactly 65_536.
        let (port, handle) = start_server(move |mut s| {
            let _ = read_request(&mut s);
            let big: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            let frame = response(0x200B, 0, &big);
            assert_eq!(frame.len(), 65_536);
            s.write_all(&frame).unwrap();
        });

        let mut wire = connect_ok(port);
        let (st, body) = wire.request(0x200B, &[]).unwrap();
        assert_eq!(st, 0);
        assert_eq!(body.len(), payload_len);
        assert_eq!(body[0], 0);
        assert_eq!(body[251], 0);
        assert_eq!(body[payload_len - 1], ((payload_len - 1) % 251) as u8);
        handle.join().unwrap();
    }

    fn async_msg_full(origin: u32, status: u32, text: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&origin.to_le_bytes());
        body.extend_from_slice(&status.to_le_bytes());
        body.extend_from_slice(text.as_bytes());
        let mut out = header_bytes(32 + body.len(), UV_ASYNC_MSG, body.len());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn active_2020_empty_text_async_failures_appear_in_collect_without_closing_socket() {
        let (port, handle) = start_server(|mut s| {
            let (cmd, body) = read_request(&mut s);
            assert_eq!(cmd, CMD_EXEC_CMD);
            assert_eq!(&body[36..43], b"BS main");
            let mut burst = Vec::new();
            // 空正文 status=13 在响应前到达；status=8 在响应之后到达（留在 rx_buf 由 collect 处理）。
            burst.extend_from_slice(&async_msg_full(0x2020, 13, ""));
            burst.extend_from_slice(&response(CMD_EXEC_CMD, 0, &[]));
            burst.extend_from_slice(&async_msg_full(0x2020, 8, ""));
            s.write_all(&burst).unwrap();

            let (next_cmd, _) = read_request(&mut s);
            assert_eq!(next_cmd, CMD_GET_VERSION);
            s.write_all(&response(CMD_GET_VERSION, 0, b"V5.24"))
                .unwrap();
        });

        let mut wire = connect_ok(port);
        let (st, _) = wire
            .request_active(CMD_EXEC_CMD, &exec_payload("BS main"))
            .expect("async command failure must not corrupt framing or close socket");
        assert_eq!(st, 0, "0x2020 原始 r_status 保留");
        let lines = wire.collect(80).unwrap();
        assert!(
            lines.iter().any(|l| l.contains("*** error 13:")),
            "empty-text status=13 must surface as recognizable error line: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("*** error 8:")),
            "late status=8 after response must surface in subsequent collect: {lines:?}"
        );
        assert!(
            wire.stream.is_some(),
            "command window error must not close healthy TCP"
        );

        let (v_st, v_body) = wire.request(CMD_GET_VERSION, &[]).unwrap();
        assert_eq!(v_st, 0);
        assert_eq!(v_body, b"V5.24");
        handle.join().unwrap();
    }

    #[test]
    fn active_2020_non_error_bp_and_unrelated_statuses_are_not_reported_as_errors() {
        let (port, handle) = start_server(|mut s| {
            let (cmd, _) = read_request(&mut s);
            assert_eq!(cmd, CMD_EXEC_CMD);
            let mut burst = Vec::new();
            for code in [0u32, 11, 12, 20, 21, 22, 23, 33, 35, 36, 37, 38] {
                burst.extend_from_slice(&async_msg_full(0x2020, code, ""));
            }
            // 其他命令来源的非成功状态不应误记到本次 0x2020。
            burst.extend_from_slice(&async_msg_full(0x200A, 13, ""));
            burst.extend_from_slice(&async_output("plain-console"));
            burst.extend_from_slice(&response(CMD_EXEC_CMD, 22, &[]));
            s.write_all(&burst).unwrap();
            thread::sleep(Duration::from_millis(180));
        });

        let mut wire = connect_ok(port);
        let (st, _) = wire.request_active(CMD_EXEC_CMD, b"BS 0x08000DB4").unwrap();
        assert_eq!(st, 22, "BP_CREATED=22 原状态保留且不作为传输错误");
        let lines = wire.collect(60).unwrap();
        assert_eq!(
            lines,
            vec!["plain-console".to_string()],
            "BP成功/状态码不得误报: {lines:?}"
        );
        handle.join().unwrap();
    }

    #[test]
    fn readonly_console_behavior_unchanged_for_empty_async_status_and_bl() {
        let (port, handle) = start_server(|mut s| {
            let (cmd1, _) = read_request(&mut s);
            assert_eq!(cmd1, CMD_CALC_EXPRESSION);
            let mut b1 = Vec::new();
            b1.extend_from_slice(&async_msg_full(0x2020, 13, ""));
            b1.extend_from_slice(&response(CMD_CALC_EXPRESSION, 0, b"ok"));
            s.write_all(&b1).unwrap();

            let (cmd2, _) = read_request(&mut s);
            assert_eq!(cmd2, CMD_EXEC_CMD);
            let mut b2 = Vec::new();
            b2.extend_from_slice(&async_output("BL"));
            b2.extend_from_slice(&async_msg_full(0x2020, 13, ""));
            b2.extend_from_slice(&response(CMD_EXEC_CMD, 0, &[]));
            s.write_all(&b2).unwrap();
            thread::sleep(Duration::from_millis(120));
        });

        let mut wire = connect_ok(port);
        assert_eq!(wire.request(CMD_CALC_EXPRESSION, b"x").unwrap().0, 0);
        assert_eq!(wire.collect(30).unwrap(), Vec::<String>::new());

        assert_eq!(wire.request(CMD_EXEC_CMD, &[]).unwrap().0, 0);
        assert_eq!(wire.collect(30).unwrap(), vec!["BL".to_string()]);
        handle.join().unwrap();
    }

    #[test]
    fn active_whitelist_keeps_readonly_request_strict_and_validates_payloads() {
        let amem_write = {
            let mut v = Vec::new();
            v.extend_from_slice(&0x2000_0000u64.to_le_bytes());
            v.extend_from_slice(&2u32.to_le_bytes());
            v.extend_from_slice(&0u64.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&[0xAA, 0x55]);
            v
        };
        let expected_amem = amem_write.clone();
        let (port, handle) = start_server(move |mut s| {
            let (c1, _) = read_request(&mut s);
            assert_eq!(c1, CMD_DBG_ENTER);
            s.write_all(&response(CMD_DBG_ENTER, 0, &[])).unwrap();

            let (c2, _) = read_request(&mut s);
            assert_eq!(c2, CMD_GET_CUR_TARGET);
            s.write_all(&response(CMD_GET_CUR_TARGET, 0, b"Target A"))
                .unwrap();

            let (c3, b3) = read_request(&mut s);
            assert_eq!(c3, CMD_MEM_WRITE);
            assert_eq!(b3, expected_amem);
            s.write_all(&response(CMD_MEM_WRITE, 0, &[])).unwrap();

            let (c4, b4) = read_request(&mut s);
            assert_eq!(c4, CMD_EXEC_CMD);
            assert_eq!(b4.len(), 292);
            assert_eq!(&b4[36..42], b"cmd x1");
            assert!(b4[42..].iter().all(|&b| b == 0));
            s.write_all(&response(CMD_EXEC_CMD, 0, &[])).unwrap();
        });

        let mut wire = connect_ok(port);
        // 原只读 request 不放开任何控制、写内存或 0x1017。
        for cmd in [CMD_DBG_ENTER, CMD_MEM_WRITE, CMD_GET_CUR_TARGET] {
            let err = wire
                .request(cmd, &[])
                .expect_err("readonly request must stay closed");
            assert_eq!(err["kind"], "command_not_allowed");
            assert!(
                err.get("sent").is_none(),
                "旧 request 错误字段保持原样: {err}"
            );
        }

        for bad in [
            wire.request_active(0x1000, b"proj.uvprojx"),
            wire.request_active(0x100A, &[]),
            wire.request_active(0x0009, &[]),
            wire.request_active(0x2014, &[]),
            wire.request_active(CMD_DBG_ENTER, &[1]),
            wire.request_active(CMD_MEM_WRITE, &[0u8; 23]),
            wire.request_active(CMD_MEM_WRITE, &[0u8; 25]),
            wire.request_active(CMD_EXEC_CMD, b"BS main\nBK *"),
            wire.request_active(CMD_EXEC_CMD, b"\0\0"),
        ] {
            let err = bad.expect_err("invalid active request must be rejected locally");
            assert_eq!(err["ok"], false);
            assert_eq!(err["exit_code"], 1);
            assert!(
                err["kind"].is_string() && err["stage"].is_string() && err["error"].is_string()
            );
            assert_eq!(err["sent"], false);
            assert!(err["stage"] == "validate");
        }

        let mut sneaky = exec_payload("BS main");
        sneaky[45] = b'X';
        let err = wire
            .request_active(CMD_EXEC_CMD, &sneaky)
            .expect_err("nonzero bytes after EXECCMD NUL forbidden");
        assert_eq!(err["kind"], "invalid_payload");
        assert_eq!(err["sent"], false);
        assert!(wire.stream.is_some());

        assert_eq!(wire.request_active(CMD_DBG_ENTER, &[]).unwrap().0, 0);
        assert_eq!(
            wire.request_active(CMD_GET_CUR_TARGET, &[]).unwrap().1,
            b"Target A"
        );
        assert_eq!(
            wire.request_active(CMD_MEM_WRITE, &amem_write).unwrap().0,
            0
        );
        assert_eq!(wire.request_active(CMD_EXEC_CMD, b"cmd x1").unwrap().0, 0);
        handle.join().unwrap();
    }

    #[test]
    fn active_sent_flag_distinguishes_pre_send_disconnect_from_post_send_timeout() {
        let (port_closed, h1) = start_server(|mut s| {
            s.shutdown(Shutdown::Both).unwrap();
            let mut b = [0u8; 64];
            let n = s.read(&mut b).unwrap_or(0);
            assert_eq!(n, 0, "closed peer must receive zero request bytes");
        });
        let mut wire = connect_ok(port_closed);
        thread::sleep(Duration::from_millis(40));
        let err = wire
            .request_active(CMD_DBG_START_EXECUTION, &[])
            .expect_err("closed peer must fail before send");
        assert_eq!(err["sent"], false, "{err}");
        assert_eq!(err["exit_code"], 1);
        h1.join().unwrap();

        let (port_drop, h2) = start_server(|mut s| {
            let (cmd, _) = read_request(&mut s);
            assert_eq!(cmd, CMD_DBG_RESET);
            thread::sleep(Duration::from_millis(400));
        });
        let mut wire2 = connect_ok(port_drop);
        let t0 = Instant::now();
        let err = wire2
            .request_inner_mode(CMD_DBG_RESET, &[], Duration::from_millis(120), true)
            .expect_err("dropped response must time out");
        assert_eq!(err["kind"], "timeout");
        assert_eq!(
            err["sent"], true,
            "fully written side effect must report sent=true: {err}"
        );
        assert!(t0.elapsed() < Duration::from_millis(500));
        h2.join().unwrap();
    }
}
