//! Pure-std 3-primitive browser session launcher (`attach`, `spawn`, `http`) with strict
//! `127.0.0.1` / `localhost` / `[::1]` loopback guards, `/json/version` discovery, and
//! HTTP/1.1 lifecycle support (zero external crates).

use crate::native_host::ensure_dir_no_symlink;
use crate::profile::{
    contains_ascii_case_insensitive, reject_symlink_if_exists, HttpStep, LauncherConfig,
    LoadedProfile,
};
#[cfg(windows)]
use crate::ws_cdp::Win32JobGuard;
use serde_json::Value;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_HTTP_START_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_HTTP_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SPAWN_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackHost {
    V4Loopback,
    V6Loopback,
    Localhost,
}

impl LoopbackHost {
    fn format_authority(self, port: u16) -> String {
        match self {
            Self::V4Loopback => format!("127.0.0.1:{port}"),
            Self::V6Loopback => format!("[::1]:{port}"),
            Self::Localhost => format!("localhost:{port}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackHttpUrl {
    pub host: LoopbackHost,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackAttachTarget {
    HttpDiscovery {
        host: LoopbackHost,
        port: u16,
    },
    DirectWs {
        host: LoopbackHost,
        port: u16,
        path: String,
    },
}

const HTTP_SCHEME: &str = "http";
const WS_SCHEME: &str = "ws";

fn parse_loopback_authority(authority: &str) -> Result<(LoopbackHost, u16), String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(format!(
            "Refusing malformed or userinfo-bearing authority '{authority}'"
        ));
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("Malformed IPv6 authority '{authority}'"))?;
        if inside != "::1" && inside != "0:0:0:0:0:0:0:1" {
            return Err(format!(
                "Refusing non-loopback IPv6 host '[{inside}]' (only [::1] is permitted)"
            ));
        }
        let port_str = after.strip_prefix(':').ok_or_else(|| {
            format!("Refusing loopback endpoint without explicit :port ('{authority}')")
        })?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("Refusing invalid loopback port '{port_str}'"))?;
        return Ok((LoopbackHost::V6Loopback, port));
    }

    let (host_raw, port_str) = authority.rsplit_once(':').ok_or_else(|| {
        format!("Refusing loopback endpoint without explicit :port ('{authority}')")
    })?;
    if host_raw.contains(':') {
        return Err(format!(
            "IPv6 host must be enclosed in brackets ('{authority}')"
        ));
    }
    let host = if host_raw == "127.0.0.1" {
        LoopbackHost::V4Loopback
    } else if host_raw.eq_ignore_ascii_case("localhost") {
        LoopbackHost::Localhost
    } else {
        return Err(format!(
            "Refusing non-loopback host '{host_raw}' (only 127.0.0.1, localhost, or [::1] are permitted)"
        ));
    };
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("Refusing invalid loopback port '{port_str}'"))?;
    Ok((host, port))
}

/// Validate a strict loopback HTTP URL (`127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`)
/// with zero userinfo, fragments, or control characters.
pub fn validate_loopback_http_url(raw: &str) -> Result<LoopbackHttpUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| !b.is_ascii_graphic() || b == b'#')
    {
        return Err("URL must be printable ASCII without whitespace or '#' fragment".to_string());
    }
    let http_prefix = format!("{HTTP_SCHEME}://");
    let rest = trimmed
        .strip_prefix(&http_prefix)
        .ok_or_else(|| "Only loopback HTTP URLs are permitted".to_string())?;
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_loopback_authority(authority)?;
    Ok(LoopbackHttpUrl {
        host,
        port,
        path_and_query,
    })
}

/// Validate an `attach` endpoint (`127.0.0.1:<port>` HTTP discovery or `/devtools/...` WebSocket).
pub fn validate_loopback_attach_url(raw: &str) -> Result<LoopbackAttachTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| !b.is_ascii_graphic() || b == b'#')
    {
        return Err(
            "CDP endpoint must be printable ASCII without whitespace or '#' fragment".to_string(),
        );
    }
    let http_prefix = format!("{HTTP_SCHEME}://");
    let ws_prefix = format!("{WS_SCHEME}://");
    if let Some(rest) = trimmed.strip_prefix(&http_prefix) {
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if let Some((auth, path_tail)) = authority.split_once('/') {
            if !path_tail.eq_ignore_ascii_case("json/version") {
                return Err(format!(
                    "HTTP attach URL must not include arbitrary path '/{path_tail}'"
                ));
            }
            let (host, port) = parse_loopback_authority(auth)?;
            return Ok(LoopbackAttachTarget::HttpDiscovery { host, port });
        }
        let (host, port) = parse_loopback_authority(authority)?;
        return Ok(LoopbackAttachTarget::HttpDiscovery { host, port });
    }
    if let Some(rest) = trimmed.strip_prefix(&ws_prefix) {
        let (authority, path_rest) = rest
            .split_once('/')
            .ok_or_else(|| "Direct WebSocket endpoint must include a non-empty path".to_string())?;
        if path_rest.is_empty() {
            return Err("Direct WebSocket endpoint path must not be empty".to_string());
        }
        let (host, port) = parse_loopback_authority(authority)?;
        return Ok(LoopbackAttachTarget::DirectWs {
            host,
            port,
            path: format!("/{path_rest}"),
        });
    }
    Err("Only loopback HTTP or WebSocket CDP URLs are permitted".to_string())
}

/// Resolve a `LoopbackHost` to candidate `SocketAddr`s and fail-closed if DNS/`/etc/hosts` maps
/// `localhost` to ANY non-loopback IP address.
pub fn resolve_verified_loopback_addrs(
    host: LoopbackHost,
    port: u16,
) -> Result<Vec<SocketAddr>, String> {
    if port == 0 {
        return Err("Refusing port 0 in loopback connection".to_string());
    }
    match host {
        LoopbackHost::V4Loopback => Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
        LoopbackHost::V6Loopback => Ok(vec![SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))]),
        LoopbackHost::Localhost => {
            let resolved: Vec<SocketAddr> = ("localhost", port)
                .to_socket_addrs()
                .map_err(|e| format!("Failed to resolve 'localhost:{port}': {e}"))?
                .collect();
            if resolved.is_empty() {
                return Err(format!("'localhost:{port}' resolved to zero addresses"));
            }
            for addr in &resolved {
                if !addr.ip().is_loopback() {
                    return Err(format!(
                        "Loopback guard blocked: 'localhost' resolved to non-loopback IP {}",
                        addr.ip()
                    ));
                }
            }
            let mut ordered: Vec<SocketAddr> = resolved
                .iter()
                .copied()
                .filter(SocketAddr::is_ipv4)
                .collect();
            ordered.extend(resolved.into_iter().filter(SocketAddr::is_ipv6));
            Ok(ordered)
        }
    }
}

fn primary_cdp_socket_addr(host: LoopbackHost, port: u16) -> Result<SocketAddr, String> {
    let addrs = resolve_verified_loopback_addrs(host, port)?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| "No verified loopback SocketAddr available".to_string())
}

fn connect_verified_loopback(
    host: LoopbackHost,
    port: u16,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    let addrs = resolve_verified_loopback_addrs(host, port)?;
    let per_addr_timeout = timeout
        .min(Duration::from_secs(3))
        .max(Duration::from_millis(200));
    let mut last_err = String::from("no loopback address reachable");
    for addr in addrs {
        if !addr.ip().is_loopback() {
            return Err(format!(
                "Loopback guard blocked: refusing non-loopback socket address {addr}"
            ));
        }
        match TcpStream::connect_timeout(&addr, per_addr_timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    Err(format!(
        "Failed to connect loopback {}: {last_err}",
        host.format_authority(port)
    ))
}

fn set_stream_deadline(stream: &TcpStream, deadline: Instant) -> Result<(), String> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err("Loopback HTTP call timed out".to_string());
    }
    let _ = stream.set_read_timeout(Some(rem));
    let _ = stream.set_write_timeout(Some(rem));
    Ok(())
}

fn read_http_line_into<'a>(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    buf: &'a mut Vec<u8>,
) -> Result<&'a str, String> {
    set_stream_deadline(reader.get_ref(), deadline)?;
    buf.clear();
    let n = reader
        .take((MAX_HTTP_LINE_BYTES + 1) as u64)
        .read_until(b'\n', buf)
        .map_err(|e| format!("HTTP read failed: {e}"))?;
    if n == 0 {
        return Ok("");
    }
    if buf.len() > MAX_HTTP_LINE_BYTES {
        return Err("HTTP response line exceeded 8 KiB safety cap".to_string());
    }
    std::str::from_utf8(buf)
        .map_err(|_| "Non-UTF8 bytes in loopback HTTP response framing".to_string())
}

fn read_chunked_body_bounded(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    line_buf: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = read_http_line_into(reader, deadline, line_buf)?;
        if size_line.is_empty() {
            return Err("Unexpected EOF reading chunked HTTP body size".to_string());
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("Malformed HTTP chunk size '{hex}'"))?;
        if chunk_len == 0 {
            loop {
                let trailer = read_http_line_into(reader, deadline, line_buf)?;
                if trailer.is_empty() || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err("Chunked HTTP response exceeded 2 MiB safety cap".to_string());
        }
        set_stream_deadline(reader.get_ref(), deadline)?;
        let start = out.len();
        out.resize(start + chunk_len, 0);
        if let Some(slice) = out.get_mut(start..) {
            reader
                .read_exact(slice)
                .map_err(|e| format!("Truncated HTTP chunk payload: {e}"))?;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("Missing HTTP chunk CRLF terminator: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("Malformed HTTP chunk terminator (expected CRLF)".to_string());
        }
    }
    Ok(out)
}

/// Execute a validated loopback `HttpStep` over pure-std HTTP/1.1 (supporting both
/// `Content-Length` and `Transfer-Encoding: chunked` responses) without ever echoing headers.
pub fn execute_loopback_http_step(
    step: &HttpStep,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let body_bytes = step.validate_and_encode_body("http_step")?;
    let parsed = validate_loopback_http_url(&step.url)?;
    let deadline = Instant::now() + timeout;
    let (mut stream, _) = connect_verified_loopback(parsed.host, parsed.port, timeout)?;
    set_stream_deadline(&stream, deadline)?;

    let method = step.method.trim().to_ascii_uppercase();

    let has_accept = step
        .headers
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("accept"));
    let has_content_type = step
        .headers
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("content-type"));

    let host_hdr = parsed.host.format_authority(parsed.port);
    let mut req = String::with_capacity(256);
    req.push_str(&format!(
        "{method} {} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n",
        parsed.path_and_query
    ));
    if !has_accept {
        req.push_str("Accept: application/json\r\n");
    }
    if body_bytes.is_some() && !has_content_type {
        req.push_str("Content-Type: application/json\r\n");
    }
    let mut sorted_headers: Vec<(&String, &String)> = step.headers.iter().collect();
    sorted_headers.sort_by_key(|(a, _)| *a);
    for (k, v) in sorted_headers {
        req.push_str(k.trim());
        req.push_str(": ");
        req.push_str(v.trim());
        req.push_str("\r\n");
    }
    if let Some(ref b) = body_bytes {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    } else if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Loopback HTTP request write failed: {e}"))?;
    if let Some(ref b) = body_bytes {
        stream
            .write_all(b)
            .map_err(|e| format!("Loopback HTTP body write failed: {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("Loopback HTTP flush failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line_buf = Vec::with_capacity(256);
    let (status, mut hdr_bytes) = {
        let status_line = read_http_line_into(&mut reader, deadline, &mut line_buf)?;
        if status_line.is_empty() {
            return Err("Empty HTTP response from loopback endpoint".to_string());
        }
        let mut parts = status_line.split_whitespace();
        let proto = parts.next().unwrap_or("");
        let code_str = parts.next().unwrap_or("");
        if !(proto == "HTTP/1.1" || proto == "HTTP/1.0") {
            return Err(format!(
                "Unexpected HTTP protocol in loopback response: '{}'",
                proto
            ));
        }
        let status = code_str
            .parse::<u16>()
            .ok()
            .filter(|c| (100..=599).contains(c))
            .ok_or_else(|| format!("Invalid HTTP status code '{code_str}'"))?;
        (status, status_line.len())
    };

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    loop {
        let line = read_http_line_into(&mut reader, deadline, &mut line_buf)?;
        if line.is_empty() {
            return Err("Unexpected EOF inside loopback HTTP response headers".to_string());
        }
        hdr_bytes += line.len();
        if hdr_bytes > MAX_HTTP_HEADER_BYTES {
            return Err("Loopback HTTP response headers exceeded 64 KiB cap".to_string());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("content-length") {
                let parsed_len = v_trim
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid Content-Length '{v_trim}'"))?;
                if parsed_len > MAX_HTTP_BODY_BYTES {
                    return Err("Loopback HTTP response Content-Length exceeds 2 MiB".to_string());
                }
                content_length = Some(parsed_len);
            } else if k_trim.eq_ignore_ascii_case("transfer-encoding")
                && contains_ascii_case_insensitive(v_trim, b"chunked")
            {
                is_chunked = true;
            }
        }
    }

    set_stream_deadline(reader.get_ref(), deadline)?;
    let body = if is_chunked {
        read_chunked_body_bounded(&mut reader, deadline, &mut line_buf)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("Truncated HTTP response body: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("HTTP response body read failed: {e}"))?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err("Loopback HTTP response body exceeded 2 MiB".to_string());
        }
        buf
    };

    Ok((status, body))
}

/// Query `/json/version` on a loopback host/port and extract the validated `(SocketAddr, port, ws_path)`.
pub fn discover_ws_from_json_version(
    host: LoopbackHost,
    port: u16,
    timeout: Duration,
) -> Result<(SocketAddr, u16, String), String> {
    let step = HttpStep {
        method: "GET".to_string(),
        url: format!(
            "{HTTP_SCHEME}://{}/json/version",
            host.format_authority(port)
        ),
        headers: HashMap::new(),
        body: None,
    };
    let (status, body) = execute_loopback_http_step(&step, timeout)?;
    if status != 200 {
        return Err(format!(
            "GET /json/version on {} returned HTTP {status}",
            host.format_authority(port)
        ));
    }
    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("Invalid JSON from /json/version: {e}"))?;
    let ws_url = parsed
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing 'webSocketDebuggerUrl' in /json/version".to_string())?;
    resolve_returned_ws_endpoint(ws_url, Some(port), timeout)
}

/// Validate and resolve a CDP endpoint string returned by `/json/version` or a vendor `wsPointer`.
pub fn resolve_returned_ws_endpoint(
    raw_ws_or_http: &str,
    expected_port: Option<u16>,
    timeout: Duration,
) -> Result<(SocketAddr, u16, String), String> {
    let target = validate_loopback_attach_url(raw_ws_or_http)?;
    match target {
        LoopbackAttachTarget::DirectWs { host, port, path } => {
            if let Some(exp) = expected_port {
                if port != exp {
                    return Err(format!(
                        "Refusing webSocketDebuggerUrl port {port} (expected {exp})"
                    ));
                }
            }
            let addr = primary_cdp_socket_addr(host, port)?;
            Ok((addr, port, path))
        }
        LoopbackAttachTarget::HttpDiscovery { host, port } => {
            if expected_port.is_some() {
                return Err(
                    "Refusing recursive HTTP URL inside /json/version webSocketDebuggerUrl"
                        .to_string(),
                );
            }
            discover_ws_from_json_version(host, port, timeout)
        }
    }
}

fn format_cdp_urls(addr: SocketAddr, ws_path: &str) -> (String, String) {
    let authority = match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    };
    (
        format!("{HTTP_SCHEME}://{authority}"),
        format!("{WS_SCHEME}://{authority}{ws_path}"),
    )
}

fn remove_dir_if_real(dir: &Path) {
    if fs::symlink_metadata(dir)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
    {
        let _ = fs::remove_dir_all(dir);
    }
}

struct TempDirGuard(Option<PathBuf>);

impl TempDirGuard {
    fn disarm(mut self) -> Option<PathBuf> {
        self.0.take()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            remove_dir_if_real(&dir);
        }
    }
}

pub struct LaunchedSession {
    pub driver: &'static str,
    pub cdp_addr: SocketAddr,
    pub ws_path: String,
    pub ws_url: String,
    pub http_url: String,
    pub reap_on_idle: bool,
    child: Option<Child>,
    #[cfg(windows)]
    _job: Option<Win32JobGuard>,
    stop_hook: Option<HttpStep>,
    temp_user_data_dir: Option<PathBuf>,
    cleaned_up: bool,
}

impl LaunchedSession {
    pub fn has_exited(&mut self) -> bool {
        if let Some(ref mut child) = self.child {
            matches!(child.try_wait(), Ok(Some(_)))
        } else {
            false
        }
    }

    pub fn cleanup(&mut self) {
        self.cleanup_inner(None);
    }

    /// Wait up to `wait_grace` for a CDP `Browser.close`-notified `spawn` browser to flush
    /// SQLite cookies/storage and exit cleanly before escalating to `terminate_process_group`.
    pub fn cleanup_after_cdp_close(&mut self, wait_grace: Duration) {
        self.cleanup_inner(Some(wait_grace));
    }

    fn cleanup_inner(&mut self, cdp_closed_grace: Option<Duration>) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;

        if let Some(stop_step) = self.stop_hook.take() {
            if let Err(err) = execute_loopback_http_step(&stop_step, DEFAULT_HTTP_STOP_TIMEOUT) {
                eprintln!(
                    "sessfork-mcp: warning: '{}' launcher stop hook failed: {}",
                    self.driver, err
                );
            }
        }

        if let Some(mut child) = self.child.take() {
            let mut handled_cleanly = false;
            if let Some(wait_grace) = cdp_closed_grace {
                #[cfg(unix)]
                let pgid = child.id() as libc::pid_t;
                let deadline = Instant::now() + wait_grace;
                while Instant::now() < deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        handled_cleanly = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                if handled_cleanly {
                    #[cfg(unix)]
                    if pgid > 0 {
                        reap_remaining_pgid_helpers(pgid, Duration::from_millis(200));
                    }
                }
            }
            if !handled_cleanly {
                let sigterm_grace = if cdp_closed_grace.is_some() {
                    Duration::from_millis(500)
                } else {
                    Duration::from_millis(1500)
                };
                terminate_process_group(&mut child, sigterm_grace);
            }
        }
        #[cfg(windows)]
        {
            let _ = self._job.take();
        }

        if let Some(dir) = self.temp_user_data_dir.take() {
            remove_dir_if_real(&dir);
        }
    }
}

#[cfg(unix)]
fn reap_remaining_pgid_helpers(pgid: libc::pid_t, wait_grace: Duration) {
    let helper_deadline = Instant::now() + wait_grace;
    let mut group_alive = true;
    while Instant::now() < helper_deadline {
        // SAFETY: `pgid` was created via `setpgid(0, 0)` on `child`; signal `0` probes group liveness.
        if unsafe { libc::killpg(pgid, 0) } != 0 {
            group_alive = false;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    if group_alive {
        // SAFETY: `pgid` still has live helper processes from this child tree; force-reap stragglers.
        let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
}

impl Drop for LaunchedSession {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Terminate `child` and its whole process group (`setpgid(0, 0)` on Unix).
/// When `grace` is non-zero, sends `SIGTERM` first and escalates to `SIGKILL` after timeout.
pub(crate) fn terminate_process_group(child: &mut Child, grace: Duration) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    #[cfg(unix)]
    {
        let pgid = child.id() as libc::pid_t;
        if pgid > 0 {
            let mut leader_exited = false;
            if !grace.is_zero() {
                // SAFETY: `child` was spawned with `setpgid(0, 0)` and has not been reaped yet.
                let _ = unsafe { libc::killpg(pgid, libc::SIGTERM) };
                let deadline = Instant::now() + grace;
                while Instant::now() < deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        leader_exited = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
            reap_remaining_pgid_helpers(
                pgid,
                if grace.is_zero() {
                    Duration::ZERO
                } else {
                    Duration::from_millis(200)
                },
            );
            if leader_exited {
                return;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = grace;
    let _ = child.kill();
    let _ = child.wait();
}

fn resolve_spawn_executable(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("launcher.executable must not be empty".to_string());
    }
    let direct = PathBuf::from(trimmed);
    if trimmed.contains('/') || trimmed.contains('\\') || direct.is_file() {
        if direct.is_file() {
            return Ok(direct);
        }
        return Err(format!(
            "Browser executable not found: {}",
            direct.display()
        ));
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(trimmed);
            if cand.is_file() {
                return Ok(cand);
            }
            #[cfg(windows)]
            {
                let cand_exe = dir.join(format!("{trimmed}.exe"));
                if cand_exe.is_file() {
                    return Ok(cand_exe);
                }
            }
        }
    }
    Err(format!(
        "Could not locate browser executable '{}' on PATH",
        trimmed
    ))
}

pub(crate) fn expand_spawn_args(
    raw_args: &[String],
    user_data_dir: &Path,
    profile_dir: &Path,
    seed: Option<u32>,
    timezone: Option<&str>,
    locale: Option<&str>,
    accept_language: Option<&str>,
) -> Result<(Vec<String>, bool, Option<u16>), String> {
    let udir_str = user_data_dir.display().to_string();
    let pdir_str = profile_dir.display().to_string();
    let mut out = Vec::with_capacity(raw_args.len() + 4);
    let mut has_user_data_arg = false;
    let mut has_debug_addr = false;
    let mut explicit_debug_port: Option<u16> = None;
    let mut has_debug_port_flag = false;

    for raw in raw_args {
        if raw.contains("{timezone}") && timezone.is_none() {
            continue;
        }
        if raw.contains("{locale}") && locale.is_none() {
            continue;
        }
        if raw.contains("{accept_language}") && accept_language.is_none() {
            continue;
        }
        if raw.contains("{seed}") && seed.is_none() {
            return Err(
                "launcher.args references '{seed}' but launcher.seed is not configured".to_string(),
            );
        }

        let mut arg = raw
            .replace("{user_data_dir}", &udir_str)
            .replace("{profile_dir}", &pdir_str);
        if let Some(s) = seed {
            arg = arg.replace("{seed}", &s.to_string());
        }
        if let Some(tz) = timezone {
            arg = arg.replace("{timezone}", tz);
        }
        if let Some(loc) = locale {
            arg = arg.replace("{locale}", loc);
        }
        if let Some(al) = accept_language {
            arg = arg.replace("{accept_language}", al);
        }

        if arg.starts_with("--user-data-dir=") || arg == "--user-data-dir" {
            has_user_data_arg = true;
        } else if arg.starts_with("--remote-debugging-address=")
            || arg == "--remote-debugging-address"
        {
            has_debug_addr = true;
        } else if let Some(val) = arg.strip_prefix("--remote-debugging-port=") {
            has_debug_port_flag = true;
            let parsed = val.trim().parse::<u16>().map_err(|_| {
                format!(
                    "Invalid --remote-debugging-port value '{}' in launcher.args",
                    val
                )
            })?;
            if parsed > 0 {
                explicit_debug_port = Some(parsed);
            }
        } else if arg == "--remote-debugging-port" {
            has_debug_port_flag = true;
        }

        out.push(arg);
    }

    if !has_debug_addr {
        out.push("--remote-debugging-address=127.0.0.1".to_string());
    }
    if !has_debug_port_flag {
        out.push("--remote-debugging-port=0".to_string());
    }
    if !has_user_data_arg {
        out.push(format!("--user-data-dir={udir_str}"));
    }

    Ok((out, has_user_data_arg, explicit_debug_port))
}

fn extract_vendor_error_hint(parsed: &Value) -> Option<String> {
    for ptr in ["/msg", "/message", "/error", "/detail"] {
        if let Some(s) = parsed.pointer(ptr).and_then(Value::as_str) {
            let clean: String = s.chars().filter(|c| !c.is_control()).take(160).collect();
            if !clean.trim().is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

/// Launch or attach to a profile's configured `LauncherConfig` (`attach`, `spawn`, or `http`)
/// and return a ready loopback CDP `LaunchedSession`.
pub fn launch_profile_session(
    profile: &LoadedProfile,
    sessions_dir: &Path,
) -> Result<LaunchedSession, String> {
    let launcher = profile.config.launcher.as_ref().ok_or_else(|| {
        format!(
            "Profile '{}' has no launcher configuration",
            profile.config.name
        )
    })?;
    launcher.validate()?;

    match launcher {
        LauncherConfig::Attach { cdp_url } => {
            let target = validate_loopback_attach_url(cdp_url)?;
            let (cdp_addr, _port, ws_path) = match target {
                LoopbackAttachTarget::DirectWs { host, port, path } => {
                    let addr = primary_cdp_socket_addr(host, port)?;
                    (addr, port, path)
                }
                LoopbackAttachTarget::HttpDiscovery { host, port } => {
                    discover_ws_from_json_version(host, port, DEFAULT_DISCOVERY_TIMEOUT)?
                }
            };
            let (http_url, ws_url) = format_cdp_urls(cdp_addr, &ws_path);
            Ok(LaunchedSession {
                driver: "attach",
                cdp_addr,
                ws_path,
                ws_url,
                http_url,
                reap_on_idle: false,
                child: None,
                #[cfg(windows)]
                _job: None,
                stop_hook: None,
                temp_user_data_dir: None,
                cleaned_up: false,
            })
        }

        LauncherConfig::Http {
            start,
            ws_pointer,
            stop,
            close_on_exit,
        } => {
            let (status, body) = execute_loopback_http_step(start, DEFAULT_HTTP_START_TIMEOUT)?;
            if !(200..=299).contains(&status) {
                let hint = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| extract_vendor_error_hint(&v))
                    .map(|m| format!(" ({m})"))
                    .unwrap_or_default();
                return Err(format!(
                    "Vendor HTTP launcher start returned HTTP {status}{hint}"
                ));
            }
            let parsed: Value = serde_json::from_slice(&body)
                .map_err(|e| format!("Vendor HTTP launcher start returned invalid JSON: {e}"))?;
            let raw_ws = parsed
                .pointer(ws_pointer.trim())
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    let hint = extract_vendor_error_hint(&parsed)
                        .map(|m| format!(" (vendor message: {m})"))
                        .unwrap_or_default();
                    format!(
                        "Vendor HTTP launcher response missing string at wsPointer '{}'{}",
                        ws_pointer, hint
                    )
                })?;

            let stop_hook = if *close_on_exit { stop.clone() } else { None };
            let (cdp_addr, _port, ws_path) =
                match resolve_returned_ws_endpoint(raw_ws, None, DEFAULT_DISCOVERY_TIMEOUT) {
                    Ok(triple) => triple,
                    Err(err) => {
                        if let Some(ref s) = stop_hook {
                            let _ = execute_loopback_http_step(s, DEFAULT_HTTP_STOP_TIMEOUT);
                        }
                        return Err(err);
                    }
                };
            let (http_url, ws_url) = format_cdp_urls(cdp_addr, &ws_path);
            Ok(LaunchedSession {
                driver: "http",
                cdp_addr,
                ws_path,
                ws_url,
                http_url,
                reap_on_idle: false,
                child: None,
                #[cfg(windows)]
                _job: None,
                stop_hook,
                temp_user_data_dir: None,
                cleaned_up: false,
            })
        }

        LauncherConfig::Spawn {
            executable,
            args,
            env: custom_env,
            seed,
            user_data_dir,
        } => {
            let exe_path = resolve_spawn_executable(executable)?;
            let profile_dir = profile.profile_dir();
            let (resolved_udir, temp_user_data_dir) = if profile.config.ephemeral {
                ensure_dir_no_symlink(sessions_dir, true)?;
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let tmp = sessions_dir.join(format!(
                    "fp_{}_{}_{}",
                    profile.config.name,
                    std::process::id(),
                    nanos
                ));
                ensure_dir_no_symlink(&tmp, true)?;
                (tmp.clone(), Some(tmp))
            } else if let Some(ref custom_udir) = user_data_dir {
                let expanded =
                    custom_udir.replace("{profile_dir}", &profile_dir.display().to_string());
                let pb = PathBuf::from(expanded);
                ensure_dir_no_symlink(&pb, true)?;
                (pb, None)
            } else {
                let default_udir = profile.default_user_data_dir();
                ensure_dir_no_symlink(&default_udir, true)?;
                (default_udir, None)
            };
            let temp_guard = TempDirGuard(temp_user_data_dir);

            let active_port_file = resolved_udir.join("DevToolsActivePort");
            reject_symlink_if_exists(&active_port_file, "DevToolsActivePort")?;
            if active_port_file.exists() {
                let _ = fs::remove_file(&active_port_file);
            }

            let (mut expanded_args, _had_udir, explicit_port) = expand_spawn_args(
                args,
                &resolved_udir,
                &profile_dir,
                *seed,
                profile.config.timezone.as_deref(),
                profile.config.locale.as_deref(),
                profile.config.accept_language.as_deref(),
            )?;

            let has_proxy_arg = expanded_args
                .iter()
                .any(|a| a.starts_with("--proxy-server=") || a == "--proxy-server");
            if !has_proxy_arg {
                if let Some(ref proxy) = profile.proxy {
                    if proxy.has_auth() {
                        let fail_closed_proxy = format!("{HTTP_SCHEME}://127.0.0.1:1");
                        expanded_args.push(format!("--proxy-server={fail_closed_proxy}"));
                    } else {
                        expanded_args.push(format!("--proxy-server={}", proxy.redacted_url()));
                        if let Some(bypass) = proxy.bypass_list() {
                            let has_bypass = expanded_args
                                .iter()
                                .any(|a| a.starts_with("--proxy-bypass-list="));
                            if !has_bypass {
                                expanded_args.push(format!("--proxy-bypass-list={bypass}"));
                            }
                        }
                    }
                }
            }

            let mut cmd = Command::new(&exe_path);
            cmd.args(&expanded_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            if let Some(ref tz) = profile.config.timezone {
                cmd.env("TZ", tz);
            }
            for (k, v) in custom_env {
                cmd.env(k.trim(), v);
            }

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            #[cfg(unix)]
            unsafe {
                use std::os::unix::process::CommandExt;
                cmd.pre_exec(|| {
                    // SAFETY: `setpgid(0, 0)` is async-signal-safe per POSIX.1-2008.
                    if libc::setpgid(0, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("Failed to spawn browser ({}): {e}", exe_path.display()))?;

            #[cfg(windows)]
            let job = match Win32JobGuard::bind_child(&child) {
                Ok(j) => Some(j),
                Err(e) => {
                    terminate_process_group(&mut child, Duration::from_millis(250));
                    return Err(format!("Failed to bind Windows Job Object: {e}"));
                }
            };

            let deadline = Instant::now() + DEFAULT_SPAWN_TIMEOUT;
            let mut discovered: Option<(SocketAddr, u16, String)> = None;
            let mut last_err = String::from("waiting for DevToolsActivePort");
            let mut poll_sleep = Duration::from_millis(4);

            while Instant::now() < deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!(
                        "Spawned browser exited prematurely with status {status} before opening CDP"
                    ));
                }

                if let Some(exp_port) = explicit_port {
                    match discover_ws_from_json_version(
                        LoopbackHost::V4Loopback,
                        exp_port,
                        Duration::from_millis(500),
                    ) {
                        Ok(triple) => {
                            discovered = Some(triple);
                            break;
                        }
                        Err(e) => last_err = e,
                    }
                }

                if reject_symlink_if_exists(&active_port_file, "DevToolsActivePort").is_ok() {
                    if let Ok(raw) = fs::read_to_string(&active_port_file) {
                        let mut lines = raw.lines();
                        if let (Some(p_line), Some(ws_line)) = (lines.next(), lines.next()) {
                            if let Ok(p) = p_line.trim().parse::<u16>() {
                                let ws_trim = ws_line.trim();
                                let candidate_ws = format!("{WS_SCHEME}://127.0.0.1:{p}{ws_trim}");
                                match validate_loopback_attach_url(&candidate_ws) {
                                    Ok(LoopbackAttachTarget::DirectWs {
                                        port: vp,
                                        path: vpath,
                                        ..
                                    }) => {
                                        match discover_ws_from_json_version(
                                            LoopbackHost::V4Loopback,
                                            vp,
                                            Duration::from_secs(2),
                                        ) {
                                            Ok(triple) => {
                                                discovered = Some(triple);
                                                break;
                                            }
                                            Err(e) => {
                                                last_err = e;
                                                discovered = Some((
                                                    SocketAddr::from(([127, 0, 0, 1], vp)),
                                                    vp,
                                                    vpath,
                                                ));
                                                break;
                                            }
                                        }
                                    }
                                    Ok(_) => {
                                        last_err =
                                            "DevToolsActivePort did not yield a direct ws:// path"
                                                .to_string();
                                    }
                                    Err(e) => {
                                        last_err = format!(
                                            "Invalid DevToolsActivePort WebSocket path: {e}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }

                thread::sleep(poll_sleep);
                poll_sleep = (poll_sleep * 2).min(Duration::from_millis(25));
            }

            let Some((cdp_addr, _port, ws_path)) = discovered else {
                terminate_process_group(&mut child, Duration::from_millis(250));
                #[cfg(windows)]
                drop(job);
                return Err(format!(
                    "Timed out waiting for spawned browser CDP endpoint ({last_err})"
                ));
            };

            let (http_url, ws_url) = format_cdp_urls(cdp_addr, &ws_path);
            Ok(LaunchedSession {
                driver: "spawn",
                cdp_addr,
                ws_path,
                ws_url,
                http_url,
                reap_on_idle: true,
                child: Some(child),
                #[cfg(windows)]
                _job: job,
                stop_hook: None,
                temp_user_data_dir: temp_guard.disarm(),
                cleaned_up: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{EmulationMode, ProfileConfig, PROFILE_SCHEMA_VERSION};
    use serde_json::json;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn mk_url(scheme: &str, authority_and_path: &str) -> String {
        format!("{scheme}://{authority_and_path}")
    }

    fn dummy_loaded_profile(
        root: &Path,
        name: &str,
        launcher: LauncherConfig,
        timezone: Option<&str>,
    ) -> LoadedProfile {
        let pdir = root.join(name);
        fs::create_dir_all(&pdir).expect("mkdir profile");
        LoadedProfile {
            config: ProfileConfig {
                schema_version: PROFILE_SCHEMA_VERSION,
                name: name.to_string(),
                domains: Vec::new(),
                proxy: None,
                proxy_bypass_list: None,
                require_proxy: true,
                preflight_url: None,
                expected_country: None,
                timezone: timezone.map(ToString::to_string),
                locale: Some("en-US".to_string()),
                accept_language: None,
                geolocation: None,
                engine: None,
                emulation: EmulationMode::Passthrough,
                launcher: Some(launcher),
                vendor: None,
                external_id: None,
                ephemeral: false,
                encryption: "none".to_string(),
                created_at: None,
                updated_at: None,
            },
            proxy: None,
            state_path: pdir.join("state.json"),
        }
    }

    #[test]
    fn enforces_strict_loopback_urls_and_blocks_non_loopback_hosts() {
        assert!(validate_loopback_http_url(&mk_url(
            "http",
            "127.0.0.1:50325/api/v1/browser/start?user_id=a1"
        ))
        .is_ok());
        assert!(
            validate_loopback_http_url(&mk_url("http", "localhost:54345/browser/open")).is_ok()
        );
        assert!(
            validate_loopback_http_url(&mk_url("http", "[::1]:40325/profiles/1/start")).is_ok()
        );
        assert!(validate_loopback_attach_url(&mk_url("http", "127.0.0.1:9222")).is_ok());
        assert!(
            validate_loopback_attach_url(&mk_url("ws", "127.0.0.1:9222/devtools/browser/u-1"))
                .is_ok()
        );
        assert!(
            validate_loopback_attach_url(&mk_url("ws", "[::1]:9222/devtools/browser/u-1")).is_ok()
        );

        for (scheme, rest) in [
            ("http", "198.51.100.10:8080/status"),
            ("http", "192.0.2.1:50325/status"),
            ("http", "203.0.113.5:54345/browser/open"),
            ("http", "0.0.0.0:9222/json/version"),
            ("http", "127.0.0.2:9222/json/version"),
            ("http", "127.0.0.1@remote.invalid:9222/json/version"),
            ("http", "remote.invalid:9222/json/version"),
            ("http", "127.0.0.1.remote.invalid:9222/json/version"),
            ("http", "[2001:db8::1]:8080/"),
            ("https", "127.0.0.1:50325/status"),
            ("http", "127.0.0.1:0/status"),
            ("http", "127.0.0.1/status"),
            ("http", "127.0.0.1:50325/status#frag"),
            ("ws", "remote.invalid:9222/devtools/browser/1"),
            ("ws", "127.0.0.1:9222/"),
        ] {
            let bad = mk_url(scheme, rest);
            assert!(
                validate_loopback_http_url(&bad).is_err()
                    && validate_loopback_attach_url(&bad).is_err(),
                "non-loopback endpoint must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn http_launcher_supports_chunked_start_ws_pointer_and_drop_stop_teardown() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock vendor");
        let port = listener.local_addr().expect("addr").port();
        let stop_hits = Arc::new(AtomicUsize::new(0));
        let stop_hits_srv = Arc::clone(&stop_hits);

        let srv = thread::spawn(move || {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(sock.try_clone().expect("clone"));
                let mut req_line = String::new();
                reader.read_line(&mut req_line).expect("req line");
                let mut saw_auth = false;
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("hdr");
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("authorization:")
                        && line.contains("test-auth-val")
                    {
                        saw_auth = true;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    reader.read_exact(&mut body).expect("read body");
                }
                assert!(saw_auth, "expected Authorization header on request #{idx}");

                if req_line.starts_with("POST /profiles/p1/start ") {
                    let ws_ep = mk_url("ws", &format!("127.0.0.1:{port}/devtools/browser/mock-99"));
                    let json_body =
                        format!("{{\"cdp\":{{\"web_socket_debugger_url\":\"{ws_ep}\"}}}}");
                    let split = 18;
                    let c1 = &json_body.as_bytes()[..split];
                    let c2 = &json_body.as_bytes()[split..];
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\n",
                        c1.len(),
                        std::str::from_utf8(c1).unwrap(),
                        c2.len(),
                        std::str::from_utf8(c2).unwrap()
                    );
                    sock.write_all(resp.as_bytes())
                        .expect("write chunked start");
                } else if req_line.starts_with("POST /profiles/p1/stop ") {
                    stop_hits_srv.fetch_add(1, Ordering::SeqCst);
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
                    )
                    .expect("write stop");
                } else {
                    panic!("unexpected request line: {req_line}");
                }
            }
        });

        let tmp = env::temp_dir().join(format!("sf_launcher_http_{}", std::process::id()));
        let mut auth_headers = HashMap::new();
        auth_headers.insert("Authorization".to_string(), "test-auth-val".to_string());
        let launcher = LauncherConfig::Http {
            start: HttpStep {
                method: "POST".to_string(),
                url: mk_url("http", &format!("127.0.0.1:{port}/profiles/p1/start")),
                headers: auth_headers.clone(),
                body: Some(json!({ "headless": true })),
            },
            ws_pointer: "/cdp/web_socket_debugger_url".to_string(),
            stop: Some(HttpStep {
                method: "POST".to_string(),
                url: mk_url("http", &format!("127.0.0.1:{port}/profiles/p1/stop")),
                headers: auth_headers,
                body: None,
            }),
            close_on_exit: true,
        };
        let loaded = dummy_loaded_profile(&tmp, "shard-p1", launcher, None);

        {
            let sess = launch_profile_session(&loaded, &tmp.join("sessions"))
                .expect("http launcher start");
            assert_eq!(sess.driver, "http");
            assert_eq!(sess.cdp_addr.port(), port);
            assert_eq!(sess.ws_path, "/devtools/browser/mock-99");
            assert!(!sess.reap_on_idle);
            assert_eq!(stop_hits.load(Ordering::SeqCst), 0);
        }

        srv.join().expect("mock vendor server join");
        assert_eq!(stop_hits.load(Ordering::SeqCst), 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn attach_auto_discovers_json_version_and_blocks_remote_ws_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let srv = thread::spawn(move || {
            {
                let (mut sock, _) = listener.accept().expect("accept 1");
                let mut r = BufReader::new(sock.try_clone().expect("clone"));
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).unwrap_or(0) == 0 || l == "\r\n" {
                        break;
                    }
                }
                let good_ws = mk_url("ws", &format!("127.0.0.1:{port}/devtools/browser/good-id"));
                let body = format!(
                    "{{\"Browser\":\"Chrome/146.0\",\"webSocketDebuggerUrl\":\"{good_ws}\"}}"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).expect("write 1");
            }
            {
                let (mut sock, _) = listener.accept().expect("accept 2");
                let mut r = BufReader::new(sock.try_clone().expect("clone"));
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).unwrap_or(0) == 0 || l == "\r\n" {
                        break;
                    }
                }
                let bad_ws = mk_url("ws", "remote.invalid:9222/devtools/browser/bad");
                let body = format!("{{\"webSocketDebuggerUrl\":\"{bad_ws}\"}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).expect("write 2");
            }
        });

        let tmp = env::temp_dir().join(format!("sf_launcher_attach_{}", std::process::id()));
        let loaded = dummy_loaded_profile(
            &tmp,
            "attach-ok",
            LauncherConfig::Attach {
                cdp_url: mk_url("http", &format!("127.0.0.1:{port}")),
            },
            None,
        );
        let sess = launch_profile_session(&loaded, &tmp).expect("discover /json/version");
        assert_eq!(sess.cdp_addr.port(), port);
        assert_eq!(sess.ws_path, "/devtools/browser/good-id");

        let redirect_err = launch_profile_session(&loaded, &tmp);
        assert!(redirect_err.is_err(), "remote ws redirect must fail closed");

        srv.join().expect("join");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn expand_spawn_args_substitutes_placeholders_and_elides_unset_optional_flags() {
        let udir = Path::new("/tmp/p1/user-data");
        let pdir = Path::new("/tmp/p1");
        let raw = vec![
            "--fingerprint={seed}".to_string(),
            "--fingerprint-brand=Chrome".to_string(),
            "--timezone={timezone}".to_string(),
            "--lang={locale}".to_string(),
            "--accept-lang={accept_language}".to_string(),
        ];
        let (args, _, explicit_port) = expand_spawn_args(
            &raw,
            udir,
            pdir,
            Some(184_592_103),
            Some("America/Los_Angeles"),
            Some("en-US"),
            None,
        )
        .expect("expand args");
        assert_eq!(explicit_port, None);
        assert!(args.contains(&"--fingerprint=184592103".to_string()));
        assert!(args.contains(&"--timezone=America/Los_Angeles".to_string()));
        assert!(args.contains(&"--lang=en-US".to_string()));
        assert!(!args.iter().any(|a| a.starts_with("--accept-lang=")));
        assert!(args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(args.contains(&"--remote-debugging-port=0".to_string()));
        assert!(args.contains(&"--user-data-dir=/tmp/p1/user-data".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn spawn_launcher_discovers_devtools_active_port_injects_tz_and_cleans_up_child() {
        let py = Path::new("/usr/bin/python3");
        if !py.is_file() {
            return;
        }
        let tmp = env::temp_dir().join(format!("sf_launcher_spawn_{}", std::process::id()));
        fs::create_dir_all(&tmp).expect("mkdir tmp");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let mock_port = listener.local_addr().expect("addr").port();
        let srv = thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut r = BufReader::new(sock.try_clone().expect("clone"));
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).unwrap_or(0) == 0 || l == "\r\n" {
                        break;
                    }
                }
                let spawned_ws = mk_url(
                    "ws",
                    &format!("127.0.0.1:{mock_port}/devtools/browser/spawned-ok"),
                );
                let body = format!("{{\"webSocketDebuggerUrl\":\"{spawned_ws}\"}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let env_dump = tmp.join("observed_env.txt");
        let script_path = tmp.join("fake_browser.py");
        let py_code = format!(
            "import os, sys, time, pathlib\n\
             udir = next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--user-data-dir='))\n\
             seed = next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--fingerprint='))\n\
             pathlib.Path({:?}).write_text(os.environ.get('TZ','') + '|' + seed)\n\
             (pathlib.Path(udir) / 'DevToolsActivePort').write_text('{mock_port}\\n/devtools/browser/spawned-ok\\n')\n\
             time.sleep(30)\n",
            env_dump.display().to_string()
        );
        fs::write(&script_path, py_code).expect("write fake browser script");

        let launcher = LauncherConfig::Spawn {
            executable: py.display().to_string(),
            args: vec![
                script_path.display().to_string(),
                "--fingerprint={seed}".to_string(),
            ],
            env: HashMap::new(),
            seed: Some(424_242),
            user_data_dir: None,
        };
        let loaded = dummy_loaded_profile(&tmp, "fp-tokyo", launcher, Some("Asia/Tokyo"));
        let udir = loaded.default_user_data_dir();
        fs::create_dir_all(&udir).expect("mkdir udir");
        fs::write(udir.join("DevToolsActivePort"), "1\n/stale\n").expect("write stale port");

        {
            let mut sess =
                launch_profile_session(&loaded, &tmp.join("sessions")).expect("spawn fake browser");
            assert_eq!(sess.driver, "spawn");
            assert_eq!(sess.cdp_addr.port(), mock_port);
            assert_eq!(sess.ws_path, "/devtools/browser/spawned-ok");
            assert!(sess.reap_on_idle);
            assert!(!sess.has_exited());
            let dump = fs::read_to_string(&env_dump).expect("read env dump");
            assert_eq!(dump.trim(), "Asia/Tokyo|424242");
        }

        srv.join().expect("join mock server");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn terminate_process_group_reaps_leader_and_grandchild_helpers() {
        use std::os::unix::process::CommandExt;

        let py = ["python3", "/usr/bin/python3"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .unwrap_or_else(|| Path::new("python3"));
        let tmp = std::env::temp_dir().join(format!(
            "sessfork_pgid_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&tmp).expect("mkdir tmp");
        let helper_pid_file = tmp.join("helper.pid");
        let script = format!(
            "import pathlib, subprocess, sys, time\n\
             p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n\
             pathlib.Path({:?}).write_text(str(p.pid))\n\
             time.sleep(30)\n",
            helper_pid_file.display().to_string()
        );
        let mut cmd = Command::new(py);
        cmd.arg("-c")
            .arg(&script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `setpgid(0, 0)` is async-signal-safe per POSIX.1-2008.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn parent");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut helper_pid: Option<libc::pid_t> = None;
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&helper_pid_file) {
                if let Ok(pid) = raw.trim().parse::<libc::pid_t>() {
                    helper_pid = Some(pid);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        let gpid = helper_pid.expect("helper pid recorded");
        terminate_process_group(&mut child, Duration::from_millis(200));

        // SAFETY: probing PID liveness with signal 0.
        let helper_alive = unsafe { libc::kill(gpid, 0) == 0 };
        assert!(
            !helper_alive,
            "grandchild helper PID {} survived terminate_process_group",
            gpid
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
