// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal, hardened HTTP/1.1 parser and response writer over byte streams (and Unix domain
//! sockets on Unix platforms).

use std::collections::HashMap;
use std::io::BufRead;
use std::io::BufReader;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;

use serde::Serialize;

/// Maximum bytes accepted for the HTTP request line and headers combined.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum bytes accepted for an HTTP request body.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of headers accepted in a single request.
pub const MAX_HEADERS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Put,
    Post,
    Delete,
    Head,
    Options,
    Patch,
}

impl HttpMethod {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "GET" => Some(Self::Get),
            "PUT" => Some(Self::Put),
            "POST" => Some(Self::Post),
            "DELETE" => Some(Self::Delete),
            "HEAD" => Some(Self::Head),
            "OPTIONS" => Some(Self::Options),
            "PATCH" => Some(Self::Patch),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStatus {
    Ok = 200,
    NoContent = 204,
    BadRequest = 400,
    NotFound = 404,
    MethodNotAllowed = 405,
    Conflict = 409,
    LengthRequired = 411,
    PayloadTooLarge = 413,
    RequestHeaderFieldsTooLarge = 431,
    InternalServerError = 500,
    NotImplemented = 501,
    HttpVersionNotSupported = 505,
}

impl HttpStatus {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::NoContent => "No Content",
            Self::BadRequest => "Bad Request",
            Self::NotFound => "Not Found",
            Self::MethodNotAllowed => "Method Not Allowed",
            Self::Conflict => "Conflict",
            Self::LengthRequired => "Length Required",
            Self::PayloadTooLarge => "Payload Too Large",
            Self::RequestHeaderFieldsTooLarge => "Request Header Fields Too Large",
            Self::InternalServerError => "Internal Server Error",
            Self::NotImplemented => "Not Implemented",
            Self::HttpVersionNotSupported => "HTTP Version Not Supported",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub path: String,
    #[allow(dead_code)]
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: HttpStatus,
    pub content_type: Option<&'static str>,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(&'static str, String)>,
}

impl HttpResponse {
    pub fn no_content() -> Self {
        Self {
            status: HttpStatus::NoContent,
            content_type: None,
            body: Vec::new(),
            extra_headers: Vec::new(),
        }
    }

    pub fn ok_json<T: Serialize>(value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status: HttpStatus::Ok,
                content_type: Some("application/json"),
                body,
                extra_headers: Vec::new(),
            },
            Err(e) => Self::error(
                HttpStatus::InternalServerError,
                format!("failed to serialize response: {e}"),
            ),
        }
    }

    pub fn error(status: HttpStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            content_type: Some("text/plain; charset=utf-8"),
            body: message.into().into_bytes(),
            extra_headers: Vec::new(),
        }
    }

    pub fn method_not_allowed(allowed: &str) -> Self {
        let mut resp = Self::error(
            HttpStatus::MethodNotAllowed,
            format!("method not allowed; allowed: {allowed}"),
        );
        resp.extra_headers.push(("Allow", allowed.to_string()));
        resp
    }
}

#[derive(Debug)]
pub enum ParseError {
    /// Client closed the connection cleanly before sending a request.
    Eof,
    /// Protocol or validation error that should produce an HTTP error response.
    Http(HttpStatus, String),
    /// Underlying I/O failure.
    Io(std::io::Error),
}

impl From<std::io::Error> for ParseError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    remaining_budget: &mut usize,
) -> Result<Option<String>, ParseError> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(ParseError::Http(
                HttpStatus::BadRequest,
                "unexpected EOF while reading HTTP headers".to_string(),
            ));
        }

        let (take, found_lf) = match buf.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (buf.len(), false),
        };

        if take > *remaining_budget {
            return Err(ParseError::Http(
                HttpStatus::RequestHeaderFieldsTooLarge,
                "HTTP headers exceed maximum allowed size".to_string(),
            ));
        }

        line.extend_from_slice(&buf[..take]);
        reader.consume(take);
        *remaining_budget -= take;

        if found_lf {
            break;
        }
    }

    if line.ends_with(b"\n") {
        line.pop();
    }
    if line.ends_with(b"\r") {
        line.pop();
    }

    String::from_utf8(line)
        .map(Some)
        .map_err(|_| ParseError::Http(HttpStatus::BadRequest, "non-UTF-8 HTTP header".to_string()))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, ParseError> {
    let mut body = Vec::new();
    let mut header_budget = MAX_HEADER_BYTES;
    loop {
        let size_line = read_line_bounded(reader, &mut header_budget)?.ok_or_else(|| {
            ParseError::Http(
                HttpStatus::BadRequest,
                "unexpected EOF in chunked body".to_string(),
            )
        })?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            ParseError::Http(
                HttpStatus::BadRequest,
                format!("invalid chunk size: {size_hex}"),
            )
        })?;

        if chunk_size == 0 {
            // Drain trailing headers until the blank line.
            while let Some(line) = read_line_bounded(reader, &mut header_budget)? {
                if line.is_empty() {
                    break;
                }
            }
            break;
        }

        if body.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(ParseError::Http(
                HttpStatus::PayloadTooLarge,
                format!("request body exceeds {MAX_BODY_BYTES} bytes"),
            ));
        }

        let start = body.len();
        body.resize(start + chunk_size, 0);
        reader.read_exact(&mut body[start..]).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                ParseError::Http(
                    HttpStatus::BadRequest,
                    "truncated chunked request body".to_string(),
                )
            } else {
                ParseError::Io(e)
            }
        })?;

        // Expect CRLF after chunk payload.
        let crlf = read_line_bounded(reader, &mut header_budget)?.ok_or_else(|| {
            ParseError::Http(
                HttpStatus::BadRequest,
                "missing CRLF after chunk payload".to_string(),
            )
        })?;
        if !crlf.is_empty() {
            return Err(ParseError::Http(
                HttpStatus::BadRequest,
                "malformed chunk delimiter".to_string(),
            ));
        }
    }
    Ok(body)
}

/// Read and parse a single HTTP/1.x request from `reader`.
///
/// If the client sent `Expect: 100-continue`, `write_continue` is invoked so the server can send
/// `HTTP/1.1 100 Continue\r\n\r\n` before reading the request body.
pub fn read_request<R: BufRead>(
    reader: &mut R,
    mut write_continue: impl FnMut() -> std::io::Result<()>,
) -> Result<HttpRequest, ParseError> {
    let mut header_budget = MAX_HEADER_BYTES;
    let request_line = match read_line_bounded(reader, &mut header_budget)? {
        Some(line) => line,
        None => return Err(ParseError::Eof),
    };

    let mut parts = request_line.split_whitespace();
    let method_str = parts.next().ok_or_else(|| {
        ParseError::Http(
            HttpStatus::BadRequest,
            "empty HTTP request line".to_string(),
        )
    })?;
    let target = parts.next().ok_or_else(|| {
        ParseError::Http(
            HttpStatus::BadRequest,
            "missing target in HTTP request line".to_string(),
        )
    })?;
    let version = parts.next().ok_or_else(|| {
        ParseError::Http(
            HttpStatus::BadRequest,
            "missing HTTP version in request line".to_string(),
        )
    })?;
    if parts.next().is_some() {
        return Err(ParseError::Http(
            HttpStatus::BadRequest,
            "unexpected tokens in HTTP request line".to_string(),
        ));
    }

    let is_http_11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err(ParseError::Http(
                HttpStatus::HttpVersionNotSupported,
                format!("unsupported HTTP version: {version}"),
            ));
        }
    };

    let method = HttpMethod::parse(method_str).ok_or_else(|| {
        ParseError::Http(
            HttpStatus::NotImplemented,
            format!("unsupported HTTP method: {method_str}"),
        )
    })?;

    // Extract path and optional query string. Handle origin-form (`/api/v1/...`) and
    // absolute-form (`http://localhost/api/v1/...`).
    let normalized_target = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        target
    };
    let (path, query) = match normalized_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (normalized_target.to_string(), None),
    };

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    let mut content_length: Option<usize> = None;

    loop {
        let line = read_line_bounded(reader, &mut header_budget)?.ok_or_else(|| {
            ParseError::Http(
                HttpStatus::BadRequest,
                "unexpected EOF while reading headers".to_string(),
            )
        })?;
        if line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(ParseError::Http(
                HttpStatus::RequestHeaderFieldsTooLarge,
                "too many HTTP headers".to_string(),
            ));
        }

        let (name, value) = line.split_once(':').ok_or_else(|| {
            ParseError::Http(HttpStatus::BadRequest, "malformed HTTP header".to_string())
        })?;
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim().to_string();

        if key == "content-length" {
            let parsed = val.parse::<usize>().map_err(|_| {
                ParseError::Http(
                    HttpStatus::BadRequest,
                    format!("invalid Content-Length: {val}"),
                )
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(ParseError::Http(
                        HttpStatus::BadRequest,
                        "conflicting Content-Length headers".to_string(),
                    ));
                }
            }
            content_length = Some(parsed);
        }

        headers.insert(key, val);
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    if is_chunked && content_length.is_some() {
        return Err(ParseError::Http(
            HttpStatus::BadRequest,
            "cannot specify both Transfer-Encoding and Content-Length".to_string(),
        ));
    }

    let expects_continue = headers
        .get("expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false);

    let body = if is_chunked {
        if expects_continue {
            write_continue()?;
        }
        read_chunked_body(reader)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(ParseError::Http(
                HttpStatus::PayloadTooLarge,
                format!("request body exceeds {MAX_BODY_BYTES} bytes"),
            ));
        }
        if expects_continue && len > 0 {
            write_continue()?;
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut buf).map_err(|e| {
                if e.kind() == ErrorKind::UnexpectedEof {
                    ParseError::Http(
                        HttpStatus::BadRequest,
                        "truncated HTTP request body".to_string(),
                    )
                } else {
                    ParseError::Io(e)
                }
            })?;
        }
        buf
    } else {
        Vec::new()
    };

    let connection = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if is_http_11 {
        !connection.split(',').any(|t| t.trim() == "close")
    } else {
        connection.split(',').any(|t| t.trim() == "keep-alive")
    };

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        keep_alive,
    })
}

/// Write an HTTP/1.1 response to `writer`.
pub fn write_response<W: Write>(
    writer: &mut W,
    response: &HttpResponse,
    keep_alive: bool,
) -> std::io::Result<()> {
    write!(
        writer,
        "HTTP/1.1 {} {}\r\nServer: crosvm-http-api\r\n",
        response.status.code(),
        response.status.reason()
    )?;
    if let Some(content_type) = response.content_type {
        write!(writer, "Content-Type: {content_type}\r\n")?;
    }
    if response.status != HttpStatus::NoContent {
        write!(writer, "Content-Length: {}\r\n", response.body.len())?;
    }
    for (k, v) in &response.extra_headers {
        write!(writer, "{k}: {v}\r\n")?;
    }
    if keep_alive {
        write!(writer, "Connection: keep-alive\r\n\r\n")?;
    } else {
        write!(writer, "Connection: close\r\n\r\n")?;
    }
    if !response.body.is_empty() && response.status != HttpStatus::NoContent {
        writer.write_all(&response.body)?;
    }
    writer.flush()
}

/// Process requests on a single bidirectional stream until EOF, `Connection: close`, or error.
pub fn handle_connection<R: Read, W: Write, F>(mut reader: BufReader<R>, mut writer: W, handler: F)
where
    F: Fn(&HttpRequest) -> HttpResponse,
{
    loop {
        let req = match read_request(&mut reader, || {
            writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            writer.flush()
        }) {
            Ok(req) => req,
            Err(ParseError::Eof) => break,
            Err(ParseError::Http(status, msg)) => {
                let resp = HttpResponse::error(status, msg);
                let _ = write_response(&mut writer, &resp, false);
                break;
            }
            Err(ParseError::Io(e)) => {
                if !matches!(
                    e.kind(),
                    ErrorKind::WouldBlock
                        | ErrorKind::TimedOut
                        | ErrorKind::ConnectionReset
                        | ErrorKind::BrokenPipe
                ) {
                    log::debug!("HTTP connection read error: {e}");
                }
                break;
            }
        };

        let resp = handler(&req);
        if let Err(e) = write_response(&mut writer, &resp, req.keep_alive) {
            log::debug!("HTTP connection write error: {e}");
            break;
        }
        if !req.keep_alive {
            break;
        }
    }
}

#[cfg(unix)]
pub mod unix_server {
    use std::fs;
    use std::io::BufReader;
    use std::io::ErrorKind;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use anyhow::Context;
    use anyhow::Result;

    use super::handle_connection;
    use super::HttpRequest;
    use super::HttpResponse;

    const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(50);
    const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);

    pub struct UnixHttpServer {
        listener: UnixListener,
        socket_path: PathBuf,
    }

    impl UnixHttpServer {
        pub fn bind(socket_path: &Path) -> Result<Self> {
            if socket_path.exists() {
                fs::remove_file(socket_path).with_context(|| {
                    format!(
                        "failed to remove stale API socket {}",
                        socket_path.display()
                    )
                })?;
            }
            let listener = UnixListener::bind(socket_path)
                .with_context(|| format!("failed to bind API socket {}", socket_path.display()))?;
            listener
                .set_nonblocking(true)
                .context("failed to set API socket nonblocking")?;
            Ok(Self {
                listener,
                socket_path: socket_path.to_path_buf(),
            })
        }

        pub fn serve<F>(self, shutdown: Arc<AtomicBool>, handler: Arc<F>)
        where
            F: Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static,
        {
            while !shutdown.load(Ordering::Acquire) {
                match self.listener.accept() {
                    Ok((stream, _addr)) => {
                        let handler = Arc::clone(&handler);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                            match stream.try_clone() {
                                Ok(writer) => {
                                    handle_connection(BufReader::new(stream), writer, |req| {
                                        handler(req)
                                    });
                                }
                                Err(e) => {
                                    log::error!("failed to clone UnixStream: {e}");
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                    Err(e) => {
                        log::error!("API socket accept error: {e}");
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                }
            }
        }
    }

    impl Drop for UnixHttpServer {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parse_simple_get() {
        let raw = b"GET /api/v1/vmm.ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw.as_slice()));
        let req = read_request(&mut reader, || Ok(())).unwrap();
        assert_eq!(req.method, HttpMethod::Get);
        assert_eq!(req.path, "/api/v1/vmm.ping");
        assert!(req.body.is_empty());
        assert!(req.keep_alive);
    }

    #[test]
    fn parse_put_with_json_body_and_100_continue() {
        let body = r#"{"desired_balloon":1048576}"#;
        let raw = format!(
            "PUT /api/v1/vm.resize HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes()));
        let mut sent_continue = false;
        let req = read_request(&mut reader, || {
            sent_continue = true;
            Ok(())
        })
        .unwrap();
        assert!(sent_continue);
        assert_eq!(req.method, HttpMethod::Put);
        assert_eq!(req.path, "/api/v1/vm.resize");
        assert_eq!(req.body, body.as_bytes());
        assert!(!req.keep_alive);
    }

    #[test]
    fn parse_chunked_body() {
        let raw = b"PUT /api/v1/vm.create HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut reader = BufReader::new(Cursor::new(raw.as_slice()));
        let req = read_request(&mut reader, || Ok(())).unwrap();
        assert_eq!(req.body, b"hello world");
    }

    #[test]
    fn reject_oversized_body() {
        let raw = format!(
            "PUT /api/v1/vm.create HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes()));
        match read_request(&mut reader, || Ok(())) {
            Err(ParseError::Http(HttpStatus::PayloadTooLarge, _)) => {}
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn handle_connection_writes_response() {
        let raw = b"GET /api/v1/vmm.ping HTTP/1.1\r\nConnection: close\r\n\r\n";
        let mut out = Vec::new();
        handle_connection(
            BufReader::new(Cursor::new(raw.as_slice())),
            &mut out,
            |_| HttpResponse::ok_json(&serde_json::json!({"ok": true})),
        );
        let resp_str = String::from_utf8(out).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_str.contains("Content-Type: application/json\r\n"));
        assert!(resp_str.ends_with(r#"{"ok":true}"#));
    }
}
