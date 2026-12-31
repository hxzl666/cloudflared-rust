//! Tiny HTTP/1.1 client used to talk to origins (one connection per request).

use bytes::{Bytes, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;
pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

const MAX_HEAD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMode {
    None,
    Length(u64),
    Chunked,
}

/// Strict request body framing: invalid/conflicting Content-Length or
/// Transfer-Encoding is an error, never silently downgraded.
pub fn strict_body_mode(headers: &[(String, Vec<u8>)], chunked_default: bool) -> io::Result<BodyMode> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
    // Framing headers are parsed on raw bytes: non-ASCII/control bytes are
    // rejected outright, never lossy-decoded into a different value.
    let vals = |n: &str| -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        for (k, v) in headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(n)) {
            if v.iter().any(|&b| (b < b' ' && b != b'\t') || b >= 0x7f) {
                return Err(bad("invalid framing header bytes"));
            }
            out.push(String::from_utf8(v.clone()).map_err(|_| bad("invalid framing header bytes"))?.trim().to_string());
        }
        Ok(out)
    };
    let te = vals("transfer-encoding")?;
    let cls = vals("content-length")?;
    if !te.is_empty() && !cls.is_empty() {
        return Err(bad("both Transfer-Encoding and Content-Length present"));
    }
    if !te.is_empty() {
        let joined = te.join(",").to_ascii_lowercase();
        let parts: Vec<&str> = joined.split(',').map(|p| p.trim()).collect();
        if parts.iter().any(|p| p.is_empty() || !valid_token(p.as_bytes()))
            || parts.iter().filter(|p| **p == "chunked").count() != 1
        {
            return Err(bad("invalid Transfer-Encoding"));
        }
        if parts == ["chunked"] {
            return Ok(BodyMode::Chunked);
        }
        return Err(bad("unsupported Transfer-Encoding"));
    }
    if cls.is_empty() {
        return Ok(if chunked_default { BodyMode::Chunked } else { BodyMode::None });
    }
    let mut parsed: Option<u64> = None;
    for c in &cls {
        for piece in c.split(',') {
            let piece = piece.trim();
            if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("invalid Content-Length"));
            }
            let n: u64 = piece.parse().map_err(|_| bad("invalid Content-Length"))?;
            match parsed {
                None => parsed = Some(n),
                Some(m) if m != n => return Err(bad("conflicting Content-Length")),
                _ => {}
            }
        }
    }
    Ok(match parsed {
        Some(0) | None => BodyMode::None,
        Some(n) => BodyMode::Length(n),
    })
}

pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    /// Bytes already read past the head.
    pub leftover: Bytes,
}

/// Read a response head (skips 1xx interim responses except 101).
pub async fn read_response_head<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<ResponseHead> {
    let mut buf = BytesMut::with_capacity(4096);
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&buf) {
            Ok(httparse::Status::Complete(n)) => {
                let status = resp.code.unwrap_or(502);
                let hs: Vec<(String, Vec<u8>)> =
                    resp.headers.iter().map(|h| (h.name.to_string(), h.value.to_vec())).collect();
                for (k, v) in &hs {
                    if !valid_token(k.as_bytes()) || v.iter().any(|&b| (b < b' ' && b != b'\t') || b == 0x7f) {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid origin response header"));
                    }
                }
                // Response framing must be unambiguous too: unsupported or
                // conflicting Transfer-Encoding/Content-Length is rejected.
                strict_body_mode(&hs, false)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let _ = buf.split_to(n);
                if (100..200).contains(&status) && status != 101 {
                    continue;
                }
                return Ok(ResponseHead { status, headers: hs, leftover: buf.freeze() });
            }
            Ok(httparse::Status::Partial) => {}
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("bad origin response: {e}"))),
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "origin response head too large"));
        }
        if r.read_buf(&mut buf).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "origin closed connection before response"));
        }
    }
}

pub fn header_value<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
}

/// Response body reader (content-length, chunked, or until close).
pub struct RespBody {
    rd: BoxRead,
    buf: BytesMut,
    state: BodyState,
    guard: Option<Box<dyn std::any::Any + Send>>,
}

#[derive(Clone, Copy)]
enum BodyState {
    Done,
    Length(u64),
    Chunked(ChunkState),
    UntilClose,
}

#[derive(Clone, Copy)]
enum ChunkState {
    Size,
    Data(u64),
    DataEnd,
    Trailers,
}

impl RespBody {
    pub fn empty() -> RespBody {
        RespBody { rd: Box::new(tokio::io::empty()), buf: BytesMut::new(), state: BodyState::Done, guard: None }
    }

    pub fn new(rd: BoxRead, leftover: Bytes, method_head: bool, head: &ResponseHead) -> RespBody {
        let status = head.status;
        let state = if method_head || status == 204 || status == 304 || (100..200).contains(&status) {
            BodyState::Done
        } else if header_value(&head.headers, "transfer-encoding")
            .is_some_and(|v| String::from_utf8_lossy(v).to_ascii_lowercase().contains("chunked"))
        {
            BodyState::Chunked(ChunkState::Size)
        } else if let Some(n) = header_value(&head.headers, "content-length")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            if n == 0 { BodyState::Done } else { BodyState::Length(n) }
        } else {
            BodyState::UntilClose
        };
        RespBody { rd, buf: BytesMut::from(&leftover[..]), state, guard: None }
    }

    /// Attach a value kept alive for as long as the body (e.g. the upload task guard).
    pub fn set_guard(&mut self, g: Box<dyn std::any::Any + Send>) {
        self.guard = Some(g);
    }

    async fn fill(&mut self) -> io::Result<usize> {
        self.rd.read_buf(&mut self.buf).await
    }

    async fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(p) = self.buf.iter().position(|&b| b == b'\n') {
                let line = self.buf.split_to(p + 1);
                return Ok(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string());
            }
            if self.buf.len() > 8192 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk line too long"));
            }
            if self.fill().await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Next body chunk, `None` at the end of the body.
    pub async fn next(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            match self.state {
                BodyState::Done => return Ok(None),
                BodyState::Length(rem) => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    let n = rem.min(self.buf.len() as u64) as usize;
                    let out = self.buf.split_to(n).freeze();
                    let left = rem - n as u64;
                    self.state = if left == 0 { BodyState::Done } else { BodyState::Length(left) };
                    return Ok(Some(out));
                }
                BodyState::UntilClose => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        self.state = BodyState::Done;
                        return Ok(None);
                    }
                    return Ok(Some(self.buf.split().freeze()));
                }
                BodyState::Chunked(ChunkState::Size) => {
                    let line = self.read_line().await?;
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let n = u64::from_str_radix(hex, 16)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
                    self.state = BodyState::Chunked(if n == 0 { ChunkState::Trailers } else { ChunkState::Data(n) });
                }
                BodyState::Chunked(ChunkState::Data(rem)) => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    let n = rem.min(self.buf.len() as u64) as usize;
                    let out = self.buf.split_to(n).freeze();
                    let left = rem - n as u64;
                    self.state = BodyState::Chunked(if left == 0 { ChunkState::DataEnd } else { ChunkState::Data(left) });
                    return Ok(Some(out));
                }
                BodyState::Chunked(ChunkState::DataEnd) => {
                    let _ = self.read_line().await?;
                    self.state = BodyState::Chunked(ChunkState::Size);
                }
                BodyState::Chunked(ChunkState::Trailers) => {
                    loop {
                        let l = self.read_line().await?;
                        if l.is_empty() {
                            break;
                        }
                    }
                    self.state = BodyState::Done;
                }
            }
        }
    }
}

fn valid_token(s: &[u8]) -> bool {
    !s.is_empty()
        && s.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
}

/// Serialise a request head. Rejects CR/LF/control injection in any field.
pub fn write_request_head(
    method: &str,
    target: &str,
    headers: &[(String, Vec<u8>)],
) -> io::Result<Vec<u8>> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {what} in request head"));
    if !valid_token(method.as_bytes()) {
        return Err(bad("method"));
    }
    if target.is_empty() || target.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err(bad("target"));
    }
    for (k, v) in headers {
        if !valid_token(k.as_bytes()) {
            return Err(bad("header name"));
        }
        if v.iter().any(|&b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(bad("header value"));
        }
    }
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Pump the request body into the origin using the selected framing.
pub async fn send_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mode: BodyMode,
    body: &mut R,
    w: &mut W,
) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    match mode {
        BodyMode::None => {}
        BodyMode::Length(mut n) => {
            while n > 0 {
                let want = (buf.len() as u64).min(n) as usize;
                let k = body.read(&mut buf[..want]).await?;
                if k == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                w.write_all(&buf[..k]).await?;
                n -= k as u64;
            }
        }
        BodyMode::Chunked => {
            loop {
                let k = body.read(&mut buf).await?;
                if k == 0 {
                    break;
                }
                w.write_all(format!("{k:x}\r\n").as_bytes()).await?;
                w.write_all(&buf[..k]).await?;
                w.write_all(b"\r\n").await?;
            }
            w.write_all(b"0\r\n\r\n").await?;
        }
    }
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body_of(raw: &[u8], head: &ResponseHead) -> Vec<u8> {
        let rd: BoxRead = Box::new(std::io::Cursor::new(raw.to_vec()));
        let mut b = RespBody::new(rd, Bytes::new(), false, head);
        let mut out = vec![];
        while let Some(c) = b.next().await.unwrap() {
            out.extend_from_slice(&c);
        }
        out
    }

    #[tokio::test]
    async fn chunked_and_length_and_close() {
        let mut c = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec());
        let head = read_response_head(&mut c).await.unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(body_of(b"5\r\nhello\r\n6;x=1\r\n world\r\n0\r\nTrailer: x\r\n\r\n", &head).await, b"hello world");

        let mut c = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec());
        let head = read_response_head(&mut c).await.unwrap();
        assert_eq!(body_of(b"abcd", &head).await, b"abcd");

        let mut c = std::io::Cursor::new(b"HTTP/1.0 200 OK\r\n\r\n".to_vec());
        let head = read_response_head(&mut c).await.unwrap();
        assert_eq!(body_of(b"until close", &head).await, b"until close");
    }

    #[tokio::test]
    async fn skips_100_continue() {
        let mut c = std::io::Cursor::new(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n".to_vec());
        let head = read_response_head(&mut c).await.unwrap();
        assert_eq!(head.status, 204);
    }

    #[tokio::test]
    async fn response_head_rejects_bad_headers() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX: a\x7fb\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n"[..],
        ] {
            let mut c = std::io::Cursor::new(raw.to_vec());
            assert!(read_response_head(&mut c).await.is_err(), "{raw:?}");
        }
        // HTAB inside a value is legal.
        let mut c = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nX: a\tb\r\n\r\n".to_vec());
        assert_eq!(read_response_head(&mut c).await.unwrap().status, 200);
    }

    #[test]
    fn request_head_rejects_crlf_injection() {
        let h = vec![("Host".to_string(), b"example.com".to_vec())];
        assert!(write_request_head("GET", "/", &h).is_ok());
        assert!(write_request_head("GET\r\nInjected: 1", "/", &h).is_err());
        assert!(write_request_head("GET", "/ HTTP/1.1\r\nInjected: 1", &h).is_err());
        let bad_name = vec![("X\r\nInjected".to_string(), b"1".to_vec())];
        assert!(write_request_head("GET", "/", &bad_name).is_err());
        let bad_val = vec![("X".to_string(), b"1\r\nInjected: 2".to_vec())];
        assert!(write_request_head("GET", "/", &bad_val).is_err());
        let bad_ctl = vec![("X".to_string(), b"1\x00".to_vec())];
        assert!(write_request_head("GET", "/", &bad_ctl).is_err());
    }

    #[test]
    fn strict_framing_rejects_ambiguity() {
        let h = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect::<Vec<_>>();
        assert_eq!(strict_body_mode(&h(&[("Content-Length", "5")]), false).unwrap(), BodyMode::Length(5));
        assert!(strict_body_mode(&h(&[("Content-Length", "abc")]), false).is_err());
        assert!(strict_body_mode(&h(&[("Content-Length", "5"), ("Content-Length", "6")]), false).is_err());
        assert_eq!(strict_body_mode(&h(&[("Content-Length", "5"), ("Content-Length", "5")]), false).unwrap(), BodyMode::Length(5));
        assert!(strict_body_mode(&h(&[("Content-Length", "5"), ("Transfer-Encoding", "chunked")]), false).is_err());
        assert!(strict_body_mode(&h(&[("Transfer-Encoding", "gzip, chunked")]), false).is_err());
        assert_eq!(strict_body_mode(&h(&[("Transfer-Encoding", "chunked")]), false).unwrap(), BodyMode::Chunked);
        assert!(strict_body_mode(&h(&[("Transfer-Encoding", "gzip")]), false).is_err());
    }

    #[tokio::test]
    async fn request_body_framing() {
        let mut out = vec![];
        send_body(BodyMode::Chunked, &mut &b"abc"[..], &mut out).await.unwrap();
        assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
        let mut out = vec![];
        send_body(BodyMode::Length(3), &mut &b"abcdef"[..], &mut out).await.unwrap();
        assert_eq!(out, b"abc");
    }
}
