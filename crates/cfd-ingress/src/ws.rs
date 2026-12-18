//! Minimal WebSocket framing (RFC 6455) used to bridge `tcp://` ingress services.

use crate::http1::{BoxRead, BoxWrite};
use base64::Engine;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

pub const OP_CONT: u8 = 0;
pub const OP_TEXT: u8 = 1;
pub const OP_BINARY: u8 = 2;
pub const OP_CLOSE: u8 = 8;
pub const OP_PING: u8 = 9;
pub const OP_PONG: u8 = 10;

const MAX_FRAME: u64 = 16 * 1024 * 1024;

pub fn accept_key(client_key: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(client_key.trim().as_bytes());
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref())
}

pub fn encode_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    let m = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(m | n as u8),
        n if n <= 0xffff => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(m | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(k) => {
            out.extend_from_slice(&k);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

pub struct Frame {
    pub opcode: u8,
    pub fin: bool,
    pub payload: Vec<u8>,
}

pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut h = [0u8; 2];
    if r.read(&mut h[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut h[1..]).await?;
    let fin = h[0] & 0x80 != 0;
    let opcode = h[0] & 0x0f;
    let masked = h[1] & 0x80 != 0;
    let mut len = (h[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        r.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        r.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket frame too large"));
    }
    let mut key = [0u8; 4];
    if masked {
        r.read_exact(&mut key).await?;
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }
    Ok(Some(Frame { opcode, fin, payload }))
}

/// Bridge a WebSocket-framed tunnel stream to a raw TCP origin.
pub async fn bridge_ws_tcp(mut tunnel_r: BoxRead, tunnel_w: BoxWrite, tcp: TcpStream) {
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let w = Mutex::new(tunnel_w);
    let w = &w;
    let to_tcp = async {
        loop {
            match read_frame(&mut tunnel_r).await {
                Ok(Some(f)) => match f.opcode {
                    OP_BINARY | OP_TEXT | OP_CONT => {
                        if tcp_w.write_all(&f.payload).await.is_err() {
                            break;
                        }
                    }
                    OP_PING => {
                        let mut g = w.lock().await;
                        let _ = g.write_all(&encode_frame(OP_PONG, &f.payload, None)).await;
                        let _ = g.flush().await;
                    }
                    OP_CLOSE => {
                        let mut g = w.lock().await;
                        let _ = g.write_all(&encode_frame(OP_CLOSE, &f.payload, None)).await;
                        let _ = g.flush().await;
                        break;
                    }
                    _ => {}
                },
                _ => break,
            }
        }
        let _ = tcp_w.shutdown().await;
    };
    let to_ws = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut g = w.lock().await;
                    if g.write_all(&encode_frame(OP_BINARY, &buf[..n], None)).await.is_err() || g.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let mut g = w.lock().await;
        let _ = g.write_all(&encode_frame(OP_CLOSE, &[0x03, 0xe8], None)).await;
        let _ = g.flush().await;
    };
    tokio::select! { _ = to_tcp => {}, _ = to_ws => {} }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_accept_key() {
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[tokio::test]
    async fn frame_roundtrip_masked_and_long() {
        for len in [0usize, 5, 125, 126, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let f = encode_frame(OP_BINARY, &payload, Some([1, 2, 3, 4]));
            let got = read_frame(&mut &f[..]).await.unwrap().unwrap();
            assert_eq!(got.opcode, OP_BINARY);
            assert!(got.fin);
            assert_eq!(got.payload, payload);
        }
    }
}
