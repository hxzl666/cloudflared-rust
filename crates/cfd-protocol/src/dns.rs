//! Minimal DNS client: SRV/A/AAAA over UDP/TCP with a DNS-over-TLS fallback.

use rustls::pki_types::ServerName;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub const DOT_ADDR: &str = "1.1.1.1:853";
pub const DOT_SNI: &str = "cloudflare-dns.com";
pub const DOT_TIMEOUT: Duration = Duration::from_secs(15);

pub const T_A: u16 = 1;
pub const T_AAAA: u16 = 28;
pub const T_SRV: u16 = 33;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0; 6]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).ok_or("truncated name")? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let b2 = *msg.get(pos + 1).ok_or("truncated pointer")? as usize;
            if end.is_none() {
                end = Some(pos + 2);
            }
            pos = ((len & 0x3f) << 8) | b2;
            jumps += 1;
            if jumps > 32 {
                return Err("compression loop".into());
            }
            continue;
        }
        let label = msg.get(pos + 1..pos + 1 + len).ok_or("truncated label")?;
        out.push_str(&String::from_utf8_lossy(label));
        out.push('.');
        pos += 1 + len;
    }
    Ok((out, end.unwrap_or(pos)))
}

pub struct Answer {
    pub rtype: u16,
    pub rdata_pos: usize,
    pub rdlen: usize,
}

/// Returns (rcode, truncated, answers) for a response `msg`.
pub fn parse_response(msg: &[u8], id: u16) -> Result<(u8, bool, Vec<Answer>), String> {
    if msg.len() < 12 {
        return Err("short dns response".into());
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != id {
        return Err("dns id mismatch".into());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = (flags & 0xf) as u8;
    let tc = flags & 0x0200 != 0;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(msg, pos)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = read_name(msg, pos)?.1;
        let h = msg.get(pos..pos + 10).ok_or("truncated rr")?;
        let rtype = u16::from_be_bytes([h[0], h[1]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return Err("truncated rdata".into());
        }
        out.push(Answer { rtype, rdata_pos: pos, rdlen });
        pos += rdlen;
    }
    Ok((rcode, tc, out))
}

pub fn parse_srv(msg: &[u8], id: u16) -> Result<Vec<Srv>, String> {
    let (rcode, _, answers) = parse_response(msg, id)?;
    if rcode != 0 {
        return Err(format!("dns rcode {rcode}"));
    }
    let mut out = Vec::new();
    for a in answers.iter().filter(|a| a.rtype == T_SRV) {
        let d = &msg[a.rdata_pos..a.rdata_pos + a.rdlen];
        if d.len() < 7 {
            continue;
        }
        let (target, _) = read_name(msg, a.rdata_pos + 6)?;
        out.push(Srv {
            priority: u16::from_be_bytes([d[0], d[1]]),
            weight: u16::from_be_bytes([d[2], d[3]]),
            port: u16::from_be_bytes([d[4], d[5]]),
            target: target.trim_end_matches('.').to_string(),
        });
    }
    Ok(out)
}

pub fn parse_ips(msg: &[u8], id: u16) -> Result<Vec<IpAddr>, String> {
    let (rcode, _, answers) = parse_response(msg, id)?;
    if rcode != 0 {
        return Err(format!("dns rcode {rcode}"));
    }
    let mut out = Vec::new();
    for a in &answers {
        let d = &msg[a.rdata_pos..a.rdata_pos + a.rdlen];
        match (a.rtype, d.len()) {
            (T_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(d[0], d[1], d[2], d[3]))),
            (T_AAAA, 16) => out.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(d).unwrap()))),
            _ => {}
        }
    }
    Ok(out)
}

fn system_nameservers() -> Vec<SocketAddr> {
    let mut v = Vec::new();
    if let Ok(t) = std::fs::read_to_string("/etc/resolv.conf") {
        for l in t.lines() {
            let mut it = l.split_whitespace();
            if it.next() == Some("nameserver") {
                if let Some(Ok(ip)) = it.next().map(|s| s.split('%').next().unwrap_or(s).parse::<IpAddr>()) {
                    v.push(SocketAddr::new(ip, 53));
                }
            }
        }
    }
    v
}

fn rand_id() -> u16 {
    rand::random::<u16>()
}

async fn query_udp(ns: SocketAddr, query: &[u8], id: u16) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if ns.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(ns).await.map_err(|e| e.to_string())?;
    sock.send(query).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .map_err(|_| format!("dns timeout from {ns}"))?
        .map_err(|e| e.to_string())?;
    buf.truncate(n);
    let (_, tc, _) = parse_response(&buf, id)?;
    if tc {
        return query_tcp(ns, query).await;
    }
    Ok(buf)
}

async fn framed_exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: &mut S, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    s.write_all(&framed).await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())?;
    let mut lb = [0u8; 2];
    s.read_exact(&mut lb).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; u16::from_be_bytes(lb) as usize];
    s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

async fn query_tcp(ns: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let fut = async {
        let mut s = TcpStream::connect(ns).await.map_err(|e| e.to_string())?;
        framed_exchange(&mut s, query).await
    };
    tokio::time::timeout(Duration::from_secs(5), fut).await.map_err(|_| "dns tcp timeout".to_string())?
}

async fn query_dot(query: &[u8]) -> Result<Vec<u8>, String> {
    let fut = async {
        let tcp = TcpStream::connect(DOT_ADDR).await.map_err(|e| e.to_string())?;
        let cfg = Arc::new(cfd_ingress::tls::client_config(cfd_ingress::tls::system_roots()));
        let name = ServerName::try_from(DOT_SNI).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.map_err(|e| e.to_string())?;
        framed_exchange(&mut tls, query).await
    };
    tokio::time::timeout(DOT_TIMEOUT, fut).await.map_err(|_| "dot timeout".to_string())?
}

/// Resolve a query via system nameservers; fall back to DNS-over-TLS (1.1.1.1:853).
async fn resolve(name: &str, qtype: u16) -> Result<(u16, Vec<u8>), String> {
    let id = rand_id();
    let q = build_query(id, name, qtype);
    let mut last = String::from("no nameservers configured");
    for ns in system_nameservers() {
        match query_udp(ns, &q, id).await {
            Ok(m) => return Ok((id, m)),
            Err(e) => last = e,
        }
    }
    match query_dot(&q).await {
        Ok(m) => Ok((id, m)),
        Err(e) => Err(format!("{last}; dot fallback: {e}")),
    }
}

pub async fn lookup_srv(name: &str) -> Result<Vec<Srv>, String> {
    let (id, m) = resolve(name, T_SRV).await?;
    parse_srv(&m, id)
}

/// A/AAAA via the system resolver (getaddrinfo), falling back to DoT queries.
pub async fn lookup_ips(host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    if let Ok(it) = tokio::net::lookup_host((host, 0)).await {
        let v: Vec<IpAddr> = it.map(|a| a.ip()).collect();
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let mut out = Vec::new();
    let mut err = String::new();
    for t in [T_A, T_AAAA] {
        let id = rand_id();
        let q = build_query(id, host, t);
        match query_dot(&q).await.and_then(|m| parse_ips(&m, id)) {
            Ok(v) => out.extend(v),
            Err(e) => err = e,
        }
    }
    if out.is_empty() { Err(format!("could not resolve {host}: {err}")) } else { Ok(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding() {
        let q = build_query(0x1234, "_v2-origintunneld._tcp.argotunnel.com", T_SRV);
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(q[12], 17); // "_v2-origintunneld"
        assert_eq!(&q[q.len() - 4..], &[0, 33, 0, 1]);
    }

    fn name_bytes(n: &str) -> Vec<u8> {
        let mut v = vec![];
        for l in n.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    #[test]
    fn srv_response_with_compression() {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(name_bytes("_v2-origintunneld._tcp.argotunnel.com"));
        m.extend_from_slice(&[0, 33, 0, 1]);
        for (prio, target) in [(1u16, "region1.v2.argotunnel.com"), (2, "region2.v2.argotunnel.com")] {
            m.extend_from_slice(&[0xc0, 12]); // pointer to question name
            m.extend_from_slice(&[0, 33, 0, 1, 0, 0, 0, 60]);
            let mut rd = vec![];
            rd.extend_from_slice(&prio.to_be_bytes());
            rd.extend_from_slice(&[0, 5, 0x1e, 0xbc]); // weight 5, port 7868? -> 0x1ebc = 7868
            rd.extend(name_bytes(target));
            m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            m.extend(rd);
        }
        let srv = parse_srv(&m, 0x1234).unwrap();
        assert_eq!(srv.len(), 2);
        assert_eq!(srv[0].target, "region1.v2.argotunnel.com");
        assert_eq!(srv[1].priority, 2);
        assert_eq!(srv[0].port, 0x1ebc);
    }

    #[test]
    fn a_aaaa_parse() {
        let mut m = vec![0, 7, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(name_bytes("x.example.com"));
        m.extend_from_slice(&[0, 1, 0, 1]);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 198, 41, 192, 7]);
        let mut v6 = vec![0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        m.extend(v6);
        let ips = parse_ips(&m, 7).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 41, 192, 7)), IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        assert!(parse_ips(&m, 8).is_err());
    }
}
