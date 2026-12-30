//! The two questions the panel asks the name servers of the machine: the name of an address (PTR) and the addresses
//! of a name (A / AAAA). One UDP packet per question, TCP when the answer was cut short.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const A: u16 = 1;
pub const PTR: u16 = 12;
pub const AAAA: u16 = 28;

/// One server may take this long; the whole question, over all servers, `WHOLE`.
const PER_SERVER: Duration = Duration::from_millis(2000);
const WHOLE: Duration = Duration::from_millis(2500);

#[derive(Debug, PartialEq)]
pub enum Answer {
    Names(Vec<String>),
    Addresses(Vec<IpAddr>),
    /// The servers answered and there is no such record.
    Nothing,
    /// No answer in time: not known either way.
    Unknown,
}

pub struct Resolver {
    servers: Vec<SocketAddr>,
}

/// `4.3.2.1.in-addr.arpa`, or the 32 half-bytes under `ip6.arpa`.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let mut s = String::with_capacity(72);
            for b in a.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 15, b >> 4));
            }
            s + "ip6.arpa"
        }
    }
}

fn question(id: u16, name: &str, kind: u16) -> Option<Vec<u8>> {
    let mut p = Vec::with_capacity(32 + name.len());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion wanted, one question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&[0, 1]);
    (p.len() <= 12 + 255 + 4).then_some(p)
}

/// The name starting at `at`, following the pointers of the packet; with it the position after the name where it
/// was written.
fn name_at(p: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut out, mut after, mut jumps) = (String::new(), None, 0);
    loop {
        let n = *p.get(at)? as usize;
        if n & 0xC0 == 0xC0 {
            let to = ((n & 0x3F) << 8) | *p.get(at + 1)? as usize;
            after.get_or_insert(at + 2);
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            at = to;
        } else if n == 0 {
            return Some((out, after.unwrap_or(at + 1)));
        } else {
            let label = p.get(at + 1..at + 1 + n)?;
            if !out.is_empty() {
                out.push('.');
            }
            out.extend(label.iter().map(|&b| if b.is_ascii_graphic() && b != b'.' { b.to_ascii_lowercase() as char } else { '?' }));
            at += 1 + n;
            if out.len() > 255 {
                return None;
            }
        }
    }
}

enum Read {
    Done(Answer),
    /// The server refused or failed: the next one is asked.
    Refused,
    Cut,
}

/// What a reply says about `kind`. `None`: not a reply to this question.
fn read(p: &[u8], id: u16, kind: u16) -> Option<Read> {
    if p.len() < 12 || u16::from_be_bytes([p[0], p[1]]) != id || p[2] & 0x80 == 0 {
        return None;
    }
    if p[2] & 0x02 != 0 {
        return Some(Read::Cut);
    }
    match p[3] & 15 {
        0 => {}
        3 => return Some(Read::Done(Answer::Nothing)),
        _ => return Some(Read::Refused),
    }
    let (questions, answers) = (u16::from_be_bytes([p[4], p[5]]), u16::from_be_bytes([p[6], p[7]]));
    let mut at = 12;
    for _ in 0..questions {
        at = name_at(p, at)?.1 + 4;
    }
    let (mut names, mut addresses) = (Vec::new(), Vec::new());
    for _ in 0..answers {
        at = name_at(p, at)?.1;
        let head = p.get(at..at + 10)?;
        let (rtype, len) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[8], head[9]]) as usize);
        let data = p.get(at + 10..at + 10 + len)?;
        match (rtype, kind) {
            (PTR, PTR) => names.push(name_at(p, at + 10)?.0),
            (A, A) if len == 4 => addresses.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (AAAA, AAAA) if len == 16 => addresses.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
            // an alias on the way to the record, or something not asked for
            _ => {}
        }
        at += 10 + len;
    }
    Some(Read::Done(if kind == PTR {
        if names.is_empty() { Answer::Nothing } else { Answer::Names(names) }
    } else if addresses.is_empty() {
        Answer::Nothing
    } else {
        Answer::Addresses(addresses)
    }))
}

async fn over_udp(server: SocketAddr, q: &[u8], id: u16, kind: u16) -> std::io::Result<Read> {
    let local: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let s = tokio::net::UdpSocket::bind(local).await?;
    s.connect(server).await?;
    s.send(q).await?;
    let mut buf = [0u8; 4096];
    loop {
        let n = s.recv(&mut buf).await?;
        if let Some(r) = read(&buf[..n], id, kind) {
            return Ok(r);
        }
    }
}

async fn over_tcp(server: SocketAddr, q: &[u8], id: u16, kind: u16) -> std::io::Result<Read> {
    let mut s = tokio::net::TcpStream::connect(server).await?;
    s.write_all(&(q.len() as u16).to_be_bytes()).await?;
    s.write_all(q).await?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).await?;
    read(&buf, id, kind).ok_or_else(|| std::io::Error::other("not a reply"))
}

impl Resolver {
    /// The name servers of `/etc/resolv.conf`; `SP_DNS` (`address:port`, for the tests) replaces them.
    pub fn system() -> Resolver {
        if let Some(a) = std::env::var("SP_DNS").ok().and_then(|s| s.parse().ok()) {
            return Resolver { servers: vec![a] };
        }
        let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let mut servers: Vec<SocketAddr> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("nameserver"))
            .filter_map(|a| a.trim().split('%').next()?.parse::<IpAddr>().ok())
            .map(|a| SocketAddr::new(a, 53))
            .take(3)
            .collect();
        if servers.is_empty() {
            servers.push(SocketAddr::from(([127, 0, 0, 1], 53)));
        }
        Resolver { servers }
    }

    #[cfg(test)]
    pub fn at(server: SocketAddr) -> Resolver {
        Resolver { servers: vec![server] }
    }

    pub async fn ask(&self, name: &str, kind: u16) -> Answer {
        let mut id = [0u8; 2];
        let _ = getrandom::getrandom(&mut id);
        let id = u16::from_be_bytes(id);
        let Some(q) = question(id, name, kind) else { return Answer::Nothing };
        let (start, mut refused) = (Instant::now(), 0);
        for &server in &self.servers {
            let Some(left) = WHOLE.checked_sub(start.elapsed()) else { break };
            let one = async {
                match over_udp(server, &q, id, kind).await? {
                    Read::Cut => over_tcp(server, &q, id, kind).await,
                    r => Ok(r),
                }
            };
            match tokio::time::timeout(left.min(PER_SERVER), one).await {
                Ok(Ok(Read::Done(a))) => return a,
                Ok(Ok(_)) => refused += 1,
                _ => {}
            }
        }
        // every server answered and none could say: kept as "no record", as a stub resolver reports it
        if refused == self.servers.len() { Answer::Nothing } else { Answer::Unknown }
    }

    /// The name of `ip` and whether that name leads back to it. `None`: no answer in time.
    pub async fn name_of(&self, ip: IpAddr) -> Option<(String, bool)> {
        let host = match self.ask(&reverse_name(ip), PTR).await {
            Answer::Names(n) => n.into_iter().next().unwrap_or_default(),
            Answer::Unknown => return None,
            _ => return Some((String::new(), false)),
        };
        if host.is_empty() {
            return Some((host, false));
        }
        let confirmed = matches!(self.ask(&host, if ip.is_ipv6() { AAAA } else { A }).await, Answer::Addresses(a) if a.contains(&ip));
        Some((host, confirmed))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn put_name(p: &mut Vec<u8>, name: &str) {
        for l in name.split('.') {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
    }

    /// A name server for the tests: `zone` maps `(name, kind)` to the record data to answer with; names not in it
    /// do not exist, and the name `slow.example` is never answered.
    pub async fn server(zone: Vec<(&'static str, u16, Vec<&'static str>)>) -> SocketAddr {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let q = &buf[..n];
                let (name, end) = name_at(q, 12).unwrap();
                let kind = u16::from_be_bytes([q[end], q[end + 1]]);
                if name == "slow.example" {
                    continue;
                }
                let found = zone.iter().find(|(z, k, _)| *z == name && *k == kind);
                let mut r = q[..end + 4].to_vec();
                r[2] = 0x81;
                r[3] = if found.is_some() || zone.iter().any(|(z, ..)| *z == name) { 0x80 } else { 0x83 };
                let data = found.map(|f| f.2.clone()).unwrap_or_default();
                r[6..8].copy_from_slice(&(data.len() as u16).to_be_bytes());
                for d in data {
                    r.extend_from_slice(&[0xC0, 12]); // the name of the question
                    r.extend_from_slice(&kind.to_be_bytes());
                    r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                    let mut rd = Vec::new();
                    match d.parse::<IpAddr>() {
                        Ok(IpAddr::V4(a)) if kind == A => rd.extend_from_slice(&a.octets()),
                        Ok(IpAddr::V6(a)) if kind == AAAA => rd.extend_from_slice(&a.octets()),
                        _ => put_name(&mut rd, d),
                    }
                    r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                    r.extend_from_slice(&rd);
                }
                let _ = s.send_to(&r, from).await;
            }
        });
        at
    }

    #[test]
    fn names_of_addresses() {
        assert_eq!(reverse_name("66.249.66.1".parse().unwrap()), "1.66.249.66.in-addr.arpa");
        assert_eq!(reverse_name("2001:db8::567:89ab".parse().unwrap()), "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
    }

    #[test]
    fn a_reply_that_points_at_itself_is_refused() {
        let mut p = question(7, "a.example", PTR).unwrap();
        p[2] = 0x81;
        p[7] = 1;
        p.extend_from_slice(&[0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 0, 0, 2]);
        let own = p.len() as u8;
        p.extend_from_slice(&[0xC0, own]);
        assert!(read(&p, 7, PTR).is_none());
        assert!(read(&p, 8, PTR).is_none(), "another question's reply");
    }

    #[tokio::test]
    async fn asks_and_confirms() {
        let at = server(vec![
            ("1.66.249.66.in-addr.arpa", PTR, vec!["Crawl-66-249-66-1.googlebot.com"]),
            ("crawl-66-249-66-1.googlebot.com", A, vec!["66.249.66.1"]),
            ("7.113.0.203.in-addr.arpa", PTR, vec!["mail.example.org"]),
            ("mail.example.org", A, vec!["198.51.100.1"]),
            ("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", PTR, vec!["six.example.org"]),
            ("six.example.org", AAAA, vec!["2001:db8::1"]),
            ("9.113.0.203.in-addr.arpa", A, vec![]),
        ])
        .await;
        let r = Resolver::at(at);
        assert_eq!(r.name_of("66.249.66.1".parse().unwrap()).await, Some(("crawl-66-249-66-1.googlebot.com".into(), true)));
        assert_eq!(r.name_of("203.0.113.7".parse().unwrap()).await, Some(("mail.example.org".into(), false)), "the name leads elsewhere");
        assert_eq!(r.name_of("2001:db8::1".parse().unwrap()).await, Some(("six.example.org".into(), true)));
        assert_eq!(r.name_of("203.0.113.8".parse().unwrap()).await, Some((String::new(), false)), "no such name");
        assert_eq!(r.name_of("203.0.113.9".parse().unwrap()).await, Some((String::new(), false)), "a name without that record");
        assert_eq!(r.ask("slow.example", A).await, Answer::Unknown);
    }
}
