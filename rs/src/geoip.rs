//! Country and network owner (ASN) data for the map files HAProxy and the panel read (`serverperimeter geoip`).
//! Source: DB-IP Lite (https://db-ip.com), CC BY 4.0, published monthly.
//!
//! HAProxy holds each network of a map in memory, some 300 bytes, and a second time while it checks its configuration
//! or reloads. So the maps are written with the fewest lines that give the same answer to every address: a network may
//! lie inside another one, the longest prefix counts, and addresses the data does not name get the answer HAProxy
//! gives without a line. The three files take the place of the old ones together, only after all of the data was read
//! and is of a plausible size.

use crate::config::Config;
use crate::webstack::{basename, dirname};
use flate2::read::MultiGzDecoder;
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Seek, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::Duration;

/// Both files name several hundred thousand networks; fewer than this is not the whole data.
const LEAST: usize = 100_000;

// ---------------- ranges ----------------

/// Calls `f` for every network, largest first where they fit, that together cover exactly `first`..=`last`.
pub fn networks(first: IpAddr, last: IpAddr, mut f: impl FnMut(IpAddr, u32) -> std::io::Result<()>) -> std::io::Result<()> {
    let (mut a, z, bits) = match (first, last) {
        (IpAddr::V4(a), IpAddr::V4(z)) if a <= z => (u128::from(u32::from(a)), u128::from(u32::from(z)), 32),
        (IpAddr::V6(a), IpAddr::V6(z)) if a <= z => (u128::from(a), u128::from(z), 128),
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("not a range: {first} - {last}"))),
    };
    loop {
        // the host bits: no more than the start is aligned to, and no more than what is left
        let left = (z - a).checked_add(1).map_or(128, u128::ilog2);
        let host = a.trailing_zeros().min(left).min(bits);
        let net = if bits == 32 { Ipv4Addr::from(a as u32).into() } else { Ipv6Addr::from(a).into() };
        f(net, bits - host)?;
        let end = a | 1u128.checked_shl(host).map_or(u128::MAX, |size| size - 1);
        if end >= z {
            return Ok(());
        }
        a = end + 1;
    }
}

/// What the data says, before it is written: the networks by address family, each with the number of its answer.
/// Number 0 is the answer HAProxy gives without a line.
struct Table {
    answers: Vec<String>,
    numbers: HashMap<String, u32>,
    nets: [Vec<(u128, u8, u32)>; 2],
}

/// The best answers for a part of the address space: with any of them it takes the fewest lines.
enum Best {
    One(u32),
    Many(Box<[u32]>),
}

impl Best {
    fn all(&self) -> &[u32] {
        match self {
            Best::One(x) => std::slice::from_ref(x),
            Best::Many(m) => m,
        }
    }
}

struct Node {
    best: Best,
    /// the two halves; none when the whole part has one answer
    halves: Option<(u32, u32)>,
}

/// Works out `Best` from the smallest parts up (the method of Draves, King, Venkatachary and Zill). `nets`: sorted,
/// none inside another, all of them in the part of `depth` bits. Returns the index of the node.
fn weigh(nets: &[(u128, u8, u32)], depth: u8, nodes: &mut Vec<Node>) -> u32 {
    let whole = match nets {
        [] => Some(0),
        [(_, len, answer)] if *len == depth => Some(*answer),
        _ => None,
    };
    let node = match whole {
        Some(answer) => Node { best: Best::One(answer), halves: None },
        None => {
            let bit = 1u128 << (127 - depth);
            let (low, high) = nets.split_at(nets.partition_point(|n| n.0 & bit == 0));
            let (l, r) = (weigh(low, depth + 1, nodes), weigh(high, depth + 1, nodes));
            let (a, b) = (nodes[l as usize].best.all(), nodes[r as usize].best.all());
            let mut best: Vec<u32> = a.iter().copied().filter(|x| b.contains(x)).collect();
            if best.is_empty() {
                best = a.iter().chain(b).copied().collect();
                // a long choice is never needed; any part of it is still right
                best.truncate(64);
            }
            Node { best: if let [one] = best[..] { Best::One(one) } else { Best::Many(best.into()) }, halves: Some((l, r)) }
        }
    };
    nodes.push(node);
    nodes.len() as u32 - 1
}

/// Calls `f` with the lines needed, a network before the ones inside it. `above`: the answer of the network around.
fn choose(nodes: &[Node], at: u32, (net, depth): (u128, u8), above: u32, f: &mut impl FnMut(u128, u8, u32) -> std::io::Result<()>) -> std::io::Result<()> {
    let node = &nodes[at as usize];
    let answer = if node.best.all().contains(&above) { above } else { node.best.all()[0] };
    if answer != above {
        f(net, depth, answer)?;
    }
    if let Some((l, r)) = node.halves {
        choose(nodes, l, (net, depth + 1), answer, f)?;
        choose(nodes, r, (net | 1 << (127 - depth), depth + 1), answer, f)?;
    }
    Ok(())
}

impl Table {
    fn new(without: &str) -> Table {
        Table { answers: vec![without.to_string()], numbers: HashMap::from([(without.to_string(), 0)]), nets: Default::default() }
    }

    fn add(&mut self, first: IpAddr, last: IpAddr, answer: &str) -> std::io::Result<()> {
        let id = match self.numbers.get(answer) {
            Some(id) => *id,
            None => {
                self.answers.push(answer.to_string());
                self.numbers.insert(answer.to_string(), self.answers.len() as u32 - 1);
                self.answers.len() as u32 - 1
            }
        };
        networks(first, last, |net, len| {
            match net {
                IpAddr::V4(a) => self.nets[0].push((u128::from(u32::from(a)) << 96, len as u8, id)),
                IpAddr::V6(a) => self.nets[1].push((a.into(), len as u8, id)),
            }
            Ok(())
        })
    }

    /// Writes the map; returns how many networks the data named and how many lines were written.
    fn write(mut self, map: &mut impl Write) -> std::io::Result<(usize, usize)> {
        let (named, mut lines) = (self.nets[0].len() + self.nets[1].len(), 0);
        for (v6, nets) in self.nets.iter_mut().enumerate() {
            nets.sort_unstable();
            if let Some(w) = nets.windows(2).find(|w| w[0].1 == 0 || (w[0].0 ^ w[1].0) >> (128 - w[0].1) == 0) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("two answers for one network: {:x}/{}", w[1].0, w[1].1)));
            }
            let mut nodes = Vec::new();
            let top = weigh(nets, 0, &mut nodes);
            choose(&nodes, top, (0, 0), 0, &mut |net, len, answer| {
                lines += 1;
                let ip: IpAddr = if v6 == 1 { Ipv6Addr::from(net).into() } else { Ipv4Addr::from((net >> 96) as u32).into() };
                writeln!(map, "{ip}/{len} {}", self.answers[answer as usize])
            })?;
        }
        Ok((named, lines))
    }
}

/// The networks `map` gives this answer, exactly: what lies inside one of them with another answer is taken out.
/// `map`: a file written by `Table::write`, or any with a network before the ones inside it.
pub fn networks_of(map: &str, answer: &str) -> Vec<String> {
    let mut lines = map.lines().filter_map(|l| {
        let (net, value) = l.split_once(' ')?;
        Some((crate::netset::Net::parse(net)?, value.trim()))
    }).peekable();
    // the networks with this answer the present line may be inside of: end, and up to where it is taken out
    let mut out: Vec<(IpAddr, IpAddr)> = Vec::new();
    let mut open: Vec<Open> = Vec::new();
    struct Open {
        end: u128,
        ours: bool,
        from: Option<u128>,
        v6: bool,
    }
    let ip = |x: u128, v6: bool| -> IpAddr { if v6 { Ipv6Addr::from(x).into() } else { Ipv4Addr::from(x as u32).into() } };
    let close = |o: Open, out: &mut Vec<(IpAddr, IpAddr)>| {
        if let (true, Some(from)) = (o.ours, o.from) {
            out.push((ip(from, o.v6), ip(o.end, o.v6)));
        }
    };
    while let Some((net, value)) = lines.next() {
        let ((first, width), v6) = (net.bits(), net.first.is_ipv6());
        let end = first | 1u128.checked_shl(width - u32::from(net.len)).map_or(u128::MAX, |size| size - 1);
        while open.last().is_some_and(|o| o.v6 != v6 || o.end < first) {
            close(open.pop().expect("there is one"), &mut out);
        }
        if let Some(o) = open.last_mut() {
            if let (true, Some(from)) = (o.ours, o.from) {
                if from < first {
                    out.push((ip(from, v6), ip(first - 1, v6)));
                }
            }
            o.from = end.checked_add(1).filter(|x| *x <= o.end);
        }
        open.push(Open { end, ours: value == answer, from: Some(first), v6 });
    }
    while let Some(o) = open.pop() {
        close(o, &mut out);
    }
    out.sort_unstable();
    let mut nets = Vec::new();
    let next = |a: IpAddr| match a {
        IpAddr::V4(a) => u32::from(a).checked_add(1).map(|x| IpAddr::V4(x.into())),
        IpAddr::V6(a) => u128::from(a).checked_add(1).map(|x| IpAddr::V6(x.into())),
    };
    let mut it = out.into_iter().peekable();
    while let Some((first, mut last)) = it.next() {
        while let Some((_, z)) = it.next_if(|(a, _)| next(last) == Some(*a)) {
            last = z;
        }
        let _ = networks(first, last, |net, len| {
            nets.push(format!("{net}/{len}"));
            Ok(())
        });
    }
    nets
}

/// The fields of one CSV line; a quoted field may hold commas and doubled quotes.
fn fields(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted) = (Vec::new(), String::new(), false);
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                it.next();
                cur.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Calls `f` with the range and the further fields of every line.
fn each_range(mut data: impl BufRead, mut f: impl FnMut(IpAddr, IpAddr, &[String]) -> std::io::Result<()>) -> std::io::Result<()> {
    let mut raw = Vec::new();
    while data.read_until(b'\n', &mut raw)? > 0 {
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim_end_matches(['\n', '\r']);
        if !line.is_empty() {
            let row = fields(line);
            let range = row.first().zip(row.get(1)).and_then(|(a, z)| Some((a.parse().ok()?, z.parse().ok()?)));
            match range {
                Some((a, z)) if row.len() > 2 => f(a, z, &row[2..])?,
                _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("unexpected line: {line}"))),
            }
        }
        raw.clear();
    }
    Ok(())
}

/// `start,end,country` lines → `network country` lines; returns the networks named and the lines written. ZZ: nobody
/// knows the country.
fn countries(data: impl BufRead, map: &mut impl Write) -> std::io::Result<(usize, usize)> {
    let mut all = Table::new("--");
    each_range(data, |a, z, rest| {
        let cc = rest[0].trim();
        if cc.is_empty() || cc == "ZZ" {
            return Ok(());
        }
        all.add(a, z, cc)
    })?;
    all.write(map)
}

/// `start,end,number,"name"` lines → `network ASnumber` lines, and one `ASnumber<tab>name` line for each number;
/// returns the networks named and the lines written.
fn owners(data: impl BufRead, map: &mut impl Write, names: &mut impl Write) -> std::io::Result<(usize, usize)> {
    let (mut all, mut named) = (Table::new("-"), HashSet::new());
    each_range(data, |a, z, rest| {
        let Some(asn) = rest[0].trim().parse::<u32>().ok().filter(|x| *x > 0) else { return Ok(()) };
        all.add(a, z, &format!("AS{asn}"))?;
        if named.insert(asn) {
            writeln!(names, "AS{asn}\t{}", rest.get(1).map_or(String::new(), |x| x.replace('\t', " ")).trim())?;
        }
        Ok(())
    })?;
    all.write(map)
}

// ---------------- files ----------------

/// A file written beside the one it will replace; it goes away unless it is put in place.
struct Staged {
    tmp: String,
    to: String,
    out: BufWriter<File>,
}

impl Staged {
    fn new(to: &str) -> Result<Staged, String> {
        let tmp = format!("{}/.{}.serverperimeter-{}", dirname(to), basename(to), std::process::id());
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&tmp).map_err(|e| format!("{tmp}: {e}"))?;
        Ok(Staged { tmp, to: to.to_string(), out: BufWriter::with_capacity(1 << 17, f) })
    }

    /// Everything on disk, readable by all.
    fn finish(&mut self) -> Result<(), String> {
        let done = self.out.flush().and_then(|()| self.out.get_ref().set_permissions(std::fs::Permissions::from_mode(0o644))).and_then(|()| self.out.get_ref().sync_all());
        done.map_err(|e| format!("{}: {e}", self.tmp))
    }

    fn put(&self) -> Result<(), String> {
        std::fs::rename(&self.tmp, &self.to).map_err(|e| format!("{}: {e}", self.to))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.tmp);
    }
}

/// Reads both downloads and replaces the files `to` (country map, ASN map, ASN names); `least`: the networks each
/// download must name.
fn build(to: [&str; 3], country: File, asn: File, least: usize) -> Result<[(usize, usize); 2], String> {
    let open = |f: File| BufReader::with_capacity(1 << 17, MultiGzDecoder::new(BufReader::with_capacity(1 << 17, f)));
    let (mut geo, mut nets, mut names) = (Staged::new(to[0])?, Staged::new(to[1])?, Staged::new(to[2])?);
    let n = countries(open(country), &mut geo.out).map_err(|e| format!("country data: {e}"))?;
    let k = owners(open(asn), &mut nets.out, &mut names.out).map_err(|e| format!("asn data: {e}"))?;
    if n.0.min(k.0) < least {
        return Err("the downloaded data is smaller than expected; the map files were not changed".into());
    }
    let mut all = [geo, nets, names];
    all.iter_mut().try_for_each(Staged::finish)?;
    all.iter().try_for_each(Staged::put)?;
    Ok([n, k])
}

// ---------------- download ----------------

/// A file only this process can reach: it has no name any more once it is open.
fn scratch(name: &str) -> Result<File, String> {
    let path = std::env::temp_dir().join(format!("serverperimeter-{name}-{}-{}", std::process::id(), jiff::Timestamp::now().as_nanosecond()));
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path).map_err(fail)?;
    std::fs::remove_file(&path).map_err(fail)?;
    Ok(f)
}

async fn download(http: &reqwest::Client, url: &str, to: &mut File) -> Result<(), String> {
    let r = http.get(url).send().await.and_then(reqwest::Response::error_for_status).map_err(crate::fetch::why)?;
    let mut parts = r.bytes_stream();
    while let Some(part) = parts.next().await {
        to.write_all(&part.map_err(crate::fetch::why)?).map_err(|e| e.to_string())?;
    }
    to.rewind().map_err(|e| e.to_string())
}

/// This month's file, or last month's if it is not out yet.
async fn fetch(http: &reqwest::Client, name: &str) -> Result<File, String> {
    let today = jiff::Zoned::now().date();
    let last_month = today.first_of_month().yesterday().map_err(|e| e.to_string())?;
    let mut why = String::new();
    for day in [today, last_month] {
        let mut f = scratch(name)?;
        let url = format!("https://download.db-ip.com/free/dbip-{name}-lite-{}.csv.gz", day.strftime("%Y-%m"));
        match download(http, &url, &mut f).await {
            Ok(()) => return Ok(f),
            Err(e) => why.push_str(&format!("\n{url}: {e}")),
        }
    }
    Err(format!("could not download the {name} data from db-ip.com{why}"))
}

async fn fetch_both() -> Result<(File, File), String> {
    let http = reqwest::Client::builder().user_agent("serverperimeter").timeout(Duration::from_secs(180)).build().map_err(|e| e.to_string())?;
    Ok((fetch(&http, "country").await?, fetch(&http, "asn").await?))
}

/// HAProxy reads the files when it starts.
fn reload(cfg: &Config) -> Result<(), String> {
    crate::snippet::check(cfg, "/", cfg.get("haproxy_cfg")).map_err(|e| format!("the new files are in place, but HAProxy was not reloaded; its configuration is not valid:\n{e}"))?;
    match std::process::Command::new("systemctl").args(["reload", "haproxy"]).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("systemctl reload haproxy: {s}")),
        Err(e) => Err(format!("systemctl: {e}")),
    }
}

fn update(cfg: &Config, and_reload: bool) -> Result<(), String> {
    let (country, asn) = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fetch_both()))?;
    let [(n, in_geo), (k, in_asn)] = build(["geoip_map", "asn_map", "asn_names"].map(|k| cfg.get(k)), country, asn, LEAST)?;
    println!("{n} country and {k} ASN networks ({in_geo} and {in_asn} lines)");
    if and_reload { reload(cfg) } else { Ok(()) }
}

/// `serverperimeter geoip [--no-reload]`; `args`: what follows the first word. Called on the program's runtime. Returns the
/// exit status.
pub fn command(cfg: &Config, args: &[String]) -> i32 {
    let and_reload = match args {
        [] => true,
        [a] if a == "--no-reload" => false,
        _ => {
            eprintln!("usage: serverperimeter geoip [--no-reload]");
            return 2;
        }
    };
    match update(cfg, and_reload) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("serverperimeter geoip: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidrs(a: &str, z: &str) -> Vec<String> {
        let mut out = Vec::new();
        networks(a.parse().unwrap(), z.parse().unwrap(), |net, len| {
            out.push(format!("{net}/{len}"));
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn ranges_to_networks() {
        assert_eq!(cidrs("1.0.0.0", "1.0.0.255"), ["1.0.0.0/24"]);
        assert_eq!(cidrs("192.0.2.5", "192.0.2.5"), ["192.0.2.5/32"]);
        assert_eq!(cidrs("192.0.2.1", "192.0.2.10"), ["192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/30", "192.0.2.8/31", "192.0.2.10/32"]);
        assert_eq!(cidrs("0.0.0.0", "255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(cidrs("255.255.255.254", "255.255.255.255"), ["255.255.255.254/31"]);
        assert_eq!(cidrs("2001:db8::", "2001:db8:2:ffff:ffff:ffff:ffff:ffff"), ["2001:db8::/47", "2001:db8:2::/48"]);
        assert_eq!(cidrs("2001:db8::1", "2001:db8::4"), ["2001:db8::1/128", "2001:db8::2/127", "2001:db8::4/128"]);
        assert_eq!(cidrs("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ["::/0"]);
        assert_eq!(cidrs("8000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ["8000::/1"]);
        let refused = |a: &str, z: &str| networks(a.parse().unwrap(), z.parse().unwrap(), |_, _| Ok(())).is_err();
        assert!(refused("192.0.2.2", "192.0.2.1") && refused("192.0.2.1", "::1"));
    }

    #[test]
    fn lines_to_maps() {
        let mut map = Vec::new();
        assert_eq!(countries("0.0.0.0,0.255.255.255,ZZ\n1.0.0.0,1.0.2.255,AU\r\n2001:db8::,2001:db8::ffff,TR\n".as_bytes(), &mut map).unwrap(), (3, 3));
        assert_eq!(String::from_utf8(map).unwrap(), "1.0.0.0/22 AU\n1.0.3.0/24 --\n2001:db8::/112 TR\n");
        let (mut map, mut names) = (Vec::new(), Vec::new());
        let data = "1.0.0.0,1.0.0.255,13335,\"Cloud \"\"X\"\", Inc.\"\n1.0.1.0,1.0.1.255,0,\n1.0.4.0,1.0.4.255,13335,Other\n1.0.5.0,1.0.5.255,64500\n";
        assert_eq!(owners(data.as_bytes(), &mut map, &mut names).unwrap(), (3, 3));
        assert_eq!(String::from_utf8(map).unwrap(), "1.0.0.0/24 AS13335\n1.0.4.0/23 AS13335\n1.0.5.0/24 AS64500\n");
        assert_eq!(String::from_utf8(names).unwrap(), "AS13335\tCloud \"X\", Inc.\nAS64500\t\n");
        assert!(countries("<html>\n".as_bytes(), &mut Vec::new()).is_err());
    }

    #[test]
    fn fewer_lines_same_answers() {
        let answer = |map: &str, ip: &str| {
            let a: IpAddr = ip.parse().unwrap();
            let fits = map.lines().filter_map(|l| l.split_once(' ')).filter(|(n, _)| crate::netset::NetSet::new([*n]).contains(a));
            fits.max_by_key(|(n, _)| n.split_once('/').unwrap().1.parse::<u8>().unwrap()).map_or("--".to_string(), |(_, v)| v.to_string())
        };
        // a /16 of one country with two holes, one of them named by nobody
        let data = "10.1.0.0,10.1.3.255,TR\n10.1.4.0,10.1.4.255,DE\n10.1.5.0,10.1.99.255,TR\n10.1.101.0,10.1.255.255,TR\n2001:db8::,2001:db8::ffff,FR\n";
        let mut map = Vec::new();
        let (named, lines) = countries(data.as_bytes(), &mut map).unwrap();
        let map = String::from_utf8(map).unwrap();
        assert!(lines < 8 && named > 10, "{named} {lines}\n{map}");
        for (ip, cc) in [("10.1.0.0", "TR"), ("10.1.3.255", "TR"), ("10.1.4.0", "DE"), ("10.1.4.255", "DE"), ("10.1.5.0", "TR"), ("10.1.100.7", "--"), ("10.1.101.0", "TR"), ("10.1.255.255", "TR"), ("10.0.255.255", "--"), ("10.2.0.0", "--"), ("2001:db8::9", "FR"), ("2001:db8::1:0", "--")] {
            assert_eq!(answer(&map, ip), cc, "{ip}\n{map}");
        }
        assert_eq!(networks_of(&map, "DE"), ["10.1.4.0/24"]);
        let mut tr = cidrs("10.1.0.0", "10.1.3.255");
        tr.extend(cidrs("10.1.5.0", "10.1.99.255"));
        tr.extend(cidrs("10.1.101.0", "10.1.255.255"));
        assert_eq!(networks_of(&map, "TR"), tr);
        assert_eq!(networks_of("10.0.0.0/25 A\n10.0.0.128/25 A\n", "A"), ["10.0.0.0/24"]);
        assert!(countries("10.0.0.0,10.0.0.255,TR\n10.0.0.0,10.0.0.127,DE\n".as_bytes(), &mut Vec::new()).is_err());
    }

    #[test]
    fn the_old_files_stay_until_all_is_read() {
        let dir = std::env::temp_dir().join(format!("gw-geoip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = ["geoip.map", "asn.map", "names.tsv"].map(|n| dir.join(n).to_string_lossy().into_owned());
        let to = [paths[0].as_str(), &paths[1], &paths[2]];
        std::fs::write(to[0], "old").unwrap();
        let packed = |text: &str, cut: usize| {
            let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            z.write_all(text.as_bytes()).unwrap();
            let bytes = z.finish().unwrap();
            let mut f = scratch("test").unwrap();
            f.write_all(&bytes[..bytes.len() - cut]).unwrap();
            f.rewind().unwrap();
            f
        };
        let (country, asn) = ("1.0.0.0,1.0.0.255,AU\n", "1.0.0.0,1.0.0.255,13335,\"Cloud, Inc.\"\n");
        let untouched = || std::fs::read_to_string(to[0]).unwrap() == "old" && std::fs::read_dir(&dir).unwrap().count() == 1;
        assert!(build(to, packed(country, 0), packed(asn, 0), 2).unwrap_err().contains("smaller than expected") && untouched());
        assert!(build(to, packed(country, 0), packed(asn, 9), 1).unwrap_err().starts_with("asn data: ") && untouched(), "a download that was cut off");
        assert_eq!(build(to, packed(country, 0), packed(asn, 0), 1), Ok([(1, 1); 2]));
        let now = to.map(|p| std::fs::read_to_string(p).unwrap());
        assert_eq!(now, ["1.0.0.0/24 AU\n", "1.0.0.0/24 AS13335\n", "AS13335\tCloud, Inc.\n"]);
        assert_eq!(std::fs::metadata(to[0]).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
