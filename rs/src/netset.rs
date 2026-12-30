//! A set of networks of any prefix length; membership is a binary search over merged ranges.

use std::net::IpAddr;

#[derive(Debug, Default, Clone)]
pub struct NetSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

/// "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" → first and last address. Host bits are ignored, like `strict=False`.
pub fn parse(s: &str) -> Option<(IpAddr, IpAddr)> {
    let s = s.trim();
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l.parse::<u32>().ok()?)),
        None => (s.parse::<IpAddr>().ok()?, None),
    };
    match addr {
        IpAddr::V4(a) => {
            let len = len.unwrap_or(32);
            if len > 32 {
                return None;
            }
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            let first = u32::from(a) & mask;
            Some((IpAddr::V4(first.into()), IpAddr::V4((first | !mask).into())))
        }
        IpAddr::V6(a) => {
            let len = len.unwrap_or(128);
            if len > 128 {
                return None;
            }
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            let first = u128::from(a) & mask;
            Some((IpAddr::V6(first.into()), IpAddr::V6((first | !mask).into())))
        }
    }
}

/// One network. Equal networks compare equal whatever host bits the text had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    pub first: IpAddr,
    pub len: u8,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let (first, _) = parse(s)?;
        let len = match s.trim().split_once('/') {
            Some((_, l)) => l.parse().ok()?,
            None if first.is_ipv4() => 32,
            None => 128,
        };
        Some(Net { first, len })
    }

    pub fn is_host(&self) -> bool {
        self.len == if self.first.is_ipv4() { 32 } else { 128 }
    }

    /// The number the address is, and the bit width of its family.
    pub fn bits(&self) -> (u128, u32) {
        match self.first {
            IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
            IpAddr::V6(a) => (u128::from(a), 128),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (base, width) = self.bits();
        let x = match (ip, self.first) {
            (IpAddr::V4(a), IpAddr::V4(_)) => u128::from(u32::from(a)),
            (IpAddr::V6(a), IpAddr::V6(_)) => u128::from(a),
            _ => return false,
        };
        let shift = width - u32::from(self.len);
        shift >= 128 || (x >> shift) == (base >> shift)
    }

    /// The form the map files use: a single address without its prefix length, else `address/length`.
    pub fn key(&self) -> String {
        let addr = match self.first {
            IpAddr::V4(a) => a.to_string(),
            // an IPv4-mapped address is written in hexadecimal groups
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(_) => {
                    let s = a.segments();
                    format!("::ffff:{:x}:{:x}", s[6], s[7])
                }
                None => a.to_string(),
            },
        };
        if self.is_host() {
            addr
        } else {
            format!("{addr}/{}", self.len)
        }
    }
}

fn merge<T: Ord + Copy>(mut v: Vec<(T, T)>, next: impl Fn(T) -> Option<T>) -> Vec<(T, T)> {
    v.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if next(last.1).map_or(true, |n| a <= n) => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn has<T: Ord + Copy>(v: &[(T, T)], x: T) -> bool {
    let i = v.partition_point(|r| r.0 <= x);
    i > 0 && v[i - 1].1 >= x
}

impl NetSet {
    /// Entries that do not parse are skipped.
    pub fn new<'a>(nets: impl IntoIterator<Item = &'a str>) -> NetSet {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for n in nets {
            match parse(n) {
                Some((IpAddr::V4(a), IpAddr::V4(b))) => v4.push((u32::from(a), u32::from(b))),
                Some((IpAddr::V6(a), IpAddr::V6(b))) => v6.push((u128::from(a), u128::from(b))),
                _ => {}
            }
        }
        NetSet { v4: merge(v4, |x| x.checked_add(1)), v6: merge(v6, |x| x.checked_add(1)) }
    }

    /// Does the network share an address with any range of the set.
    pub fn overlaps(&self, net: &Net) -> bool {
        fn meets<T: Ord + Copy>(v: &[(T, T)], first: T, last: T) -> bool {
            let i = v.partition_point(|r| r.0 <= last);
            i > 0 && v[i - 1].1 >= first
        }
        let (base, width) = net.bits();
        let span = if u32::from(net.len) >= width { 0 } else { u128::MAX >> (128 - (width - u32::from(net.len))) };
        match net.first {
            IpAddr::V4(_) => meets(&self.v4, base as u32, (base | span) as u32),
            IpAddr::V6(_) => meets(&self.v6, base, base | span),
        }
    }

    /// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) also matches its IPv4 networks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => has(&self.v4, u32::from(a)),
            IpAddr::V6(a) => has(&self.v6, u128::from(a)) || a.to_ipv4_mapped().is_some_and(|m| has(&self.v4, u32::from(m))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_across_prefix_lengths() {
        let s = NetSet::new(["10.0.0.0/8", "192.0.2.7", "192.0.2.8/31", "2001:db8::/32", "bogus", "1.2.3.4/33"]);
        for ip in ["10.255.255.255", "192.0.2.7", "192.0.2.9", "2001:db8:ffff::1", "::ffff:10.1.2.3"] {
            assert!(s.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["11.0.0.0", "9.255.255.255", "192.0.2.6", "192.0.2.10", "2001:db9::", "::ffff:11.0.0.1"] {
            assert!(!s.contains(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn network_text_form() {
        for (text, key) in [
            ("203.0.113.10/32", "203.0.113.10"), ("10.1.2.3/8", "10.0.0.0/8"), ("::/128", "::"), ("fc00::/7", "fc00::/7"),
            ("2001:DB8:0:0::1", "2001:db8::1"), ("::ffff:1.2.3.4", "::ffff:102:304"), ("0.0.0.0/0", "0.0.0.0/0"),
        ] {
            assert_eq!(Net::parse(text).unwrap().key(), key, "{text}");
        }
        assert_eq!(Net::parse("10.9.9.9/8"), Net::parse("10.0.0.0/8"));
        assert!(Net::parse("1.2.3.4/33").is_none() && Net::parse("x/8").is_none());
        let n = Net::parse("192.0.2.0/24").unwrap();
        assert!(n.contains("192.0.2.255".parse().unwrap()) && !n.contains("192.0.3.0".parse().unwrap()) && !n.contains("::1".parse().unwrap()));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("255.1.2.3".parse().unwrap()) && Net::parse("::/0").unwrap().contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn overlap_of_a_network_with_the_set() {
        let s = NetSet::new(["10.0.0.0/8", "192.0.2.7", "2001:db8::/32"]);
        for (net, want) in [("10.1.0.0/16", true), ("0.0.0.0/0", true), ("192.0.2.0/24", true), ("192.0.2.8/29", false), ("11.0.0.0/8", false), ("9.0.0.0/7", false), ("8.0.0.0/6", true),
            ("2001:db8:1::/48", true), ("2001:db9::/32", false), ("::/0", true), ("192.0.2.7", true), ("192.0.2.6", false)] {
            assert_eq!(s.overlaps(&Net::parse(net).unwrap()), want, "{net}");
        }
    }

    #[test]
    fn host_bits_are_ignored_and_edges_hold() {
        let s = NetSet::new(["203.0.113.77/24", "0.0.0.0/0"]);
        assert!(s.contains("255.255.255.255".parse().unwrap()));
        let s = NetSet::new(["203.0.113.77/24"]);
        assert!(s.contains("203.0.113.0".parse().unwrap()) && s.contains("203.0.113.255".parse().unwrap()));
        assert!(!s.contains("203.0.114.0".parse().unwrap()));
        assert!(!NetSet::new(["x"]).contains("1.1.1.1".parse().unwrap()));
    }
}
