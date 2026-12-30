//! What is known of an address, an operator or a user agent outside the traffic itself.

use crate::App;

pub trait Known {
    /// (the bot the user agent claims, whether the address is that bot's)
    fn bot(&self, ip: &str, ua: &str) -> (Option<&'static str>, Option<bool>);
    fn name(&self, asn: &str) -> String;
    /// Cloudflare, the server itself, a private network
    fn protected(&self, ip: &str) -> bool;
    fn asn_protected(&self, asn: &str) -> bool;
}

pub fn verified<K: Known + ?Sized>(known: &K, ip: &str, ua: &str) -> bool {
    known.bot(ip, ua).1 == Some(true)
}

/// The answers of the running program.
pub struct Live<'a> {
    pub app: &'a App,
    pub networks: crate::netset::NetSet,
    /// crawlers not known yet are looked up
    ask: bool,
}

impl<'a> Live<'a> {
    pub fn new(app: &'a App, ask: bool) -> Live<'a> {
        Live { app, networks: crate::protected_set(app), ask }
    }
}

impl Known for Live<'_> {
    fn bot(&self, ip: &str, ua: &str) -> (Option<&'static str>, Option<bool>) {
        self.app.botcheck.look(ip, ua, self.ask)
    }
    fn name(&self, asn: &str) -> String {
        self.app.asn_names.name(asn)
    }
    fn protected(&self, ip: &str) -> bool {
        ip.parse::<std::net::IpAddr>().map_or(true, |a| self.networks.contains(a))
    }
    fn asn_protected(&self, asn: &str) -> bool {
        self.app.cfg.list("protected_asns").contains(&crate::netkind::norm_asn(asn))
    }
}
