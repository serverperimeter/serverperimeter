//! Two pieces for requests this program makes itself.

use std::error::Error;
use std::net::SocketAddr;

/// What a failed request says, without the address.
pub fn why(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut last: &dyn Error = &e;
    while let Some(s) = last.source() {
        last = s;
    }
    last.to_string()
}

/// Every name leads to this address.
pub struct Always(pub SocketAddr);

impl reqwest::dns::Resolve for Always {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let a = self.0;
        Box::pin(async move { Ok(Box::new(std::iter::once(a)) as reqwest::dns::Addrs) })
    }
}
