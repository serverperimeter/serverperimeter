//! The crawlers the panel knows by name: those whose requests can be verified (`botcheck::BOTS`), those that can only
//! be watched because their operators publish no way to verify them, and what is known of each. A bot is its place in
//! this order: the verifiable ones first.

use crate::botcheck::BOTS;
use crate::collector::Sym;
use crate::lock::Mutex;
use fancy_regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// A bot that is watched but cannot be verified: its claims are never "waiting for verification". Blocking it is a
/// matter of the User-Agent screen.
pub struct Tracked {
    pub name: &'static str,
    pattern: &'static str,
    pub op: &'static str,
    pub cat: &'static str,
    pub why: &'static str,
    pub doc: Option<&'static str>,
}

pub const TRACKED: [Tracked; 5] = [
    Tracked {
        name: "SemrushBot", pattern: r"SemrushBot|SiteAuditBot|SplitSignalBot", op: "Semrush", cat: "SEO aracı",
        why: "Resmî bot sayfası IP bloğu ya da rDNS doğrulaması vermiyor (\"ardışık IP bloğu kullanmıyoruz\"). rDNS'te *.bot.semrush.com görülüyor ama belgelenmemiş.",
        doc: Some("https://www.semrush.com/bot/"),
    },
    Tracked {
        name: "MJ12bot", pattern: r"MJ12bot", op: "Majestic", cat: "SEO aracı",
        why: "Gönüllülerin bilgisayarlarında çalışan dağıtık tarayıcı: IP listesi yok; yalnız istek üzerine siteye özel CRAWLER-IDENT başlığı gönderiliyor.",
        doc: Some("https://mj12bot.com/"),
    },
    Tracked {
        name: "Bytespider", pattern: r"Bytespider|TikTokSpider", op: "ByteDance", cat: "AI botu",
        why: "ByteDance resmî IP listesi ya da rDNS doğrulama yöntemi yayımlamıyor.",
        doc: None,
    },
    Tracked {
        name: "LinkedInBot", pattern: r"LinkedInBot", op: "LinkedIn", cat: "sosyal önizleme",
        why: "LinkedIn resmî IP listesi ya da rDNS doğrulama yöntemi yayımlamıyor.",
        doc: None,
    },
    Tracked {
        name: "Slackbot", pattern: r"Slackbot|Slack-ImgProxy", op: "Slack", cat: "sosyal önizleme",
        why: "Slack robot sayfasında IP/rDNS doğrulaması yok; robots.txt'e de uymuyor.",
        doc: Some("https://api.slack.com/robots"),
    },
];

/// It has no user agent of its own, so it cannot even be watched: (name, operator, category, why).
pub const UNTRACKABLE: (&str, &str, &str, &str) = ("Ecosia", "Ecosia", "arama motoru", "Kendi adıyla tarayıcı çalıştırmıyor; resmî UA belirteci ya da IP listesi yayımlanmamış (ortak Avrupa indeksi EUSP/Staan, Qwant ile birlikte işletiliyor).");

pub struct Info {
    name: &'static str,
    pub op: &'static str,
    pub cat: &'static str,
    pub doc: Option<&'static str>,
    /// what it answers to in robots.txt
    pub tokens: &'static [&'static str],
    /// heeds Crawl-delay
    pub delay: bool,
    pub ua: &'static str,
}

const INFO: [Info; 26] = [
    Info { name: "Googlebot", op: "Google", cat: "arama motoru", doc: Some("https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot"), tokens: &["Googlebot"], delay: false, ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" },
    Info { name: "Bingbot", op: "Microsoft", cat: "arama motoru", doc: Some("https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26"), tokens: &["bingbot"], delay: true, ua: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)" },
    Info { name: "YandexBot", op: "Yandex", cat: "arama motoru", doc: Some("https://yandex.com/support/webmaster/robot-workings/check-yandex-robots.html"), tokens: &["Yandex"], delay: false, ua: "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)" },
    Info { name: "Applebot", op: "Apple", cat: "arama motoru", doc: Some("https://support.apple.com/en-us/119829"), tokens: &["Applebot"], delay: false, ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)" },
    Info { name: "DuckDuckBot", op: "DuckDuckGo", cat: "arama motoru", doc: Some("https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot"), tokens: &["DuckDuckBot"], delay: false, ua: "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)" },
    Info { name: "Baiduspider", op: "Baidu", cat: "arama motoru", doc: None, tokens: &["Baiduspider"], delay: false, ua: "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)" },
    Info { name: "facebookexternalhit", op: "Meta", cat: "sosyal önizleme", doc: Some("https://developers.facebook.com/docs/sharing/webmasters/web-crawlers"), tokens: &["facebookexternalhit"], delay: false, ua: "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)" },
    Info { name: "ClaudeBot", op: "Anthropic", cat: "AI botu", doc: Some("https://claude.com/crawling/bots.json"), tokens: &["ClaudeBot", "Claude-SearchBot"], delay: false, ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" },
    Info { name: "OpenAI", op: "OpenAI", cat: "AI botu", doc: Some("https://platform.openai.com/docs/bots"), tokens: &["GPTBot", "OAI-SearchBot"], delay: false, ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot" },
    Info { name: "PerplexityBot", op: "Perplexity", cat: "AI botu", doc: Some("https://docs.perplexity.ai/guides/bots"), tokens: &["PerplexityBot"], delay: false, ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)" },
    Info { name: "Amazonbot", op: "Amazon", cat: "AI botu", doc: Some("https://developer.amazon.com/amazonbot"), tokens: &["Amazonbot"], delay: false, ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36" },
    Info { name: "CCBot", op: "Common Crawl", cat: "AI botu", doc: Some("https://commoncrawl.org/ccbot"), tokens: &["CCBot"], delay: true, ua: "CCBot/2.0 (https://commoncrawl.org/faq/)" },
    Info { name: "AhrefsBot", op: "Ahrefs", cat: "SEO aracı", doc: Some("https://ahrefs.com/robot"), tokens: &["AhrefsBot", "AhrefsSiteAudit"], delay: true, ua: "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)" },
    Info { name: "SeznamBot", op: "Seznam", cat: "arama motoru", doc: Some("https://o-seznam.cz/napoveda/vyhledavani/en/seznambot-crawler/"), tokens: &["SeznamBot"], delay: false, ua: "Mozilla/5.0 (compatible; SeznamBot/4.0; +https://o-seznam.cz/napoveda/vyhledavani/en/seznambot-crawler/)" },
    Info { name: "Naver Yeti", op: "Naver", cat: "arama motoru", doc: Some("https://searchadvisor.naver.com/guide/seo-basic-firewall"), tokens: &["Yeti"], delay: false, ua: "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)" },
    Info { name: "PetalBot", op: "Huawei", cat: "arama motoru", doc: Some("https://webmaster.petalsearch.com/site/petalbot"), tokens: &["PetalBot"], delay: false, ua: "Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)" },
    Info { name: "Qwant", op: "Qwant", cat: "arama motoru", doc: Some("https://help.qwant.com/bot/"), tokens: &["Qwantbot"], delay: true, ua: "Mozilla/5.0 (compatible; Qwantbot/1.0_12345; +https://help.qwant.com/bot/)" },
    Info { name: "MojeekBot", op: "Mojeek", cat: "arama motoru", doc: Some("https://www.mojeek.com/bot.html"), tokens: &["MojeekBot"], delay: false, ua: "Mozilla/5.0 (compatible; MojeekBot/0.11; +https://www.mojeek.com/bot.html)" },
    Info { name: "Pinterestbot", op: "Pinterest", cat: "sosyal önizleme", doc: Some("https://help.pinterest.com/en/business/article/pinterestbot"), tokens: &["Pinterestbot"], delay: false, ua: "Mozilla/5.0 (compatible; Pinterestbot/1.0; +https://www.pinterest.com/bot.html)" },
    Info { name: "TelegramBot", op: "Telegram", cat: "sosyal önizleme", doc: Some("https://core.telegram.org/resources/cidr.txt"), tokens: &["TelegramBot"], delay: false, ua: "TelegramBot (like TwitterBot)" },
    Info { name: "Twitterbot", op: "X", cat: "sosyal önizleme", doc: Some("https://developer.x.com/en/docs/x-for-websites/cards/guides/troubleshooting-cards"), tokens: &["Twitterbot"], delay: false, ua: "Twitterbot/1.0" },
    Info { name: "SemrushBot", op: "Semrush", cat: "SEO aracı", doc: Some("https://www.semrush.com/bot/"), tokens: &["SemrushBot", "SiteAuditBot"], delay: true, ua: "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)" },
    Info { name: "MJ12bot", op: "Majestic", cat: "SEO aracı", doc: Some("https://mj12bot.com/"), tokens: &["MJ12bot"], delay: true, ua: "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)" },
    Info { name: "Bytespider", op: "ByteDance", cat: "AI botu", doc: None, tokens: &["Bytespider"], delay: false, ua: "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)" },
    Info { name: "LinkedInBot", op: "LinkedIn", cat: "sosyal önizleme", doc: None, tokens: &["LinkedInBot"], delay: false, ua: "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)" },
    Info { name: "Slackbot", op: "Slack", cat: "sosyal önizleme", doc: Some("https://api.slack.com/robots"), tokens: &["Slackbot"], delay: false, ua: "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)" },
];

pub const COUNT: usize = BOTS.len() + TRACKED.len();

static WATCHED: LazyLock<Vec<Regex>> = LazyLock::new(|| TRACKED.iter().map(|t| Regex::new(&format!("(?i){}", t.pattern)).expect("pattern")).collect());

pub fn verifiable(bot: usize) -> bool {
    bot < BOTS.len()
}

pub fn name(bot: usize) -> &'static str {
    INFO[bot].name
}

pub fn info(bot: usize) -> &'static Info {
    &INFO[bot]
}

/// What the user agent of the bot holds.
pub fn pattern(bot: usize) -> &'static str {
    if verifiable(bot) { BOTS[bot].1 } else { TRACKED[bot - BOTS.len()].pattern }
}

pub fn tracked(bot: usize) -> Option<&'static Tracked> {
    bot.checked_sub(BOTS.len()).and_then(|i| TRACKED.get(i))
}

pub fn by_name(name: &str) -> Option<usize> {
    INFO.iter().position(|i| i.name == name)
}

/// By its name or by its key (`naver-yeti`).
pub fn find(s: &str) -> Option<usize> {
    by_name(s).or_else(|| INFO.iter().position(|i| crate::botcheck::key_of(i.name) == s))
}

/// The bot a user agent names, with the answers kept: the same few thousand user agents come again and again.
#[derive(Default)]
pub struct Named(Mutex<HashMap<Sym, Option<usize>>>);

impl Named {
    pub fn of(&self, ua: &Sym) -> Option<usize> {
        if ua.is_empty() || &**ua == "-" {
            return None;
        }
        if let Some(b) = self.0.lock().unwrap_or_else(|e| e.into_inner()).get(ua) {
            return *b;
        }
        let bot = crate::botcheck::claim(ua).or_else(|| WATCHED.iter().position(|rx| rx.is_match(ua).unwrap_or(false)).map(|i| BOTS.len() + i));
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() > 50_000 {
            g.clear();
        }
        g.insert(ua.clone(), bot);
        bot
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_go_together() {
        for (i, b) in BOTS.iter().enumerate() {
            assert_eq!(INFO[i].name, b.0);
        }
        for (i, t) in TRACKED.iter().enumerate() {
            assert_eq!(INFO[BOTS.len() + i].name, t.name);
        }
        assert_eq!(INFO.len(), COUNT);
        let n = Named::default();
        for (i, x) in INFO.iter().enumerate() {
            assert_eq!(n.of(&x.ua.into()), Some(i), "{}", x.name);
        }
        assert_eq!((find("naver-yeti").map(name), find("SemrushBot").map(name), find("x")), (Some("Naver Yeti"), Some("SemrushBot"), None));
    }
}
