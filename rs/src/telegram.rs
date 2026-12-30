//! Telegram: sending to the chat of the alerts, and the commands people write to the bot there.
//!
//! A command counts only from the configured chat, from a user on the list, and while it is fresh: one that waited
//! for hours while the panel was down is not carried out late.

use crate::db::Db;
use crate::message::{format as fill, Arg};
use crate::enforce::Wanted;
use crate::netset::Net;
use crate::App;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Seconds the bot's question for new messages stays open.
const POLL: u64 = 25;
/// A command older than this (seconds) is left alone.
const MAX_AGE: f64 = 300.0;
const DURATIONS: [&str; 9] = ["10m", "15m", "1h", "24h", "7d", "perm", "idle1d", "idle7d", "idle30d"];
/// The thresholds of the alerts and what they are unless set otherwise.
pub const THRESHOLDS: [(&str, f64); 4] = [("rps", 150.0), ("err5_pct", 5.0), ("single_ip_rpm", 300.0), ("anomaly_factor", 3.0)];
const HELP: &str = "Komutlar:\n/stats [dk] — özet (5|15|30|60)\n/top [dk] — en çok istek yapan 10 IP\n/health — site ve sunucu sağlığı\n/ban <ip|cidr> [1h|24h|7d|perm|idle1d|idle7d|idle30d] — ban (varsayılan idle7d: 7 gün istek gelmezse düşer)\n/unban <id> — banı kaldır\n/anomalies — trafik anomalileri";

// ---------- settings ----------

#[derive(Clone, PartialEq)]
pub struct Settings {
    pub chat_id: String,
    pub allowed: Vec<i64>,
    /// in the order of `THRESHOLDS`
    pub thresholds: [f64; 4],
    pub enabled: bool,
}

pub fn settings(db: &Db) -> Settings {
    let s = db.setting("alerts").unwrap_or(Value::Null);
    Settings {
        chat_id: match &s["chat_id"] {
            Value::String(c) => c.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        },
        allowed: s["allowed_user_ids"].as_array().into_iter().flatten().filter_map(crate::enforce::whole).collect(),
        thresholds: THRESHOLDS.map(|(k, default)| s["thresholds"][k].as_f64().unwrap_or(default)),
        enabled: crate::setup::truthy(&s["enabled"]),
    }
}

impl Settings {
    pub fn json(&self) -> Value {
        let th: serde_json::Map<String, Value> = THRESHOLDS.iter().zip(self.thresholds).map(|((k, _), v)| (k.to_string(), json!(v))).collect();
        json!({"chat_id": self.chat_id, "allowed_user_ids": self.allowed, "thresholds": th, "enabled": self.enabled})
    }
}

pub fn token(db: &Db) -> Option<String> {
    db.setting("telegram_token").and_then(|t| t.as_str().map(str::to_string)).filter(|t| !t.is_empty())
}

// ---------- the client ----------

/// One call of the bot interface. The token is part of the address, so no error text holds the address.
async fn call(http: &reqwest::Client, token: &str, method: &str, params: &Value, patience: u64) -> Result<Value, String> {
    let api = std::env::var("SP_TELEGRAM_API").unwrap_or_else(|_| "https://api.telegram.org".into());
    let req = http.post(format!("{}/bot{token}/{method}", api.trim_end_matches('/'))).timeout(Duration::from_secs(patience));
    let resp = req.header("Content-Type", "application/json").body(params.to_string()).send().await.map_err(|e| format!("Telegram'a bağlanılamadı: {}", e.without_url()))?;
    let status = resp.status();
    let mut answer: Value = resp.bytes().await.ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or_else(|| format!("Telegram HTTP {}", status.as_u16()))?;
    if answer["ok"] != true {
        return Err(format!("Telegram: {}", answer["description"].as_str().unwrap_or("bilinmeyen hata")));
    }
    Ok(answer["result"].take())
}

/// Sends a text, in pieces when it is long, to the chat of the alerts, or as the answer to a message there.
pub async fn post(db: &Db, http: &reqwest::Client, text: &str, answer_to: Option<i64>) -> Result<(), String> {
    let chat = Some(settings(db).chat_id).filter(|c| !c.is_empty()).ok_or("chat_id tanımlı değil")?;
    let token = token(db).ok_or("Telegram token tanımlı değil")?;
    let chars: Vec<char> = text.chars().collect();
    for (i, chunk) in chars.chunks(4000).enumerate() {
        let mut p = json!({"chat_id": chat, "text": chunk.iter().collect::<String>(), "disable_web_page_preview": true});
        if let Some(id) = answer_to.filter(|_| i == 0) {
            p["reply_to_message_id"] = id.into();
            p["allow_sending_without_reply"] = true.into();
        }
        call(http, &token, "sendMessage", &p, 10).await?;
    }
    Ok(())
}

/// Sends a text to the chat of the alerts.
pub async fn send(app: &Arc<App>, text: &str) -> Result<(), String> {
    post(&app.db, &app.extra.http, text, None).await
}

// ---------- texts ----------

/// A message in the language of the notifications.
pub fn say(app: &App, template: &str, args: &[Arg]) -> String {
    let lang = crate::message::language(&app.db);
    fill(app.i18n.template(template, &lang), args)
}

/// A finished text (a reason, an error) in the language of the notifications.
pub fn told(app: &App, text: &str) -> String {
    app.i18n.prose(text, &crate::message::language(&app.db))
}

pub fn s(v: impl ToString) -> Arg {
    Arg::S(v.to_string())
}

// ---------- commands ----------

fn ban(app: &App, args: &[String], who: &str) -> String {
    let Some(target) = args.first() else { return say(app, "Kullanım: /ban <ip|cidr> [%s]", &[s(DURATIONS.join("|"))]) };
    let duration = args.get(1).map(|d| d.to_lowercase());
    if let Some(d) = duration.as_ref().filter(|d| !DURATIONS.contains(&d.as_str())) {
        return say(app, "Geçersiz süre: %s (%s)", &[s(d), s(DURATIONS.join("|"))]);
    }
    let parsed = if target.contains('/') { Net::parse(target).map(|n| (n, "net", format!("{}/{}", n.first, n.len))) } else { target.parse::<IpAddr>().ok().and_then(|a| Some((Net::parse(target)?, "ip", a.to_string()))) };
    let Some((net, kind, value)) = parsed else { return say(app, "Geçersiz IP/CIDR: %s", &[s(target)]) };
    if crate::protected_set(app).overlaps(&net) {
        return say(app, "⛔ %s korumalı bir aralıkta (Cloudflare/sunucu/özel ağ); banlanamaz.", &[s(value)]);
    }
    let w = &app.writer;
    let want = Wanted { kind: kind.into(), value: value.clone(), action: "deny".into(), note: format!("telegram:{who}"), actor: "telegram".into(), duration: duration.clone().unwrap_or_default(), ..Default::default() };
    let r = w.add(&app.db, &want).body;
    if r["ok"] == true {
        let duration = duration.unwrap_or_else(|| say(app, "varsayılan süre", &[]));
        return say(app, "🚫 %s banlandı (%s). Kayıt no: %s", &[s(value), s(duration), s(&r["id"])]);
    }
    say(app, "Ban başarısız: %s", &[s(told(app, r["err"].as_str().unwrap_or("bilinmeyen hata")))])
}

fn unban(app: &App, args: &[String]) -> String {
    let Some(id) = args.first().and_then(|a| a.parse::<i64>().ok()) else { return say(app, "Kullanım: /unban <id>", &[]) };
    let r = app.writer.remove(&app.db, id, "telegram", "telegram").body;
    if r["ok"] == true {
        return say(app, "✅ %d numaralı kayıt kaldırıldı.", &[Arg::D(id)]);
    }
    say(app, "Kaldırılamadı: %s", &[s(told(app, r["err"].as_str().unwrap_or("bilinmeyen hata")))])
}

fn minutes(args: &[String]) -> i64 {
    args.first().and_then(|m| m.parse().ok()).filter(|m| [1, 5, 15, 30, 60].contains(m)).unwrap_or(5)
}

fn command(app: &App, name: &str, args: &[String], who: &str) -> String {
    match name {
        "stats" => crate::ops::text_stats(app, minutes(args)),
        "top" => crate::ops::text_top(app, minutes(args)),
        "health" => crate::ops::text_health(app),
        "ban" => ban(app, args, who),
        "unban" => unban(app, args),
        "anomalies" => crate::ops::text_anomalies(app),
        "help" | "start" => say(app, HELP, &[]),
        _ => format!("{}\n{}", say(app, "Bilinmeyen komut.", &[]), say(app, HELP, &[])),
    }
}

/// A command as it was asked for: the name, what follows it, who asked, and the message to answer.
#[derive(Debug, PartialEq)]
struct Asked {
    name: String,
    args: Vec<String>,
    who: String,
    message: Option<i64>,
}

/// The command in an update; nothing for other messages, strangers, and commands that have waited too long.
fn asked(u: &Value, set: &Settings, now: f64) -> Option<Asked> {
    let msg = &u["message"];
    let text = msg["text"].as_str()?.trim();
    if !text.starts_with('/') {
        return None;
    }
    let short: String = text.chars().take(60).collect();
    let (chat, user) = (msg["chat"]["id"].to_string(), msg["from"]["id"].as_i64());
    let user_ok = user.is_some_and(|id| set.allowed.contains(&id));
    if set.chat_id.is_empty() || chat != set.chat_id || !user_ok {
        eprintln!("serverperimeter: Telegram: command of a stranger ignored (chat {chat}, user {user:?}): {short:?}");
        return None;
    }
    if now - msg["date"].as_f64().unwrap_or(0.0) > MAX_AGE {
        eprintln!("serverperimeter: Telegram: old command left alone: {short:?}");
        return None;
    }
    let mut parts = text.split_whitespace().map(str::to_string);
    let name = parts.next()?[1..].split('@').next().unwrap_or("").to_lowercase();
    let who = msg["from"]["username"].as_str().filter(|n| !n.is_empty()).map_or_else(|| user.unwrap_or(0).to_string(), str::to_string);
    Some(Asked { name, args: parts.collect(), who, message: msg["message_id"].as_i64() })
}

/// Asks for new messages for good, as long as the bot is set up and switched on.
pub async fn run(app: Arc<App>) {
    loop {
        let set = settings(&app.db);
        let token = token(&app.db).filter(|_| set.enabled && !set.chat_id.is_empty() && !set.allowed.is_empty());
        let Some(token) = token else {
            tokio::select! {
                _ = app.ops.bot_wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            }
            continue;
        };
        if let Err(e) = round(&app, &set, &token).await {
            eprintln!("serverperimeter: Telegram commands: {e}");
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    }
}

async fn round(app: &Arc<App>, set: &Settings, token: &str) -> Result<(), String> {
    // another bot counts its messages from the start
    let bot = token.split(':').next().unwrap_or("");
    let stored = app.db.setting("telegram_offset").unwrap_or(Value::Null);
    let mut offset = if stored["bot"] == bot { stored["offset"].as_i64().unwrap_or(0) } else { 0 };
    let ask = json!({"offset": offset, "timeout": POLL, "allowed_updates": ["message"]});
    let updates = call(&app.extra.http, token, "getUpdates", &ask, POLL + 10).await?;
    for u in updates.as_array().into_iter().flatten() {
        offset = offset.max(u["update_id"].as_i64().unwrap_or(0) + 1);
        // noted before it is carried out: a command is never carried out twice
        app.db.set_setting("telegram_offset", &json!({"bot": bot, "offset": offset})).map_err(|e| e.to_string())?;
        let Some(a) = asked(u, set, crate::db::now()) else { continue };
        let (worker, message) = (app.clone(), a.message);
        let reply = tokio::task::spawn_blocking(move || command(&worker, &a.name, &a.args, &a.who)).await;
        let reply = reply.unwrap_or_else(|e| say(app, "Hata: %s", &[s(e)]));
        if let Err(e) = post(&app.db, &app.extra.http, &reply, message).await {
            eprintln!("serverperimeter: Telegram: answer not sent: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_commands_count() {
        let set = Settings { chat_id: "-100".into(), allowed: vec![7], thresholds: [1.0; 4], enabled: true };
        let u = |chat: i64, user: i64, date: i64, text: &str| json!({"message": {"message_id": 3, "date": date, "text": text, "chat": {"id": chat}, "from": {"id": user, "username": "ayse"}}});
        let want = Asked { name: "ban".into(), args: vec!["192.0.2.1".into(), "1h".into()], who: "ayse".into(), message: Some(3) };
        assert_eq!(asked(&u(-100, 7, 1000, " /BAN@my_bot 192.0.2.1  1h"), &set, 1010.0), Some(want));
        assert_eq!(asked(&u(-100, 8, 1000, "/stats"), &set, 1010.0), None, "a user who is not listed");
        assert_eq!(asked(&u(-101, 7, 1000, "/stats"), &set, 1010.0), None, "another chat");
        assert_eq!(asked(&u(-100, 7, 1000, "/stats"), &set, 1301.0), None, "too old");
        assert_eq!(asked(&u(-100, 7, 1000, "stats"), &set, 1010.0), None);
        assert_eq!(asked(&json!({}), &set, 0.0), None);
    }
}
