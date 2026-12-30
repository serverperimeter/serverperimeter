use super::*;
use crate::front_plan::{blockers, situation};
use std::collections::BTreeMap;

const DATA: &str = "/var/lib/serverperimeter";
const STACKS: [(&str, &str); 6] =
    [("debian-apache", "apache2"), ("rhel-apache", "httpd"), ("nginx", "nginx"), ("openlitespeed", "litespeed"), ("cpanel-apache", "httpd"), ("cpanel-litespeed", "litespeed")];

/// A copy of a fixture with a /proc in which `web` holds ports 80 and 443. Gone with the value.
pub struct Tree {
    pub root: String,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn repo() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

pub fn config() -> Config {
    std::env::set_var("SERVERPERIMETER_CONFIG", "/nonexistent/serverperimeter.json");
    Config::load(repo()).unwrap()
}

pub fn tree(name: &str, web: &str) -> Tree {
    static N: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!("gw-front-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let root = root.to_string_lossy().into_owned();
    let from = repo().join("tests/fixtures/webstack").join(name);
    assert!(Command::new("cp").args(["-a", &from.to_string_lossy(), &root]).status().unwrap().success());
    for d in ["run/systemd/system", "proc/net", "proc/100/fd"] {
        std::fs::create_dir_all(format!("{root}/{d}")).unwrap();
    }
    std::fs::write(format!("{root}/proc/100/comm"), format!("{web}\n")).unwrap();
    let mut tcp = String::from("  sl  local_address\n");
    for (n, port) in [80, 443].iter().enumerate() {
        tcp.push_str(&format!("   {n}: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {} 1\n", 5000 + n));
        std::os::unix::fs::symlink(format!("socket:[{}]", 5000 + n), format!("{root}/proc/100/fd/{n}")).unwrap();
    }
    std::fs::write(format!("{root}/proc/net/tcp"), tcp).unwrap();
    Tree { root }
}

fn put(root: &str, path: &str, text: &[u8]) {
    std::fs::write(ws::at(root, path), text).unwrap();
}

fn files_of(cfg: &Config, root: &str) -> BTreeMap<String, String> {
    let (d, parsed) = ws::detect(root);
    assert_eq!(blockers(cfg, &d, &parsed, root), Vec::<String>::new());
    Plan::new(cfg, &d, &parsed, root).unwrap().files
}

/// Every file with its content and mode, without /proc, the backups and what stays after a rollback.
fn snapshot(root: &str) -> BTreeMap<String, (Vec<u8>, u32)> {
    const LEFT: [&str; 8] = ["/proc", DATA, "/etc/haproxy/hpm", "/etc/haproxy/certs", "/etc/haproxy/geoip.map", "/etc/haproxy/asn", "/etc/haproxy/cf_ips.txt", "/etc/haproxy/hpm.lua"];
    let (mut out, mut todo) = (BTreeMap::new(), vec![root.to_string()]);
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let path = e.path().to_string_lossy().into_owned();
            let name = &path[root.len()..];
            if LEFT.iter().any(|l| name.starts_with(l)) {
                continue;
            }
            let t = e.file_type().unwrap();
            if t.is_dir() {
                todo.push(path);
            } else if t.is_symlink() {
                out.insert(name.to_string(), (std::fs::read_link(&path).unwrap().to_string_lossy().into_owned().into_bytes(), 0));
            } else {
                out.insert(name.to_string(), (std::fs::read(&path).unwrap(), e.metadata().unwrap().mode()));
            }
        }
    }
    out
}

#[test]
fn apache_moves_behind() {
    let (cfg, t) = (config(), tree("debian-apache", "apache2"));
    let f = files_of(&cfg, &t.root);
    let ports = &f["/etc/apache2/ports.conf"];
    assert!(ports.contains("\nListen 127.0.0.1:9080\n# serverperimeter: Listen [::]:80\n"), "{ports}");
    assert_eq!(ports.matches("Listen 127.0.0.1:9443").count(), 2, "also the one of a module that is off");
    let app = &f["/etc/apache2/sites-available/app.conf"];
    assert!(app.contains("<VirtualHost *:9080>\n    ServerName app.example") && app.contains("<VirtualHost *:8081>"), "{app}");
    assert!(!f.contains_key("/etc/apache2/sites-available/disabled.conf"));
    assert_eq!(f["/etc/letsencrypt/cli.ini"], "# certbot\nmax-log-backups = 0\nhttp-01-port = 9080\nhttps-port = 9443\n");
}

#[test]
fn old_apache_logs_the_visitor_and_bytes_stay() {
    let (cfg, t) = (config(), tree("rhel-apache", "httpd"));
    let c = "/etc/httpd/conf/httpd.conf";
    let mut text = std::fs::read(ws::at(&t.root, c)).unwrap();
    text.extend(b"LogFormat \"%h %l %u \\\n %h\" two\n# caf\xe9\n");
    put(&t.root, c, &text);
    let (mut d, parsed) = ws::detect(&t.root);
    for (version, want) in [("2.4.37", "\"%a %l %u \\\n %a\" two\n"), ("2.4.62", "\"%h %l %u \\\n %h\" two\n")] {
        d["web"]["version"] = version.into();
        let p = Plan::new(&cfg, &d, &parsed, &t.root).unwrap();
        assert!(p.files[c].contains(want), "{version}");
        assert!(ws::encode(&p.files[c]).ends_with(b"# caf\xe9\n"));
    }
}

#[test]
fn nginx_moves_behind() {
    let (cfg, t) = (config(), tree("nginx", "nginx"));
    let f = files_of(&cfg, &t.root);
    let shop = &f["/etc/nginx/sites-available/shop"];
    assert!(shop.contains("listen 127.0.0.1:9443 ssl http2; listen [::1]:9443 ssl http2; listen 127.0.0.1:9443 quic reuseport;"), "{shop}");
    assert!(shop.contains("if ($serverperimeter_port = 80)") && shop.contains("# a comment with server { and ;"), "{shop}");
    let app = &f["/etc/nginx/sites-available/app"];
    assert!(app.contains("server {\n        listen 127.0.0.1:9080; server_name bare.example _;"), "{app}");
    assert!(app.contains("listen 127.0.0.1:8080;") && app.contains("listen unix:/run/x.sock;") && app.contains("X-Forwarded-Port $serverperimeter_port;"), "{app}");
    assert!(f["/etc/nginx/fastcgi_params"].contains("SERVER_PORT        $serverperimeter_port;"));
    assert!(!f["/etc/nginx/nginx.conf"].contains("port_in_redirect"));
    assert_eq!(f["/etc/nginx/conf.d/cloudflare.conf"].trim(), "");
    assert!(f["/etc/nginx/conf.d/serverperimeter.conf"].contains("set_real_ip_from 127.0.0.1;"));
}

#[test]
fn litespeed_and_cpanel() {
    let (cfg, t) = (config(), tree("openlitespeed", "litespeed"));
    let f = files_of(&cfg, &t.root);
    let c = &f["/usr/local/lsws/conf/httpd_config.conf"];
    let addresses: Vec<&str> = c.lines().filter_map(|l| l.trim().strip_prefix("address")).map(str::trim).collect();
    assert_eq!(addresses, ["127.0.0.1:9080", "[::1]:9080", "127.0.0.1:9443"]);
    assert!(c.contains("ALL, 127.0.0.1T\n"), "{c}");

    let t = tree("cpanel-litespeed", "litespeed");
    let (d, parsed) = ws::detect(&t.root);
    let p = Plan::new(&cfg, &d, &parsed, &t.root).unwrap();
    assert_eq!(p.values.http.as_deref(), Some("192.0.2.10:9080"));
    assert_eq!(p.commands.iter().map(|c| c.undo[3].as_str()).collect::<Vec<_>>(), ["value=0.0.0.0:80", "value=0.0.0.0:443"]);
    let x = &p.files["/usr/local/lsws/conf/httpd_config.xml"];
    assert!(x.contains("<useIpInProxyHeader>2<") && x.contains("<allow>ALL, 173.245.48.0/20T, 127.0.0.1T, 192.0.2.10T</allow>"), "{x}");
}

#[test]
fn servers_a_script_must_not_touch() {
    let cfg = config();
    let why = |root: &str| {
        let (d, parsed) = ws::detect(root);
        blockers(&cfg, &d, &parsed, root).join(" | ")
    };
    let t = tree("debian-apache", "apache2");
    let vhost = b"<VirtualHost 192.0.2.1:80>\nServerName ip.example\n</VirtualHost>\n";
    put(&t.root, "/etc/apache2/sites-enabled/ip.conf", vhost);
    assert!(why(&t.root).contains("different IPv4 addresses on port 80 (*, 192.0.2.1)"));
    std::fs::create_dir_all(ws::at(&t.root, "/etc/haproxy")).unwrap();
    put(&t.root, "/etc/haproxy/haproxy.cfg", b"global\ndefaults\nfrontend mine\n  bind :8000\n");
    assert!(why(&t.root).contains("(mine)"));
    assert!(why(&tree("litespeed-native", "litespeed").root).contains("WebAdmin console"));
    for (web, want) in [("haproxy", Situation::Fronted), ("caddy", Situation::Other)] {
        assert_eq!(situation(&ws::detect(&tree("nginx", web).root).0), want);
    }
}

#[test]
fn switched_and_taken_back() {
    let cfg = config();
    for (name, web) in STACKS {
        let t = tree(name, web);
        let root = t.root.as_str();
        let before = snapshot(root);
        assert_eq!(apply(&cfg, DATA, root), Ok(0), "{name}");
        let file = "/etc/haproxy/haproxy.cfg";
        let new = ws::read(root, file).unwrap();
        assert!(new.contains("HPM-DECISION") && !new.contains("{{"), "{name}");
        assert!(ws::exists(root, "/etc/systemd/system/serverperimeter-certsync.timer"));
        let guard = ws::read(root, "/etc/systemd/system/serverperimeter-backend-guard.service");
        assert_eq!(guard.is_some(), name.starts_with("cpanel"));
        assert!(guard.is_none_or(|g| !g.contains('@') && g.contains("--dports 9080,9443 -m addrtype ! --src-type LOCAL -j DROP")));
        // edited after the switch: the old one comes back, the new one is kept
        put(root, file, format!("{new}# mine\n").as_bytes());
        if name == "nginx" {
            // a site added later goes back to the public ports, also when its name has a blank
            put(root, "/etc/nginx/conf.d/late site.conf", b"server { listen 127.0.0.1:9443 ssl; }\n");
        }
        assert_eq!(rollback(DATA, root, None), Ok(0), "{name}");
        if name == "nginx" {
            assert_eq!(ws::read(root, "/etc/nginx/conf.d/late site.conf").as_deref(), Some("server { listen 443 ssl; }\n"));
            std::fs::remove_file(ws::at(root, "/etc/nginx/conf.d/late site.conf")).unwrap();
        }
        assert_eq!(snapshot(root), before, "{name}");
        assert!(rollback(DATA, root, None).is_err(), "nothing left to undo");
    }
}

#[test]
fn a_failure_at_the_last_step_puts_everything_back() {
    // a program directory without the timer's template
    let half = std::env::temp_dir().join(format!("gw-front-half-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&half);
    std::fs::create_dir_all(&half).unwrap();
    assert!(Command::new("cp").args(["-aT", &repo().join("deploy").to_string_lossy()]).arg(half.join("deploy")).status().unwrap().success());
    std::fs::remove_file(half.join("deploy/systemd/serverperimeter-certsync.timer.tpl")).unwrap();
    std::env::set_var("SERVERPERIMETER_CONFIG", "/nonexistent/serverperimeter.json");
    let cfg = Config::load(half.clone()).unwrap();
    for (name, web) in STACKS {
        let t = tree(name, web);
        let before = snapshot(&t.root);
        assert_eq!(apply(&cfg, DATA, &t.root), Ok(1), "{name}");
        assert_eq!(snapshot(&t.root), before, "{name}");
    }
    let _ = std::fs::remove_dir_all(half);
}

#[test]
fn answers_compared() {
    let new = Ports { http: 9080, https: 9443 };
    let old = Answer { status: 200, location: String::new(), cert: Some("a".into()) };
    assert_eq!(differs(&old, Some(&old), new), None);
    assert!(differs(&old, None, new).is_some());
    for now in [Answer { status: 503, ..old.clone() }, Answer { cert: Some("b".into()), ..old.clone() }, Answer { location: "http://a.example:9080/x/".into(), ..old.clone() }] {
        assert!(differs(&old, Some(&now), new).is_some(), "{now:?}");
    }
    assert_eq!(differs(&old, Some(&Answer { location: "http://a.example:8080/".into(), ..old.clone() }), new), None);
}

#[test]
fn an_answer_is_read_up_to_its_body() {
    let r = |t: &str| answer(t.as_bytes());
    assert_eq!(r("HTTP/1.1 301 Moved\r\nlocation:  https://a.example/ \r\nX: y\r\n\r\nbody"), Some((301, "https://a.example/".into())));
    assert_eq!(r("HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"), Some((200, String::new())));
    assert_eq!((r("HTTP/1.1 200 OK\r\nX: cut"), r(""), r("SSH-2.0-x\r\n\r\n")), (None, None, None));
}

#[test]
fn any_certificate_is_accepted_and_named() {
    let pem = crate::cert::self_signed("127.0.0.1").unwrap();
    use rustls::pki_types::pem::PemObject;
    let (cert, key) = (CertificateDer::from_pem_slice(pem.as_bytes()).unwrap(), rustls::pki_types::PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap());
    let want = cert_name(&cert);
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![cert], key).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut s = rustls::StreamOwned::new(rustls::ServerConnection::new(Arc::new(server)).unwrap(), tcp);
        let mut got = [0u8; 512];
        let n = s.read(&mut got).unwrap();
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        (String::from_utf8_lossy(&got[..n]).into_owned(), s.conn.server_name().map(str::to_string))
    });
    let t = Target { ip: std::net::Ipv4Addr::LOCALHOST.into(), port, tls: true, host: "other.example".into() };
    let a = probe_all(&[&t]).unwrap().remove(0);
    let (request, name) = serve.join().unwrap();
    assert_eq!(a, Some(Answer { status: 204, location: String::new(), cert: want }));
    assert!(request.starts_with("GET / HTTP/1.1\r\nHost: other.example\r\n"), "{request}");
    assert_eq!(name.as_deref(), Some("other.example"));
}
