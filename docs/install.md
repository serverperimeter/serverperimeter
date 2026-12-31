# Installing ServerPerimeter

ServerPerimeter is a web panel for an HAProxy server. It reads the HAProxy request log, writes block and challenge rules to
HAProxy maps through the admin socket, and shows what is happening. It runs on the same server as HAProxy, and HAProxy must
stand in front of your web server: visitors connect to HAProxy, HAProxy passes the requests on.

## Install with one line

```bash
curl -fsSL https://install.serverperimeter.com | bash
```

As root. It downloads the current package, checks it, looks at the server, says what it will do and asks before it changes
anything. On a server that already has ServerPerimeter it upgrades. `| bash -s -- -y` leaves the question out, and
`| bash -s -- --front plan` passes any option on to `install.sh`. The rest of this page explains the same steps by hand.

## Which situation is yours

```bash
tar -xzf serverperimeter-1.0.0.tar.gz
cd serverperimeter-1.0.0
./install.sh --front plan        # looks at the server, prints what it found and what to do, changes nothing
```

| Ports 80 and 443 are held by | Go to |
|---|---|
| HAProxy | [A. HAProxy is already in front](#a-haproxy-is-already-in-front) |
| Apache, nginx, OpenLiteSpeed or LiteSpeed | [B. A web server holds the ports](#b-a-web-server-holds-the-ports) |
| Nothing | [C. Empty server](#c-empty-server) |
| Something else (Caddy, Docker, a Node.js program) | Move it to other ports yourself, then follow C |

## Requirements

| | |
|---|---|
| System | RHEL, AlmaLinux, Rocky Linux, CentOS Stream, CloudLinux or Oracle Linux 8, 9 or 10; Debian 12 or 13; Ubuntu 22.04, 24.04 or 26.04; systemd |
| HAProxy | 1.8 or newer, built with Lua. `--install-haproxy` installs the package of your distribution. Tested versions: see [haproxy-compat.md](haproxy-compat.md) |
| Memory | 2 GB or more. With the country and network lists loaded HAProxy needs about 300 MB, and the same once more for a moment at every reload; the panel needs 150 to 900 MB, depending on traffic |
| Processor | x86_64. The panel is one program without further packages |
| Logging | rsyslog, set up by the installer. For syslog-ng the installer prints the lines to add |
| Access | root. The panel itself also runs as root, because it writes HAProxy maps and reloads HAProxy |

On older systems such as CentOS 7 the installer stops and lists what is missing there.

The panel keeps the last 60 minutes of requests in memory (up to 2,000,000 requests), so memory use follows your traffic.

## What was tested

Tested on 24 December 2026 with `tests/distro/`: each system in its own isolated root with the packages of the distribution, real
requests, bans, the challenge page, rollback and uninstall. "HAProxy first" is situation A, the other columns are situation B
with that web server.

| System | HAProxy package | HAProxy first | Apache | nginx | OpenLiteSpeed 1.9.6 |
|---|---|---|---|---|---|
| AlmaLinux 8 | 1.8.27 | tested | tested | tested | tested |
| AlmaLinux 9 | 2.8.14 | tested | tested | tested | tested |
| CentOS Stream 9 | 2.8.14 | tested | tested | tested | not tested |
| Debian 12 | 2.6.12 | tested | tested | tested | tested |
| Ubuntu 22.04 | 2.4.30 | tested | tested | tested | tested |
| Ubuntu 24.04 | 2.8.30 | tested | tested | tested | tested |
| RHEL, Rocky Linux, CloudLinux, Oracle Linux 8 and 9, CentOS Stream 8 | | accepted, not tested | not tested | not tested | not tested |

`--install-haproxy` was tested on AlmaLinux 9, Debian 12 and Ubuntu 24.04. With `--apply-haproxy` it also enables and starts
the HAProxy it installed. An HAProxy that was already there is never started or reloaded by the installer.

Tested with `tests/cloud/` on real virtual servers. The seven systems with a web server were tested again on 29 December 2026 with
version 1.0.0 (install, reboot, 51 checks of the panel, rollback, uninstall); the real host names and Rocky Linux 9 on 24 and 25
December, with the version before it. Servers (DigitalOcean), each with a public address, its
own firewall, SELinux where the system has it, a reboot, and two real host names with Let's Encrypt certificates, one of them
behind Cloudflare:

| System | HAProxy package | Web server | Install, switch, firewall, reboot | Real host names | Rollback, uninstall |
|---|---|---|---|---|---|
| Ubuntu 22.04 | 2.4 | nginx | tested | tested | tested |
| Ubuntu 24.04 | 2.8 | OpenLiteSpeed | tested | tested | tested |
| Ubuntu 26.04 | 3.2 | nginx | tested | tested | tested |
| Debian 13 | 3.0 | Apache | tested | tested | tested |
| CentOS Stream 9 | 2.8 | OpenLiteSpeed | tested | tested | tested |
| AlmaLinux 10 | 3.0 | Apache | tested | tested | tested |
| Rocky Linux 10 | 3.0 | nginx | tested | tested | tested |
| Rocky Linux 9 | 2.8 | none (HAProxy first) | tested | not applicable | tested |

Not tested on a real server: Debian 12 (the provider offers only 13), cPanel/WHM and LiteSpeed Enterprise (both need a
licence). Details: [tests/cloud/RESULTS.md](../tests/cloud/RESULTS.md).

| Control panel or web server | Status |
|---|---|
| cPanel with LiteSpeed Enterprise | Detection tested on a real server. `--front apply` tested only with simulated commands |
| cPanel with Apache | Detected only; `--front apply` tested only with simulated commands |
| LiteSpeed Enterprise with its own configuration | Detected only, from sample files |
| Plesk, DirectAdmin, CyberPanel, CloudPanel, aaPanel | Detected only, by one of their files |

The test roots have no systemd, SELinux or firewall of their own. Not tested: a boot with real systemd (including the certificate
timer), SELinux in enforcing mode, `--open-firewall`, and certificate renewal with certbot.

## Install

Every situation uses the same installer. It checks the server, copies the program,
writes the configuration and the `serverperimeter` service, sets up the request log, creates the first admin and starts the
panel. The admin password is printed once. Running it again is safe: it keeps the settings, users and data.

| Option | Meaning |
|---|---|
| `--dir DIR` | Program directory, default `/opt/serverperimeter` |
| `--port N` | Panel port, default 6969 |
| `--user-name NAME` | Name of the first admin, default `admin` |
| `--install-haproxy` | Install HAProxy, and rsyslog if there is no syslog daemon, from the packages of the distribution |
| `--front plan` | Print how HAProxy gets in front of the web server on this server. Changes nothing |
| `--front apply` | Do it (situation B) |
| `--front rollback [TIME]` | Undo the last switch, or the one with this time stamp |
| `--apply-haproxy` | Merge the rules into an existing `haproxy.cfg` (situation A) |
| `--frontend NAME` | With `--apply-haproxy`: only this frontend. Can be repeated |
| `--open-firewall` | Open the panel port in firewalld, ufw or csf. Without it the installer prints the command |
| `--no-haproxy-snippet` | Leave everything about HAProxy and its log to you |
| `--dry-run` | Build a complete copy inside `--dir` and start nothing |

`./install.sh --help` lists all options.

| Path | Content |
|---|---|
| `/opt/serverperimeter` | Program, download caches |
| `/etc/serverperimeter/config.json` | Paths and ports |
| `/var/lib/serverperimeter` | Database, self-signed certificate, automatic copies, backups of changed system files |
| `/etc/haproxy/hpm/` | Map files and the challenge page |

### A. HAProxy is already in front

```bash
./install.sh --apply-haproxy
```

This adds the panel's blocks to every HTTP frontend, turns the log lines they replace into comments, and saves the result
only if `haproxy -c` accepts it. The old file is kept next to it as `haproxy.cfg.serverperimeter-<date>`. HAProxy is not reloaded
for you; the installer prints the command. `listen` sections are not changed; split them into a frontend and a backend first.

To do it by hand, leave the option out. The installer writes the pieces, filled in for your server, to
`/opt/serverperimeter/haproxy-snippet/`. Every block is explained in the files.

| File | Where it goes |
|---|---|
| `1-global.cfg` | `global` section: loads `hpm.lua`, opens the admin socket. Skip the socket line if you already have one with `level admin` |
| `2-frontend-fe_http.cfg`, `2-frontend-fe_https.cfg` | Top of each HTTP frontend: log format, visitor IP, decision, challenge. The last line, `use_backend be_hpm`, goes below your own `http-request` lines |
| `3-backends.cfg` | End of the file: challenge backend and counters |
| `example-haproxy.cfg` | A complete configuration |

Remove your own `log`, `log-format` and `option httplog` lines from those frontends. If your frontends are not called
`fe_http` and `fe_https`, replace the name in the `BEGIN` and `END` lines. The rate limit screen works with any names.

### B. A web server holds the ports

```bash
./install.sh --front plan
./install.sh --install-haproxy --front apply
```

`plan` prints the steps for your server with the exact files and lines. `apply` carries out the same steps:

1. It requests every site once and remembers the status and the certificate.
2. It copies the certificates to HAProxy and writes `haproxy.cfg`. `haproxy -c` has to accept it.
3. It moves the web server to other ports, normally 9080 and 9443, and lets it take the visitor's address from HAProxy. Every
   file is copied first, and the web server's own configuration test has to pass.
4. It restarts the web server and starts HAProxy. The sites are down between the two, usually for a few seconds.
5. It requests every site again. If a status or a certificate differs, or a redirect shows an internal port, everything is put
   back.

| Web server | `--front apply` |
|---|---|
| Apache (Debian, Ubuntu and EL file layout), nginx, OpenLiteSpeed | Yes. Afterwards they listen on 127.0.0.1 only |
| cPanel with Apache or LiteSpeed Enterprise | Yes, through WHM's own port settings. Tested only with simulated cPanel commands, see below |
| LiteSpeed Enterprise with its own configuration; Plesk, DirectAdmin, CyberPanel, CloudPanel, aaPanel | No. The panel or console would overwrite the change. `plan` prints the steps to do by hand |

`apply` also refuses if `haproxy.cfg` already has frontends of your own, or if sites are bound to different IP addresses
(except with cPanel).

**Undo.** `./install.sh --front rollback`, or run `rollback.sh` in `/var/lib/serverperimeter/backups/front-<time>/`, which does
not need the panel. It restores the files as they were before the switch. If you edited a web server file since, it
keeps your later changes and takes out only the port changes of the switch (this needs `diff3`, part of diffutils); your
version is also kept in `replaced-<time>/`. Sites you added to nginx or Apache after the switch, on the internal ports, are
moved to ports 80 and 443. With cPanel, rebuild the web server configuration in WHM after a rollback.

**After the switch**

- New sites must use the new ports in the web server configuration. The plan names them.
- Certificates stay where they are, and renewals go on as before. `serverperimeter-certsync.timer` looks for new ones every 15
  minutes, copies them to `/etc/haproxy/certs` and reloads HAProxy. Messages: `journalctl -u serverperimeter-certsync`.
- certbot with the Apache or nginx plugin is told the new ports in `/etc/letsencrypt/cli.ini`. certbot's `standalone` method
  needs port 80 for itself, so change its hooks to stop HAProxy, or switch to `webroot`. Real renewals were not tested: run
  `certbot renew --dry-run` after the switch.
- Applications see the visitor's address as before. HAProxy overwrites `X-Forwarded-For` and `X-Real-IP`, and the web server
  accepts the header only from this server.
- Visitors get HTTP/1.1. HTTP/2 and HTTP/3 of the web server are no longer used.
- LiteSpeed tells rewrite rules and applications the internal port as `SERVER_PORT`. Rules that test for port 443 must test
  `%{HTTPS}` instead. Apache and nginx keep reporting 80 and 443.
- With cPanel the web server still listens on the server's public address, because cPanel binds the sites to it.
  `serverperimeter-backend-guard.service` closes the new ports to other machines. Do not open them in csf or firewalld; requests sent
  there directly bypass HAProxy.

### C. Empty server

```bash
./install.sh --install-haproxy
```

If you are going to install Apache, nginx or OpenLiteSpeed, do that first with its normal ports and follow B.

If the applications run elsewhere or on other ports, take `/opt/serverperimeter/haproxy-snippet/example-haproxy.cfg` as
`/etc/haproxy/haproxy.cfg` and replace the values in `<angle brackets>`. For a first self-signed certificate run
`/opt/serverperimeter/serverperimeter certsync --no-reload`, or put your own certificate into the `bind`
lines. Then check and start: `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl enable --now haproxy`.

## Finish

1. Load the country and network owner data, and repeat it monthly from cron: `/opt/serverperimeter/serverperimeter geoip`
2. Open the panel port in your firewall, preferably only for your own address.
3. Go to `https://<server>:6969/` and sign in. The browser warns about the self-signed certificate; you can set your own
   on the setup page.
4. The setup page shows what was found on the server, checks the socket, log, maps and ports, and lets you change each path.
5. Turn on two-step verification for your account, and set an IP allowlist if you have a fixed address.

## HAProxy details

**Request log.** The installer adds `/etc/rsyslog.d/40-serverperimeter.conf` (UDP 127.0.0.1:514 to `/var/log/haproxy.log`), unless
another file already does this. Rotated logs need a date in their name and immediate compression, otherwise the panel cannot
search them; the installer adds the missing lines to your logrotate file and keeps a copy of the old one.

**Time zone.** The panel reads log times as UTC. `--front apply` takes care of it. In situations A and C, if the server's clock
is not on UTC, give HAProxy its own time zone and restart it once:

```bash
mkdir -p /etc/systemd/system/haproxy.service.d
cp /opt/serverperimeter/deploy/systemd/haproxy-utc.conf /etc/systemd/system/haproxy.service.d/serverperimeter-utc.conf
systemctl daemon-reload && systemctl restart haproxy
```

**SELinux.** HAProxy may not connect to the panel and to unusual web server ports by default. `--front apply` allows it; in
situations A and C run `setsebool -P haproxy_connect_any 1`.

**Cloudflare or another proxy in front.** Visitor addresses are taken from `CF-Connecting-IP`, and only for the addresses in
`/etc/haproxy/cf_ips.txt`. Without this, every visitor behind the proxy looks like one address.

**Which sites the panel knows.** It uses the first of these that has entries: cPanel's domain list, the list under Settings, the
virtual hosts of the web server on this server, the traffic of the last days. If HAProxy also serves sites that run on other
servers, enter all sites under Settings.

**What the panel changes later.** Changing the decision order, the rate limit or URL protection rewrites the marked
`HPM-…` blocks in `haproxy.cfg`. The panel checks the new file with `haproxy -c` first and then reloads HAProxy.

Country and ASN data come from [DB-IP Lite](https://db-ip.com), licensed under CC BY 4.0.

## Licence

Rules, modes, the verification page and the site screens work without a licence. The other modules open with one. A licence
belongs to the IPv4 address the server uses for outgoing connections. Buy it for that address at
[serverperimeter.com](https://serverperimeter.com/buy), then press **Get the licence for this server** under **Settings →
Licence**, or run:

```bash
cd /opt/serverperimeter
./serverperimeter licence check      # asks the licence server now and switches the automatic renewal on
./serverperimeter licence status     # what is stored; asks nobody
./serverperimeter licence off        # no further requests; the stored licence stays until its end date
```

`check` prints the state, the address the licence server saw and the date the licence runs to. Its exit status is 0 only when the
licence is active. A running panel notices the change within half a minute.

**What is sent.** Nothing before you press the button or run `check`. After that the panel sends a request to
`https://license.serverperimeter.com` over IPv4 about twice a day, and about a minute after each start. The request holds a
machine code derived from the machine ID, a random number made once for this installation, a hash of the boot ID, the token of the
previous answer and the program version. The licence server sees the address the request comes from. No visitor or site data is
sent. If a firewall limits outgoing connections, allow HTTPS to that name.

**When the licence server cannot be reached.** The stored licence stays valid until its own end date, about ten days after the
last renewal. The panel tries again after 15 minutes, then less often, at least every 6.5 hours.

**OPNsense.** There the licence is bound to the device by its first request, which must come from the address the licence was
bought for. After that the address may change. See [opnsense.md](opnsense.md#licence).

**Another server or another address.** Move the licence to the new address on the
[account page](https://serverperimeter.com/account), then run `./serverperimeter licence check` on the new server. If the address
of the same server changes, do the same.

**Copies.** One licence covers one server. If the same licence is used on more than one server, for example on a cloned one or
behind a shared outgoing address, the panel says so and names a date. Buy a licence for each server or stop the panel on the
others by then.

**Licence text.** A server without internet access can use a licence text: **Settings → Licence → Enter a licence text by hand**.
It is checked by its signature alone. Saving it switches the automatic renewal off.

## Settings file

`/etc/serverperimeter/config.json` holds paths and ports. Edit it on the setup page or on the server:

```bash
cd /opt/serverperimeter
./serverperimeter config show
./serverperimeter config set log_file=/var/log/haproxy.log cert=/etc/ssl/panel.pem
systemctl restart serverperimeter
```

| Key | Default written by the installer |
|---|---|
| `stats_socket` | The `level admin` socket found in `haproxy.cfg` |
| `cert` | `auto`: a self-signed certificate. Otherwise a PEM file with the key and the certificate chain |
| `listen_port` | 6969 |
| `data_dir` | `/var/lib/serverperimeter` |
| `server_ip` | `auto`: the address used for outgoing connections. Never blocked |
| `protected_asns` | `AS13335` (Cloudflare). Networks that can never be blocked as a whole; add your hosting provider |
| `log_listen` | Empty. An address such as `127.0.0.1:5514`: the panel receives HAProxy's log there itself and writes `log_file`, for systems without rsyslog |
| `log_file`, `map_dir`, `haproxy_cfg`, `haproxy_cfg_dir`, `haproxy_certs`, `geoip_map`, `asn_map`, `asn_names`, `cloudflare_ips`, `cpanel_domains`, `listen_host`, `challenge_port`, `db_path` | Not written; built-in values are used |

An environment variable in the service unit wins over the file; `config show` tells where each value comes from.

To move the database: stop the panel, move the files in the data directory, set `data_dir`, start the panel.

## Upgrade

```bash
tar -xzf serverperimeter-<new version>.tar.gz
cd serverperimeter-<new version>
./install.sh --upgrade
```

The installer keeps a copy of the old program files in `/var/lib/serverperimeter/backups/`, replaces them, updates the database
and restarts the panel. If the upgrade stops, it prints the command that restores the old files.

Before a database update, only the small settings tables (settings, users, API keys, active rules, IP notes and cases) are
copied, to `backups/pre-migrate-….db`. The statistics can be several gigabytes and are not copied. If you want a full copy,
stop the panel and copy `hpm.db` yourself.

An upgrade does not change `haproxy.cfg` or `/etc/haproxy/hpm.lua`. Compare them with the new files in
`/opt/serverperimeter/haproxy-snippet/`.

`/opt/serverperimeter/serverperimeter migrate status` shows the database version.

## Backup

Back up these files:

- `/etc/serverperimeter/config.json`
- `/var/lib/serverperimeter/`, with the panel stopped, or the database with `sqlite3 hpm.db ".backup copy.db"`
- `/etc/haproxy/`

The database contains password hashes and API keys of connected services. Keep copies private.

## Uninstall

```bash
./install.sh --front rollback               # only if you used --front apply: gives the ports back to the web server
./install.sh --uninstall --apply-haproxy    # also takes the merged rules out of haproxy.cfg
systemctl reload haproxy                    # only if HAProxy stays in use
```

If you pasted the rules by hand, remove them from `haproxy.cfg` first; the installer refuses to continue while they are
there, because the challenge page does not work without the panel. Settings and data are kept unless you add `--purge`.
Afterwards you can delete `/etc/haproxy/hpm`, `/etc/haproxy/hpm.lua`, `/etc/haproxy/certs`, the maps and
the `serverperimeter-utc.conf` file.

## Troubleshooting

| Problem | What to check |
|---|---|
| The panel does not open | `systemctl status serverperimeter`, `journalctl -u serverperimeter -n 50`, then the firewall |
| Forgotten password | `cd /opt/serverperimeter && ./serverperimeter user passwd admin` |
| Locked out by the IP allowlist | Addresses on the server itself are always allowed: `ssh -L 6969:127.0.0.1:6969 root@server`, then open `https://127.0.0.1:6969/` |
| No requests in the panel | The setup page tells whether the log is missing, in another format or in another time zone. Check that rsyslog listens on UDP 127.0.0.1:514 |
| Requests appear at the wrong time | HAProxy does not run with `TZ=UTC` |
| Rules have no effect | The socket must have `level admin`, and `map_dir` must be the path used in `haproxy.cfg` |
| A site shows the wrong or an old certificate | `journalctl -u serverperimeter-certsync`, and `/etc/haproxy/certs/crt-list.txt`, which lists the certificate of each host name |
| The licence server cannot be reached | Run `/opt/serverperimeter/serverperimeter licence check`; it prints the reason. The server needs outgoing HTTPS over IPv4 to `license.serverperimeter.com` |
| Country is always `--` | Run `/opt/serverperimeter/serverperimeter geoip` |
| The challenge page never finishes | `be_hpm` in `haproxy.cfg` must point to the panel's challenge port (6970) |
| HAProxy reports 503 for `/__hpm/` or cannot log, on RHEL with SELinux | `setsebool -P haproxy_connect_any 1` |
| "configuration file is not valid" at start | The panel does not start with a broken `config.json`; the message names the file and the line |
