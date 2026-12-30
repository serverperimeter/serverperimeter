# Runs on real servers

Written by hand from `results/*/result.json` and `results/*/domain.json` after the run of 2026-12-24 (DigitalOcean, fra1).
Every server: firewall on (ufw or firewalld), `install.sh --install-haproxy --open-firewall --front apply`, requests from another machine.

## Install, switch, reboot

| Check | alma10-apache | cs9-ols | deb13-apache | rocky10-nginx | rocky9-none | u22-nginx | u24-ols | u26-nginx |
|---|---|---|---|---|---|---|---|---|
| system | AlmaLinux 10.3 (Mauve Lion) | CentOS Stream 9 | Debian GNU/Linux 13 (trixie) | Rocky Linux 10.3 (Red Quartz) | Rocky Linux 9.8 (Blue Onyx) | Ubuntu 22.04.5 LTS | Ubuntu 24.04.5 LTS | Ubuntu 26.04.1 LTS |
| web | Apache/2.4.63 (AlmaLinux) | OpenLiteSpeed 1.9.6 | Apache/2.4.72 (Debian) | nginx/1.26.3 | no web server | nginx/1.18.0 (Ubuntu) | OpenLiteSpeed 1.9.6 | nginx/1.28.3 (Ubuntu) |
| haproxy | 3.0.5-8e879a5 | 2.8.14-c23fe91 | 3.0.11-1+deb13u6 | 3.0.5-8e879a5 | 2.8.14-c23fe91 | 2.4.30-0ubuntu0.22.04.4 | 2.8.30-0ubuntu0.24.04.2 | 3.2.25-0ubuntu0.26.04.2 |
| python | 3.12.16 | 3.9.25 | 3.13.5 | 3.12.16 | 3.9.25 | 3.10.12 | 3.12.3 | 3.14.4 |
| before: the sites answer | pass | pass | pass | pass | - | pass | pass | pass |
| install.sh | pass | pass | pass | pass | pass | pass | pass | pass |
| steps the docs leave to the admin | pass | pass | pass | pass | pass | pass | pass | pass |
| firewall lets the panel port through | pass | pass | pass | pass | pass | pass | pass | pass |
| panel answers over HTTPS | pass | pass | pass | pass | pass | pass | pass | pass |
| sign in with the printed password | pass | pass | pass | pass | pass | pass | pass | pass |
| haproxy -c without warnings | pass | pass | pass | pass | pass | pass | pass | pass |
| units active and enabled | pass | pass | pass | pass | pass | pass | pass | pass |
| HAProxy owns 80 and 443 | pass | pass | pass | pass | - | pass | pass | pass |
| sites through HAProxy | pass | pass | pass | pass | - | pass | pass | pass |
| request visible in the panel in 15 s | pass | pass | pass | pass | - | pass | pass | pass |
| request log in UTC | pass | pass | pass | pass | - | pass | pass | pass |
| ban: 403, then 200 again | pass | pass | pass | pass | - | pass | pass | pass |
| challenge page and verification | pass | pass | pass | pass | - | pass | pass | pass |
| web server logs the real address | pass | pass | pass | pass | - | pass | pass | pass |
| second install.sh run | pass | pass | pass | pass | - | pass | pass | pass |
| SELinux | pass | pass | pass | pass | pass | pass | pass | pass |
| reboot | pass | pass | pass | pass | pass | pass | pass | pass |
| setup screen: required checks, admin socket | - | - | - | - | pass | - | - | - |

## Real host names (one DNS only, one proxied by Cloudflare)

| Check | alma10-apache | cs9-ols | deb13-apache | rocky10-nginx | u22-nginx | u24-ols | u26-nginx |
|---|---|---|---|---|---|---|---|
| DNS records | pass | pass | pass | pass | pass | pass | pass |
| certificate from Let's Encrypt | pass | pass | pass | pass | pass | pass | pass |
| two sites on the web server | pass | pass | pass | pass | pass | pass | pass |
| certsync gives HAProxy the certificate | pass | pass | pass | pass | pass | pass | pass |
| HTTPS with a verified certificate (DNS only) | pass | pass | pass | pass | pass | pass | pass |
| names resolve | pass | pass | pass | pass | pass | pass | pass |
| site through Cloudflare | pass | pass | pass | pass | pass | pass | pass |
| real visitor address behind Cloudflare | pass | pass | pass | pass | pass | pass | pass |
| forged CF-Connecting-IP is ignored | pass | pass | pass | pass | pass | pass | pass |
| ban reaches a visitor behind Cloudflare | pass | pass | pass | pass | pass | pass | pass |
| panel lists the new sites | pass | pass | pass | pass | pass | pass | pass |

## Rollback and uninstall

| Check | alma10-apache | cs9-ols | deb13-apache | rocky10-nginx | rocky9-none | u22-nginx | u24-ols | u26-nginx |
|---|---|---|---|---|---|---|---|---|
| `--front rollback` | pass | pass | pass | pass (second run) | - | pass | pass | pass |
| sites added after the switch still answer on 443 | pass | not checked | not checked | pass | - | pass | pass | not checked |
| `--uninstall` leaves a valid setup | pass | pass | pass | pass | pass | pass | pass | pass |

The first rollback on rocky10-nginx failed: the two sites added after the switch were still on 127.0.0.1:9080, which nginx
may not bind under SELinux once the switch is undone, so nginx did not start. The other servers started, but the same two
sites were no longer reachable from outside. Rollback now moves such sites to ports 80 and 443 and merges later edits of the
web server files instead of overwriting them. The second row is that check; it ran on the four servers that were kept for
the second run.

On rocky9-none the second run also showed `--install-haproxy --apply-haproxy` enabling and starting HAProxy by itself.

## Not run

- cPanel & WHM (AlmaLinux 8 and 9): installed, but without a licence the WHM API refuses (`Cannot Read License File`), so `--front apply` could not run. `--front plan` detects cPanel and Apache.
- LiteSpeed Enterprise: no trial key.
- The setup-screen check was added during the run and ran on rocky9-none only; on the other seven the screen was looked at in a browser.
- The check for sites added after the switch did not run on cs9-ols, deb13-apache and u26-nginx: those servers were deleted before the fix.
