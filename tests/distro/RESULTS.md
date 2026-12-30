# Results of tests/distro

Run on 2026-12-24, 14:00 to 14:13 UTC, on AlmaLinux 8.10 (kernel 4.18.0-553.40.1.el8_10), with the program files of that moment (version 1.0.0, `install.sh` sha256 125c2311ceff…).

    tests/distro/matrix.sh -j 6
    tests/distro/run.sh ubuntu-24.04 --web nginx --front apply      (repeated after a run with --keep --bridge)

All 32 combinations passed. Before that, `run.sh ubuntu-24.04 --web nginx` and `run.sh almalinux-9 --web apache` passed twice in a row, starting with an empty cache.

`-` means that the check does not apply to the combination. The checks are described in `check.py`.

## HAProxy already in front (`install.sh --apply-haproxy`)

"Test origin" is a small Python server with the same three sites, used with `--web none`. `-tz`: server time zone Europe/Istanbul.

| Check | ubuntu-22.04-none | ubuntu-24.04-none | debian-12-none | almalinux-8-none | almalinux-9-none | centos-stream-9-none | almalinux-9-none-tz |
|---|---|---|---|---|---|---|---|
| system | Ubuntu 22.04.5 LTS | Ubuntu 24.04.5 LTS | Debian GNU/Linux 12 (bookworm) | AlmaLinux 8.10 (Cerulean Leopard) | AlmaLinux 9.9 (Chartreuse Bobcat) | CentOS Stream 9 | AlmaLinux 9.9 (Chartreuse Bobcat) |
| haproxy | 2.4.30-0ubuntu0.22.04.4 | 2.8.30-0ubuntu0.24.04.2 | 2.6.12-1+deb12u4 | 1.8.27-493ce0b | 2.8.14-c23fe91 | 2.8.14-c23fe91 | 2.8.14-c23fe91 |
| python | 3.10.12 | 3.12.3 | 3.11.2 | 3.12.16 | 3.12.16 | 3.12.16 | 3.12.16 |
| web | test origin | test origin | test origin | test origin | test origin | test origin | test origin |
| before: the sites answer | pass | pass | pass | pass | pass | pass | pass |
| install.sh | pass | pass | pass | pass | pass | pass | pass |
| steps the docs leave to the admin | pass | pass | pass | pass | pass | pass | pass |
| panel answers over HTTPS | pass | pass | pass | pass | pass | pass | pass |
| sign in with the printed password | pass | pass | pass | pass | pass | pass | pass |
| haproxy -c without warnings | pass | pass | pass | pass | pass | pass | pass |
| HAProxy owns 80 and 443 | pass | pass | pass | pass | pass | pass | pass |
| sites through HAProxy | pass | pass | pass | pass | pass | pass | pass |
| request visible in the panel in 15 s | pass | pass | pass | pass | pass | pass | pass |
| request log in UTC | pass | pass | pass | pass | pass | pass | pass |
| ban: 403, then 200 again | pass | pass | pass | pass | pass | pass | pass |
| challenge page and verification | pass | pass | pass | pass | pass | pass | pass |
| web server logs the real address | pass | pass | pass | pass | pass | pass | pass |
| second install.sh run | pass | pass | pass | pass | pass | pass | pass |
| --front rollback | - | - | - | - | - | - | - |
| uninstall leaves a valid setup | pass | pass | pass | pass | pass | pass | pass |

| Check | ubuntu-24.04-apache | ubuntu-24.04-nginx | ubuntu-24.04-openlitespeed | almalinux-9-apache | almalinux-9-nginx | almalinux-9-openlitespeed |
|---|---|---|---|---|---|---|
| system | Ubuntu 24.04.5 LTS | Ubuntu 24.04.5 LTS | Ubuntu 24.04.5 LTS | AlmaLinux 9.9 (Chartreuse Bobcat) | AlmaLinux 9.9 (Chartreuse Bobcat) | AlmaLinux 9.9 (Chartreuse Bobcat) |
| haproxy | 2.8.30-0ubuntu0.24.04.2 | 2.8.30-0ubuntu0.24.04.2 | 2.8.30-0ubuntu0.24.04.2 | 2.8.14-c23fe91 | 2.8.14-c23fe91 | 2.8.14-c23fe91 |
| python | 3.12.3 | 3.12.3 | 3.12.3 | 3.12.16 | 3.12.16 | 3.12.16 |
| web | Apache/2.4.58 (Ubuntu) | nginx/1.24.0 (Ubuntu) | OpenLiteSpeed 1.9.6 | Apache/2.4.62 (AlmaLinux) | nginx/1.20.1 | OpenLiteSpeed 1.9.6 |
| before: the sites answer | pass | pass | pass | pass | pass | pass |
| install.sh | pass | pass | pass | pass | pass | pass |
| steps the docs leave to the admin | pass | pass | pass | pass | pass | pass |
| panel answers over HTTPS | pass | pass | pass | pass | pass | pass |
| sign in with the printed password | pass | pass | pass | pass | pass | pass |
| haproxy -c without warnings | pass | pass | pass | pass | pass | pass |
| HAProxy owns 80 and 443 | pass | pass | pass | pass | pass | pass |
| sites through HAProxy | pass | pass | pass | pass | pass | pass |
| request visible in the panel in 15 s | pass | pass | pass | pass | pass | pass |
| request log in UTC | pass | pass | pass | pass | pass | pass |
| ban: 403, then 200 again | pass | pass | pass | pass | pass | pass |
| challenge page and verification | pass | pass | pass | pass | pass | pass |
| web server logs the real address | - | - | - | - | - | - |
| second install.sh run | pass | pass | pass | pass | pass | pass |
| --front rollback | - | - | - | - | - | - |
| uninstall leaves a valid setup | pass | pass | pass | pass | pass | pass |

## Web server on 80/443 (`install.sh --front apply`, then `--front rollback` and `--uninstall`)

`-install-haproxy`: HAProxy was missing and installed by `install.sh --install-haproxy`.

### Ubuntu and Debian

| Check | ubuntu-24.04-apache-front | ubuntu-24.04-nginx-front | ubuntu-24.04-openlitespeed-front | ubuntu-22.04-apache-front | ubuntu-22.04-nginx-front | ubuntu-22.04-openlitespeed-front | debian-12-apache-front | debian-12-nginx-front-install-haproxy | debian-12-openlitespeed-front |
|---|---|---|---|---|---|---|---|---|---|
| system | Ubuntu 24.04.5 LTS | Ubuntu 24.04.5 LTS | Ubuntu 24.04.5 LTS | Ubuntu 22.04.5 LTS | Ubuntu 22.04.5 LTS | Ubuntu 22.04.5 LTS | Debian GNU/Linux 12 (bookworm) | Debian GNU/Linux 12 (bookworm) | Debian GNU/Linux 12 (bookworm) |
| haproxy | 2.8.30-0ubuntu0.24.04.2 | 2.8.30-0ubuntu0.24.04.2 | 2.8.30-0ubuntu0.24.04.2 | 2.4.30-0ubuntu0.22.04.4 | 2.4.30-0ubuntu0.22.04.4 | 2.4.30-0ubuntu0.22.04.4 | 2.6.12-1+deb12u4 | 2.6.12-1+deb12u4 | 2.6.12-1+deb12u4 |
| python | 3.12.3 | 3.12.3 | 3.12.3 | 3.10.12 | 3.10.12 | 3.10.12 | 3.11.2 | 3.11.2 | 3.11.2 |
| web | Apache/2.4.58 (Ubuntu) | nginx/1.24.0 (Ubuntu) | OpenLiteSpeed 1.9.6 | Apache/2.4.52 (Ubuntu) | nginx/1.18.0 (Ubuntu) | OpenLiteSpeed 1.9.6 | Apache/2.4.72 (Debian) | nginx/1.22.1 | OpenLiteSpeed 1.9.6 |
| before: the sites answer | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| install.sh | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| steps the docs leave to the admin | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| panel answers over HTTPS | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| sign in with the printed password | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| haproxy -c without warnings | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| HAProxy owns 80 and 443 | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| sites through HAProxy | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| request visible in the panel in 15 s | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| request log in UTC | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| ban: 403, then 200 again | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| challenge page and verification | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| web server logs the real address | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| second install.sh run | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| --front rollback | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| uninstall leaves a valid setup | pass | pass | pass | pass | pass | pass | pass | pass | pass |

### AlmaLinux and CentOS Stream

| Check | almalinux-9-apache-front-install-haproxy | almalinux-9-nginx-front | almalinux-9-openlitespeed-front | almalinux-8-apache-front | almalinux-8-nginx-front | almalinux-8-openlitespeed-front | centos-stream-9-apache-front | centos-stream-9-nginx-front |
|---|---|---|---|---|---|---|---|---|
| system | AlmaLinux 9.9 (Chartreuse Bobcat) | AlmaLinux 9.9 (Chartreuse Bobcat) | AlmaLinux 9.9 (Chartreuse Bobcat) | AlmaLinux 8.10 (Cerulean Leopard) | AlmaLinux 8.10 (Cerulean Leopard) | AlmaLinux 8.10 (Cerulean Leopard) | CentOS Stream 9 | CentOS Stream 9 |
| haproxy | 2.8.14-c23fe91 | 2.8.14-c23fe91 | 2.8.14-c23fe91 | 1.8.27-493ce0b | 1.8.27-493ce0b | 1.8.27-493ce0b | 2.8.14-c23fe91 | 2.8.14-c23fe91 |
| python | 3.12.16 | 3.12.16 | 3.12.16 | 3.12.16 | 3.12.16 | 3.12.16 | 3.12.16 | 3.12.16 |
| web | Apache/2.4.62 (AlmaLinux) | nginx/1.20.1 | OpenLiteSpeed 1.9.6 | Apache/2.4.37 (AlmaLinux) | nginx/1.14.1 | OpenLiteSpeed 1.9.6 | Apache/2.4.62 (CentOS Stream) | nginx/1.20.1 |
| before: the sites answer | pass | pass | pass | pass | pass | pass | pass | pass |
| install.sh | pass | pass | pass | pass | pass | pass | pass | pass |
| steps the docs leave to the admin | pass | pass | pass | pass | pass | pass | pass | pass |
| panel answers over HTTPS | pass | pass | pass | pass | pass | pass | pass | pass |
| sign in with the printed password | pass | pass | pass | pass | pass | pass | pass | pass |
| haproxy -c without warnings | pass | pass | pass | pass | pass | pass | pass | pass |
| HAProxy owns 80 and 443 | pass | pass | pass | pass | pass | pass | pass | pass |
| sites through HAProxy | pass | pass | pass | pass | pass | pass | pass | pass |
| request visible in the panel in 15 s | pass | pass | pass | pass | pass | pass | pass | pass |
| request log in UTC | pass | pass | pass | pass | pass | pass | pass | pass |
| ban: 403, then 200 again | pass | pass | pass | pass | pass | pass | pass | pass |
| challenge page and verification | pass | pass | pass | pass | pass | pass | pass | pass |
| web server logs the real address | pass | pass | pass | pass | pass | pass | pass | pass |
| second install.sh run | pass | pass | pass | pass | pass | pass | pass | pass |
| --front rollback | pass | pass | pass | pass | pass | pass | pass | pass |
| uninstall leaves a valid setup | pass | pass | pass | pass | pass | pass | pass | pass |

## Empty server (`install.sh --install-haproxy --apply-haproxy`)

No web server and no site: only the installation, the panel and the HAProxy configuration are checked.

| Check | ubuntu-24.04-none-install-haproxy | almalinux-9-none-install-haproxy |
|---|---|---|
| system | Ubuntu 24.04.5 LTS | AlmaLinux 9.9 (Chartreuse Bobcat) |
| haproxy | 2.8.30-0ubuntu0.24.04.2 | 2.8.14-c23fe91 |
| python | 3.12.3 | 3.12.16 |
| web | test origin | test origin |
| install.sh | pass | pass |
| steps the docs leave to the admin | pass | pass |
| panel answers over HTTPS | pass | pass |
| sign in with the printed password | pass | pass |
| haproxy -c without warnings | pass | pass |
| HAProxy owns 80 and 443 | - | - |
| sites through HAProxy | - | - |
| request visible in the panel in 15 s | - | - |
| request log in UTC | - | - |
| ban: 403, then 200 again | - | - |
| challenge page and verification | - | - |
| web server logs the real address | - | - |
| second install.sh run | - | - |
| --front rollback | - | - |

## Steps the installer leaves to the administrator

The harness did these by hand, as the installer's output says:

- Server not on UTC: give HAProxy `TZ=UTC` (`haproxy-utc.conf`) and restart it.
- Empty server: `systemctl enable --now haproxy`.
- With `--apply-haproxy`: `systemctl reload haproxy`.

The country and ASN data (`deploy/geoip-update.sh`) was not downloaded in these runs.

## Problems found and fixed on the way

All were found in earlier runs of the same day and are gone in the tables above.

| # | Where | Problem |
|---|---|---|
| 1 | HAProxy 2.4 to 2.8, `--apply-haproxy` | `haproxy -c` warned that `http-request` rules follow a `use_backend` rule |
| 2 | every distribution tried, `--front apply` | refused because of the panel's own backend `st_uaq` |
| 3 | AlmaLinux, CentOS Stream, `--front apply` | refused because of the sample sections in the package's `haproxy.cfg` |
| 4 | seen on Ubuntu 22.04 | `--uninstall --apply-haproxy` failed if `haproxy.cfg` had no rules of the panel |
| 5 | AlmaLinux 8, Apache 2.4.37 | access log showed 127.0.0.1 instead of the visitor (`%h`) |
| 6 | OpenLiteSpeed | a visitor could forge the logged address with an `X-Real-IP` header |
| 7 | empty server | HAProxy was installed but not started, and the printed `reload` failed |
| 8 | Debian 12, OpenLiteSpeed | service is called `lsws` there, not `lshttpd`; switch and rollback failed |

## Not tested

- **cPanel/WHM and LiteSpeed Enterprise**: they cannot be installed in a test root (licence, whole-server installer).
- **systemd**: a stand-in starts the programs from the real unit files. Sandboxing options, `Restart=`, start order, start at boot and timers (certificate sync) are not exercised.
- **SELinux in enforcing mode, firewalld, ufw, csf.**
- RHEL, Rocky Linux, Oracle Linux, CloudLinux: not run.
- Let's Encrypt certificates and real visitors: sites use self-signed certificates and documentation addresses inside a private network.
- The distributions ran on an EL8 kernel, not on their own.
