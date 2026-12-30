# Testing

| What | Command | Needs |
|---|---|---|
| Unit tests | `cargo test --manifest-path rs/Cargo.toml` | Rust |
| Translations | `cd web && npm run i18n` | Node.js |
| HAProxy versions | `python3 tests/haproxy/run-compat.py` | root, the built program, HAProxy |
| Distributions and web servers | `tests/distro/run.sh ubuntu-24.04 --web nginx` | the built program and `static/dist`, root, internet access, about 1 GB per running instance |
| Real servers | `tests/cloud/run.sh gw-u24-ols all`, then `tests/cloud/panel.py gw-u24-ols` | the built program and `static/dist`, a DigitalOcean token; for real host names also a Cloudflare token and acme.sh. Costs money while servers exist |
| End to end | `cd web && npm run e2e` | root, a running panel, Chrome |

Run the commands from the project directory. Run `npm install` in `web/` once before the Node.js commands.

The built program is `rs/target/release/serverperimeter`:

    cargo build --release --manifest-path rs/Cargo.toml
    cd web && npm run build      # one WASM file from web/ui (Rust); needs the target wasm32-unknown-unknown and wasm-bindgen

The tests of whole servers pack the same files as `make-release.sh`. `SP_BINARY=FILE` makes them take another build.

## Unit tests

    cargo test --manifest-path rs/Cargo.toml
    cargo test --manifest-path rs/Cargo.toml scope::

The second form runs one module.

## Translations

`npm run i18n` compares the language files in `web/src/locales/`: missing keys, placeholders that differ, and keys the code uses but no file defines.

## HAProxy versions

`tests/haproxy/` starts separate HAProxy processes on local ports and sends them real requests. Their configuration is the one the program writes, with small made-up lists. The live HAProxy is not touched. `--maps /etc/haproxy/hpm` also compiles the patterns of a server's own rules. See [haproxy-compat.md](haproxy-compat.md) for the builds, the options and the results.

## Distributions and web servers

`tests/distro/` runs `install.sh` on other distributions without containers or virtual machines. It unpacks a distribution's root filesystem, installs HAProxy, rsyslog and a web server with three sites from the real package repositories, installs the panel, and then behaves like an administrator and a visitor. Results: [tests/distro/RESULTS.md](../tests/distro/RESULTS.md).

    tests/distro/self-test.sh
    tests/distro/run.sh almalinux-9 --web apache
    tests/distro/run.sh ubuntu-24.04 --web nginx --front apply
    tests/distro/run.sh debian-12 --web none --keep --bridge 7443
    tests/distro/matrix.sh -j 4

## Real servers

`tests/cloud/` repeats the same checks on virtual servers that are created for the run and deleted afterwards. This covers
what an isolated root cannot: a real kernel firewall, SELinux, a reboot, a public address, and host names with real
certificates, one of them behind Cloudflare. Results: [tests/cloud/RESULTS.md](../tests/cloud/RESULTS.md).

    cd tests/cloud
    python3 do.py key-add && python3 do.py up gw-u24-ols gw-rocky10-nginx
    ./run.sh gw-u24-ols prepare && ./run.sh gw-u24-ols main
    python3 panel.py gw-u24-ols
    python3 domain.py up gw-u24-ols
    ./run.sh gw-u24-ols end
    python3 domain.py down && python3 do.py down && python3 do.py key-del

| Script | |
|---|---|
| `do.py up\|list\|down\|key-add\|key-del` | Creates and deletes servers. It only touches servers tagged `gw-test`. `do.py` without arguments lists the combinations |
| `run.sh <name> prepare\|push\|main\|end\|all` | `prepare` installs the web server and three sites and copies the program; `push` only copies the program; `main` installs, switches and reboots; `end` rolls back and uninstalls |
| `panel.py <name> [word...]` | Everything the panel does, on a server where `main` has run: all checks, or those whose name holds one of the words. See below |
| `load.py <name> <generator> [seconds]` | Requests per second through HAProxy with the panel's rules, and whether the panel keeps up. The second server sends the requests and needs `wrk` |
| `domain.py up\|down\|list` | Two host names per server in the test zone, certificates by DNS validation, a site for each on the server, then requests as a visitor. It only touches records that start with `gwt-` |
| `ssh.sh <name> [command]` | A shell or one command on a server |

The tokens are read from `/root/.gw-do-token` and `/root/.gw-cf-token` and never leave this machine. Run `end` before a
second `main`: `main` records the state before the install, and `end` compares against it. `python3 do.py list` must print
no servers when you are done.

### Checks of the panel

`panel.py` uses the panel through its HTTP API and visits the test sites, then compares the answers with the map files, the
database and the running HAProxy. Services on the internet (AbuseIPDB, Telegram, the threat lists, Google) are small
stand-ins on the test server. It changes settings and restarts and reboots the server: use it on test servers only.

    python3 panel.py --list                       names of the checks; needs no server
    python3 panel.py --routes                     GET addresses, read from rs/src; needs no server
    python3 panel.py gw-u24-ols backup MCP        only these checks
    SP_BINARY=../../rs/target/debug/serverperimeter python3 panel.py gw-u24-ols

The last form replaces the installed program first. A debug build reports locks that were taken in opposite orders, and the
check "order of the locks" fails if there were any. One check asks every GET address of the program and lists each one that
answers with a server error. A route with a placeholder that `routes.py` has no value for stops the script, so that new
addresses are not left out.

The paid modules need a licence for the test server: the vendor's key in `/root/.sp-licence-key` and the signing tool
(`cargo build --release --manifest-path rs/Cargo.toml --bin sp-licence`). MySQL is installed on one server only,
`gw-deb13-apache` or the one in `SP_MYSQL`; on servers without it the check is that the page is hidden.
Results are in `tests/cloud/results/<name>-panel/`.

## Distribution scripts

| Script | |
|---|---|
| `run.sh <distribution> --web apache\|nginx\|openlitespeed\|none` | One combination: prepare, install, check, remove. `run.sh` without arguments lists the options |
| `matrix.sh [-j N] ["<run.sh arguments>"...]` | Several combinations, one table |
| `enter.sh <name> [--net] -- command` | A command in a running instance, or in a fresh copy that is deleted afterwards |
| `push.sh <name>` | Copies the current program files to `/gw/payload` of a running instance |
| `payload.sh <directory>` | Puts together what a release contains |
| `stop.sh <name>\|--all` | Ends an instance. Can be repeated |
| `rootfs.sh <distribution> [--refresh]` | Downloads and unpacks a root filesystem |
| `self-test.sh` | Proves that commands run in the test root and change nothing on the machine |

Distributions: `ubuntu-22.04`, `ubuntu-24.04`, `debian-12`, `almalinux-8`, `almalinux-9`, `centos-stream-9`.

Without `--front apply`, HAProxy already stands in front and the web server listens on `127.0.0.1:9080` and `9443`. With it, the web server owns ports 80 and 443, and the installer has to change that and undo it again. `--keep --bridge 7443` leaves the instance running and shows its panel on `https://127.0.0.1:7443/` of the machine; the user name and password are printed.

Each instance has its own mount, process, host name and network namespaces. It can use ports 80, 443, 514 and 6969 without touching those of the machine, and it has no route out: package managers inside download through a small proxy that refuses private addresses and the machine's own. Everything is stored in `/opt/gw-distro-test`; to free the space, run `stop.sh --all` and delete that directory.

Not covered, because it cannot run this way: systemd itself (a stand-in reads the unit files and starts the programs; timers are only recorded), SELinux in enforcing mode, firewalls, cPanel/WHM, and LiteSpeed Enterprise.

## End to end

The tests in `web/tests/e2e/` use the running panel the way people do: a headless Chrome for the screens, HTTP requests for the API. A run takes about a minute and a half.

    cd web
    npm run e2e
    npm run e2e -- roles
    SP_URL=https://127.0.0.1:7443 npm run e2e

The second form runs only the files with "roles" in their name.

| Variable | Default | |
|---|---|---|
| `SP_URL` | `https://127.0.0.1:6969` | Address of the panel. The certificate is not checked. |
| `CHROME_PATH` | `/usr/bin/google-chrome-stable` | Chrome or Chromium |

Run them on the panel's own server, as a user who may run `serverperimeter`, because the test admin is created there. `SP_URL` must point to the panel that uses the same database. The panel needs at least one admin of its own. A second run does not start while one is in progress.

| File | Checks |
|---|---|
| `login.test.mjs` | sign-in, wrong password, sign-out, redirect and 401 without a session, lock after five failures |
| `screens.test.mjs` | every screen in both modes and the IP profile, at 1440 and 390 pixels: content, no errors or failed requests, no sideways scrolling |
| `roles.test.mjs` | what viewers, operators and users limited to one site can see and do |
| `keys.test.mjs` | API keys and MCP |
| `panel.test.mjs` | settings sections, languages, status and suggestions in simple mode |

The lock test is skipped unless `SP_URL` is a loopback address. From any other address the failures would lock that address too.

### What a run writes

- Users named `e2e.…`, deleted again.
- One API key named `e2e-key`, revoked. Revoked keys stay in the database and in `key list`.
- One rule: `203.0.113.250` is blocked for one hour, then the block is undone. The address is reserved for documentation (RFC 5737), so no visitor has it. The removed rule stays in the rule history.
- Audit log entries for all of the above and for the failed sign-ins. They also count in the daily summary.

The tests do not change the global mode, settings, allowlist or plugins, and they do not restore backups. The checks for forbidden writes send values the panel would reject anyway.

Tests clean up after themselves. At the end the runner removes any remaining `e2e.` users, `e2e-` keys and rules in `203.0.113.0/24`, and prints what it removed. It always removes `e2e.admin` there. Do not use these names or this network for anything else. If a run was killed, the next one cleans up first. To do it by hand:

    ./serverperimeter user list
    ./serverperimeter user del e2e.admin
    ./serverperimeter key list
    ./serverperimeter key revoke <id>

`user del` refuses to delete the last admin. A session of a user deleted this way can stay valid for up to five seconds.
