# HAProxy compatibility

Tested on 24 December 2026 by running each version as a separate process with real requests and real runtime API commands. The server was AlmaLinux 8 (gcc 8.5, OpenSSL 1.1.1k, Lua 5.3.4).

## Support matrix

"OK" means tested without a code change. "Fixed" means it failed at first and passes with the current code. "Template" means it needs the `txn.pq` lines from `tests/haproxy/templates/url-key.cfg`.

| | 1.8.27 | 2.4.36 | 2.6.39 | 2.8.35 | 3.0.35 | 3.2.31 |
|---|---|---|---|---|---|---|
| Config check, start | OK | OK | OK | OK | OK | OK, one warning |
| Rules: ban, allow, country, ASN, bot, UA, URL, challenge, rate limits | OK | OK | OK | OK | OK | OK |
| Lua fingerprint and challenge page | OK | OK | OK | OK | OK | OK |
| Log parsing: normal, TLS, IPv6, bad requests, timeouts | OK | OK | OK | OK | OK | OK |
| Log parsing: HTTP/2 | OK | Fixed | Fixed | Fixed | Fixed | Fixed |
| Log parsing: `GET http://host/path` | Fixed | Fixed | Fixed | Fixed | Fixed | Fixed |
| URL and UA + path rules, `GET http://host/path` | Template | Template | Template | Template | Template | Template |
| URL rules, HTTP/2 | OK | Template | Template | Template | Template | Template |
| `show info`, `show map`, `add` / `set` / `del` / `clear map` | OK | OK | OK | OK | OK | OK |
| `get map` with spaces, `;` or `\` in the key | Fixed | Fixed | Fixed | Fixed | Fixed | Fixed |
| Commands ending in `<<` | OK | Fixed | Fixed | Fixed | Fixed | Fixed |
| Reload: new worker noticed, maps read from file | OK | OK | OK | OK | OK | OK |
| `show table` (not used by the panel) | OK | OK | OK | OK | OK | OK |
| `prepare map` (not used by the panel) | not available | OK | OK | OK | OK | OK |

Not tested:

- other releases, including 2.0, 2.2, 3.1 and 3.3 or later
- distribution packages and builds with OpenSSL 3 or Lua 5.4
- HTTP/3
- IPv6 listeners (IPv6 visitor addresses were tested)
- systemd integration, and the reload the panel triggers through `systemctl`
- performance and long-running stability

HAProxy 1.8 no longer receives fixes. It is the test baseline, not a recommendation for new installations.

## Builds

1.8.27 is the system package. The others were built from the haproxy.org source archives after checking their SHA-256 sums, with these options:

    TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE2=1 USE_LUA=1

All five accepted the system Lua 5.3.4. The 1.8.27 package uses PCRE 8.42, the others PCRE2. The complete set of live patterns compiled on every version.

## Differences that matter

**Full addresses in URLs.** With HTTP/2 on 2.4 and later, and with `GET http://host/path` on every version, HAProxy's `url` value is the whole address instead of the path. A rule key of host + `url` then does not match, and the request passes. On 2.4 and later this also works with unencrypted HTTP/2 on the plain HTTP port, even when the TLS port only offers `http/1.1`. The panel therefore builds its keys from `txn.pq`, which holds path and query on every version. It must be a `set-var`, because 1.8 ends a `%[...]` expression at the first `]`.

The panel writes these lines itself (`rs/src/order.rs`). A configuration from an older panel version still has `%[url]`; saving the decision order once rewrites it.

**Fingerprints change on upgrade.** HAProxy 2.4 and later do not pass the `Connection` header to Lua, so a client that sends it gets a different fingerprint than on 1.8. Existing fingerprint bans may stop matching after an upgrade. New installations avoid this by adding `connection` to the `IGNORE` table in `hpm.lua`; doing that on a running 1.8 installation changes its existing fingerprints.

**Log time zone.** The panel reads log times as UTC, while HAProxy writes local time. On a server in another zone, events are shifted by the offset. Start HAProxy with `TZ=UTC` in its environment. `setenv TZ UTC` inside `haproxy.cfg` has no effect on any tested version.

**Lua warning on 3.2.** HAProxy asks for `tune.lua.bool-sample-conversion`. The setting makes no difference to `hpm.lua`. Older versions reject the keyword, so leave it out of a shared template.

**Smaller differences.**

- Bad requests are logged with 0 bytes on 2.4 and later. 1.8 logs the size of the error page.
- An oversized request header gives status 431 on 3.2 and 400 on the others.
- 2.4 answers 400 to `GET http://host?query` (no slash after the host).
- `show table` has an extra `shard=` field from 2.8.
- `show map` without a file name adds `curr_ver` and `next_ver` from 2.4, and `entry_cnt` from 2.6.

## Running the tests

    tests/haproxy/build.sh 2.8.35 3.0.35
    python3 tests/haproxy/run-compat.py
    python3 tests/haproxy/run-compat.py 3.0 --raw

Without version arguments, the script tests `/usr/sbin/haproxy` and every build under `/opt/gw-haproxy-test/`. Six versions take about 80 seconds.

`--raw` also prints the literal answers that differ between versions.

The scripts must run as root and need the built program (`cargo build --release --manifest-path rs/Cargo.toml`): the test configuration comes from `serverperimeter snippet` and made-up lists. `--maps DIR` also loads copies of a server's real maps. Test instances listen on 127.0.0.1, ports 28080, 28443 and 28444, and use their own socket and maps under `/opt/gw-haproxy-test/run/`; delete that directory when you are done.
