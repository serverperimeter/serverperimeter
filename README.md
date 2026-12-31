# ServerPerimeter

ServerPerimeter is a web panel for one HAProxy server. It reads the HAProxy request log, shows who is visiting your sites, and
lets you block an address, ask it to pass a browser check, or allow it. Rules are written to HAProxy through its admin socket.
The interface is available in English, Turkish and German.

A simple mode shows the state of your sites. An advanced mode adds detailed screens for traffic, bots, countries, address patterns
and the server itself.

## Two editions

This repository is the open core. It builds and runs on its own.

| | Open core | Program from serverperimeter.com |
|---|---|---|
| Overview, live log, history, rules, allowlist, decision order, rate limit | yes | yes |
| Countries, page addresses, bots, user agents, robots.txt | yes | yes |
| Users and roles, two-step verification, audit log, backup | yes | yes |
| Attack detection, suggested rules, preview of a rule's effect, relation graph of addresses, threat lists, AbuseIPDB blocking, Googlebot, data centres, reverse DNS, cases, daily summary, AI agents (MCP), memory, MySQL | no | with a licence, 9 USD a month per server |

The packaged program contains the closed modules as well; they stay off without a licence.

## Requirements

- RHEL, AlmaLinux, Rocky Linux, CentOS Stream, CloudLinux or Oracle Linux 8, 9 or 10; Debian 12 or 13; Ubuntu 22.04, 24.04 or 26.04
- HAProxy with Lua in front of the web server. If a web server holds ports 80 and 443 now, the installer can put HAProxy there
- x86_64; the panel is one program without further packages
- Root access; the panel itself also runs as root

## Install

The packaged program, as root:

```bash
curl -fsSL https://install.serverperimeter.com | bash
```

It looks at the server, says what it will do and asks before it changes anything. Then open `https://<server>:6969/`.
Details: [docs/install.md](docs/install.md). Licences: [docs/install.md](docs/install.md#licence).

## Build the open core yourself

Needs Rust, the target `wasm32-unknown-unknown`, `wasm-bindgen` 0.2.131 and Node.js 22. Build on a system with glibc 2.28 (EL 8) if the
program should run on every supported system.

```bash
./make-release.sh                       # release/serverperimeter-<version>.tar.gz
tar -xzf release/serverperimeter-*.tar.gz && cd serverperimeter-*/
./install.sh --front plan               # shows what it would do, changes nothing
```

## Documentation

| Document | Content |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | Using the panel |
| [docs/kullanim-kilavuzu.md](docs/kullanim-kilavuzu.md) | Using the panel, in Turkish |
| [docs/install.md](docs/install.md) | Installing, connecting HAProxy, upgrading, removing |
| [docs/opnsense.md](docs/opnsense.md) | The package for OPNsense |
| [docs/mcp.md](docs/mcp.md) | Connecting AI agents |
| [docs/haproxy-compat.md](docs/haproxy-compat.md) | Tested HAProxy versions |

## Contributing and licence

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems by e-mail, see [SECURITY.md](SECURITY.md).

ServerPerimeter's open core is free software under the [GNU Affero General Public License, version 3](LICENSE). The packaged program
also contains closed modules under [these terms](https://serverperimeter.com/terms). Code and data of others:
[THIRD-PARTY.md](THIRD-PARTY.md). The licence covers the code, not the name: please call a changed version something other than
ServerPerimeter.
