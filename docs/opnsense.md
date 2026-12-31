# ServerPerimeter on OPNsense

The package adds the panel to an OPNsense firewall that serves its sites through the HAProxy plugin. The rules are kept in the HAProxy settings of OPNsense: saving there, upgrades and the configuration backup keep them.

## Requirements

| | |
|---|---|
| OPNsense | 26.7, amd64 |
| HAProxy plugin | `os-haproxy` 5; installed along when it is missing |
| Sites | Public services of the type HTTP / HTTPS |
| Memory | 2 GB or more |

## Install

As root on the firewall:

```
fetch -qo - https://install.serverperimeter.com/opnsense.sh | sh
```

Then in OPNsense, **Services: ServerPerimeter**:

1. Tick **Enable the panel** and press **Apply**.
2. Press **New administrator password** and note it; it is shown only once.
3. Choose the sites under **Protected sites** and save.
4. **Open the panel**. It answers on port 6969. The firewall rules decide who reaches it; do not open it to the internet.

![The ServerPerimeter page in OPNsense: the panel's settings and the list of protected sites. The sites are examples](opnsense.png)

The same line upgrades. Rules and history stay.

## Sites on ports 80 and 443

After installation the web GUI of OPNsense itself answers on 443 and redirects from 80, so HAProxy cannot use these ports. Restarting does not change that. Move the GUI first:

1. Allow the new port, for example 4443, in the firewall rules for the address you manage the firewall from.
2. Under **Services: ServerPerimeter** press **Move the web GUI** and open the address it shows. If nobody opens it within two minutes, the GUI goes back to its old port.
3. Under **Services: HAProxy** create public services that listen on `0.0.0.0:80` and `0.0.0.0:443`, and allow both ports in the firewall rules.
4. Choose the new services under **Protected sites**.

## Licence

A licence for a firewall is bound to the device, not to its address. Buy it for the address the firewall has now, then press **Get the licence for this server** under **Settings → Licence** in the panel. From then on the address may change as often as it likes.

For new hardware, transfer the licence on the [account page](https://serverperimeter.com/account) and press the button on the new device.

## Good to know

- **Rules of your own come first.** Actions linked to a public service in OPNsense run before ServerPerimeter is asked. A blocked visitor still gets your redirect; the page names such actions next to the site.
- **Changes that wait.** While HAProxy has changes in OPNsense that are not applied, the panel does not touch its configuration and says so. Apply them, then save again.
- **HAProxy's own log page** in OPNsense no longer lists the requests of protected sites; the panel receives them. They are kept for eight days, at most about 2.5 GB, in `/var/db/serverperimeter`.
- **Country and network data** is fetched when the panel first starts. For a monthly update add a cron job under System: Settings: Cron with the command "Update the country and network data of ServerPerimeter".
- **After renaming a public service** save the protected sites once more.
- **Memory and MySQL pages** are for Linux and do not appear.

## Remove

```
pkg delete os-serverperimeter
```

This takes the rules out of the HAProxy settings first. Data stays in `/var/db/serverperimeter` and `/usr/local/etc/serverperimeter`; delete the folders if you do not need it.

## Build the package

`opnsense/make-package.sh` packs a program built for `x86_64-unknown-freebsd`; its first lines say how.
