# ServerPerimeter user guide

This guide is for the person who runs the panel: who looks at it every day, answers an attack, and gives access to
colleagues. To install the panel, see [install.md](install.md). A Turkish version of this guide is in
[kullanim-kilavuzu.md](kullanim-kilavuzu.md).

Words in **bold** are labels as they appear on the screen in English. If your administrator changed the product name, you see
that name instead of ServerPerimeter.

## Contents

1. [First day](#1-first-day)
2. [Handling an attack](#2-handling-an-attack)
3. [Sites](#3-sites)
4. [Accounts](#4-accounts)
5. [API keys and AI agents](#5-api-keys-and-ai-agents)
6. [Alerts and the daily summary](#6-alerts-and-the-daily-summary)
7. [Backup and restore](#7-backup-and-restore)
8. [Audit log and undo](#8-audit-log-and-undo)
9. [Language, time zone and product name](#9-language-time-zone-and-product-name)
10. [Plugins](#10-plugins)
11. [Advanced screens](#11-advanced-screens)
12. [Troubleshooting](#12-troubleshooting)
13. [Glossary](#13-glossary)
14. [Licence](#14-licence)

## 1. First day

### Sign in

1. Open `https://<server>:6969/`. The port can be different on your server.
2. If the panel uses its self-signed certificate, the browser shows a warning. Your administrator can set another certificate
   on the setup page.
3. Enter your user name and password. The first admin's password is printed once by the installer.
4. If you turned on two-step verification, also enter the code from your phone. The code field appears for everyone as soon
   as one user has turned it on; leave it empty if you have not.

A session lasts 30 days, or until you sign out. After the first sign-in, change your password and turn on two-step
verification; see [Accounts](#4-accounts).

### Check the setup (admin)

The setup page checks whether the panel can reach HAProxy. Open **Settings → General → Open setup check**, or go to `/setup`.

| Step | What you do |
|---|---|
| **Environment check** | See whether the HAProxy socket, log file, map directory, certificate and ports work. **Change** edits a path, **Check** tests it. Saved paths take effect after a restart; the page shows the command |
| **Alerts** | Enter a Telegram bot token and chat ID. Optional |
| **Language and time** | Choose the language, time zone and product name |
| **Plugins** | Choose the server monitoring screens you want |

You can continue with failed checks, but the related screens will not work.

### The Status screen

**Status** is the first screen in simple mode. The sentence at the top is the summary: **Everything is fine**, or the number
of things that need attention. The list under **Needs attention** says what they are:

- the global mode is not normal,
- a site has a problem,
- a site gets far more requests than usual (3 times, unless the administrator changed the factor),
- suggested rules are waiting,
- 1% or more of all requests end with a server error.

**look** opens the related screen. The rest of the screen shows:

| Part | Meaning |
|---|---|
| **Requests**, **Blocked**, **Asked to verify**, **Server errors**, **Response time** | Numbers for the time window chosen in the top bar: 1, 5, 15, 30 or 60 minutes |
| **What happened to incoming requests** | How many passed, were asked to verify, or were blocked |
| **Today and yesterday** | From midnight until now, against the same hours yesterday |
| **What was done in the last 24 hours** | Rule, allow and mode changes made by people, up to 20 entries. **Undo** reverts an entry where that is possible |

### The decision strip

The strip under the top bar is live. Each bar is one second, and its height is the number of requests.

| Colour | Meaning |
|---|---|
| Blue | Passed |
| Red | Blocked |
| Yellow | Asked to verify |
| Pink | Server error |

Point at a bar to see its numbers.

### Simple and advanced mode

Use the **Simple** / **Advanced** switch at the bottom of the menu.

| | Simple | Advanced |
|---|---|---|
| Screens | **Status**, **Attacks**, **Blocked and allowed**, **Sites**, **Settings** | 23 screens in 6 groups; see [Advanced screens](#11-advanced-screens) |
| For | Daily checks and decisions | Investigation and detailed rules |
| Adding a rule | The effect is shown first (with a licence) | Several screens offer a preview (with a licence), but **Quick ban** does not |

A new user starts in simple mode. The choice is stored per user in the browser, so another browser can start in the other mode.

**Search or command** in the menu (Ctrl K) finds a screen by name. Type an IP address there to open its profile.

### The tour

The first time you open **Status** in simple mode, a short tour shows five parts of the panel. **Skip** or Esc closes it.
**Show the tour again** at the bottom of **Status** restarts it.

## 2. Handling an attack

### Apply a suggested rule

1. Open **Attacks**. **Suggested rules** are derived from the last 60 minutes. None of them is applied until you confirm.
2. Read the reason and the numbers, then press **Apply**.
3. The window **Add this rule?** shows what the rule does, whom it affects, on which sites, and how long it lasts. Below that
   is its effect on the last 60 minutes of requests.
4. Check two things: whether **verified search bots are also affected**, and whether the sites and the number of requests are
   what you expect.
5. Press **Block** or **Ask to verify** to add the rule, or **Cancel**.
6. If it was a mistake, press **Undo** in the message that appears. The message stays for 10 seconds. After that, use
   **What was done in the last 24 hours** on **Status**.

The preview describes the past, not the future. If it says the effect could not be measured, you can still add the rule, but
nobody knows how many requests it will affect.

### Decide about one address

1. In **Attacks → Suspicious addresses**, press **What should I do?** next to the address. Or type an address under
   **Blocked and allowed → Ask about an address**.
2. Read who the address belongs to, what it did in the last 60 minutes, and its **Bot likeness**: 0 is human-like, 100 is
   bot-like.
3. **Suggestion** is the panel's advice. You can choose something else.
4. Press **Allow**, **Ask to verify** or **Block**. You see the same preview as above. For **Block** and **Ask to verify**
   you can choose the duration.

**Suspicious addresses** lists at most 30 addresses with a score of 60 or more. An address marked as protected cannot be
blocked: the server's own addresses, private networks and Cloudflare are always protected.

### What the three decisions mean

| Decision | What the visitor sees | Use it when |
|---|---|---|
| **Block** | Error 403 on every request that matches | You are sure |
| **Ask to verify** | A short browser check. A real browser passes on its own; simple bots do not. A visitor who passes is not asked again for 24 hours, unless the administrator changed this | You are not sure, or real people may use the same network |
| **Allow** | Nothing. No block, check or rate limit applies to the address | It is your office, a partner or a monitoring service |

Blocks count before checks: an address that is blocked never sees the check. **Allow** does not help while **Block everyone**
is on. An address allowed from this window stays allowed until someone removes it.

The rule lasts as long as you choose. "Removed automatically after 7 days without a request" means that the count starts again
each time the rule stops a request, so an attacker who keeps trying stays blocked.

### Verified search bots

A search bot cannot pass the browser check, so for it **Ask to verify** works like a block. If the preview says that verified
search bots are affected, search engines may be unable to read those pages. Do not apply the rule unless you accept that. In
the default decision order, verified Google crawlers pass before the block rules. Other search engines do not, unless an
operator sets them to **Allow** on the advanced **Bots** screen.

### Remove a rule

1. Open **Blocked and allowed**. **Active rules** lists them all; the filter searches the address, note and site.
2. Press **Remove** and confirm.

Entries marked "automatic" were added by the panel itself, for example by a trap address. Despite the name of the screen,
allowed addresses are not in this list. To see or remove them, use the advanced **Allowlist** screen.

### Global mode

The button in the top bar shows the current global mode. Only an admin can change it.

| Mode | Effect |
|---|---|
| **Normal** | The rules apply |
| **Allow everyone** | No rule applies and everyone gets through. Use it for a short time, to find out whether the panel is blocking real visitors |
| **Block everyone** | Every site answers 403 to everyone except the listed addresses, search engines included. The address you are using is added to the list automatically |

A banner stays on the screen until the mode is normal again. To go back, choose **Normal**; **Undo** does not
work for the mode.

## 3. Sites

**Sites** shows one card per site that had traffic in the last 5 minutes. Sites with a problem come first. `www.example.com`
and `example.com` count as one site.

A site is marked **problem** when one of these is true in the last 5 minutes:

- at least 2% of its requests, and at least 3, ended with a server error,
- 95 of 100 requests were not answered within 2 seconds (counted from 10 requests),
- on servers with LiteSpeed PHP: PHP processes are stuck, or there are 30 or more of them.

The card lists the reason. **Details** opens the page of the site:

| Part | Content |
|---|---|
| **Last 24 hours** | Requests per hour, with the blocked part |
| **Why requests were blocked** | The five most frequent reasons |
| **Suggested rules** | Only suggestions for this site, with **Apply** |
| **Rules for this site only** | With **Remove**. A line below says how many rules for all sites also apply |

A number with "at most" is an upper limit: the panel only has exact block counts for the 30 most blocked host names.

The panel takes the list of sites from cPanel. On a server without cPanel it uses the host names entered under
**Settings → General → Sites**. If that list is empty, it reads the virtual hosts of the web server on the same server (Apache,
nginx, OpenLiteSpeed or LiteSpeed). Only if there are none does it find sites from traffic: a host name counts as a site after
successful responses in at least 3 different hours, or at least 50 of them, within the last 7 days. The screen shows the sites
that had requests in the last 5 minutes.

Without cPanel the accounts are unknown, so resource use per account is not shown. WordPress detection and writing the IndexNow
key work only for sites whose folder was read from the web server configuration.

## 4. Accounts

An admin manages accounts under **Settings → Users**. Everyone manages their own under **Settings → My account**.

### Roles

| | Viewer | Operator | Admin |
|---|---|---|---|
| See traffic, attacks, rules and the audit log | yes | yes | yes |
| Preview the effect of a rule | yes | yes | yes |
| Change own password, two-step verification and sessions | yes | yes | yes |
| Add and remove rules and allowed addresses, undo rule changes | no | yes | yes |
| Write IP notes and cases, watch an address, send a test alert | no | yes | yes |
| Change country, bot, reverse DNS, user agent and URL protection rules, and the decision order | no | yes | yes |
| Undo a setting change | no | no | yes |
| Change the global mode | no | no | yes |
| Change the rate limit, verification settings, threat lists, automatic defence and AbuseIPDB settings | no | no | yes |
| End processes, restart services, stop MySQL queries | no | no | yes |
| Users, API keys, alerts, panel access, plugins, AI agents, backup, setup page | no | no | yes |

An operator can change the decision order for all sites, and saving it reloads HAProxy. Give this role only to people you trust
with that. Some advanced screens show buttons that your role does not allow; the panel then answers "You do not have permission
for this action."

### Add or change a user (admin)

1. Open **Settings → Users** and press **Add user**.
2. Enter a user name (2 to 32 letters, digits, dots, hyphens or underscores), a role and a password of at least 10 characters.
3. To limit the user to certain sites, enter them under **Sites**. Leave it empty for all sites.
4. Press **Save**.

**Edit** changes the role, the sites or the password. **Disable sign-in** closes an account without deleting it and ends its
sessions. The last admin who can see all sites cannot be deleted, disabled or given a lower role.

### Accounts limited to some sites

A user with one or more entries under **Sites** works only with those sites. `example.com` also covers `www.example.com`.

| | Limited account |
|---|---|
| Screens | **Status**, **Attacks**, **Blocked and allowed**, **Sites**, the page of each site, and **Settings** |
| Numbers | Calculated only from requests to its own sites |
| Not available | Advanced mode, the decision strip, **Quick ban**, global mode, command search, full IP profiles |
| Rules it sees | Only rules tied to one of its sites |
| Rules it can add (operator) | Country blocks and address (URL) rules for its own sites. In the panel this means **Apply** on a suggestion for one of its sites |
| Rules it cannot add | IP, network, network owner and fingerprint rules, because they affect every site |
| Undo and remove (operator) | Only rules of its own sites |
| Audit log | Changes to its own sites and its own sign-ins. Other people appear as "Panel" |

**What should I do?** still explains an address, but offers no buttons. An admin limited to sites has operator rights only. In
**Settings**, only **My account** and **Audit log** work for a limited account. The other sections, including **General**, which
opens first, show an error. To change the language, use the selector at the bottom of the menu.

### Change your password

1. Open **Settings → My account**.
2. Under **Change my password**, enter the current password and the new one twice (at least 10 characters).
3. Press **Change password**. Your other devices are signed out.

### Two-step verification

1. Open **Settings → My account** and press **Turn on two-step verification**.
2. Scan the QR code with an authenticator app, or type the key by hand.
3. Enter the 6-digit code and press **Confirm**. Your other devices are signed out.

To turn it off, enter a valid code and press **Turn off**. If a user lost their phone, an admin opens the user with **Edit** and
presses **Turn off two-step verification**. There are no recovery codes.

### Sessions

**My open sessions** lists your devices with IP address and last use. **Sign out** ends one of them, **Sign out other devices**
ends all but the current one. An admin sees the sessions of all users under **Settings → Users → All sessions**.

### Lockout

After 5 failed sign-ins within 15 minutes, the panel refuses further attempts for that user name and for that IP address. The
sign-in page says how many minutes are left, 15 at most. Attempts made during the lockout do not extend it. Failed sign-ins are
in the audit log.

### Reset a password on the server

Someone with root access can do this without knowing the old password:

```bash
cd /opt/serverperimeter
./serverperimeter user list
./serverperimeter user passwd admin
```

The command asks for the new password and ends the user's sessions. It does not turn off two-step verification and does not
end a lockout. If the only admin lost their phone, create a second admin and turn off the first one's two-step verification
from there:

```bash
./serverperimeter user add rescue --role admin
```

## 5. API keys and AI agents

### API keys (admin)

Scripts use an API key instead of a password.

1. Open **Settings → Users** and scroll to **API keys**.
2. Press **New key**. Enter a name, a role and, if needed, the sites it may see.
3. Press **Create key** and copy the key. It is shown only once.

Give every script its own key: the audit log shows the key's name, and **Revoke** then stops only that script. Revoking cannot
be undone. If the panel access list is not empty, the machine using the key must be on it.

### Connect an AI agent (MCP)

An agent such as Claude Code can read the state of your sites and, if you allow it, add rules. The settings are under
**Settings → AI agents (MCP)**. The configuration for each kind of client and the list of tools are in [mcp.md](mcp.md).

1. Create an API key with the viewer role.
2. Copy the configuration from **Connect an agent** and put your key in it.
3. Ask the agent for the state of the panel.

| Safety switch | Default | Meaning |
|---|---|---|
| **Let agents connect** | on | When off, no key can use the MCP address |
| **Let agents make changes** | off | When off, agents can only read, whatever their role |
| **Longest rule duration** | 7 days | Limit for the rules an agent adds |
| **Most changes in 10 minutes** | 20 | Counted per key |

An agent can do no more than its key. With an operator key and changes turned on, it can block real visitors on live sites if it
is wrong. Keep your agent's own confirmation question turned on.

## 6. Alerts and the daily summary

### Telegram alerts (admin)

1. In Telegram, talk to @BotFather and send `/newbot`. It gives you a token.
2. Add the bot to the group that should receive alerts, or send the bot a message.
3. Open **Settings → Alerts**. Enter the **Bot token** and the **Chat ID**. Group IDs start with a minus.
4. Tick **Alerts enabled** and press **Save**.
5. Press **Send test message**.

| The panel sends a message when | Default |
|---|---|
| all sites together get this many requests per second | 150 |
| this share of a site's requests in 5 minutes ends with a server error (from 20 requests and 5 errors) | 5% |
| one address sends this many requests in a minute and is not covered by a rule | 300 |
| a site or path gets this many times its usual requests | 3 |
| a site has a serious problem (10% server errors, or response time above 5 seconds) | fixed |

The same alert is sent at most once every 15 minutes. You can change the first four values on the same page.

Users whose numeric Telegram ID is listed under **Allowed users** can send commands in that chat. Anyone on this list can block
addresses, so keep it short.

| Command | Does |
|---|---|
| `/stats`, `/top`, `/health`, `/anomalies` | Show traffic, busiest addresses, site health, unusual traffic |
| `/ban <address> [duration]` | Blocks an address or network |
| `/unban <rule number>` | Removes a rule |
| `/help` | Lists the commands |

### Daily summary

Under **Settings → Daily summary**, an admin can have yesterday's numbers sent once a day: requests, blocked requests, server
errors, response time, added rules, failed sign-ins and the busiest sites. It is off at first.

1. Tick **Send yesterday's summary every day** and choose the hour. The default is 09:00 in the panel time zone.
2. Choose where it goes: Telegram (the same chat as alerts), webhook or email.
3. Check **Preview**. It is built from real data and shows the exact message.
4. Press **Save**. **Send now** saves and sends at once.

Email goes through the mail server on the same machine (127.0.0.1:25). Nothing is sent for a day without traffic. The webhook
address is not on this page: open any IP profile, then **Automation settings (threshold, daily digest, webhook)** under
**Threshold alerts**.

## 7. Backup and restore

**Settings → Backup** is for admins who can see all sites.

### What is in a backup

| In the file | Only if you ask for it | Not in the file |
|---|---|---|
| Block and verification rules | Users and API keys (passwords and keys only as hashes) | Statistics and request logs |
| Allow entries added by hand | Secret keys: Telegram token, AbuseIPDB keys, webhook address and, together with users, their two-step verification secrets | Audit log |
| Protection settings, alerts, panel access list, panel settings | | Open sessions |
| IP notes, watch list and cases | | Downloaded block lists, and allow entries given automatically to verified bots; the panel creates them again |

The file also does not contain `config.json` (paths and ports), `haproxy.cfg` or the TLS certificate. For a full copy of the
server, follow the backup section of [install.md](install.md#backup).

### Download a backup

1. Open **Settings → Backup**.
2. Choose whether to include users and secret keys. The file is not encrypted: with secret keys in it, anyone who opens it can
   read them.
3. Press **Download backup**.

**Make a backup every day** is on by default. The server keeps the last 14 daily copies. They contain users but no secret keys.
They are on the same disk as the panel, so also store a downloaded file somewhere else.

### Restore

1. Under **Restore from a backup**, choose the file and press **Review file**. Nothing changes yet.
2. Read the warnings and the table: what is new, different, only here, or the same. Press **Continue**.
3. Choose how to restore:

   | Mode | Missing here | Different | Only here |
   |---|---|---|---|
   | **Merge** | added | value from the backup | stays |
   | **Replace** | added | value from the backup | removed |

4. Choose the sections. Type the name of the server to confirm, then press **Restore**. You have 15 minutes after the review.

Before restoring, the panel saves a copy of the current configuration on the server; the last 10 are kept. A restore cannot be
undone from the audit log. To go back, restore that copy with **Replace**. Secret keys that were overwritten are lost, unless you
ticked **Include the current secret keys in the safety copy**.

- Rules apply at once. Some settings reload HAProxy.
- Your own account is not changed or removed.
- A panel access list that does not contain your current address is refused.
- If the rate limit or the decision order cannot be applied, the previous one stays, and the result page says so.
- Plugin settings take effect when the panel service restarts.

## 8. Audit log and undo

**Settings → Audit log** shows who did what, and when. At first you see actions of people in the last 7 days. The filters show
automatic actions, one person, one kind of action, a text, or up to 30 days. Actions made with an API key carry the key's name.
Actions sent from Telegram appear as "Telegram", without the person's name.

Notes, case texts and similar entries appear shortened to 120 characters. Passwords, keys and tokens are never written to the log;
it only says that a value was saved or deleted. Actions on the Memory, MySQL and Googlebot tabs carry the person's name, with the
tab below it. Older entries show only the tab.

Press **Undo** in the last column to revert an action. The undo is itself recorded.

| Can be undone | Cannot be undone |
|---|---|
| Adding, removing or changing a rule or an allowed address | Global mode: choose the other mode by hand |
| A rule that expired because it had no requests | A rule whose fixed time ran out: add it again |
| A note, tags or the watchlist entry of an IP, unless it changed again afterwards | False positive marks and case files |
| By an admin: changes to bot, reverse DNS and user agent rules, threat lists, trap addresses, rate limit and verification settings | Decision order: change it back, or use **Default** on that screen |
| | Automatic defence settings, AI agent settings, server paths |
| | Users, passwords, API keys |
| | Restoring a backup: restore the copy made before it |
| | Ended processes, restarted services, stopped MySQL queries, deleted records |

A removed rule cannot be brought back if its fixed time has passed in the meantime.

## 9. Language, time zone and product name

These are under **Settings → General**.

| Setting | For whom | Effect |
|---|---|---|
| **My language**, **My theme** | You, in this browser | Applies at once. Both are also at the bottom of the menu |
| **Panel time zone** | Everyone (admin) | All times are shown in this zone |
| **Notification language** | Everyone (admin) | Language of Telegram, webhook and email texts |
| **Product name** | Everyone (admin) | Shown in the menu, on the sign-in page and in the authenticator app. At most 40 characters |

The language lists contain the languages of your version. Texts that are not translated appear in Turkish, the source language.

"Today" and "yesterday" on **Status** follow the server's time zone. The daily summary message uses the panel time zone. If the
two zones differ, the numbers can differ too.

## 10. Plugins

The panel protects HAProxy. Its server monitoring screens are optional. An admin turns them on or off under **Settings → General
→ Plugins**.

| Plugin | Screens | When you turn it off |
|---|---|---|
| **Memory monitoring** | **Memory** | The screen and its data are gone at once. The background job stops when the panel service restarts |
| **MySQL monitoring** | **MySQL** | The same |
| **Server health** | **Server health**, **Server's own requests** | The screens disappear from the menu |

At first, a plugin is on only if the server has what it monitors. The mark **not found on this server** means that turning it on
will not show anything useful.

## 11. Advanced screens

Switch to **Advanced** at the bottom of the menu.

| Group | Screen | What it is for |
|---|---|---|
| **Status** | **Overview** | Key numbers, live chart, countries, hosts and the busiest addresses |
| | **Traffic** | Where requests come from and where they go, response times, busy hours |
| | **Geography** | Requests on a map; act on a country |
| | **Live log** | Requests as they arrive, with a query language, replay and **Watch this filter** for Telegram messages |
| | **History** | Search the logs of the last 7 days and download the result as CSV |
| **Threats** | **Threats** | Attack campaigns, detections, relationship graph, threat map, threat lists and automatic defence |
| | **Blocked requests** | Blocked requests only, by reason |
| | **AbuseIPDB** | Addresses blocked because of the AbuseIPDB list, and the settings for it. Needs an API key |
| **Rules and allowances** | **Rules** | Active rules, adding a rule, rate limit, verification settings, Cloudflare zones |
| | **Allowlist** | Every source that lets an address pass; add or remove entries by hand |
| | **Decision order** | Order of the allow and block layers, and a test that shows where a request would stop |
| | **Countries** | Block, check or only measure by country |
| | **URL protection** | Limit how often an address pattern may be requested |
| | **Data centres / VPN** | Hosting and VPN networks in your traffic; block or check a whole company |
| | **Reverse DNS** | Allow or block by the domain name registered for an address |
| **Bots** | **Bots** | Policy for each verified bot, fake bots, robots.txt compliance |
| | **Googlebot** | Real and fake Google crawlers, crawl health per site |
| | **User agents** | Allow, check or block by the name a program gives itself |
| **Server** | **Server health** | CPU, memory, disks and services; health of each site |
| | **Memory** | Who uses memory, services, scheduled jobs, out-of-memory events |
| | **MySQL** | Live queries, locks, slow queries and tables |
| | **Server's own requests** | Requests from the server's own addresses, which the other screens leave out |
| **Settings** | **Settings** | The same sections as in simple mode |

Click an IP address to open its profile in a new window: its requests, the rules that affect it, notes, watching and cases.

**Quick ban** in the top bar blocks an address or network without a preview. Tick **Also send to Cloudflare** to block it there
too; this works only for the zones listed under **Cloudflare zones** on the **Rules** screen.

## 12. Troubleshooting

### You cannot sign in

| What you see | What to do |
|---|---|
| "The user name or password is wrong." | Try again, or ask an admin for a new password. On the server: [reset a password](#reset-a-password-on-the-server) |
| "The verification code is wrong or missing." | Check that the clock of your phone is right. If the phone is lost, an admin turns off your two-step verification |
| "Too many failed attempts." | Wait for the time shown. Restarting the panel service also ends the lockout |
| "There are no users yet." | Create the first admin on the server: `./serverperimeter user add admin` in `/opt/serverperimeter` |
| A page with only text, starting with "Erişim reddedildi" (access denied) | Your IP address is not on the panel access list. This page is always in Turkish. See below |
| The page does not open | Check `systemctl status serverperimeter` and the firewall |

### Locked out by the panel access list

**Settings → Panel access** limits which addresses can open the panel. An empty list means no limit. The panel does not let you
save a list without your own address, but your address can change later. Connections from the server itself are always allowed:

1. On your computer, run `ssh -L 6969:127.0.0.1:6969 root@<server>` and leave it open.
2. Open `https://127.0.0.1:6969/` and sign in. The browser may warn about the certificate.
3. Open **Settings → Panel access**, correct the list and press **Save list**.

### Something is not available

| What you see | Meaning |
|---|---|
| **not found on this server** next to a plugin | The software it monitors is not installed, or not in the usual place |
| "This feature needs a licence." | The screen belongs to a paid module. See [Licence](#14-licence) |
| "This plugin is turned off." | An admin turned it off under **Plugins** |
| "This account can only see the overview screens of its own sites." | Your account is limited to some sites |
| "Only an admin can change these settings." | You can look, but not change |
| **The panel does not know any site yet.** on **Sites** although there are requests | The server has no cPanel and no host name has enough successful responses yet. Add the host names under **Settings → General → Sites**; see [Sites](#3-sites) |
| **No measurement for …** on the page of a site | The site had no traffic in the last 5 minutes |
| **no access**, **not found** or another failed state on the setup page | The panel cannot use that path. See the troubleshooting table in [install.md](install.md#troubleshooting) |

### Rules or requests look wrong

| Problem | What to check |
|---|---|
| Real visitors are blocked | Ask about their address under **Blocked and allowed**. **Decision order** shows which layer stops a request |
| A rule has no effect | Is the global mode **Allow everyone**? Is the address on the allowlist? Does **HAProxy admin socket** pass on the setup page? |
| No requests at all | **HAProxy log file** on the setup page tells whether the file is missing, in another format or in another time zone |
| All visitors have the same address | A proxy in front of HAProxy is not set up; see "Cloudflare or another proxy in front" in [install.md](install.md#haproxy-details) |

### Logs

The panel writes to the system journal. The installer calls the unit `serverperimeter`; it can have another name on servers set up by
hand.

```bash
journalctl -u serverperimeter -n 100
journalctl -u serverperimeter -f
```

HAProxy's own messages are under `journalctl -u haproxy`. The request log is the file shown as **HAProxy log file** on the setup
page.

## 13. Glossary

Terms with a dotted line on the screen show the same explanation when you point at them.

| Term | Meaning |
|---|---|
| **Abuse list** | A shared list of IP addresses reported by other servers (AbuseIPDB). |
| **Address pattern** | A pattern that describes page addresses (regular expression). The rule applies to requests whose address matches it. |
| **Asked to verify** | The visitor is shown a short browser check. A real browser passes on its own; simple bots do not. Also called challenge on the advanced screens. |
| **Browser identity** | The text a browser or program uses to describe itself (User-Agent). The sender can write anything in it. |
| **Fingerprint** | The technical signature of the connection. The same software arrives with the same fingerprint even when it changes IP. |
| **Network** | A range of consecutive IP addresses (CIDR). The rule applies to every address in the range. |
| **Network owner** | The internet provider or data centre the address belongs to (ASN). |
| **Rate limit** | How many requests an address may send in a given time. Requests over the limit are stopped. |
| **Response time** | 95 of 100 requests were answered faster than this (p95). It is more honest than an average: it does not hide slow requests. |
| **Reverse DNS** | The domain name registered for the IP address. It is used to verify that search bots are genuine. |
| **Threat list** | Regularly downloaded lists of IP addresses published as sources of attacks. |
| **Trap address** | An address real visitors do not open and only scanning programs find (honeypot). An address that opens it is blocked. |
| **Verified search bot** | A crawler confirmed, by checking its IP address, to belong to a search engine such as Google or Bing. |

## 14. Licence

**Settings → Licence** shows which modules the licence turns on and until when. Rules, modes, the verification page and the site
screens work without a licence. When a licence ends, the screens of the paid modules close; your rules and records stay.

A licence belongs to the IPv4 address this server uses for outgoing connections. An admin fetches it once:

1. Open **Settings → Licence** and press **Get the licence for this server**.
2. The panel shows the address the licence server saw. If no licence is registered for it, press **Buy a licence for this
   address** or **Move an existing licence here**, then press **Check now**.

On OPNsense the licence is bound to the device when it is fetched the first time; after that its address may change.

From then on the panel renews the licence by itself. It sends the licence server a machine code, a random number of this
installation, a code for the last start of the server, the token of the previous answer and the program version; no visitor or
site data. **Turn off automatic renewal** stops that, and the licence stays until its end date.

| What you see | What to do |
|---|---|
| "The licence server could not be reached" | Nothing at first: the licence stays valid until its end date and the panel tries again. If it lasts, check that the server may open HTTPS connections |
| "No licence is registered for …" although you have one | The address of the server changed, or the licence belongs to another server. Move it on the account page, then press **Check now** |
| "The licence bought for … is bound to another device" (OPNsense) | Transfer it on the account page, then press **Check now** |
| "The licence for … is suspended" | Open your account; the reason is there |
| "This licence is in use on more than one server" | Buy a licence for each server, or stop the panel on the others, by the date shown |

**Enter a licence text by hand** is for servers that cannot reach the internet. Saving a text turns automatic renewal off. The same
steps on the command line, and exactly what is sent, are in [install.md](install.md#licence).
