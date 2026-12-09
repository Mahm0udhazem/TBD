# TBD on a phone

The companion is TBD's whole panel on your phone: an installable web app, the
same code on Android and iOS, that talks to the TBD install on your own server.
Every screen the desktop window has is here, and every action the CLI can take
on the host can be taken from the phone, behind the same checks the host
applies.

It is not an Android antivirus, and it will not become one. Android does not
let an ordinary app read the system firewall, watch other apps' connections or
scan arbitrary files without root. An app that promised that would be lying on
the Play Store page. What the phone can honestly do is reach the host that is
doing the protecting, and that is what this is.

## What you get

- **Status on the home screen.** Threats blocked, canaries, quarantined files,
  which shields are running, firewall backend and rule count, banned addresses,
  and the last fifteen lines the console wrote.
- **Every control, on the phone.** Firewall rules, program blocks, quarantine
  restore, killing a process, feeds and definitions, the canary, a scan, the
  settings, the log, and the paired phones themselves.
- **Alerts while the app is open.** A notification when the host reports
  something new. A phone with the app closed is reached by the Telegram alerts
  TBD already sends; see [Alerts](#alerts).
- **It opens without a network.** The last answer from the host is kept on the
  phone and shown with an `Offline` badge and the time it was from, so a dead
  signal shows the last known state instead of a blank screen. Actions are
  disabled until the host answers again.

## The same panel, on your phone

The bottom bar has five tabs; System opens the rest.

| Phone screen | What it does | Same as |
|---|---|---|
| **Overview** (`#/overview`) | Counts, shields, firewall backend and rule count, bans, the last log lines, block an address, how the app is exposed, notifications, unpair | The desktop Overview |
| **Network** (`#/network`) | Backend and filtering switch, the TBD rules with delete, add an address/CIDR rule, block and unblock a program path | Firewall screen, `tbd firewall` |
| **Quarantine** (`#/files`) | Items held, restore (after the SHA-256 check), delete; a flagged scan result can be quarantined from the Scan screen | Quarantine screen, `tbd quarantine` |
| **Scan** (`#/scan`) | Scan a file or folder on the host, a quick pass over the home folders, and a bench run, each with live progress | `tbd scan`, `tbd bench` |
| **System** (`#/system`) | The list below | The rest of the desktop window |
| Processes | The table with a score, block a program, end a process | `tbd processes`, `tbd kill` |
| Feeds | Cache state, source list, a sync | `tbd feed sync` |
| Definitions | Signed bundle status, check, install, roll back | `tbd update` |
| Canary | How many decoys, plant, remove | Canary screen |
| Doctor | The same checks the CLI runs | `tbd doctor` |
| Log | The last lines the host wrote | `tbd log` |
| Phones | Paired phones, remove one | `tbd mobile devices`, `tbd mobile revoke` |
| Service unit | The systemd unit for `tbd run` | `tbd service` |
| **Settings** (`#/settings`) | Every setting the phone may change, and the Telegram test | Settings screen |

Nothing on the phone is a second implementation. Each route calls the same
core object the desktop window and the CLI call (`Firewall`,
`BruteForceGuard`, `EngineHost`, `QuarantineManager`, `Feeds`, `WireGuard`,
`SystemController`), so the same privilege checks, the same refusal messages
and the same log lines apply. Where the host cannot do something, the screen
says why and the control is disabled; the route answers `409` with that reason
rather than pretending to work. That is the rule for a missing firewall
backend, for program rules on a backend that cannot name a program, and for
network isolation asked for through a tunnel.

### What the phone may change

Settings are a fixed list, checked for type and range on the host. Anything not
on it is refused, including the schema number.

| Setting | Accepted |
|---|---|
| `auto_kill`, `per_process_firewall`, `use_signatures`, `lightweight`, `start_minimized`, `auto_start` | true or false |
| `sensitivity` | `Normal`, `High`, `Strict` |
| `language` | `en`, `ar` |
| `theme` | `dark`, `light`, `system` |
| `poll_seconds` | 0.25 to 60 |
| `telemetry_seconds` | 1 to 60 |
| `canary_locations` | `desktop`, `documents`, `downloads`, `pictures` |
| `canary_extra_dirs` | a list of absolute paths |
| `brute_force` | `enabled`, `threshold` 2 to 100, `window_minutes` 1 to 1440, `ban_minutes` 1 to 10080 |
| `telegram` | `enabled`, `token`, `chat_id` |
| `feeds` | `enabled`, `urls`, `auth_key` |
| `panel`, `mobile` | `enabled`, `port`, and for `mobile` the tunnel and certificate fields |

The Telegram token and the feeds Auth-Key can be set from the phone and are
never sent back to it. `GET /api/settings` reports whether each one is set, not
what it is, so a paired phone cannot read the bot token off the host.

## How it listens

`tbd mobile start` listens on **every interface**: `0.0.0.0:8788`, not
`127.0.0.1`. That is deliberate and it is the same thing the desktop panel
does, for the same reason: the phone reaches the host by its address on your
network, and a socket bound to loopback would only answer the host itself.

What keeps that from being an open port to the internet is the client address
check, not the bind address. A request is served only when it arrives from a
loopback or private address (`10/8`, `172.16/12`, `192.168/16`, `127/8`,
`169.254/16`, `::1`, `fe80::/10`, `fc00::/7`). That check fails closed: an empty
or unparseable address is refused, not trusted. Anything else gets the same
`404` as an unknown path. The private check is also why a port forward on your
router does not expose the app: the forward arrives with the caller's public
address.

The app shows this on its Overview screen, in the **How this app is exposed**
card: the address and port it is listening on, whether that is every device on
your network or this host only, and whether remote access is on. It is written
from what the server actually bound to, so it cannot drift from the code.

## On your own network

```bash
# 1. Pair the phone. The code is printed here and typed there.
tbd mobile pair

# 2. Start the app. Leave it running, or let `tbd run` start it.
tbd mobile start
```

**From the window**, which is what the Windows build has: **Settings**, the
**Phone app** switch, then **Pair a phone**. The address and the six digit code
appear on that row, and a list of paired phones sits under it with a Remove
button each. The window has no console, so this is the way in on a desktop
install; the commands below are for a source install or the Linux binary.

`tbd mobile start` prints the address, something like
`http://192.168.1.20:8788/`. Open that on the phone, type the six digits, and
the phone is paired. The cookie it keeps is what lets it back in later, so the
code is needed once per phone, not once per visit.

To have the app come up with the shields, set `mobile.enabled` to `true` in
`~/.config/TBD/settings.json`. `tbd run` then starts it and prints the address
in its log, with the same state the console shows.

### Installing it on the phone

- **Android, Chrome:** open the address, menu, **Install app** (or **Add to Home
  screen**). It opens full screen with its own icon.
- **iOS, Safari:** open the address, **Share**, **Add to Home Screen**.

Both of those need https. Over plain `http://192.168.x.x` the page works, but
browsers refuse to install it or to register the offline cache, and the app says
so at the bottom. That is a browser rule, not a setting here. Two ways to get
https: the tunnel below, or your own certificate:

```json
"mobile": {
  "enabled": true,
  "port": 8788,
  "tls_cert": "/etc/tbd/phone.crt",
  "tls_key": "/etc/tbd/phone.key"
}
```

A self-signed certificate installs the app, but the phone has to trust the
certificate first, so most people will use the tunnel.

## From anywhere: a tunnel

The app does not need a port forward or a public IP. Cloudflare Tunnel gives it
an https address and holds the connection open from the host outwards, so
nothing new listens on your router.

```bash
# once, on the host
curl -L -o cloudflared https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
chmod +x cloudflared && sudo mv cloudflared /usr/local/bin/

# the app on the host, with remote access switched on
tbd mobile start --remote
# in another terminal: the tunnel
cloudflared tunnel --url http://localhost:8788
```

`cloudflared` prints an `https://something.trycloudflare.com` address. Open it
on the phone and pair as usual. `--remote` lasts for that run only; to keep it,
set `"remote_enabled": true` under `mobile` in the settings file.

A quick tunnel address is public and changes every time it starts. A named
tunnel with your own domain is the version to run for months, and the same app
works behind it.

### Remote access is a second switch on purpose

Pairing a phone on your network does not expose anything to the internet.
Exposure needs the tunnel, `remote_enabled`, and a request that arrived over
https. With remote access off, a request that carries a tunnel's forwarded
headers is answered with the same 404 as any other unknown path, so a probe
from the internet learns nothing about the host.

## What protects it

| Layer | What it does |
|---|---|
| Device token | 256 bits of randomness, kept as a cookie. Only its SHA-256 hash is on disk, in a `0600` file, so copying the file does not copy a working credential. Up to 10 phones; the Phones screen or `tbd mobile revoke ID` removes one. |
| Pairing code | Six digits, ten minutes, single use, burned after five wrong guesses. Printed on the host, never sent over the network. |
| Rate limit | Eight failed pairing attempts per address per ten minutes, then `429`. |
| Cookie | `HttpOnly`, `SameSite=Strict`, `Path=/`, plus `Secure` whenever the request came over https. Scripts on the page cannot read it and another site cannot make the browser send it. |
| Writes | Every `POST` needs the app's own `X-TBD-Client` header and a matching `Origin`, so a page on another site cannot make the phone block an address, delete a rule or change a setting. |
| Exposure | Loopback and private addresses only, unless the tunnel path holds: forwarded headers, `remote_enabled`, `X-Forwarded-Proto: https` (or `CF-Visitor` saying https). |
| Capability gates | An action the host cannot perform is refused with `409` and the host's own reason, and the screen shows that reason instead of a control that does nothing. |
| Audit | Every action taken from a phone, and every refused request, is written to the host log with the phone's label. A pairing attempt from an unknown device, a refused tunnel request and a hit on an unpaired route all appear there, once per source per window rather than once per poll. |
| Headers | CSP without inline script, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, HSTS over https. |

The static shell (the page, the script, the icons, the manifest) is served
without a device, because a login screen has to load before there is a session.
None of it contains host state; every number on the screen comes from
`/api/state`, which needs the cookie.

## Alerts

While the app is open, a new line from the host shows up in the app and, if you
turned notifications on, as a phone notification.

There is no background push. Web Push would need a push service and a
subscription store, and a promise that a notification arrives when the app is
closed is one this code cannot keep on its own. For that, use the Telegram path
that already exists:

```json
"telegram": {"enabled": true, "token": "<bot token>", "chat_id": "<your chat>"}
```

`tbd doctor` reports whether Telegram is configured, and the Settings screen has
a **Send a test message** button that asks the host to send one now. The app's
own footer says the same thing about background alerts, so the phone never
implies more than it does.

## Commands

In the window: Settings, Phone app. From a terminal on a source install, the
same thing as `python TBD.py mobile ...`:

```bash
tbd mobile status [--json]     what the app is doing, and how many phones
tbd mobile start [--remote]    run the app in the foreground
tbd mobile pair                print a pairing code, valid once for 10 minutes
tbd mobile devices [--json]    list paired phones
tbd mobile revoke DEVICE_ID    forget one phone
```

Everything else is on the phone, and also still in the CLI.

## Limits worth knowing

- **Blocking needs a firewall backend and root.** The phone asks the same
  firewall layer the CLI does. On a host with no backend the controls are
  disabled and the reason is on the screen. Blocked addresses are IPv4; IPv6
  rules are not built yet, and the app does not pretend otherwise.
- **Network isolation is not offered through a tunnel.** The Overview screen
  replaces the control with that note when remote access is on, and `POST /api/isolate` answers
  `409` with the reason: cutting the network you are talking over would be the
  last thing that request did. Run it from the host, or from the phone on your
  own network.
- **Ending a process refuses the one serving the app.** `POST /api/process/kill`
  will not end the process that is running the shields and the app itself, and
  says so.
- **Bans are listed only while the guard is running.** `tbd run` owns the guard.
  A standalone `tbd mobile start` shows the host, but nothing to lift.
- **A folder scan runs the signature pass, a file the heuristic one.** That is
  the same split the CLI makes; the Scan screen says which it is doing.
- **One tunnel, one app.** The app trusts `X-Forwarded-Proto` only from a
  loopback connection, which is what `cloudflared` makes. If you put another
  reverse proxy in front, it must set that header, and it must itself refuse
  plain http.

## Troubleshooting

| What you see | What it means |
|---|---|
| `Port 8788 is not available` | Something else holds the port. Change `mobile.port`. |
| The phone shows "Not paired" | Pair it: `tbd mobile pair`, then type the code within ten minutes. |
| "That code is wrong or has expired" | Codes are single use. Run `tbd mobile pair` again. |
| The tunnel address answers 404 | Remote access is off, or the request was not https. Start with `tbd mobile start --remote`. |
| The app will not install | Plain http. Use the tunnel or a certificate. |
| A control is greyed out | The host said it cannot do that; the line under the control is the host's reason. |
| The Block button is disabled | No firewall backend TBD can control on this host; run `tbd doctor`. |
| `409` from a network action | The capability gate: the backend cannot do it, or isolation was asked for over a tunnel. |
| `429` while pairing | Eight wrong codes from one address inside ten minutes. Wait, then run `tbd mobile pair` again. Through a tunnel every request shares one local address, so someone guessing at your address can hold that window shut; it cannot get in, and the code is still printed on the host. |
