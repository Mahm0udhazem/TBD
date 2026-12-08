# TBD on a phone

The companion is TBD's status and its two safe controls on your phone: an
installable web app, the same code on Android and iOS, that talks to the TBD
install on your own server.

It is not an Android antivirus, and it will not become one. Android does not
let an ordinary app read the system firewall, watch other apps' connections or
scan arbitrary files without root. An app that promised that would be lying on
the Play Store page. What the phone can honestly do is reach the host that is
doing the protecting, and that is what this is.

## What you get

- **Status on the home screen.** Threats blocked, canaries, quarantined files,
  which shields are running, firewall backend and rule count, banned addresses,
  and the last fifteen lines the console wrote.
- **Alerts while the app is open.** A notification when the host reports
  something new. A phone with the app closed is reached by the Telegram alerts
  TBD already sends; see [Alerts](#alerts).
- **One tap to block an address**, and one tap to lift a ban. Nothing else
  changes from the phone.
- **It opens without a network.** The last answer from the host is kept on the
  phone and shown with an `Offline` badge and the time it was from, so a dead
  signal shows the last known state instead of a blank screen. Actions are
  disabled until the host answers again.

## On your own network

```bash
# 1. Pair the phone. The code is printed here and typed there.
tbd mobile pair

# 2. Start the app. Leave it running, or let `tbd run` start it.
tbd mobile start
```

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
| Device token | 256 bits of randomness, kept as a cookie. Only its SHA-256 hash is on disk, in a `0600` file, so copying the file does not copy a working credential. Up to 10 phones; `tbd mobile revoke ID` removes one. |
| Pairing code | Six digits, ten minutes, single use, burned after five wrong guesses. Printed on the host, never sent over the network. |
| Rate limit | Eight failed pairing attempts per address per ten minutes, then `429`. |
| Cookie | `HttpOnly`, `SameSite=Strict`, `Path=/`, plus `Secure` whenever the request came over https. Scripts on the page cannot read it and another site cannot make the browser send it. |
| Writes | A `POST` needs the app's own header and a matching `Origin`, so a page on another site cannot make the phone block an address. |
| Exposure | Loopback and private addresses only, unless the tunnel path holds: forwarded headers, `remote_enabled`, `X-Forwarded-Proto: https` (or `CF-Visitor` saying https). |
| Headers | CSP without inline script, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, HSTS over https. |
| What it can change | `block` an address and `lift` a ban. No shield toggles, no rule deletion, no file access, no shell. |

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

`tbd doctor` reports whether Telegram is configured. The app's own footer says
the same thing, so the phone never implies more than it does.

## Commands

```bash
tbd mobile status [--json]     what the app is doing, and how many phones
tbd mobile start [--remote]    run the app in the foreground
tbd mobile pair                print a pairing code, valid once for 10 minutes
tbd mobile devices [--json]    list paired phones
tbd mobile revoke DEVICE_ID    forget one phone
```

## Limits worth knowing

- **Blocking needs a firewall backend and root.** The phone asks the same
  firewall layer the CLI does. On a host with no backend the button is disabled
  and the reason is on the screen. Blocked addresses are IPv4; IPv6 rules are
  not built yet, and the app does not pretend otherwise.
- **Bans are listed only while the guard is running.** `tbd run` owns the guard.
  A standalone `tbd mobile start` shows the host, but nothing to lift.
- **The app is read-only apart from two actions.** That is deliberate: a stolen
  phone that is still paired cannot switch a shield off.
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
| The Block button is disabled | No firewall backend TBD can control on this host; run `tbd doctor`. |
| `429` while pairing | Eight wrong codes from one address inside ten minutes. Wait, then run `tbd mobile pair` again. Through a tunnel every request shares one local address, so someone guessing at your address can hold that window shut; it cannot get in, and the code is still printed on the host. |
