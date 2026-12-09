# Headless commands

`TBD.py` with a subcommand runs without importing Qt. That is what makes TBD
usable on a server and quick to start on a weak machine.

```
python TBD.py <command> [options]
python TBD.py --cli <command>       same thing, spelled out
```

Every command accepts `--json` where the output has structure.

## status

```
python TBD.py status [--json]
```

Privilege level, which shields are running, threats blocked, canary count,
quarantined files and the firewall backend. This is the same payload the web
panel serves.

## doctor

```
python TBD.py doctor [--json]
```

Checks the things that decide whether TBD can protect this host: Python
version, firewall backend, privilege level, the TBD rules already in place,
the authentication log the brute-force guard reads, the quarantine vault, the
settings schema, whether the panel port is free, free disk space, the
WireGuard binary, and whether Telegram is configured.

Every line says what it saw, not just pass or fail. Exit code is `1` when a
check fails, which is what makes it usable from a provisioning script:

```
python TBD.py doctor --json | jq -e .ok
```

## bench

```
python TBD.py bench [--gate] [--seconds N] [--megabytes N]
```

Prints resident memory, CPU used while idle, scan throughput in MB/s, and how
long one file takes through the inspection path. `--gate` exits 1 when a
threshold is missed. The CI job runs the same command, so a change that doubles
idle cost fails the build rather than being noticed a year later.

Thresholds: RSS under 64 MB, idle CPU under 1%, scan over 30 MB/s, one file
under 1000 ms.

## feed

```
python TBD.py feed status [--json]
python TBD.py feed sync
```

A source that fails is reported as a failure and the exit code is 1. abuse.ch
file exports answer HTTP 410 without an Auth-Key; set `TBD_ABUSE_KEY` or
`feeds.auth_key` in settings and the header is sent for you. A sync that would
replace the cache with less than half its current size is refused, so a broken
source cannot quietly empty the blocklist.

## run

```
sudo python TBD.py run [--log FILE] [--autokill] [--lightweight] [--log-max-bytes N]
```

Starts every shield, the brute-force guard, and (if enabled) Telegram alerts,
then waits. `SIGTERM` and `SIGINT` stop it cleanly.

Detection only is the default: a hit is reported and nothing is killed or
quarantined. `--autokill` opts in, and the startup banner says which mode is
running. On a server, a heuristic false positive that ends a process is worse
than the malware it guessed at.

`--log` rotates itself: at 5 MB by default it moves to `FILE.1`, shifts the
older copies down, and keeps three of them, so a service that runs for months
cannot fill the disk. `--log-max-bytes` changes the size.

At startup it says out loud when the host cannot back the promise: no firewall
backend means bans and per-program blocking are off, and an unreadable auth log
means the brute-force guard is not running. `tbd doctor` lists the same facts
without starting anything.

Exit codes: `0` stopped cleanly, `2` the log file could not be opened.

## scan

```
python TBD.py scan FILE [FILE ...] [--json] [--limit N]
```

Static analysis of files or folders. Exit code `1` if any file came back
`MALICIOUS`, which makes it usable in a shell pipeline.

Symbolic links, FIFOs, sockets, devices and files it cannot read are refused
rather than followed or opened, and a scan says so: one line on stderr with the
counts per reason, and a `skipped` array in `--json` with a reason for each
path, recorded as you typed it. The exit code is unchanged by a refusal, so a
clean tree with links in it still exits `0`; the line on stderr is how a
pipeline notices that not everything was looked at.

## firewall

```
python TBD.py firewall status
python TBD.py firewall rules
python TBD.py firewall add --action block --direction in \
    --port 22 --protocol tcp --address 1.2.3.4 --label "ssh ban" [--dry-run]
python TBD.py firewall delete --id abc1234567
python TBD.py firewall on|off
python TBD.py firewall block --program /usr/bin/curl      # Windows only
python TBD.py firewall unblock --program /usr/bin/curl
```

`--dry-run` prints the command line without executing it. It also skips the
root check, so you can see exactly what would run before you allow it.

TBD refuses rules it cannot express honestly: an allow rule on a default-allow
firewall, or a per-program rule on Linux. The message says why.

## ban

```
python TBD.py ban list [--json]
python TBD.py ban unban 45.9.1.2
```

Bans are created by the brute-force guard, which reads the authentication log.
They are ordinary TBD firewall rules with an id, so they also appear under
`firewall rules` and in the interface.

## quarantine

```
python TBD.py quarantine list [--json]
python TBD.py quarantine restore <id>
python TBD.py quarantine delete <id>
```

`restore` puts the file back at the path recorded when it was quarantined.

## canary

```
python TBD.py canary plant [--json]
python TBD.py canary clean [--json]
```

Plants the decoy `!00_tbd_sentinel_decoy.docx` in the configured folders, or
removes it. Useful to check permissions before you rely on the ransomware
shield.

`clean` deletes the decoy by name from each configured folder and never writes
it first, so it also clears a decoy left behind by an earlier run, or by a
`tbd run` that was killed. One line per folder says what happened: `removed`,
`absent` (there was nothing there, which includes a folder that does not
exist), or `failed` with the OS error, so a `PermissionError` on Windows still
reads as a locked file. Exit `0` when the folders are clean afterwards, `1`
when a decoy is still there.

`clean` refuses to run while a shield is up, `tbd run` or the desktop app,
because the monitor reads a vanished decoy as tampering: it alerts and writes
the decoy back. Stop the shield first, which removes its own decoys on the way
out. The refusal exits `2`.

`plant` names the folders it could not write and exits `1` in that case. Both
commands take `--json`, which returns `action`, `canary`, `ok`, `counts` and a
`directories` array with one `{dir, path, status, error}` entry per folder.

## vpn

```
python TBD.py vpn list [--json]           imported profiles and what is up
python TBD.py vpn up wg0
python TBD.py vpn down wg0
python TBD.py vpn import ~/Downloads/office.ovpn
python TBD.py vpn import ~/Downloads/wg0.conf --force
python TBD.py vpn remove wg0 --yes
python TBD.py vpn credentials office --user alice
python TBD.py vpn servers wg0              every server that profile lists
python TBD.py vpn switch wg0               the next server in that list
python TBD.py vpn switch wg0 --server backup.example.com
python TBD.py vpn up wg0 --server backup.example.com
python TBD.py vpn ip                       the public IP, if vpn.ip_check_url is set
python TBD.py vpn killswitch on [--tunnel wg0]
python TBD.py vpn killswitch status [--json]
python TBD.py vpn killswitch off
python TBD.py vpn killswitch on --dry-run
```

Two kinds of profile: a WireGuard `.conf`, driven by `wg-quick` on Linux and
macOS and by the WireGuard for Windows tunnel service on Windows, and an
OpenVPN `.ovpn` or `.conf`, driven by the OpenVPN program TBD starts, watches
and stops. `import` reads the file and works out which kind it is; `--kind`
overrides that. Imported profiles live in a folder only the owner can read.

`killswitch on` drops everything outbound except the tunnel, loopback, the
server the tunnel connects to and DHCP, using the firewall backend on this
host. It refuses to arm when no tunnel is running, and `off` removes the rules
even when no state file survived. `--dry-run` prints the commands and runs
none of them.

TBD does not create keys, peers or a server. Full reference:
[docs/VPN.md](VPN.md).

## panel

```
python TBD.py panel status
python TBD.py panel token          print a fresh access token
python TBD.py panel start          run the read-only panel in the foreground
```

The panel is read-only by design: a lost phone cannot turn a shield off.

## mobile

```
python TBD.py mobile status [--json]
python TBD.py mobile start [--remote]   run the phone app in the foreground
python TBD.py mobile pair               print a one-time pairing code
python TBD.py mobile devices [--json]   list paired phones
python TBD.py mobile revoke DEVICE_ID   forget one phone
```

The installable app for a phone. It is the whole panel: every screen the
desktop window has, and every action this CLI can take on the host, from
firewall rules and quarantine restore to a scan, the feeds, definitions, the
settings whitelist and revoking a phone. Each one calls the same core object
the CLI calls, so the same privilege checks and the same refusal messages
apply, and an action the host cannot perform is refused with `409` and the
host's reason. Everything is behind a paired device: a 256-bit token kept as an
`HttpOnly` cookie, of which only a SHA-256 hash is written to
`mobile_devices.json` with mode `0600`. Every write is logged on the host with
the phone's label.

The app listens on every interface (`0.0.0.0:8788`, like the desktop panel), and
serves only clients on a loopback or private address; an empty or unparseable
client address is refused. The app's own Overview screen states the address it
bound to and whether that is every device on the network or this host only.

Pairing is a six digit code printed on the host, valid for ten minutes, single
use, burned after five wrong guesses, and rate limited per address.

Remote access is a second switch. A request that arrives with a tunnel's
forwarded headers is answered with the same 404 as an unknown path unless
`mobile.remote_enabled` is set and the request came over https, so a tunnel
address alone reads nothing. `--remote` turns that on for one run.

The app is served over http on your network and over https when
`mobile.tls_cert` and `mobile.tls_key` are set, or when a tunnel terminates
TLS in front of it. Browsers only install a web app, and only register its
offline cache, in a secure context, so plain http works as a page but does not
install. Setup, the tunnel, and the threat model: [MOBILE.md](MOBILE.md).

There is no background push. Alerts arrive while the app is open; a closed
phone is reached by the Telegram alerts `tbd run` already sends.

## service

```
python TBD.py service print | sudo tee /etc/systemd/system/tbd.service
sudo systemctl daemon-reload
sudo systemctl enable --now tbd
```

The unit runs as root because the brute-force guard reads the authentication
log and the firewall needs to write rules. Narrow it with `User=` if you only
want the shields, and accept that bans will then fail.
## update

```
python TBD.py update status [--json]
python TBD.py update check [BUNDLE | --url URL]
python TBD.py update apply [BUNDLE | --url URL] [--force]
python TBD.py update rollback
```

Definition bundles are signed with Ed25519 and the signature is checked before
anything is unpacked. `check` verifies a bundle and prints what it holds without
installing it; `apply` stages it, refuses a build that drops more than half of
any list, swaps `current` atomically and keeps `previous`; `rollback` swaps back.
An installed bundle is what `tbd scan` and the live guard match against.

With no path and no `--url`, `check` and `apply` fetch the rolling bundle the
daily workflow publishes, so receiving definitions needs no configuration. The
release public key is pinned in `core/definitions.py`; a bundle that does not
match it is refused with the reason, and an unsigned set that looks authoritative
is never installed.
