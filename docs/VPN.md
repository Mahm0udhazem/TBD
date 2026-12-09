# VPN client

TBD connects this host to a VPN you already have. It is a client: you bring the
profile, TBD imports it, connects, shows what happened, and can hold a kill
switch over the tunnel.

It is not a VPN service. TBD does not create keys, does not run a server, does
not sell an exit node and does not choose what gets routed. If the profile
routes everything, everything is routed; that is the profile's decision, not
TBD's.

Two kinds of profile are supported, and they behave the same way from the
window, the console and the phone:

| Kind | Profile | Driver |
|---|---|---|
| WireGuard | `.conf` with `[Interface]` and `[Peer]` | `wg-quick` on Linux and macOS, the WireGuard for Windows tunnel service on Windows |
| OpenVPN | `.ovpn` or `.conf` with a `remote` line | the OpenVPN program, started and watched by TBD |

## Installing a driver

TBD drives the driver, it does not ship one.

- WireGuard on Linux and macOS: the `wireguard-tools` package, which provides
  `wg` and `wg-quick`.
- WireGuard on Windows: the WireGuard for Windows client from wireguard.com.
  TBD uses its tunnel service, so the client has to be installed even though
  TBD never opens its window.
- OpenVPN: the OpenVPN program from openvpn.net or your package manager. TBD
  looks for `openvpn` on the path, then in the usual install folders; set
  `vpn.openvpn_binary` to point at it yourself if it lives somewhere else.

A missing driver is reported as a missing driver. Nothing pretends to connect.

## Importing a profile

```
tbd vpn import ~/Downloads/office.ovpn
tbd vpn import ~/Downloads/wg0.conf
```

TBD reads the file, works out which kind it is, and copies it into its own
folder, readable by the owner only (`0600`):

- WireGuard: `/etc/wireguard` on Linux and macOS, `%ProgramData%\TBD\wireguard`
  on Windows. Set `vpn.wireguard_dir` in the settings file to use another
  folder.
- OpenVPN: `%APPDATA%\TBD\vpn` (or `~/.config/TBD/vpn`) by default. Set
  `vpn.openvpn_dir` to change it.

An OpenVPN profile that points at `ca.crt` or `ta.key` next to it brings those
files along. One that points at a file that is not there is imported with a
warning that says what is missing, because a profile that cannot connect should
not look ready.

The profile is refused when it is not a client profile: a WireGuard file with
no `PrivateKey`, or an OpenVPN file with no `remote`, is not something TBD can
connect. The private key is never shown, never logged and never included in the
status the phone or the panel reads.

## Connecting

```
tbd vpn list                      what is imported, what is up
tbd vpn up wg0
tbd vpn down wg0
tbd vpn remove wg0 --yes          delete an imported profile
```

The same two buttons exist on the Network page of the desktop app and in the
VPN card of the phone app. The phone route is behind the same paired-device
cookie as everything else and refuses a cross-site POST, so a web page cannot
make a paired phone connect or disconnect anything.

### OpenVPN profiles that need a username and password

```
tbd vpn credentials office --user alice
```

TBD asks for the password without echoing it and writes both values to
`<profile>.auth` with `0600`. They are passed to OpenVPN through
`--auth-user-pass`, are not stored in `settings.json`, and are not returned by
any status call. A profile that asks for a password and has none stored is
refused with a message that says to run this command, rather than starting
OpenVPN to watch it fail.

### What "connecting" means for OpenVPN

TBD starts `openvpn` itself as a child process, with its own session, a log
file, a pid file and `--connect-timeout 10 --connect-retry-max 1`. It then
reads the log until one of these happens:

- `Initialization Sequence Completed` appears: the tunnel is up, and the device
  name is taken from the log line that names it.
- A failure marker appears (`AUTH_FAILED`, `TLS Error`, `Options error`, and the
  like): the process is stopped and the line that failed is returned as the
  answer.
- The process exits: the exit code and its last line are returned.
- 25 seconds pass: the process is stopped and the last log line is returned.

Nothing waits forever. That rule exists because an untimed system command is
what once froze the TBD window on Windows, and a VPN client that hangs is the
same bug wearing a different hat.

Stopping a tunnel sends `SIGTERM`, waits up to ten seconds, then kills the
process. A stopped child is waited for, so a dead tunnel is never reported as
connected just because its pid still exists.

## The kill switch

```
tbd vpn killswitch on            arm it over the running tunnel
tbd vpn killswitch status
tbd vpn killswitch off           remove it
tbd vpn killswitch on --dry-run  print the commands, change nothing
```

While it is armed, the host may talk to:

- the tunnel's own interface,
- loopback,
- the address and port the tunnel connects to, so a reconnect still works,
- a DHCP server, so the machine does not lose its address while reconnecting.

Everything else outbound is dropped. Inbound traffic that is already
established keeps working, which is what stops an armed kill switch from
killing the SSH session you are using to arm it.

The kill switch is built from the firewall TBD already controls:

| Platform | What arming it does | What `off` does |
|---|---|---|
| Linux | one `iptables` chain, `TBD-KILL`, inserted at the top of `OUTPUT` | unhook, flush and delete the chain |
| macOS | writes and loads the `tbd-kill` pf anchor | flushes the anchor |
| Windows | sets every firewall profile's default outbound action to Block, then adds allow rules in a group called `TBD Kill Switch` | removes that group and restores the outbound default it recorded before arming |

Three things the code is careful about, because a kill switch that gets them
wrong looks like a broken machine:

- **It will not arm without a running tunnel.** The interface name comes from
  the tunnel that is actually up, never from the profile, because a rule that
  allows the wrong interface is a rule that allows nothing. With no tunnel up
  the answer is "connect a tunnel first", not a rule set that cuts the host off.
- **The previous Windows outbound policy is written down before it changes**, so
  `off` restores what was there rather than assuming Allow.
- **Arming is verified after it is applied.** If the verification fails the
  message says so; if applying a rule fails, the rules are rolled back and the
  message says whether that worked too.

Stopping a tunnel on purpose does not silently disarm the kill switch. Traffic
stays blocked, and the message after `tbd vpn down` says exactly that and how
to turn it off. If the tunnel falls on its own, the same is true: that is the
whole point of a kill switch.

**If you lock yourself out:** the established-traffic rule keeps an open SSH
session alive, and `tbd vpn killswitch off` over that session removes
everything. On Windows the rules are also visible and removable in Windows
Defender Firewall under the `TBD Kill Switch` group; restoring the firewall's
default settings also clears them.

## DNS

The DNS servers named in the profile are reported wherever the tunnel is shown,
and only while the tunnel is up. `wg-quick` sets them from the `DNS` line as it
brings the interface up, and OpenVPN takes them from the profile's
`dhcp-option DNS` (or from what the server pushes). TBD does not rewrite
`/etc/resolv.conf` behind your back.

With the kill switch armed, DNS is pinned in the only way that can be trusted:
everything except the tunnel is dropped, so a query to any resolver other than
the tunnel's cannot leave the host. That is why no separate "block DNS leaks"
switch exists.

## What has been verified, and what has not

Verified by the test suite, on Linux, with no network:

- Both profile parsers, including the refusals.
- Import: the copy, the `0600` mode, the sibling files, the no-clobber rule.
- The OpenVPN supervision loop against a stub program: up, up-then-down, an
  authentication failure, and a process that never finishes connecting (it is
  stopped on the deadline, and the test asserts that it is).
- The kill switch command generation for `iptables`, `pf` and PowerShell, the
  refusal when there is no interface, the dry run, the recorded Windows
  outbound policy and its restoration, and `off` working with no state file.
- The phone route: unpaired is refused, a cross-site POST is refused, and a
  paired phone reaches the tunnel actions.

Not verified here, and not claimed:

- A real connection to a real WireGuard or OpenVPN server. There is no server
  and no network in the test environment.
- Anything on Windows or macOS beyond the generated command lines. The WireGuard
  tunnel service, the OpenVPN binary path and the Windows firewall group are
  covered by tests on their commands only, not executed on those platforms in
  CI.
- Route and DNS changes made by `wg-quick` or OpenVPN itself. Those are the
  drivers' work, not TBD's.

If a tunnel fails to come up, the message TBD returns is the line the driver or
OpenVPN printed. That is the honest place to start.

## Settings

```json
"vpn": {
  "wireguard_dir": "",
  "openvpn_dir": "",
  "openvpn_binary": "",
  "killswitch_on_connect": false
}
```

- `wireguard_dir`, `openvpn_dir`: where imported profiles are kept. Empty means
  the platform default above.
- `openvpn_binary`: the OpenVPN program to run. Empty means "look it up".
- `killswitch_on_connect`: arm the kill switch automatically when a tunnel comes
  up. Off by default; arming it changes the firewall, so it is a choice.
