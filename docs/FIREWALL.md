# Firewall control

TBD manages firewall rules it created and nothing else. Every rule carries a
generated id, so the list can be rebuilt from the operating system after a
restart and a rule TBD did not create is never listed, changed or deleted.

The interface and the CLI share one engine, `core/firewall.py`. Both return the
exact command line that was run, and both can show it without running it.

## Windows: PowerShell NetSecurity

TBD uses `Get-NetFirewallRule` / `New-NetFirewallRule` / `Remove-NetFirewallRule`
rather than parsing `netsh` output, because `netsh` prints localised field
names and would break on a non-English Windows.

- Rules are grouped under `TBD Firewall` and named `TBD-<id>`.
- Blocking a program writes an outbound block rule for that executable path.
- Turning the firewall off calls `Set-NetFirewallProfile -All -Enabled False`,
  which affects every program on the host. The interface warns about that
  before it happens.

Requires Windows 8 / Server 2012 or newer for the NetSecurity module.

## Linux: iptables chains

TBD owns two chains, `TBD-IN` and `TBD-OUT`. Each ends in `RETURN`, so traffic
TBD does not block continues to whatever else the host runs, ufw and firewalld
included. The chains are reached through a jump rule inserted at the top of
`INPUT` and `OUTPUT`:

```
iptables -N TBD-OUT
iptables -A TBD-OUT -j RETURN
iptables -C OUTPUT -j TBD-OUT || iptables -I OUTPUT 1 -j TBD-OUT
iptables -A TBD-OUT -p tcp --dport 4444 -m comment --comment tbd:7c82320525 -j DROP
```

`firewall off` removes the jump rules and leaves the chains and their contents
in place, so `firewall on` restores the same rules.

Rules carry `tbd:<id> <label>` as an iptables comment. That comment is how the
list is rebuilt and how a delete finds the exact rule to remove.

Not supported on this backend, by design:

- **Allow rules.** The default policy is `ACCEPT`, so an allow rule would match
  nothing. Making allow rules meaningful means changing the default policy,
  which can lock an administrator out of a remote server. TBD does not do that.
- **Per-program rules.** iptables matches sockets, not processes. The honest
  answer is no, rather than a rule that silently blocks nothing.

IPv4 only in this release; `ip6tables` is not touched.

## macOS: pf anchor

Rules live in `/etc/pf.anchors/tbd`, one per line, each ending in
`# tbd:<id> <label>`. TBD loads the anchor with `pfctl -a tbd -f`.

pf only evaluates an anchor that `/etc/pf.conf` references. TBD does not edit
`/etc/pf.conf` for you; add these two lines once and the rules survive a reboot:

```
anchor "tbd"
load anchor "tbd" from "/etc/pf.anchors/tbd"
```

Until then the interface shows a note saying the anchor is not loaded.

## Brute-force bans

`core/intrusion.py` reads the authentication log (`journalctl -u ssh`,
`/var/log/auth.log`, `/var/log/secure`, or the macOS system log), counts
failures per source address in a sliding window, and adds an inbound block rule
for that address. Bans expire after the configured number of minutes.

It never bans loopback, RFC1918 addresses or link-local addresses: locking out
the administrator's own network is worse than the attack it prevents.

On Windows the guard reads Security event 4625 through `wevtutil`, which needs
an elevated shell. Without one it says so in the ban panel instead of sitting
there looking active. Events already counted are skipped, so a repeated query
does not inflate the count for the same failure.

## Checking a rule before you trust it

```
python TBD.py firewall add --direction in --port 22 --address 45.9.1.2 --dry-run
```

prints the command and changes nothing. The same text appears under the rule
form in the interface after a rule is applied.
