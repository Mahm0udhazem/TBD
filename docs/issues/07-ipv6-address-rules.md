# Linux: IPv6 address rules through ip6tables

**Labels:** `help wanted`, `linux`, `firewall`

## Why

`valid_address()` in `core/firewall.py` accepts IPv6 literals and CIDR blocks,
so the tool takes them, and then the Linux backend builds an `iptables`
command, which is IPv4 only. The result is a rule that cannot work.

The ban path already knows this and reports instead of banning
(`tests/test_rotating_log.py::test_ipv6_failure_is_reported_not_banned`), which
is the right interim behaviour. It is not the right end state: an SSH brute
force over IPv6 is the same attack, and `ROADMAP.md` lists the gap.

## What a fix looks like

Mirror the IPv4 chains in `ip6tables`, in the `iptables` backend of
`core/firewall.py`:

- `TBD-IN6` and `TBD-OUT6`, each ending in `RETURN`, hooked from `INPUT` and
  `OUTPUT` exactly as the IPv4 chains are.
- A rule id stays one id. `firewall rules` shows one row per rule with the
  families it applies to; `firewall delete <id>` removes it from both families.
- `firewall on|off` hooks or unhooks both families together, so the two can
  never disagree about whether filtering is on.
- The ban path stops reporting IPv6 as unsupported and bans it when the backend
  can. Where `ip6tables` is missing, keep today's message, worded for that case.
- `--dry-run` prints both commands, IPv4 first, so a reviewer can read them
  side by side.

## Acceptance criteria

- [ ] The IPv4 command lines do not change. The existing tests in
      `tests/test_firewall.py` must pass untouched; that is the regression
      guard for this issue.
- [ ] New tests assert the `ip6tables` command lines for: an inbound address
      rule, an outbound port rule, chain creation and hooking, and delete.
- [ ] `firewall delete` of a rule that only ever existed in IPv4 does not fail
      on the missing IPv6 twin.
- [ ] A host without `ip6tables` still reports the backend as available, with
      IPv6 noted as off, rather than failing to start.
- [ ] `tbd doctor` says which families are covered.
- [ ] `docs/FIREWALL.md` (Linux section) updated: the "IPv4 only" paragraph
      becomes an accurate description of both families, and the allow-rule and
      per-program limitations stay as they are.
- [ ] Tested on a real host with IPv6 connectivity, with the output pasted in
      the pull request.

## Notes

Do not change the default policy of either family. The chains are a blocklist
hooked in front of whatever else the host runs, and that is what makes them safe
to add to a server someone else configured.
