# macOS: make the pf anchor survive a reboot

**Labels:** `help wanted`, `macos`, `firewall`

## Why

On macOS the rules live in `/etc/pf.anchors/tbd`, and `pf` only evaluates an
anchor that `/etc/pf.conf` references. TBD does not edit `/etc/pf.conf`, so
today the interface shows a note saying the anchor is not loaded, and after a
reboot the rules are gone until someone adds the two lines by hand:

```
anchor "tbd"
load anchor "tbd" from "/etc/pf.anchors/tbd"
```

`ROADMAP.md` lists this under platform gaps. It is the last thing between macOS
and a firewall that behaves like the Linux and Windows ones.

## What a fix looks like

A new action, `tbd firewall install-anchor`, in `core/firewall.py` with the CLI
wired in `core/cli.py`:

- Refuses to run without root, and says so.
- Prints the exact change first, both as a diff and as the resulting block. The
  existing `--dry-run` behaviour is the model: show the command, change nothing.
- On `--yes`, backs up `/etc/pf.conf` to `/etc/pf.conf.tbd-<timestamp>`, appends
  the two lines inside a marked block
  (`# BEGIN TBD` / `# END TBD`), runs `pfctl -f /etc/pf.conf`, and verifies the
  anchor is loaded with `pfctl -a tbd -sr`.
- Idempotent: a second run detects the block and does nothing.
- `tbd firewall remove-anchor` takes the block out again, from the backup or by
  removing the marked block, and reloads.

## Acceptance criteria

- [ ] The generated `pf.conf` block is asserted in a test against a `tmp_path`
      file. The test runs on Linux CI: it tests the text, not the live host.
- [ ] A run without root changes nothing and exits non-zero with a message that
      says why.
- [ ] A `pf.conf` that already contains the block is left byte-identical.
- [ ] A `pf.conf` that has been edited by hand since the block was added is
      reported, not overwritten.
- [ ] `docs/FIREWALL.md` (macOS section) and `ROADMAP.md` updated, and the
      interface note stops saying the anchor is missing once it is installed.
- [ ] Verified end to end on a real Mac, with the output pasted in the pull
      request. This is the part CI cannot do, which is why the issue is
      `help wanted`.

## Notes

Editing a file that decides whether a host has a firewall is the most dangerous
change in this repository. Back up, show the diff, require an explicit `--yes`,
and never leave the file half written: write a temp file and `os.replace` it,
the way `core/quarantine.py` writes its manifest.
