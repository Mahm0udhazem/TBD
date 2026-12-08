# docs: the scan section is behind the code

**Labels:** `good first issue`, `documentation`

## Why

`tbd scan` grew a `--exclude` flag and stopped building the whole file list
before scanning (see `## [Unreleased]` in CHANGELOG.md). The README's command
list mentions `--exclude GLOB, --limit N`, but `docs/CLI.md` still says:

```
python TBD.py scan FILE [FILE ...] [--json] [--limit N]
```

and stops there. Someone reading the reference will not find `--exclude`, will
not know that `--limit` now stops the walk instead of truncating a list built in
memory, and will not know what the summary line counts.

## What to change

`docs/CLI.md`, `## scan`:

- Add `--exclude GLOB` (repeatable, matched against the path) with one example.
- Say what `--limit` means now: the walk stops after N files have been scanned,
  and the summary says how many were left.
- Say what the exit codes are: `0` clean or suspicious, `1` when any file comes
  back `MALICIOUS`, and that this is what makes it usable in a pipeline.
- Say that symbolic links and non-regular files are refused rather than
  followed. (If the pull request for "scan hides the files it refused" has
  landed, also say they are counted in the summary.)
- Add one example that pipes the JSON through `jq`, next to the existing
  `doctor` example, since that is how people will use it:

```bash
python TBD.py scan /srv/uploads --json | jq -r '.flagged[] | "\(.score) \(.path)"'
```

## Acceptance criteria

- [ ] Every flag in `python TBD.py scan --help` appears in `docs/CLI.md`, with
      the same spelling.
- [ ] The documented example commands run as written and produce what the
      document says they produce. Paste the output in the pull request.
- [ ] No other section of the document changes. This is a docs-only pull
      request, and the diff should be readable in one screen.
- [ ] `python -m pytest tests -q` still passes (it will: this changes no code).

## Notes

Check the rest of the file while you are in it, and open separate issues for
anything else that is behind. Do not bundle them into this pull request.
