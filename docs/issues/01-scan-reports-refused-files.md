# tbd scan hides the files it refused to scan

**Labels:** `good first issue`, `bug`, `cli`

## What happens

`tbd scan` walks the paths you give it and asks `HeuristicScanner.scan_file()`
about each file. That function refuses symbolic links, directories, and
anything it cannot read as a regular file, and returns `{"error": ...}` instead
of a result. `cmd_scan()` in `core/cli.py` does this with it:

```python
report = HeuristicScanner.scan_file(str(path), sensitivity)
if "error" in report:
    continue
```

The refusal is deliberate and tested
(`tests/test_review_fixes.py::test_scan_refuses_a_symbolic_link`,
`::test_scan_refuses_a_directory`). What is missing is that nobody is told. A
scan of a folder holding 40 files and 6 symlinks prints:

```
Scanned 40 file(s), 0 flagged.
```

Six files were never looked at, and the summary reads like full coverage. On a
security tool that is the kind of quiet gap that makes someone trust a clean
result they did not get.

## Reproduce

```bash
mkdir /tmp/scan-demo && cd /tmp/scan-demo
printf 'hello\n' > a.txt
printf 'world\n' > b.txt
ln -s /etc/passwd link.txt
mkfifo pipe.txt
cd - && python TBD.py scan /tmp/scan-demo
# Scanned 2 file(s), 0 flagged.
```

## What to change

1. `core/cli.py`, `cmd_scan()`: count refusals per reason instead of dropping
   them. Print one line when the count is not zero, for example
   `3 file(s) not scanned: 2 symbolic links, 1 not a regular file`, and add a
   `skipped` array to the `--json` payload with `{"path": ..., "reason": ...}`.
2. Keep the refusal itself exactly as it is. Following a symlink is how a scan
   wanders into `/dev/zero` or outside the folder the user pointed at.
3. `docs/CLI.md`, the `scan` section: one sentence saying that links and
   non-regular files are refused and reported, and that the exit code is
   unchanged by it.

## Acceptance criteria

- [ ] A scan of a folder containing a symlink prints the number of files not
      scanned and the reason, on stderr or as a normal line, and never presents
      the count as complete.
- [ ] `tbd scan ... --json` includes the refused files with a reason for each.
- [ ] Exit code is still `0` for a clean tree and `1` only for a `MALICIOUS`
      verdict. A refused file is not a finding.
- [ ] A refused file is still refused: no follow, no read.
- [ ] New test in `tests/test_scanner_and_cli.py` using `tmp_path` with one
      regular file, one symlink and one FIFO (`os.mkfifo`), asserting the
      summary counts and the JSON field.
- [ ] `python -m pytest tests -q` passes.

## Notes

Keep the diff in `cmd_scan()`. Do not change `HeuristicScanner` for this: the
scanner's contract is already correct, the caller is what loses the
information.
