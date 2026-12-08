# tbd canary clean writes the decoys back before deleting them

**Labels:** `good first issue`, `bug`, `cli`

## What happens

`tbd canary clean` is the command you run when you want the decoy files gone.
Today it plants them first:

```python
if args.action == "clean":
    shield.plant_canaries()
    shield.clean_canaries()
    print("Canaries removed.")
    return 0
```

`plant_canaries()` writes `!00_tbd_sentinel_decoy.docx` into every configured
folder, then `clean_canaries()` deletes the files it just wrote. On a normal
folder the end state is right by accident. Three things go wrong around it:

- If a folder is read-only, full, or gone, `plant_canaries()` swallows the
  exception and `clean_canaries()` has nothing to remove, so the command still
  prints `Canaries removed.` while a decoy from an earlier run is still sitting
  there.
- The command reports nothing about where it looked, so you cannot tell "there
  was nothing to clean" from "I could not clean it".
- Writing bytes to disk as a side effect of a removal command is a surprise on
  a host where the user is trying to leave no trace.

## Reproduce

```bash
python TBD.py canary plant
python TBD.py canary clean
# prints "Canaries removed." with no indication of which folders were touched,
# and the decoy bytes were rewritten on the way past
```

## What to change

1. `core/ransomware_shield.py`: add a `remove_canaries()` that deletes
   `CANARY_NAME` from each target directory without writing it first, and
   returns what it removed and what it could not (path plus reason). Keep
   `clean_canaries()` for the in-process shield, which owns files it planted.
2. `core/cli.py`, `cmd_canary()`: use it for `clean`. Print one line per folder
   with the outcome, and exit `1` if a decoy was found but could not be removed.
   Add `--json` for both actions while you are there: `plant` returns the paths,
   `clean` returns the same shape.
3. `docs/CLI.md`, `canary` section: say that `clean` removes the decoy by name
   and reports folders it could not clean.

## Acceptance criteria

- [ ] `tbd canary clean` never writes the canary bytes. A test asserts
      `write_bytes` is not called on the clean path, or asserts the file's mtime
      is unchanged after a clean over a planted decoy.
- [ ] The command lists each configured folder and whether the decoy was
      removed, absent, or could not be removed, with the reason.
- [ ] Exit `0` when the folders are clean afterwards, `1` when a decoy is still
      there.
- [ ] `tbd canary plant` output is unchanged in text mode.
- [ ] New tests in a `tests/test_canary.py`, using `tmp_path` and
      `monkeypatch` on the location map. No writes to the real home directory.
- [ ] `python -m pytest tests -q` passes.

## Notes

`RansomwareShield.LOCATION_PATHS` is a module constant, so point it at
`tmp_path` in the test rather than touching the real folders.
