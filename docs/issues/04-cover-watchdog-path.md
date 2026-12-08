# Cover the watchdog file watcher in CI

**Labels:** `good first issue`, `ci`, `tests`

## Why

`core/live_watch.py` picks a watching strategy in this order:

1. the native watcher from the Rust core (`tbd_core.watch_paths`), mode `native`
2. `watchdog`, which uses inotify, ReadDirectoryChangesW or FSEvents, mode `watchdog`
3. a polling sweep every 30 seconds, mode `polling`

The `tests` job in CI installs only `psutil pefile pytest`, and the build jobs
install the Rust wheel. So on every push the `watchdog` branch is skipped: the
code that most users without the Rust core will run is the one branch no job
executes. A typo in `_start_watchdog()` or in the event handler would ship.

## What to change

1. `.github/workflows/build.yml`, `tests` job: install `watchdog` with the rest
   (`python -m pip install psutil pefile pytest watchdog`).
2. New `tests/test_live_watch.py`:
   - with `tbd_core` forced to `None` and `watchdog` importable, starting a
     `LiveWatch` on a `tmp_path` folder sets `mode == "watchdog"`;
   - with both unavailable (monkeypatch `core.live_watch.tbd_core` and
     `core.live_watch.Observer` to `None`), it sets `mode == "polling"` and the
     fallback thread can be stopped again;
   - `stop()` in either mode leaves `is_running` false and does not raise.
3. Optional, if it stays under a second: create a `.py` file in the watched
   `tmp_path` and assert that a callback arrives within a short timeout. Skip
   this on a platform where the observer is unreliable in a container. A test
   that flakes is worse than no test, so leave it out if it does.

## Acceptance criteria

- [ ] The `watchdog` branch is exercised on every push, on Linux and on the
      Windows and macOS build jobs that already install `watchdog`.
- [ ] Tests do not touch the real `Desktop`, `Documents`, `Downloads` or
      `Pictures` folders: point `LOCATION_PATHS` or `LiveWatch.paths` at
      `tmp_path`.
- [ ] No new hard dependency in `requirements.txt`. `watchdog` stays optional,
      and the code still works without it, which is what the second test proves.
- [ ] `python -m pytest tests -q` passes with and without `watchdog` installed
      in the local venv. Say in the pull request that you tried both.
- [ ] One line in `CONTRIBUTING.md` under "Run the tests" mentioning that the
      suite expects `watchdog` installed.

## Notes

If `LiveWatch` needs a small seam to be testable without starting a real
observer, add it: a `start_watcher()` helper that returns a bool, or a
constructor flag. Keep the public behaviour identical.
