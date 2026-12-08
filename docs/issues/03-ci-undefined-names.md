# CI: fail the build on undefined names

**Labels:** `good first issue`, `ci`

## Why

The test suite covers what the tests exercise. A typo in a branch that CI never
runs, such as a Windows-only path on a Linux runner, is a `NameError` at the
moment a user needs the feature, and nothing catches it today. This repository
has no linter at all.

## What to change

Add one step to the `tests` job in `.github/workflows/build.yml`, after the
suite:

```yaml
      - name: Undefined names and syntax
        run: |
          python -m pip install ruff
          ruff check --select E9,F63,F7,F82 --output-format=concise .
```

`E9` is a syntax or IO error, `F63` a bad comparison, `F7` a syntax error in a
statement, `F82` an undefined name. That is the whole rule set on purpose: no
style opinions, no reformatting, no line length debates.

If the first run finds something real, fix it in the same pull request. If it
finds something in a file you would rather not touch, open an issue for it and
add the path to `per-file-ignores` in a `pyproject.toml` with a comment saying
why, rather than turning the rule off globally.

## Acceptance criteria

- [ ] The step runs on the same Python version as the tests job and before the
      `windows`, `linux`, `macos` and `bench` jobs are allowed to start (they
      already depend on `tests`).
- [ ] `ruff check --select E9,F63,F7,F82 .` passes on the current tree.
- [ ] The rule set is exactly those four codes. No `--select ALL`, no formatter,
      no import sorting.
- [ ] A deliberately broken line (a call to a name that does not exist, added on
      a throwaway branch) makes the job fail. Paste the failing run URL in the
      pull request description.
- [ ] `README.md` and `CONTRIBUTING.md` mention the check in one line, in the
      "Run the tests" section.

## Notes

Do not add a `ruff` config that reformats anything. The value here is one
class of bug, caught for free, on every push.
