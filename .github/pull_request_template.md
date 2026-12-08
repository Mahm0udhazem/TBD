## What changed

<!-- One paragraph. What the change does, and why it is needed. -->

## Why

<!-- The case, not only the mechanism. Link the issue if there is one: Closes #12 -->

## How it was tested

<!-- The commands you ran, and the platform you ran them on. -->

- [ ] `python -m pytest tests -q` passes
- [ ] `python TBD.py bench --gate` still passes, if the change affects cost
- [ ] Tested on: <!-- Linux / Windows / macOS, and which Python -->

## Checklist

- [ ] One change in this pull request, and no reformatting of files I did not
      otherwise touch
- [ ] New behaviour has a test that would fail without it
- [ ] Interface strings exist in both `en` and `ar`
- [ ] `## [Unreleased]` in CHANGELOG.md updated when a user would notice
- [ ] The README, the interface and the docs still say only what the code does
- [ ] No new hard dependency, or the reason is in the description
- [ ] Firewall changes touch only TBD rules and assert the generated command line

## Notes for the reviewer

<!-- Anything you are unsure about, a platform you could not test, or a
trade-off you made. -->
