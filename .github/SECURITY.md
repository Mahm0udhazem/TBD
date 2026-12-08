# Security policy

TBD is a defensive tool that runs with elevated rights on the machines it
protects. A bug that weakens it is worth reporting privately, not in a public
issue.

## How to report

Use GitHub's private vulnerability reporting: open the **Security** tab of this
repository and choose **Report a vulnerability**. That opens a private advisory
only the maintainer can see.

If the **Report a vulnerability** button is missing, the private route still
works. Open an issue titled exactly:

    security: private contact request

with nothing else in it: no version, no reproduction, no component name, no
detail of any kind. The maintainer replies with a private channel and closes the
issue.

Do not describe the problem in a public issue, a pull request or a discussion.
A public write-up of a live weakness in a tool that runs with elevated rights
puts every user of it at risk.

Please include:

- The version (`python TBD.py --version`) and the platform.
- What an attacker gains, in one sentence.
- The smallest reproduction you have: a command, a config, a file.
- Whether the Rust core was installed.

## What counts

- **Escaping the tool's own scope.** A firewall rule that touches rules TBD did
  not create, or a rule that survives `firewall off`.
- **Quarantine weaknesses.** Restoring a file that was not the file taken,
  reading vault contents without the key, or a vault entry that can be swapped
  for another.
- **Path handling.** `tbd scan`, quarantine and restore following a symbolic
  link, writing outside the target, or a staged file left behind.
- **Panel exposure.** Reading host state without the token, reaching the panel
  from a public address, or a timing oracle on the token comparison.
- **Privilege and command injection.** A rule field, a program path or a
  WireGuard name that becomes more than one command.
- **A shield that reports protection it is not providing.** A green state on a
  host where the engine is not running is a security bug in this tool.

## What does not

- A heuristic that misses a sample. Detections are scored heuristics, and
  [README.md](../README.md) says so. A missed sample is a detection gap: open a
  normal issue, or better, a pull request with the rule.
- A heuristic that flags a benign program while `auto_kill` is on. That is a
  false positive and a real problem, but it belongs in a normal issue unless it
  can be triggered by a remote party.
- Anything that needs the attacker to already have root or Administrator.

## What to expect

An acknowledgement within a few days, an assessment of severity, and a fix or a
written explanation of why it will not be fixed. Credit in the release notes if
you want it. Please give a reasonable window before publishing.

## Supported versions

The latest release and `main`. Older releases get a fix only if the fix is a
one-line backport.
